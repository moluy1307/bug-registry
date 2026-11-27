import unittest
from graylog import ingest, StubClient
from sanitize import sanitize_capture, assert_safe

class IngestTests(unittest.TestCase):
    def test_research_uses_all_pages_and_registry_boundary(self):
        event={'id':'event1','replay_info':{'query':'x','streams':['s'],'timerange_start':'2026-01-01T00:00:00Z','timerange_end':'2026-01-01T00:01:00Z'}}
        rows=[{'message':{'_id':str(i),'gl2_message_id':str(i),'message':'oops','timestamp':'2026-01-01T00:00:00Z','filebeat_container_name':'c'}} for i in range(7)]
        class Registry:
            def __init__(self): self.calls=[]
            def occurrence(self,*args,**kwargs): self.calls.append(args)
        sink=Registry(); out=ingest({'event':event,'backlog':rows[:1]},StubClient(rows,2),sink)
        self.assertEqual(len(out),7); self.assertEqual(len(sink.calls),7); self.assertEqual(out[0]['event_id'],'event1')
    def test_panic_frames_join_only_same_container(self):
        event={'id':'e','replay_info':{'query':'x','streams':['s'],'timerange_start':'2026-01-01T00:00:00Z','timerange_end':'2026-01-01T00:01:00Z'}}
        def row(i,c,msg): return {'message':{'_id':str(i),'gl2_message_id':str(i),'message':msg,'timestamp':'2026-01-01T00:00:0'+str(i)+'Z','filebeat_container_name':c}}
        rows=[row(0,'a','panic: broken'),row(1,'b','ordinary error'),row(2,'a','/app/controller/remote.controller.go:42 +0x01'),row(3,'a','/usr/local/go/src/runtime/panic.go:42')]
        out=ingest({'event':event},StubClient(rows))
        self.assertEqual(len(out),2); self.assertEqual(out[0]['message_ids'],['0','2','3'])
    def test_sanitizer_omits_untrusted_fields_and_correlates_ids(self):
        raw={'event':{'id':'same','replay_info':{'query':'password=secret','streams':['same'],'timerange_start':'2026-01-01T00:00:00Z','timerange_end':'2026-01-01T00:01:00Z'}},'search':{'messages':[{'message':{'_id':'same','message':'user_id=12345 10.2.3.4 password=secret','timestamp':'2026-01-01T00:00:00Z','filebeat_req_headers_authorization':'Bearer secret'}}]}}
        clean=sanitize_capture(raw,b'test-key'); assert_safe(clean)
        self.assertEqual(clean['event']['id'],clean['search']['messages'][0]['message']['_id'])
        self.assertNotIn('secret',str(clean)); self.assertNotIn('10.2.3.4',str(clean)); self.assertNotIn('12345',str(clean))
    def test_safety_check_rejects_leaks(self):
        for bad in ['user_id=12345','10.2.3.4','password=secret','a@example.com']:
            with self.subTest(bad=bad), self.assertRaises(ValueError): assert_safe({'message':bad})

class CaptureTests(unittest.TestCase):
    def test_sanitized_captures_are_safe_and_replayable(self):
        import json
        from pathlib import Path
        root=Path(__file__).resolve().parents[1]/'fixtures'/'prod-replay'
        if not root.exists(): self.skipTest('local production-derived replay fixtures unavailable')
        files=list(root.glob('*.json'))
        self.assertEqual(len(files),40)
        count=0; frame_count=0
        for path in files:
            capture=json.loads(path.read_text(encoding='utf-8')); assert_safe(capture)
            rows=capture['search']['messages']; count+=len(rows)
            frame_count+=sum('.go:1' in r['message']['message'] for r in rows)
            out=ingest({'event':capture['event']},StubClient(rows,3))
            self.assertTrue(out)
            self.assertEqual(sum(len(o['message_ids']) for o in out),len(rows))
        self.assertEqual(count,120); self.assertGreater(frame_count,0)

class ReviewTests(unittest.TestCase):
    def row(self, i, msg, second, container='c'):
        return {'message': {'gl2_message_id': str(i), 'message': msg, 'timestamp': f'2026-01-01T00:00:{second:02d}Z', 'filebeat_container_name': container}}

    def event(self, start='2026-01-01T00:00:00Z', end='2026-01-01T00:00:30Z'):
        return {'event': {'id':'event', 'replay_info': {'streams':['s'], 'timerange_start':start, 'timerange_end':end}}}

    def test_occurrence_uses_first_log_time_and_counts_future_rejection(self):
        class Registry:
            def __init__(self): self.calls=[]
            def occurrence(self, source, key, signature, observed_at=None):
                self.calls.append(observed_at)
                raise ValueError('future occurrence')
        sink=Registry(); metrics={}; failures=[]
        rows=[self.row(0,'panic: broken',1),self.row(1,'/app/a.go:1',2)]
        out=ingest(self.event(),StubClient(rows),sink,metrics=metrics,failures=failures)
        self.assertEqual(out[0]['observed_at'],1767225601.0)
        self.assertEqual(sink.calls,[1767225601.0])
        self.assertEqual(metrics['future_occurrences'],1)
        self.assertEqual(len(failures),1)

    def test_distinct_heads_with_same_frames_have_distinct_signatures(self):
        rows=[self.row(0,'database broken',0),self.row(1,'/app/a.go:1',0),self.row(2,'network broken',10),self.row(3,'/app/a.go:2',10)]
        out=ingest(self.event(),StubClient(rows))
        self.assertNotEqual(out[0]['signature'],out[1]['signature'])
        rows=[self.row(0,'database broken',0),self.row(1,'/usr/local/go/src/runtime/panic.go:1',0),self.row(2,'network broken',10),self.row(3,'/usr/local/go/src/runtime/panic.go:2',10)]
        out=ingest(self.event(),StubClient(rows))
        self.assertNotEqual(out[0]['signature'],out[1]['signature'])

    def test_adjacent_windows_own_complete_stack_once(self):
        from datetime import datetime
        class WindowClient(StubClient):
            def search(self, replay_info, offset):
                start=datetime.fromisoformat(replay_info['timerange_start']).timestamp()
                end=datetime.fromisoformat(replay_info['timerange_end']).timestamp()
                from graylog import stamp
                rows=[r for r in self.rows if start <= stamp(r['message']['timestamp']) < end]
                return {'messages':rows[offset:offset+50], 'total_results':len(rows)}
        class Registry:
            def __init__(self): self.items={}
            def occurrence(self, source, key, signature, observed_at=None):
                if key in self.items and self.items[key] != signature: raise ValueError('occurrence changed')
                self.items[key]=signature
        for head in (27,22):
            with self.subTest(head=head):
                rows=[self.row(0,'panic: broken',head)]+[self.row(i,'/app/a.go:1',head+i*3) for i in range(1,7)]
                sink=Registry(); failures=[]
                a=self.event(end='2026-01-01T00:00:30Z')
                b=self.event('2026-01-01T00:00:30Z','2026-01-01T00:01:00Z')
                first=ingest(a,WindowClient(rows),sink,failures=failures)
                second=ingest(b,WindowClient(rows),sink,failures=failures)
                replay=ingest(a,WindowClient(rows),sink,failures=failures)
                self.assertEqual(len(first),1); self.assertEqual(second,[])
                self.assertEqual(first[0]['message_ids'],[str(i) for i in range(7)])
                self.assertEqual(first[0]['signature'],replay[0]['signature'])
                self.assertEqual(len(sink.items),1); self.assertEqual(failures,[])

    def windowed_run(self, rows, windows, **options):
        from datetime import datetime, timedelta, timezone
        from graylog import stamp
        class WindowClient(StubClient):
            def search(self, replay_info, offset):
                start=datetime.fromisoformat(replay_info['timerange_start']).timestamp()
                end=datetime.fromisoformat(replay_info['timerange_end']).timestamp()
                found=[r for r in self.rows if start <= stamp(r['message']['timestamp']) < end]
                return {'messages':found[offset:offset+50], 'total_results':len(found)}
        class Registry:
            def __init__(self): self.items={}
            def occurrence(self, source, key, signature, observed_at=None):
                if key in self.items and self.items[key] != signature: raise ValueError('occurrence changed')
                self.items[key]=signature
        base=datetime(2026,1,1,tzinfo=timezone.utc)
        def iso(s): return (base+timedelta(seconds=s)).isoformat().replace('+00:00','Z')
        sink=Registry(); failures=[]; metrics={}; owned=[]
        for a,b in windows:
            try: out=ingest(self.event(iso(a),iso(b)),WindowClient(rows),sink,failures=failures,metrics=metrics,now=base+timedelta(days=1),**options)
            except ValueError as exc:
                self.assertEqual(str(exc),'chain_exceeds_lookback'); continue
            owned.extend(mid for g in out for mid in g['message_ids'])
        return owned, failures, metrics, sink

    def timed_row(self, i, msg, seconds, container='c'):
        from datetime import datetime, timedelta, timezone
        ts=(datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(seconds=seconds)).isoformat().replace('+00:00','Z')
        return {'message': {'gl2_message_id': str(i), 'message': msg, 'timestamp': ts, 'filebeat_container_name': container}}

    def assert_each_message_once(self, rows, owned, failures, span):
        expected=sorted(r['message']['gl2_message_id'] for r in rows if span[0] <= self.seconds(r) < span[1])
        self.assertEqual(sorted(owned),expected)
        self.assertEqual(failures,[])

    def seconds(self, row):
        from graylog import stamp
        return stamp(row['message']['timestamp'])-1767225600

    def long_chain(self):
        return [self.timed_row(0,'panic: broken',5)]+[self.timed_row(i,'/app/a.go:%d (0x1f)'%i,5+i*2) for i in range(1,40)]

    def test_chain_longer_than_overlap_is_cut_at_the_same_points_in_every_window(self):
        rows=self.long_chain(); windows=[(0,30),(30,60),(60,90),(90,120)]
        results=[]
        for order in (windows,list(reversed(windows))):
            with self.subTest(order=order):
                owned,failures,metrics,sink=self.windowed_run(rows,order)
                self.assert_each_message_once(rows,owned,failures,(0,120))
                self.assertGreater(metrics['lookback_extensions'],0)
                self.assertEqual(metrics['registry_failures'],0)
                results.append(sink.items)
        self.assertEqual(results[0],results[1])

    def test_chain_beyond_max_lookback_fails_the_window_with_its_ids(self):
        rows=self.long_chain(); windows=[(0,30),(30,60),(60,90),(90,120)]
        owned,failures,metrics,sink=self.windowed_run(rows,windows,max_lookback=35)
        self.assertEqual(len(owned),len(set(owned)))
        self.assertTrue(failures); self.assertEqual({f['reason'] for f in failures},{'chain_exceeds_lookback'})
        reported=[mid for f in failures for mid in f['message_ids']]
        self.assertEqual(metrics['chains_exceeding_lookback'],len(failures))
        self.assertEqual(set(owned)|set(reported),{r['message']['gl2_message_id'] for r in rows})
        late=[r['message']['gl2_message_id'] for r in rows if self.seconds(r)>=60]
        self.assertTrue(set(late)<=set(reported))

    def test_hot_loop_of_caller_path_errors_is_fully_owned(self):
        rows=[self.timed_row(i,'internal/handler.go:%d request failed'%(40+i%3),i*2) for i in range(85)]
        windows=[(s,s+30) for s in range(0,180,30)]
        for order in (windows,list(reversed(windows))):
            with self.subTest(order=order):
                owned,failures,metrics,sink=self.windowed_run(rows,order)
                self.assert_each_message_once(rows,owned,failures,(0,180))
                self.assertEqual(failures,[]); self.assertEqual(len(owned),85); self.assertEqual(metrics['registry_failures'],0)

    def test_caller_path_errors_from_one_container_stay_separate(self):
        rows=[self.row(0,'db/conn.go:10 dial timeout',1),self.row(1,'auth/user.go:20 user not found',1)]
        out=ingest(self.event(),StubClient(rows))
        self.assertEqual([g['message_ids'] for g in out],[['0'],['1']])
        self.assertNotEqual(out[0]['signature'],out[1]['signature'])

    def test_frame_shapes(self):
        from graylog import FRAME
        for line in ['/app/a.go:12','\t/app/a.go:12 +0x1f','/app/a.go:12 (0x4a3b2)','C:\\src\\a.go:3']:
            with self.subTest(line=line): self.assertTrue(FRAME.search(line))
        for line in ['db/conn.go:10 dial timeout','error at /app/a.go:12','/app/a.go:12 (0x4a3b2) extra','/app/a.go']:
            with self.subTest(line=line): self.assertIsNone(FRAME.search(line))

    def test_changing_search_total_is_recorded(self):
        class Client:
            def search(self, replay_info, offset):
                return {'messages':[self_row(0,'error',0),self_row(1,'error',1)] if offset == 0 else [], 'total_results':6 if offset == 0 else 2}
        self_row=self.row; failures=[]
        with self.assertRaisesRegex(ValueError,'unstable_search'):
            ingest(self.event(),Client(),failures=failures)
        self.assertEqual(failures,[{'event_id':'event','reason':'unstable_search'}])

    def test_search_exception_is_recorded_and_counted(self):
        class Client:
            def search(self, replay_info, offset): raise TimeoutError('sensitive detail')
        failures=[]; metrics={}
        with self.assertRaises(TimeoutError): ingest(self.event(),Client(),failures=failures,metrics=metrics)
        self.assertEqual(failures,[{'event_id':'event','reason':'search_error','exception_type':'TimeoutError'}])
        self.assertEqual(metrics['search_errors'],1)

    def test_incomplete_search_is_recorded(self):
        class Client:
            def search(self, replay_info, offset): return {'messages':[], 'total_results':1}
        failures=[]
        with self.assertRaisesRegex(ValueError,'incomplete_search'):
            ingest(self.event(),Client(),failures=failures)
        self.assertEqual(failures,[{'event_id':'event','reason':'incomplete_search'}])

    def test_frame_does_not_join_stale_plain_line(self):
        rows=[self.row(0,'unrelated warning',0),self.row(1,'/app/a.go:1',4)]
        self.assertEqual([g['message_ids'] for g in ingest(self.event(),StubClient(rows))],[['0'],['1']])

    def test_stack_group_size_and_span_are_bounded(self):
        rows=[self.row(0,'panic: broken',0)]+[self.row(i,'/app/a.go:1',i*4) for i in range(1,8)]
        metrics={}
        out=ingest(self.event(),StubClient(rows),metrics=metrics,max_group_size=3,max_group_span=9)
        self.assertEqual([len(g['message_ids']) for g in out],[3,3,2])
        self.assertEqual(metrics['groups_capped'],2)
        metrics={}; out=ingest(self.event(),StubClient(rows[:4]),metrics=metrics,max_group_size=100,max_group_span=7)
        self.assertEqual([len(g['message_ids']) for g in out],[2,2])
        self.assertEqual(metrics['groups_capped'],1)

    def test_separate_panic_heads(self):
        rows=[self.row(0,'panic: one',0),self.row(1,'/app/a.go:1',1),self.row(2,'panic: two',2),self.row(3,'/app/b.go:2',3)]
        out=ingest(self.event(),StubClient(rows))
        self.assertEqual([g['message_ids'] for g in out],[['0','1'],['2','3']])

    def test_goroutine_joins_panic(self):
        rows=[self.row(0,'panic: one',0),self.row(1,'goroutine 21 [running]:',1),self.row(2,'/app/a.go:2',2)]
        self.assertEqual([g['message_ids'] for g in ingest(self.event(),StubClient(rows))],[['0','1','2']])

    def test_search_expands_both_window_edges(self):
        class Client(StubClient):
            def search(self, replay_info, offset):
                self.query=replay_info
                return super().search(replay_info,offset)
        client=Client([self.row(1,'panic: broken',9),self.row(2,'/app/a.go:1',11)])
        ingest(self.event('2026-01-01T00:00:10Z','2026-01-01T00:00:20Z'),client)
        self.assertEqual(client.query['timerange_start'],'2025-12-31T23:59:35+00:00')
        self.assertEqual(client.query['timerange_end'],'2026-01-01T00:00:55+00:00')

    def test_stack_sequences_and_frame_registry_signature(self):
        class Registry:
            def __init__(self): self.calls=[]
            def occurrence(self, *args, **kwargs): self.calls.append(args)
        rows=[self.row(0,'error one',0),self.row(1,'/usr/local/go/src/runtime/panic.go:1',0),self.row(2,'/app/one.go:3',0),self.row(3,'panic: two',10),self.row(4,'goroutine 7 [running]:',10),self.row(5,'main.handler(0xabc)',10),self.row(6,'',10),self.row(7,'/app/two.go:4',10)]
        sink=Registry(); out=ingest(self.event(),StubClient(rows),sink)
        self.assertEqual([g['message_ids'] for g in out],[['0','1','2'],['3','4','5','6','7']])
        self.assertNotEqual(sink.calls[0][2],sink.calls[1][2])
        self.assertEqual([x[2] for x in sink.calls],[g['signature'] for g in out])

    def test_duplicate_and_bad_timestamp_rows(self):
        rows=[self.row(0,'oops',0),self.row(0,'oops',0),self.row(1,'oops',1),self.row(2,'bad',2)]
        rows[-1]['message']['timestamp']='invalid'
        metrics={}; out=ingest(self.event(),StubClient(rows,2),metrics=metrics)
        self.assertEqual(len(out),2); self.assertEqual(metrics['duplicate_rows'],1); self.assertEqual(metrics['dropped_rows'],1)

    def test_invalid_bounds_and_cap_are_recorded(self):
        failures=[]
        with self.assertRaisesRegex(ValueError,'invalid_bounds'): ingest(self.event('bad'),StubClient([]),failures=failures)
        self.assertEqual(failures[-1]['reason'],'invalid_bounds')
        with self.assertRaisesRegex(ValueError,'window_truncated'): ingest(self.event(),StubClient([self.row(0,'a',0),self.row(1,'b',1)]),max_rows=1,failures=failures)
        self.assertEqual(failures[-1],{'event_id':'event','reason':'window_truncated'})

    def test_unclosed_window_is_held(self):
        from datetime import datetime, timezone
        failures=[]
        with self.assertRaisesRegex(ValueError,'window_open'):
            ingest(self.event(),StubClient([]),failures=failures,now=datetime(2026,1,1,0,0,31,tzinfo=timezone.utc))
        self.assertEqual(failures[-1]['reason'],'window_open')

    def test_sanitized_messages_normalize_before_hashing(self):
        from sanitize import clean_message
        self.assertEqual(clean_message('connection 10.0.0.1:123 user_id=42',b'key'),clean_message('connection 10.0.0.2:456 user_id=99',b'key'))

    def test_failures_missing_ids_and_cap(self):
        class Registry:
            def occurrence(self, source, key, signature, observed_at=None):
                if key=='1': raise ValueError('unavailable')
        rows=[self.row(1,'oops',1),self.row(2,'oops',2),{'message':{'message':'oops','timestamp':'2026-01-01T00:00:03Z'}}]
        metrics={}; failures=[]
        out=ingest(self.event(),StubClient(rows),Registry(),metrics=metrics,failures=failures)
        self.assertEqual(len(out),2); self.assertEqual(metrics['dropped_rows'],1); self.assertEqual(metrics['registry_failures'],1); self.assertEqual(failures[0]['message_id'],'1')
        with self.assertRaisesRegex(ValueError,'window_truncated'): ingest(self.event(),StubClient(rows),max_rows=2)

    def test_normalization(self):
        from graylog import normalized_message
        self.assertEqual(normalized_message('connection 10.0.0.1:1234 user="alice" 0xabcdef id 42'),normalized_message('connection 10.0.0.2:5678 user="bob" 0x123abc id 99'))

    def test_keyed_sanitizer_and_level(self):
        raw={'event':{'id':'same','replay_info':{'streams':['same'],'timerange_start':'a','timerange_end':'b'}},'search':{'messages':[{'message':{'_id':'same','message':'error','timestamp':'a','level':'ERROR'}}]}}
        a=sanitize_capture(raw,b'key1'); b=sanitize_capture(raw,b'key1'); c=sanitize_capture(raw,b'key2')
        self.assertEqual(a,b); self.assertNotEqual(a['event']['id'],c['event']['id']); self.assertEqual(a['search']['messages'][0]['message']['level'],'ERROR')

    def test_equal_timestamp_order_is_invariant_across_permutations(self):
        import json, random
        from pathlib import Path
        def projection(groups):
            return [(g['message_id'],g['message_ids'],g['signature'],g['observed_at']) for g in groups]
        # Opaque non-ULID IDs without log_seq exercise the deterministic _rank fallback.
        rows=[
            self.row('z-panic','panic: broken',5),
            self.row('c-goro','goroutine 9 [running]:',5),
            self.row('b-func','pkg.(*Server).Handle(0x1, {0x2, 0x3})',5),
            self.row('a-frame','/app/server.go:42 +0x10',5),
            self.row('y-plain','unrelated error',5),
        ]
        metrics={}
        baseline=projection(ingest(self.event(),StubClient(rows),metrics=metrics))
        self.assertEqual(metrics['tie_order_fallbacks'],1)
        self.assertEqual(baseline[0][0],'y-plain')
        self.assertEqual(baseline[0][1],['y-plain'])
        self.assertEqual(baseline[1][0],'z-panic')
        self.assertEqual(baseline[1][1],['z-panic','c-goro','b-func','a-frame'])
        for variant in [list(reversed(rows)), random.Random(7).sample(rows,len(rows)), random.Random(23).sample(rows,len(rows))]:
            m_var={}
            self.assertEqual(projection(ingest(self.event(),StubClient(variant),metrics=m_var)),baseline)
            self.assertEqual(m_var['tie_order_fallbacks'],1)
        fixture_dir=Path(__file__).resolve().parents[1]/'fixtures'/'prod-replay'
        if not fixture_dir.exists(): return  # Synthetic permutation assertions above still run.
        def check_fixture_groups(name, slices):
            capture=json.loads((fixture_dir/name).read_text(encoding='utf-8'))
            crows=capture['search']['messages']
            mids=[r['message']['gl2_message_id'] for r in crows]
            expected=[mids[a:b] for a,b in slices]
            for seed,variant in [('fwd',crows),('rev',list(reversed(crows))),('s1',random.Random(1).sample(crows,len(crows))),('s2',random.Random(2).sample(crows,len(crows)))]:
                with self.subTest(fixture=name[:12],variant=seed):
                    m_fix={}
                    out=ingest({'event':capture['event']},StubClient(variant,3),metrics=m_fix)
                    self.assertEqual([g['message_ids'] for g in out],expected)
                    self.assertEqual(m_fix['tie_order_fallbacks'],0)
        # h_06d79b...: plain[0], then plain[1] + 5 frames (+0ms) + 8 frames (+3ms), then plain[15] (+3ms).
        check_fixture_groups('h_06d79b5e02906ca32b9889ff939c9508acf0e1deeb4504a42cff77109847a8fe.json',[(0,1),(1,15),(15,16)])
        # h_9e6067...: [2..14) joins 3 frames at +23889ms to stack from +23883ms; [16..28) joins 11 frames at +33330ms to second plain line.
        check_fixture_groups('h_9e6067414bbdac2e359d14fd6494762019edfc93327d8f38d65469d7de173e74.json',[(0,1),(1,2),(2,14),(14,15),(15,16),(16,28)]+[(i,i+1) for i in range(28,37)])

    def test_log_sequence_keeps_panic_tail_before_same_ms_plain_line(self):
        import random
        ulids=[
            '01J00000000000000000000001',
            '01J00000000000000000000002',
            '01J00000000000000000000003',
            '01J00000000000000000000004',
            '01J00000000000000000000005',
            '01J00000000000000000000006',
        ]
        texts=[
            ('2026-01-01T00:00:05.000Z','panic: broken'),
            ('2026-01-01T00:00:05.000Z','goroutine 1 [running]:'),
            ('2026-01-01T00:00:05.000Z','/app/a.go:10'),
            ('2026-01-01T00:00:05.001Z','main.main()'),
            ('2026-01-01T00:00:05.001Z','/app/main.go:20'),
            ('2026-01-01T00:00:05.001Z','worker stopped'),
        ]
        ulid_rows=[{'message':{'gl2_message_id':uid,'message':msg,'timestamp':ts,'filebeat_container_name':'c'}} for uid,(ts,msg) in zip(ulids,texts)]
        for seed,variant in [('fwd',ulid_rows),('rev',list(reversed(ulid_rows))),('shuf',random.Random(11).sample(ulid_rows,len(ulid_rows)))]:
            with self.subTest(mode='ulid',variant=seed):
                metrics={}
                out=ingest(self.event(),StubClient(variant),metrics=metrics)
                self.assertEqual([g['message_ids'] for g in out],[ulids[:5],[ulids[5]]])
                self.assertEqual(metrics['tie_order_fallbacks'],0)
        # Verify sanitizer carries ULID order via log_seq even when HMAC IDs do not sort in ULID order.
        raw={'event':{'id':'ev','replay_info':{'streams':['s'],'timerange_start':'2026-01-01T00:00:00Z','timerange_end':'2026-01-01T00:00:30Z'}},
             'search':{'messages':list(reversed(ulid_rows))}}
        clean=sanitize_capture(raw,b'k'*32); assert_safe(clean)
        crows=clean['search']['messages']
        self.assertEqual([r['message']['log_seq'] for r in crows],[5,4,3,2,1,0])
        ordered_mids=[r['message']['gl2_message_id'] for r in reversed(crows)]
        for seed,variant in [('fwd',list(reversed(crows))),('rev',crows),('shuf',random.Random(17).sample(crows,len(crows)))]:
            with self.subTest(mode='log_seq',variant=seed):
                metrics={}
                out=ingest({'event':clean['event']},StubClient(variant),metrics=metrics)
                self.assertEqual([g['message_ids'] for g in out],[ordered_mids[:5],[ordered_mids[5]]])
                self.assertEqual(metrics['tie_order_fallbacks'],0)
        # Also verify log_seq overrides reversed opaque IDs when rank would put plain first.
        seq_rows=[{'message':{'gl2_message_id':f'id-{6-i}','log_seq':i,'message':msg,'timestamp':ts,'filebeat_container_name':'c'}} for i,(ts,msg) in enumerate(texts)]
        seq_ids=[r['message']['gl2_message_id'] for r in seq_rows]
        for seed,variant in [('fwd',seq_rows),('rev',list(reversed(seq_rows))),('shuf',random.Random(29).sample(seq_rows,len(seq_rows)))]:
            with self.subTest(mode='explicit_seq',variant=seed):
                metrics={}
                out=ingest(self.event(),StubClient(variant),metrics=metrics)
                self.assertEqual([g['message_ids'] for g in out],[seq_ids[:5],[seq_ids[5]]])
                self.assertEqual(metrics['tie_order_fallbacks'],0)

    def test_call_shaped_errors_and_short_gap_for_function_or_empty_lines(self):
        from graylog import FUNCTION
        for valid in ['main.handler(0xabc)','pkg.(*Server).Handle(0xc0001, {0x1, 0x2})','pkg.Func(0x1)...','pkg.Map[string, int](0x1) ...']:
            with self.subTest(valid=valid): self.assertTrue(FUNCTION.match(valid))
        for invalid in ['handleRequest(ctx) failed: timeout','Retry(3) giving up','pkg.Func(ctx) failed: timeout','pkg.Func(1)-other(2)','pkg.Func(0x1) extra']:
            with self.subTest(invalid=invalid): self.assertIsNone(FUNCTION.match(invalid))
        rows=[
            self.row(0,'panic: broken',0),
            self.row(1,'/app/a.go:1',1),
            self.row(2,'handleRequest(ctx) failed: timeout',2),
            self.row(3,'Retry(3) giving up',3),
        ]
        out=ingest(self.event(),StubClient(rows))
        self.assertEqual([g['message_ids'] for g in out],[['0','1'],['2'],['3']])
        rows_gap=[
            self.row(0,'panic: broken',0),
            self.row(1,'/app/a.go:1',1),
            self.row(2,'main.helper(0x1)',3),
            self.row(3,'',4),
        ]
        out_gap=ingest(self.event(),StubClient(rows_gap))
        self.assertEqual([g['message_ids'] for g in out_gap],[['0','1'],['2'],['3']])

class SanitizerParityTests(unittest.TestCase):
    def capture(self, ids, texts):
        rows=[{'message':{'gl2_message_id':i,'message':t,'timestamp':'2026-01-01T00:00:05.000Z','filebeat_container_name':'c'}} for i,t in zip(ids,texts)]
        return {'event':{'id':'ev','replay_info':{'streams':['s'],'timerange_start':'2026-01-01T00:00:00Z','timerange_end':'2026-01-01T00:00:30Z'}},'search':{'messages':rows}}

    def test_log_seq_only_for_ulid_ids(self):
        ids=['0f8fad5b-d9cb-469f-a165-70867728950e','01J00000000000000000000002','7c9e6679-7425-40de-944b-e07fc1f90ae7']
        clean=sanitize_capture(self.capture(ids,['panic: x','goroutine 1 [running]:','/app/a.go:1']),b'k'*32)
        seqs=[r['message'].get('log_seq') for r in clean['search']['messages']]
        self.assertEqual(seqs,[None,0,None])
        metrics={}
        ingest({'event':clean['event']},StubClient(clean['search']['messages']),metrics=metrics)
        self.assertEqual(metrics['tie_order_fallbacks'],1)

    def test_sanitizer_classifies_lines_like_the_adapter(self):
        from sanitize import clean_message
        self.assertTrue(clean_message('goroutine pool exhausted',b'k').startswith('message h_'))
        self.assertEqual(clean_message('  panic: boom',b'k'),'panic: redacted')
        self.assertEqual(clean_message('\tgoroutine 7 [running]:',b'k'),'goroutine 0 [redacted]:')
        rows=[{'message':{'gl2_message_id':'1','message':'goroutine pool exhausted','timestamp':'2026-01-01T00:00:01Z','filebeat_container_name':'c'}},
              {'message':{'gl2_message_id':'2','message':'  panic: boom','timestamp':'2026-01-01T00:00:02Z','filebeat_container_name':'c'}},
              {'message':{'gl2_message_id':'3','message':'/app/a.go:3','timestamp':'2026-01-01T00:00:02Z','filebeat_container_name':'c'}}]
        raw={'event':{'id':'ev','replay_info':{'streams':['s'],'timerange_start':'2026-01-01T00:00:00Z','timerange_end':'2026-01-01T00:00:30Z'}},'search':{'messages':rows}}
        live=[g['message_ids'] for g in ingest({'event':raw['event']},StubClient(rows))]
        clean=sanitize_capture(raw,b'k'*32)
        cmap={r['message']['gl2_message_id']:i for i,r in enumerate(clean['search']['messages'])}
        replay=[[str(cmap[m]+1) for m in g['message_ids']] for g in ingest({'event':clean['event']},StubClient(clean['search']['messages']))]
        self.assertEqual(live,[['1'],['2','3']]); self.assertEqual(replay,live)

    def test_tie_fallbacks_counted_once_across_adjacent_windows(self):
        from datetime import datetime, timezone
        from graylog import stamp
        class WindowClient(StubClient):
            def search(self, q, offset):
                s=datetime.fromisoformat(q['timerange_start']).timestamp(); e=datetime.fromisoformat(q['timerange_end']).timestamp()
                found=[r for r in self.rows if s<=stamp(r['message']['timestamp'])<e]
                return {'messages':found[offset:offset+50],'total_results':len(found)}
        # One tie bucket of opaque IDs at second 29, inside the first window and inside the second's look-back.
        rows=[{'message':{'gl2_message_id':'b','message':'x one','timestamp':'2026-01-01T00:00:29Z','filebeat_container_name':'c'}},
              {'message':{'gl2_message_id':'a','message':'x two','timestamp':'2026-01-01T00:00:29Z','filebeat_container_name':'c'}}]
        def ev(a,b): return {'event':{'id':'e','replay_info':{'streams':['s'],'timerange_start':a,'timerange_end':b}}}
        metrics={}; later=datetime(2026,1,2,tzinfo=timezone.utc)
        ingest(ev('2026-01-01T00:00:00Z','2026-01-01T00:00:30Z'),WindowClient(rows),metrics=metrics,now=later)
        ingest(ev('2026-01-01T00:00:30Z','2026-01-01T00:01:00Z'),WindowClient(rows),metrics=metrics,now=later)
        self.assertEqual(metrics['tie_order_fallbacks'],1)

if __name__=='__main__': unittest.main()
