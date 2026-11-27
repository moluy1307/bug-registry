import importlib.util
import json
import random
import subprocess
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / 'ingest'):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from api.alert_annotation import annotate  # noqa: E402

class AnnotationNodeTest(unittest.TestCase):
    def test_prepare_normalizes_native_graylog_backlog(self):
        spec = importlib.util.spec_from_file_location('alert_annotate', ROOT / 'deploy/n8n/alert_annotate.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        runner = r'''
const assert = require('assert');
const code = JSON.parse(process.argv[1]);
const run = new Function('$input', code);
const native = {event:{id:'alert'}, backlog:[{index:'graylog_0',id:'doc',timestamp:'2026-11-26T02:20:36.707Z',message:'TypeError: test',fields:{gl2_message_id:'event-1',filebeat_container_name:'api'}}]};
const result = run({all:()=>[{json:{body:native}}]})[0].json;
assert.equal(result.graylog.backlog[0].message.gl2_message_id,'event-1');
assert.equal(result.graylog.backlog[0].message.id,'doc');
assert.equal(result.graylog.backlog[0].message.message,'TypeError: test');
assert.equal(native.backlog[0].message,'TypeError: test');
'''
        subprocess.run(['node', '-e', runner, json.dumps(module.PREPARE_JS)], check=True)

    def test_success_and_fail_open(self):
        spec = importlib.util.spec_from_file_location('alert_annotate', ROOT / 'deploy/n8n/alert_annotate.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        workflow = module.build()
        code = workflow['nodes'][0]['parameters']['jsCode']
        runner = r'''
const assert = require('assert'), crypto = require('crypto');
const code = JSON.parse(process.argv[1]);
const run = new (Object.getPrototypeOf(async function(){}).constructor)('require','$input','$env','$getWorkflowStaticData', code);
const env = {REGISTRY_ANNOTATE_URL:'http://127.0.0.1:56801/v1/tenants/t/projects/p/alerts/annotate', REGISTRY_INGEST_SECRET:'fixture', REGISTRY_INGEST_SOURCE:'n8n'};
const input = {all:()=>[{json:{graylog:{backlog:[{message:{message:'x'}}]},text:'original'}}]};
const stats = {};
(async()=>{
 let options;
 const ok = await run.call({helpers:{httpRequest:async x=>{ options=x; return {line:'BUG-1'}; }}}, require,input,env,()=>stats);
 assert.equal(ok[0].json.text,'original\nBUG-1');
 assert.equal(ok[0].json.registry_annotated,true);
 assert.equal(options.timeout,1250);
 assert.equal(options.headers['X-Signature'],crypto.createHmac('sha256','fixture').update(options.headers['X-Timestamp']+'.'+options.body).digest('hex'));
 const failed = await run.call({helpers:{httpRequest:async ()=>{throw Error('down');}}},require,input,env,()=>stats);
 assert.equal(failed[0].json.text,'original');
 assert.equal(failed[0].json.registry_annotated,undefined);
 assert.equal(stats.annotation_failures,1);
 const timeoutError = Object.assign(Error('fixture-secret-must-not-be-logged'), {code:'ETIMEDOUT'});
 const timeoutResult = await run.call({helpers:{httpRequest:async ()=>{throw timeoutError;}}},require,input,env,()=>stats);
 assert.equal(timeoutResult[0].json.text,'original');
 assert.equal(stats.annotation_failures_timeout,1);
 const batch = {all:()=>Array.from({length:8},()=>({json:{graylog:{},text:'original'}}))};
 let calls=0; const started=Date.now();
 const results=await run.call({helpers:{httpRequest:async ()=>{calls++; await new Promise(r=>setTimeout(r,250)); throw Error('timeout');}}},require,batch,env,()=>stats);
 assert.equal(calls,1); assert(results.every(x=>x.json.text==='original')); assert(Date.now()-started < 800);
 const unavailable = await run.call({helpers:{httpRequest:async ()=>{throw Error('down');}}},require,input,env,()=>{throw Error('counter unavailable');});
 assert.equal(unavailable[0].json.text,'original');
})().catch(e=>{console.error(e);process.exit(1)});
'''
        subprocess.run(['node', '-e', runner, json.dumps(code)], check=True)

    def test_binding_node_groups_backlog_and_short_circuits(self):
        spec = importlib.util.spec_from_file_location('alert_annotate', ROOT / 'deploy/n8n/alert_annotate.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        runner = r'''
const assert = require('assert'), crypto = require('crypto');
const code = JSON.parse(process.argv[1]);
const run = new (Object.getPrototypeOf(async function(){}).constructor)('require','$input','$env','$getWorkflowStaticData','$', code);
const env = {
  REGISTRY_INGEST_URL: 'http://127.0.0.1:56801/v1/webhooks/n8n',
  REGISTRY_WEBHOOK_SECRET: 'fixture-wh',
  REGISTRY_WEBHOOK_SOURCE: 'n8n',
  REGISTRY_TENANT_ID: 't1',
  REGISTRY_PROJECT_ID: 'p1',
  BUZZ_CHANNEL_ID: 'ch-1',
};
const graylog = {
  event: {id: 'gl-ev-1', timestamp: '2026-11-23T00:00:05Z'},
  backlog: [
    {message: {id: 'raw-1', gl2_message_id: 'gl2-first', timestamp: '2026-11-23T00:00:00Z', filebeat_container_name: 'api-1', message: 'panic: nil pointer'}},
    {message: {id: 'raw-2', gl2_message_id: 'gl2-frame', timestamp: '2026-11-23T00:00:00.100Z', filebeat_container_name: 'api-1', message: 'goroutine 1 [running]:'}},
    {message: {id: 'raw-3', gl2_message_id: 'gl2-line', timestamp: '2026-11-23T00:00:00.200Z', filebeat_container_name: 'api-1', message: 'main.go:42 +0x1a'}},
    {message: {id: 'raw-4', gl2_message_id: 'gl2-second-group', timestamp: '2026-11-23T00:00:01Z', filebeat_container_name: 'worker-1', message: 'db timeout'}},
  ],
};
const dollar = (name) => ({all: () => name === 'Annotate Graylog alert' ? [{json: {graylog, text: 't', registry_annotated: true}}] : []});
(async () => {
  const sent = [];
  const input = {all: () => [{json: {event_id: 'buzz-ev-1'}}]};
  const stats = {};
  await run.call({helpers: {httpRequest: async x => { sent.push(x); return {result: 'processed'}; }}}, require, input, env, () => stats, dollar);
  const alertIds = sent.map(s => JSON.parse(s.body).payload.alert_event_id);
  assert.deepEqual(alertIds, ['gl2-first', 'gl2-second-group']);
  for (const s of sent) {
    const bodyObj = JSON.parse(s.body);
    assert.equal(bodyObj.tenant_id, 't1');
    assert.equal(bodyObj.project_id, 'p1');
    assert.equal(bodyObj.source, 'n8n');
    assert.equal(bodyObj.payload.kind, 'message_binding');
    assert.equal(bodyObj.payload.channel_id, 'ch-1');
    assert.equal(bodyObj.payload.buzz_event_id, 'buzz-ev-1');
    assert.ok(String(bodyObj.payload.event_time).includes('T'));
    const expectedId = crypto.createHash('sha256').update(JSON.stringify(['n8n', 'message_binding', bodyObj.payload.alert_event_id, 'ch-1', 'buzz-ev-1'])).digest('hex');
    assert.equal(s.headers['X-Delivery-Id'], expectedId);
    assert.equal(s.headers['X-Signature'], crypto.createHmac('sha256', 'fixture-wh').update(s.headers['X-Timestamp'] + '.' + s.body).digest('hex'));
  }

  // Batch short-circuiting on stalled/failing binding endpoint
  const batchInput = {all: () => Array.from({length: 6}, (_, i) => ({json: {event_id: 'buzz-b-' + i}}))};
  const batchDollar = (name) => ({all: () => name === 'Annotate Graylog alert' ? Array.from({length: 6}, () => ({json: {graylog, text: 't', registry_annotated: true}})) : []});
  let calls = 0; const t0 = Date.now();
  const res = await run.call({helpers: {httpRequest: async () => { calls++; await new Promise(r => setTimeout(r, 250)); throw Error('timeout'); }}}, require, batchInput, env, () => stats, batchDollar);
  assert.equal(calls, 1);
  assert.equal(res.length, 6);
  assert(Date.now() - t0 < 800);
  assert.equal(stats.binding_failures, 1);

  // An alert the registry did not annotate recorded no evidence: no binding is sent.
  const skipStats = {};
  const notAnnotated = (name) => ({all: () => name === 'Annotate Graylog alert' ? [{json: {graylog, text: 't'}}] : []});
  const skippedCalls = [];
  const skipped = await run.call({helpers: {httpRequest: async x => { skippedCalls.push(x); return {}; }}}, require, input, env, () => skipStats, notAnnotated);
  assert.equal(skippedCalls.length, 0);
  assert.equal(skipped[0].json.event_id, 'buzz-ev-1');
  assert.equal(skipStats.binding_skipped, 1);

  // A backlog the registry would refuse (timestamp without zone) skips that item only;
  // the next item of the batch still binds.
  const naive = {backlog: [{message: {gl2_message_id: 'gl2-naive', timestamp: '2026-11-23T00:00:00', filebeat_container_name: 'api-1', message: 'x'}}]};
  const mixed = (name) => ({all: () => name === 'Annotate Graylog alert' ? [{json: {graylog: naive, text: 't', registry_annotated: true}}, {json: {graylog, text: 't', registry_annotated: true}}] : []});
  const mixedCalls = [];
  const mixedStats = {};
  await run.call({helpers: {httpRequest: async x => { mixedCalls.push(x); return {}; }}}, require,
    {all: () => [{json: {event_id: 'buzz-naive'}}, {json: {event_id: 'buzz-ok'}}]}, env, () => mixedStats, mixed);
  assert.deepEqual(mixedCalls.map(c => JSON.parse(c.body).payload.buzz_event_id), ['buzz-ok', 'buzz-ok']);
  assert.equal(mixedStats.binding_skipped, 1);
  assert.equal(mixedStats.binding_failures, undefined);
})().catch(e => { console.error(e); process.exit(1); });
'''
        subprocess.run(['node', '-e', runner, json.dumps(module.BINDING_JS)], check=True)

    def test_binding_ids_are_the_keys_the_annotate_route_records(self):
        """The node binds the group keys the annotate route stores, never a non-first member."""
        spec = importlib.util.spec_from_file_location('alert_annotate', ROOT / 'deploy/n8n/alert_annotate.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        cases = _grouping_cases(random.Random(20261123), 1500)
        expected = [_recorded_keys(case) for case in cases]
        self.assertTrue(any(len(keys) > 1 for keys in expected))
        self.assertTrue(any(keys and len(keys) < len(case) for keys, case in zip(expected, cases)),
                        'no case has a multi-message group')
        self.assertTrue(any(not keys for keys in expected), 'no case the route refuses')
        runner = r'''
const code = JSON.parse(process.argv[1]);
const cases = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const run = new (Object.getPrototypeOf(async function(){}).constructor)('require','$input','$env','$getWorkflowStaticData','$', code);
const env = {REGISTRY_INGEST_URL: 'http://127.0.0.1:56801/v1/webhooks/n8n', REGISTRY_WEBHOOK_SECRET: 'fixture-wh',
  REGISTRY_TENANT_ID: 't1', REGISTRY_PROJECT_ID: 'p1', BUZZ_CHANNEL_ID: 'ch-1'};
(async () => {
  const out = [];
  for (const backlog of cases) {
    const sent = [];
    const dollar = (name) => ({all: () => name === 'Annotate Graylog alert' ? [{json: {graylog: {backlog}, text: 't', registry_annotated: true}}] : []});
    await run.call({helpers: {httpRequest: async x => { sent.push(JSON.parse(x.body).payload.alert_event_id); return {}; }}},
      require, {all: () => [{json: {event_id: 'buzz-1'}}]}, env, () => ({}), dollar);
    out.push(sent);
  }
  process.stdout.write(JSON.stringify(out));
})().catch(e => { console.error(e); process.exit(1); });
'''
        done = subprocess.run(['node', '-e', runner, json.dumps(module.BINDING_JS)], input=json.dumps(cases),
                              check=True, capture_output=True, text=True, encoding='utf-8')
        sent = json.loads(done.stdout)
        for i, (case, want, got) in enumerate(zip(cases, expected, sent)):
            self.assertEqual(got, want, 'case %d: %r' % (i, case))


_LINES = [
    'panic: runtime error: invalid memory address or nil pointer dereference',
    'goroutine 17 [running]:',
    'main.(*Server).handle(0xc000123456, {0x1, 0x2})',
    'github.com/acme/shop/api.Handler.ServeHTTP(...)',
    '\t/app/handler.go:42 +0x1a',
    '/app/main.go:10 (0x4f2a)',
    '/app/main.go:٤٢',
    'pkg.Fünktion()',
    'pkg.Func()\n',
    '\x1c/app/x.go:1\x1c',
    '﻿/app/bom.go:3',
    '\xa0/app/nbsp.go:4 +0x2',
    '',
    '   ',
    'db query failed: context deadline exceeded',
    'created by main.main in goroutine 1',
    '/app/main.go:42 handler returned an error',
    'main.go:7\n',
    '\x1c',
    '﻿',
    '\x1cpanic: boom',
    '﻿goroutine 3 [running]:',
    'main.handler.func1()\n',
]
_ULID = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'
_STEPS_MS = [0, 0, 1, 1, 100, 100, 999, 1000, 1001, 4999, 5000, 5001, 6000, 31000]


def _grouping_cases(rng, n):
    cases = []
    for c in range(n):
        ms = 1795392000000 + rng.randrange(0, 10**7)
        offset = rng.choice(['Z', '+07:00', '-03:30'])
        naive = rng.random() < 0.03
        backlog = []
        for i in range(rng.randint(1, 12)):
            ms += rng.choice(_STEPS_MS)
            shift = {'Z': 0, '+07:00': 7 * 3600000, '-03:30': -(3 * 3600000 + 1800000)}[offset]
            local = datetime.fromtimestamp((ms + shift) / 1000, timezone.utc)
            stamp = local.strftime('%Y-%m-%dT%H:%M:%S') + ('.%03d' % (ms % 1000) if rng.random() < 0.8 else '')
            message = {
                'id': 'raw-%d-%d' % (c, i),
                'gl2_message_id': (''.join(rng.choice(_ULID) for _ in range(26)) if rng.random() < 0.3 else 'gl2-%d-%d' % (c, i)),
                'timestamp': stamp + ('' if naive else offset),
                'message': rng.choice(_LINES),
            }
            container = rng.choice(['api-1', 'api-1', 'api-2', '', None])
            if container is not None:
                message['filebeat_container_name'] = container
            if rng.random() < 0.2:
                message['log_seq'] = rng.randrange(0, 5)
            backlog.append({'message': message})
        cases.append(backlog)
    return cases


class _Rows:
    def __init__(self, row): self.row = row
    def fetchone(self): return self.row
    def fetchall(self): return []


class _Db:
    def __enter__(self): return self
    def __exit__(self, *exc): return False
    def execute(self, sql, params=()):
        return _Rows({'id': '00000000-0000-0000-0000-000000000001', 'bug_number': 1, 'n': 1, 'state': 'new'})


class _RecordingRegistry:
    tenant_id, project_id = 't1', 'p1'

    def __init__(self): self.keys = []

    def occurrence(self, source, key, signature, observed_at=None, environment=''):
        self.keys.append(key)
        return {'occurrence_id': '00000000-0000-0000-0000-000000000002', 'bug_id': '00000000-0000-0000-0000-000000000001', 'candidates': []}

    def connect(self): return _Db()


def _recorded_keys(backlog):
    """The occurrence keys the real annotate route records for this backlog, in order."""
    for _ in range(5):
        reg = _RecordingRegistry()
        status, _body = annotate(reg, {'backlog': backlog})
        if status != 503:
            break
    if status != 200:
        return []
    keys = []
    for key in reg.keys:
        if key not in keys:
            keys.append(key)
    return keys


if __name__ == '__main__':
    unittest.main()
