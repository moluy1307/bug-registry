"""Graylog replay adapter; callers persist returned failures for retry."""
from datetime import datetime, timedelta, timezone
import hashlib
import re
FIELDS={'service':'filebeat_container_labels_com_docker_compose_service','container':'filebeat_container_name','server':'filebeat_physical_server','image_version':'filebeat_container_labels_org_opencontainers_image_version','logger':'logger_name','level':'level','message_id':'gl2_message_id'}
# A Go stack frame line is only a location, optionally followed by the program counter
# ("+0x1f" from runtime traces, "(0x1f)" from the logger). Text after the location
# makes it a plain log line with a caller prefix, which must not join a stack.
FRAME=re.compile(r'^\s*(\S+\.go):\d+(?:\s+(?:\+0x[0-9a-fA-F]+|\(0x[0-9a-fA-F]+\)))?\s*$')
GOROUTINE=re.compile(r'^goroutine\s+\d+\s*\[')
FUNCTION=re.compile(r'^(?:[\w./-]+|\(\*?[\w\[\], *]+\))(?:\.\(\*?[\w\[\], *]+\))?(?:\.[\w.\[\], *-]+)+\([^)]*\)(?:\s*\.\.\.)?$')
ULID=re.compile(r'^[0-9A-HJKMNP-TV-Z]{26}$')
def _rank(text):
    stripped=text.strip()
    if not stripped: return 4
    if FRAME.search(text): return 5
    if GOROUTINE.match(stripped): return 2
    if FUNCTION.match(stripped): return 3
    if stripped.startswith('panic:'): return 1
    return 0
def _order_key(m):
    mid=str(m.get('gl2_message_id') or m.get('_id') or '')
    seq=m.get('log_seq')
    if isinstance(seq,int) and not isinstance(seq,bool): return (0,seq,mid)
    gl2=m.get('gl2_message_id')
    if isinstance(gl2,str) and ULID.match(gl2): return (1,gl2,mid)
    return (2,_rank(str(m.get('message',''))),mid)
def _count_tie_fallbacks(messages, bounds):
    """Count tie buckets inside [bounds) only, so overlapping searches of adjacent windows count each once."""
    buckets={}
    for ts,m in messages:
        if not bounds[0]<=ts<bounds[1]: continue
        key=(ts,str(m.get('filebeat_container_name') or ''))
        buckets.setdefault(key,[]).append(_order_key(m)[0])
    return sum(1 for tags in buckets.values() if len(tags)>1 and (2 in tags or len(set(tags))>1))
METRICS=('pages_fetched','rows','groups','dropped_rows','duplicate_rows','registry_failures','future_occurrences','groups_capped','search_errors','lookback_extensions','chains_exceeding_lookback','tie_order_fallbacks')
def fingerprint(text): return hashlib.sha256(text.encode()).hexdigest()
def normalized_message(text):
    text=re.sub(r'(["\']).*?\1','<quoted>',text)
    text=re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b','<ip>',text)
    text=re.sub(r'\b0x[0-9a-fA-F]+\b|\b[0-9a-fA-F]{8,}\b','<hex>',text)
    return re.sub(r'\d+','<n>',text)
def stamp(value): return datetime.fromisoformat(value.replace('Z','+00:00')).timestamp()
def app_frame(text):
    match=FRAME.search(text)
    if not match: return None
    path=match.group(1).replace('\\','/')
    if '/runtime/' in path or '/reflect/' in path or '/usr/local/go/' in path: return None
    return path
class StubClient:
    def __init__(self, rows, page_size=50): self.rows=rows; self.page_size=page_size
    def search(self, replay_info, offset): return {'messages':self.rows[offset:offset+self.page_size], 'total_results':len(self.rows)}

def _group(messages, event_id, query_start, bounds, stack_gap, plain_frame_gap, max_group_size, max_group_span, metrics):
    """Group same-container stack lines; return (groups, in-window IDs of unanchored segments).

    A segment is a run of lines in one container that can join each other. It starts at a
    line that never joins (a panic or a plain line) or after a gap above stack_gap, and
    grouping restarts from scratch there, so the split points inside a segment depend only
    on the segment's own first line, never on where the search started. A segment is not
    anchored when its first visible line could continue an unseen line before query_start.
    """
    groups=[]; active={}; unanchored=[]
    for now_ts,m in messages:
        mid=m.get('gl2_message_id') or m.get('_id')
        text=str(m.get('message','')); stripped=text.strip(); container=m.get('filebeat_container_name')
        frame=FRAME.search(text); previous=active.get(container) if container else None
        g=previous if previous and now_ts-previous['_last']<=stack_gap else None
        panic=stripped.startswith('panic:'); goroutine=bool(GOROUTINE.match(stripped)); function=bool(FUNCTION.match(stripped))
        never_joins=panic or not (frame or goroutine or function or not stripped)
        if g is None or never_joins:
            segment={'anchored':bool(never_joins or previous or not container or now_ts-query_start>stack_gap)}
        else: segment=g['_segment']
        if not segment['anchored'] and bounds[0]<=now_ts<bounds[1]: unanchored.append(mid)
        join=bool(g and not panic and (frame or (goroutine and g['_panic']) or (g['_stack'] and (function or not stripped))))
        if join and ((frame and not g['_stack']) or function or not stripped) and now_ts-g['_last']>plain_frame_gap: join=False
        if join and (len(g['message_ids'])>=max_group_size or now_ts-g['_times'][0]>max_group_span):
            metrics['groups_capped']+=1; join=False
        if join:
            g['message_ids'].append(mid); g['_last']=now_ts; g['_times'].append(now_ts)
            g['_stack']=True
            if frame: g['_all_frames'].append(frame.group(1).replace('\\','/'))
            if app_frame(text): g['_frames'].append(app_frame(text))
            continue
        g={k:m.get(v) for k,v in FIELDS.items()}; g.update(message_id=mid,event_id=event_id,message_ids=[mid],_text=text,_frames=[],_all_frames=[],_last=now_ts,_times=[now_ts],_panic=panic,_stack=bool(panic or goroutine or frame),_segment=segment)
        if frame: g['_all_frames'].append(frame.group(1).replace('\\','/'))
        if app_frame(text): g['_frames'].append(app_frame(text))
        groups.append(g)
        if container: active[container]=g
    return groups, unanchored

def ingest(payload, client, registry=None, stack_gap=5, max_rows=10000, metrics=None, failures=None, now=None, plain_frame_gap=1, max_group_size=100, max_group_span=30, max_lookback=600, environment=None):
    event=payload['event']; replay=event['replay_info']
    if not event.get('id') or not replay.get('streams') or not replay.get('timerange_start') or not replay.get('timerange_end'): raise ValueError('incomplete replay_info')
    if max_rows < 1: raise ValueError('max_rows must be positive')
    if stack_gap < 0 or plain_frame_gap < 0 or max_group_size < 1 or max_group_span < 0 or max_lookback < max_group_span+stack_gap: raise ValueError('invalid group limits')
    metrics=metrics if metrics is not None else {}
    for name in METRICS: metrics.setdefault(name,0)
    def fail(reason, **extra):
        if failures is not None: failures.append({'event_id':event['id'],'reason':reason,**extra})
        raise ValueError(reason)
    overlap=max_group_span+stack_gap
    try:
        start=datetime.fromisoformat(replay['timerange_start'].replace('Z','+00:00')); end=datetime.fromisoformat(replay['timerange_end'].replace('Z','+00:00'))
        if start.tzinfo is None or end.tzinfo is None or start >= end: raise ValueError()
        bounds=(start.timestamp(),end.timestamp())
    except (ValueError, TypeError): fail('invalid_bounds')
    if (now or datetime.now(timezone.utc)).timestamp() < bounds[1]+overlap: fail('window_open')
    def search(lookback):
        query=dict(replay); query['timerange_start']=(start-timedelta(seconds=lookback)).isoformat(); query['timerange_end']=(end+timedelta(seconds=overlap)).isoformat()
        rows=[]; offset=0; total=None
        while True:
            try: page=client.search(query,offset)
            except Exception as exc:
                metrics['search_errors']+=1
                if failures is not None: failures.append({'event_id':event['id'],'reason':'search_error','exception_type':type(exc).__name__})
                raise
            metrics['pages_fetched']+=1; batch=page['messages']; page_total=page['total_results']
            if total is None: total=page_total
            elif page_total != total: fail('unstable_search')
            if total>max_rows or len(rows)+len(batch)>max_rows: fail('window_truncated')
            rows.extend(batch); offset+=len(batch)
            if offset>=total: return rows
            if not batch: fail('incomplete_search')
    # The look-back starts at the span of one capped group. A chain that is still running at
    # the visible start makes the look-back grow until the chain's first line is visible, so
    # every window cuts the chain at the same points; past max_lookback the window fails.
    lookback=overlap
    while True:
        rows=search(lookback)
        dropped=0; duplicates=0; messages=[]; seen=set()
        for row in rows:
            m=row.get('message',row); mid=m.get('gl2_message_id') or m.get('_id')
            try: timestamp=stamp(m['timestamp'])
            except (ValueError, TypeError, KeyError, AttributeError):
                dropped+=1; continue
            if not mid: dropped+=1; continue
            if mid in seen: duplicates+=1; continue
            seen.add(mid); messages.append((timestamp,m))
        messages.sort(key=lambda item:(item[0],str(item[1].get('filebeat_container_name') or ''),_order_key(item[1])))
        tie_fallbacks=_count_tie_fallbacks(messages,bounds)
        capped=metrics['groups_capped']
        groups,unanchored=_group(messages,event['id'],bounds[0]-lookback,bounds,stack_gap,plain_frame_gap,max_group_size,max_group_span,metrics)
        if not unanchored: break
        metrics['groups_capped']=capped
        if lookback>=max_lookback:
            metrics['chains_exceeding_lookback']+=1
            fail('chain_exceeds_lookback',message_ids=unanchored,lookback_s=lookback)
        metrics['lookback_extensions']+=1; lookback=min(max_lookback,lookback*2)
    metrics['rows']+=len(rows); metrics['dropped_rows']+=dropped; metrics['duplicate_rows']+=duplicates; metrics['tie_order_fallbacks']+=tie_fallbacks
    result=[]
    for g in groups:
        frames=g.pop('_frames'); all_frames=g.pop('_all_frames'); text=g.pop('_text'); g.pop('_last'); times=g.pop('_times'); g.pop('_panic'); g.pop('_stack'); g.pop('_segment')
        if not bounds[0]<=times[0]<bounds[1]: continue
        g['observed_at']=min(times)
        g['signature']=fingerprint('\n'.join([normalized_message(text)]+(frames or all_frames))); g['registry_signature']=g['signature']
        if registry is not None:
            try:
                extra={'environment':environment} if environment is not None else {}
                g['registry_result']=registry.occurrence('graylog',g['message_id'],g['registry_signature'],observed_at=g['observed_at'],**extra)
            except Exception as exc:
                metrics['registry_failures']+=1; g['registry_error']=type(exc).__name__
                if isinstance(exc, ValueError) and str(exc)=='future occurrence': metrics['future_occurrences']+=1
                if failures is not None: failures.append(dict(g))
        result.append(g)
    metrics['groups']+=len(result)
    return result
