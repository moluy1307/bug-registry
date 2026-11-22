"""Allowlist-only export of Graylog replay captures; key remains outside repo."""
import argparse, hashlib, hmac, json, pathlib, re
from graylog import FRAME, FUNCTION, GOROUTINE, ULID, app_frame, normalized_message
def token(value,key): return 'h_'+hmac.new(key,str(value).encode(),hashlib.sha256).hexdigest()
def clean_message(value,key):
    # Same line classes as the adapter's grouping, so a replay groups like live ingest.
    text=str(value); stripped=text.strip()
    if stripped.startswith('panic:'): return 'panic: redacted'
    if GOROUTINE.match(stripped): return 'goroutine 0 [redacted]:'
    if FRAME.search(text):
        frame=app_frame(text)
        return ('app/'+token(frame,key)+'.go:1') if frame else '/runtime/panic.go:1'
    if FUNCTION.match(text.strip()): return 'app.Func_'+token(text.strip(),key)+'()'
    return 'message '+token(normalized_message(text),key)
def sanitize_capture(raw,key):
    if not key: raise ValueError('key required')
    e=raw['event']; ri=e['replay_info']; event={'id':token(e['id'],key),'replay_info':{'query':'*','streams':[token(x,key) for x in ri.get('streams',[])], 'timerange_start':ri['timerange_start'],'timerange_end':ri['timerange_end']}}
    fields=['_id','gl2_message_id','filebeat_container_name','filebeat_container_labels_com_docker_compose_service','filebeat_physical_server','filebeat_container_labels_org_opencontainers_image_version','logger_name']; rows=[]
    raw_rows=raw['search']['messages']
    # Only ULIDs sort in log order; any other ID gets no log_seq, so the adapter falls back and counts it.
    with_gl2=[(item['message']['gl2_message_id'],idx) for idx,item in enumerate(raw_rows)
              if isinstance(item.get('message',{}).get('gl2_message_id'),str) and ULID.match(item['message']['gl2_message_id'])]
    seq_by_idx={idx:seq for seq,(_,idx) in enumerate(sorted(with_gl2))}
    for idx,item in enumerate(raw_rows):
        m=item['message']; out={k:token(m[k],key) for k in fields if k in m and m[k] is not None}; level=str(m.get('level','')).upper()
        if idx in seq_by_idx: out['log_seq']=seq_by_idx[idx]
        if level in ('TRACE','DEBUG','INFO','WARN','WARNING','ERROR','FATAL','CRITICAL'): out['level']=level
        out['timestamp']=m['timestamp']; out['message']=clean_message(m.get('message',''),key); rows.append({'message':out})
    return {'event':event,'search':{'messages':rows,'total_results':len(rows)}}
def assert_safe(value):
    text=json.dumps(value); patterns=[r'(?i)(password|authorization|secret|token|cookie|user[_ -]?id|gsid)\s*[:=]',r'\b(?:\d{1,3}\.){3}\d{1,3}\b',r'[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}',r'(?i)bearer\s+\S+',r'(?i)glpat-[A-Za-z0-9_-]+',r'(?i)nsec1[023456789acdefghjklmnpqrstuvwxyz]+']
    if any(re.search(p,text) for p in patterns): raise ValueError('unsafe fixture')
def main():
    p=argparse.ArgumentParser(); p.add_argument('source',type=pathlib.Path); p.add_argument('destination',type=pathlib.Path); p.add_argument('--key-file',required=True,type=pathlib.Path); a=p.parse_args(); key=a.key_file.read_bytes()
    if len(key)<32: raise ValueError('key must be at least 32 bytes')
    a.destination.mkdir(parents=True,exist_ok=True)
    for f in sorted(a.source.glob('*.json')):
        clean=sanitize_capture(json.loads(f.read_text(encoding='utf-8')),key); assert_safe(clean)
        (a.destination/(clean['event']['id']+'.json')).write_text(json.dumps(clean,indent=2)+'\n',encoding='utf-8')
if __name__=='__main__': main()

def sanitize_buzz_alerts(events, key, graylog_host):
    """Allowlist relay metadata and replace message links with consistent opaque IDs.

    graylog_host is the deployment's Graylog hostname; it is configuration, not code."""
    if not key: raise ValueError('key required')
    if not graylog_host: raise ValueError('graylog_host required')
    from urllib.parse import urlparse
    output = []
    for event in events:
        tags = [[tag[0], token(tag[1], key)] for tag in event.get('tags', [])
                if len(tag) >= 2 and tag[0] in ('h', 'buzz:app-delivery')]
        links = []
        for value in re.findall(r'https://[^\s<>\)\]]+', event.get('content', '')):
            parsed = urlparse(value.rstrip('.,'))
            parts = parsed.path.strip('/').split('/')
            if parsed.hostname == graylog_host and len(parts) == 3 and parts[0] == 'messages':
                links.append('https://graylog.invalid/messages/' + token(parts[1], key) + '/' + token(parts[2], key))
        output.append({'id': token(event['id'], key), 'kind': event['kind'],
                       'pubkey': token(event['pubkey'], key), 'created_at': event['created_at'],
                       'tags': tags, 'content': ' '.join(links)})
    assert_safe(output)
    return output

def sanitize_gitlab(value, key):
    """Copy only lifecycle fields, hashing identifiers and commit graph consistently."""
    if not key: raise ValueError('key required')
    identifiers = {'id', 'iid', 'project_id', 'source_project_id', 'target_project_id', 'noteable_id', 'noteable_iid'}
    shas = {'sha', 'merge_commit_sha', 'squash_commit_sha'}
    plain = {'state', 'status', 'created_at', 'updated_at', 'merged_at', 'closed_at', 'committed_date', 'authored_date', 'system', 'name'}
    nested = {'environment', 'pipeline', 'head_pipeline', 'deployable'}
    allowed_values = {'opened', 'closed', 'merged', 'locked', 'success', 'failed', 'running', 'pending', 'canceled', 'skipped', 'created', 'manual', 'available', 'stopped', 'production', 'staging', 'dev', 'development', 'test'}
    allowed_labels = {'agent::bug', 'processing', 'bug', 'reproduced', 'verified'}
    def convert(item):
        if isinstance(item, list): return [convert(v) for v in item]
        if not isinstance(item, dict): return None
        out = {}
        for name, v in item.items():
            if v is None: continue
            if name == 'id' and 'parent_ids' in item and isinstance(v, str) and re.fullmatch(r'[0-9a-f]{40}', v): out[name] = token(v, key)[2:42]
            elif name in identifiers: out[name] = token(v, key)
            elif name in shas: out[name] = token(v, key)[2:42]
            elif name == 'parent_ids' and isinstance(v, list): out[name] = [token(x, key)[2:42] for x in v]
            elif name in nested and isinstance(v, dict): out[name] = convert(v)
            elif name == 'commits' and isinstance(v, list): out[name] = convert(v)
            elif name == 'labels' and isinstance(v, list):
                kept = [lbl for lbl in v if isinstance(lbl, str) and lbl in allowed_labels]
                if kept: out['labels'] = kept
            elif name == 'title' and isinstance(v, str) and v.lower().startswith('revert'):
                out['is_revert_title'] = True
            elif name == 'message' and isinstance(v, str):
                m_rev = re.search(r'This reverts commit ([0-9a-f]{7,40})', v, re.I)
                if m_rev: out['reverts_sha'] = token(m_rev.group(1), key)[2:42]
            elif name in ('body', 'description') and isinstance(v, str):
                low = v.lower()
                mr_iids = re.findall(r'!(\d+)', v)
                closes = re.findall(r'(?i)\b(?:closes|fixes|resolves)\s+#(\d+)', v)
                if closes: out['closes_issue_iids'] = [token(int(i), key) for i in closes]
                if mr_iids: out['mr_iids'] = [token(int(i), key) for i in mr_iids]
                if 'reproduce-gate' in low: out['node'] = 'reproduce-gate'
                elif 'verify-gate' in low: out['node'] = 'verify-gate'
                if 'node' in out: out['note_kind'] = 'run_failed'
                elif 'sẵn sàng để duyệt' in low and ('mr' in low or mr_iids): out['note_kind'] = 'mr_ready'
                elif re.search(r'\b(run|workflow)\b.*\b(started|starting)\b', low): out['note_kind'] = 'run_started'
                elif 'merge request' in low or re.search(r'!\d+', low): out['note_kind'] = 'mr_reference'
            elif name in plain:
                if name.endswith('_at') or name.endswith('_date'):
                    if isinstance(v, str) and re.fullmatch(r'\d{4}-\d\d-\d\d[T ][\d:.+Z-]+', v): out[name] = v
                elif name == 'system' and isinstance(v, bool): out[name] = v
                elif v in allowed_values: out[name] = v
        return out
    result = convert(value)
    assert_safe(result)
    return result

def export_gitlab(source, destination, key):
    """Export JSON files with opaque directory names and allowlisted contents."""
    source, destination = pathlib.Path(source), pathlib.Path(destination)
    count = 0
    for path in sorted(source.rglob('*.json')):
        relative = path.relative_to(source)
        target = destination.joinpath(*(token(part, key)[:18] for part in relative.parts[:-1]), token(relative.name, key)[:18] + '.json')
        clean = sanitize_gitlab(json.loads(path.read_text(encoding='utf-8')), key)
        assert_safe(clean)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(clean, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        count += 1
    return count
