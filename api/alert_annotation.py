"""Annotation core for an already authenticated, scoped ingest request.

Groups all backlog messages using the Graylog replay grouping rules.
The caller is responsible for HMAC authentication and a request deadline.
"""
import psycopg
import math
import os
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import datetime
from threading import BoundedSemaphore, Event
from urllib.parse import urlencode, urlsplit

from ingest.graylog import fingerprint, normalized_message, _group, _order_key
from registry import OccurrenceRejected
from api.display_evidence import alert_title

_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix='alert-annotation')
_slots = BoundedSemaphore(4)


def channel_summary(states, *, has_candidates=False):
    """A conservative point-in-time summary, never a claim of deployment."""
    if states.get('verification') == 'suspected_regression': return '🔴 Nghi ngờ tái diễn'
    if states.get('execution') == 'failed': return '🔴 Archon thất bại'
    if states.get('code_change') in ('open', 'awaiting_merge'): return '🟡 Có MR · chờ merge'
    if states.get('code_change') == 'merged': return '🟣 Đã merge · chưa rõ triển khai'
    if states.get('execution') in ('running', 'queued', 'start_unknown'): return '🔵 Đang xử lý' if states['execution'] != 'start_unknown' else '🟠 Chưa rõ run đã bắt đầu'
    if has_candidates: return '🟠 Có thể trùng · cần kiểm tra'
    return '⚪ Mới tiếp nhận · chưa có trạng thái xử lý'


def bug_gui_link(origin, tenant, project, channel, bug):
    """Build a link only from trusted server configuration; never grant access."""
    if not all(isinstance(x, str) and x for x in (origin, tenant, project, channel, bug)):
        return None
    try:
        parsed = urlsplit(origin)
        if (parsed.username or parsed.password or not parsed.hostname or parsed.query or parsed.fragment
                or parsed.path not in ('', '/') or any(c.isspace() for c in origin)):
            return None
        if parsed.scheme != 'https' and not (parsed.scheme == 'http' and parsed.hostname in ('localhost', '127.0.0.1', '::1')):
            return None
        return origin.rstrip('/') + '/?' + urlencode({'tenant': tenant, 'project': project, 'channel': channel, 'bug': bug})
    except ValueError:
        return None


def annotate(registry, payload, *, environment='', gui_origin='', gui_channel=''):
    if not isinstance(payload, dict) or not isinstance(payload.get('backlog'), list) or not payload['backlog']:
        return 400, {'error': 'backlog required'}
    if not isinstance(environment, str):
        return 400, {'error': 'invalid environment'}
    # The n8n client waits 1.25s. Keep a margin for network and serialization,
    # while allowing the normal multi-group transaction to finish on a busy DB.
    try:
        timeout = float(os.environ.get('REGISTRY_ANNOTATION_TIMEOUT_SECONDS', '0.9'))
        if not math.isfinite(timeout) or not .25 <= timeout <= 1.0:
            raise ValueError('invalid annotation timeout')
    except ValueError:
        return 503, {'error': 'registry unavailable'}
    messages = []
    display_sources = {}
    try:
        for entry in payload['backlog']:
            message = entry['message']
            if not isinstance(message, dict) or not isinstance(message.get('message'), str) or not message.get('gl2_message_id'):
                raise ValueError('invalid message')
            timestamp = datetime.fromisoformat(message['timestamp'].replace('Z', '+00:00'))
            if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                raise ValueError('timezone required')
            messages.append((timestamp.timestamp(), message))
            display_sources[str(message['gl2_message_id'])] = (entry.get('index'), message.get('id') or message.get('_id'))
    except (KeyError, AttributeError, TypeError, ValueError, OverflowError, OSError):
        return 400, {'error': 'invalid backlog message'}
    messages.sort(key=lambda x: (x[0], str(x[1].get('filebeat_container_name') or ''), _order_key(x[1])))
    message_text_by_id = {str(message['gl2_message_id']): message['message'] for _,message in messages}
    groups, _ = _group(messages, '', messages[0][0]-6, (messages[0][0]-1, messages[-1][0]+1), 5, 1, 100, 30, {'groups_capped': 0})
    if not _slots.acquire(blocking=False):
        return 503, {'error': 'registry unavailable'}
    database_ready, abandoned = Event(), Event()
    def record():
        try:
            # Fail open promptly if opening a DB connection or its first query
            # stalls. Check abandonment before writes; a timeout racing this
            # check can still commit, so occurrence ingest must be idempotent.
            with registry.connect() as db:
                db.execute('SELECT 1')
                scoped_gui = False
                if gui_origin and gui_channel:
                    scoped_gui = bool(db.execute('''SELECT 1 FROM channel_scopes
                        WHERE channel_id=%s AND tenant_id=%s AND project_id=%s''',
                        (gui_channel, registry.tenant_id, registry.project_id)).fetchone())
            database_ready.set()
            if abandoned.is_set():
                return None
            results = []
            for group in groups:
                signature = fingerprint('\n'.join([normalized_message(group['_text'])] + (group['_frames'] or group['_all_frames'])))
                result = registry.occurrence('graylog_alert', group['message_id'], signature,
                                             observed_at=min(group['_times']), environment=environment)
                with registry.connect() as db:
                    index, message_id = display_sources.get(str(group['message_id']), (None, None))
                    valid_source = all(isinstance(x, str) and 0 < len(x) <= 200 for x in (index, message_id))
                    if os.environ.get('REGISTRY_STORE_ALERT_TITLES') == 'enabled' or valid_source:
                        db.execute('''INSERT INTO alert_display_evidence
                            (tenant_id,project_id,occurrence_id,title,graylog_index,graylog_message_id,observed_at)
                            VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING''',
                            (registry.tenant_id,registry.project_id,result['occurrence_id'],
                             alert_title(group['_text']) if os.environ.get('REGISTRY_STORE_ALERT_TITLES') == 'enabled' else '',
                             index if isinstance(index,str) and len(index)<=200 else None,
                             message_id if isinstance(message_id,str) and len(message_id)<=200 else None,min(group['_times'])))
                    if os.environ.get('REGISTRY_STORE_ALERT_STACK_LOCATIONS')=='enabled':
                        from api.display_evidence import safe_stack_locations
                        from psycopg.types.json import Jsonb
                        frames=safe_stack_locations(group['_frames'] or group['_all_frames'])
                        if frames:
                            db.execute('''INSERT INTO alert_stack_evidence (tenant_id,project_id,occurrence_id,frames)
                              VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING''',
                              (registry.tenant_id,registry.project_id,result['occurrence_id'],Jsonb(frames)))
                    if os.environ.get('REGISTRY_STORE_ALERT_ERROR_EXCERPT')=='enabled':
                        from api.display_evidence import safe_error_excerpt
                        excerpt=safe_error_excerpt(group['_text'],(message_text_by_id.get(str(mid),'') for mid in group['message_ids']))
                        if excerpt:
                            db.execute('''INSERT INTO alert_error_excerpt (tenant_id,project_id,occurrence_id,excerpt)
                              VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING''',
                              (registry.tenant_id,registry.project_id,result['occurrence_id'],excerpt))
                    row = db.execute('''WITH RECURSIVE chain AS (
                        SELECT b.id,b.bug_number,b.superseded_by,ARRAY[b.id] AS visited FROM bugs b
                        WHERE b.tenant_id=%s AND b.project_id=%s AND b.id=COALESCE(
                            (SELECT bug_id FROM confirmed_alert_links WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s),%s::uuid)
                        UNION ALL SELECT b.id,b.bug_number,b.superseded_by,c.visited||b.id FROM chain c JOIN bugs b
                        ON b.tenant_id=%s AND b.project_id=%s AND b.id=c.superseded_by WHERE NOT b.id=ANY(c.visited))
                        SELECT id,bug_number FROM chain WHERE superseded_by IS NULL''',
                        (registry.tenant_id,registry.project_id,registry.tenant_id,registry.project_id,result['occurrence_id'],result['bug_id'],registry.tenant_id,registry.project_id)).fetchone()
                    bug_id = str(row['id'])
                    count = db.execute("SELECT count(*) AS n FROM occurrences WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND source='graylog'", (registry.tenant_id, registry.project_id, bug_id)).fetchone()['n']
                    axes = db.execute("SELECT axis,state,details FROM axes WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND environment=''", (registry.tenant_id, registry.project_id, bug_id)).fetchall()
                    states = {a['axis']: a['state'] for a in axes if not a['details'].get('needs_reconcile', False)}
                if not any(x['bug_id'] == bug_id for x in results):
                    count_label = '%s l\u1ea7n' % count if count else 'ch\u01b0a ghi nh\u1eadn log'
                    summary = channel_summary(states, has_candidates=any(c.get('decision') is None for c in result['candidates']))
                    link = bug_gui_link(gui_origin, registry.tenant_id, registry.project_id, gui_channel, bug_id) if scoped_gui else None
                    suffix = '\n🔗 Chi tiết bug: ' + link if link else '\nxem thread để cập nhật'
                    results.append({'bug_id': bug_id, 'line': '**BUG-%s**  %s\n%s · trạng thái lúc gửi%s' % (row['bug_number'], summary, count_label, suffix)})
            lines = [x['line'] for x in results[:3]]
            if len(results) > 3:
                lines.append('+%s more' % (len(results)-3))
            return {'bug_id': results[0]['bug_id'], 'line': '\n'.join(lines)}
        finally:
            database_ready.set()
            _slots.release()
    try:
        future = _pool.submit(record)
    except Exception:
        _slots.release()
        return 503, {'error': 'registry unavailable'}
    if not database_ready.wait(.2):
        abandoned.set()
        return 503, {'error': 'registry unavailable'}
    try:
        result = future.result(timeout=timeout)
        return 200, result
    except (psycopg.Error, OSError, TimeoutError, FutureTimeout):
        return 503, {'error': 'registry unavailable'}
    except OccurrenceRejected:
        return 409, {'error': 'occurrence rejected'}
