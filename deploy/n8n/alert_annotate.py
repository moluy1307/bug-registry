#!/usr/bin/env python3
"""Emit an n8n Code node for insertion before an alert's existing Buzz post.

Input items carry ``graylog`` (the complete notification) and ``text`` (the
existing alert text). Configure the endpoint and ingest secret in n8n's
private environment. The workflow export must be reconciled before rollout.
"""
import json
import sys
import uuid

JS = r'''
const output = [];
let failed = false;
for (const item of $input.all()) {
  const original = item.json;
  let line;
  if (failed) { output.push({json: original}); continue; }
  try {
    const crypto = require('crypto');
    const url = $env.REGISTRY_ANNOTATE_URL;
    const secret = $env.REGISTRY_INGEST_SECRET;
    const source = $env.REGISTRY_INGEST_SOURCE;
    if (!url || !secret || !source || !original.graylog || typeof original.text !== 'string') throw Error('configuration or input');
    const body = JSON.stringify(original.graylog);
    const timestamp = String(Math.floor(Date.now() / 1000));
    const signature = crypto.createHmac('sha256', secret).update(timestamp + '.' + body).digest('hex');
    const response = await this.helpers.httpRequest({method:'POST', url, body, timeout:1250,
      headers:{'Content-Type':'application/json','X-Ingest-Source':source,'X-Timestamp':timestamp,'X-Signature':signature}, json:false});
    const parsed = typeof response === 'string' ? JSON.parse(response) : response;
    if (!parsed || typeof parsed.line !== 'string' || !parsed.line) throw Error('invalid response');
    line = parsed.line;
  } catch (error) {
    failed = true;
    try {
      const stats = $getWorkflowStaticData('global');
      stats.annotation_failures = (stats.annotation_failures || 0) + 1;
      // Never log exception text or request data; classify into bounded counters.
      const code = String(error?.code || '').toUpperCase();
      const status = Number(error?.statusCode || error?.response?.statusCode || 0);
      const kind = ['ETIMEDOUT', 'ECONNABORTED', 'ESOCKETTIMEDOUT'].includes(code) || error?.name === 'TimeoutError'
        ? 'timeout' : status >= 400 && status < 500 ? 'http_4xx' : status >= 500 && status < 600 ? 'http_5xx' : 'other';
      const counter = 'annotation_failures_' + kind;
      stats[counter] = (stats[counter] || 0) + 1;
    } catch (_) { console.error('registry_annotation_failure_counter_unavailable'); }
  }
  output.push({json: line ? {...original, text: original.text + '\n' + line, registry_annotated: true} : original});
}
return output;
'''.strip() + '\n'


PREPARE_JS = r'''
const output = [];
for (const item of $input.all()) {
  const json = item.json || {};
  const incoming = (json.body && typeof json.body === 'object' && !Array.isArray(json.body)) ? json.body : json;
  // Graylog native notifications flatten the backlog message and put its
  // original fields under `fields`; search responses already contain an object.
  const backlog = Array.isArray(incoming.backlog) ? incoming.backlog.map(entry => {
    if (!entry || typeof entry.message !== 'string' || !entry.fields || typeof entry.fields !== 'object' || Array.isArray(entry.fields)) return entry;
    return {...entry, message: {...entry.fields, id: entry.id, timestamp: entry.timestamp, message: entry.message}};
  }) : incoming.backlog;
  const graylog = {...incoming, backlog};
  let text = typeof graylog.text === 'string' ? graylog.text : (typeof json.text === 'string' ? json.text : '');
  if (!text) {
    const ev = (graylog.event && typeof graylog.event === 'object') ? graylog.event : {};
    const backlog = Array.isArray(graylog.backlog) ? graylog.backlog : [];
    const lines = [];
    if (typeof ev.message === 'string' && ev.message) lines.push(ev.message);
    for (const entry of backlog.slice(0, 5)) {
      const msg = (entry && entry.message && typeof entry.message === 'object') ? entry.message : (entry || {});
      if (typeof msg.message === 'string' && msg.message) lines.push(msg.message);
    }
    text = lines.join('\n') || 'Graylog alert';
  }
  const evTime = (graylog.event && graylog.event.timestamp) || (graylog.backlog && graylog.backlog[0] && ((graylog.backlog[0].message && graylog.backlog[0].message.timestamp) || graylog.backlog[0].timestamp)) || new Date().toISOString();
  output.push({
    json: {
      ...json,
      graylog,
      text,
      alert_event_id: (graylog.event && graylog.event.id) || json.alert_event_id,
      event_time: evTime,
    },
  });
}
return output;
'''.strip() + '\n'


BINDING_JS = r'''
// The registry keys each alert group by its first message (the Graylog grouping of
// ingest/graylog.py). These patterns repeat that grouping with Python's Unicode
// meaning of \s, \S, \d and \w, and Python's $ (end, or before one final newline), so
// the IDs sent here are the keys the registry stored.
const PY_WS = '\\t\\n\\x0b\\x0c\\r\\x1c-\\x1f \\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
const S = '[' + PY_WS + ']';
const NS = '[^' + PY_WS + ']';
const W = '\\p{L}\\p{N}_';
const FRAME_RE = new RegExp('^' + S + '*(' + NS + '+\\.go):\\p{Nd}+(?:' + S + '+(?:\\+0x[0-9a-fA-F]+|\\(0x[0-9a-fA-F]+\\)))?' + S + '*\\n?$', 'u');
const GOROUTINE_RE = new RegExp('^goroutine' + S + '+\\p{Nd}+' + S + '*\\[', 'u');
const FUNCTION_RE = new RegExp('^(?:[' + W + './-]+|\\(\\*?[' + W + '\\[\\], *]+\\))(?:\\.\\(\\*?[' + W + '\\[\\], *]+\\))?(?:\\.[' + W + '.\\[\\], *-]+)+\\([^)]*\\)(?:' + S + '*\\.\\.\\.)?\\n?$', 'u');
const STRIP_RE = new RegExp('^' + S + '+|' + S + '+$', 'gu');
const ULID_RE = /^[0-9A-HJKMNP-TV-Z]{26}\n?$/;
// The registry accepts an alert only when every timestamp carries a zone; only the
// millisecond form Graylog sends is parsed here, anything else binds nothing.
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/;

function pyStrip(text) { return String(text).replace(STRIP_RE, ''); }

function msgRank(text) {
  const s = pyStrip(text || '');
  if (!s) return 4;
  if (FRAME_RE.test(text)) return 5;
  if (GOROUTINE_RE.test(s)) return 2;
  if (FUNCTION_RE.test(s)) return 3;
  if (s.startsWith('panic:')) return 1;
  return 0;
}

function orderKey(m) {
  const mid = String(m.gl2_message_id || m._id || '');
  if (typeof m.log_seq === 'number' && Number.isInteger(m.log_seq)) return [0, m.log_seq, mid];
  if (typeof m.gl2_message_id === 'string' && ULID_RE.test(m.gl2_message_id)) return [1, m.gl2_message_id, mid];
  return [2, msgRank(m.message || ''), mid];
}

function cmpTuple(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] < b[i]) return -1;
    if (a[i] > b[i]) return 1;
  }
  return a.length - b.length;
}

// Returns the first message ID of every group, in the registry's order, or [] when the
// backlog is not one the registry would have recorded (then nothing is bound).
function groupAlertIds(backlog) {
  const timed = [];
  if (!Array.isArray(backlog) || backlog.length === 0) return [];
  for (const entry of backlog) {
    const m = entry && entry.message;
    if (!m || typeof m !== 'object' || Array.isArray(m) || typeof m.message !== 'string' || !m.gl2_message_id) return [];
    if (typeof m.timestamp !== 'string' || !ISO_RE.test(m.timestamp)) return [];
    const ms = Date.parse(m.timestamp);
    if (!Number.isFinite(ms)) return [];
    timed.push([ms / 1000.0, m, String(m.gl2_message_id)]);
  }
  timed.sort((x, y) => {
    if (x[0] !== y[0]) return x[0] - y[0];
    const cx = String(x[1].filebeat_container_name || '');
    const cy = String(y[1].filebeat_container_name || '');
    if (cx !== cy) return cx < cy ? -1 : 1;
    return cmpTuple(orderKey(x[1]), orderKey(y[1]));
  });
  const groupFirst = [];
  const active = new Map();
  const stackGap = 5;
  const plainFrameGap = 1;
  const maxGroupSize = 100;
  const maxGroupSpan = 30;
  for (const [nowTs, m, mid] of timed) {
    const text = String(m.message || '');
    const stripped = pyStrip(text);
    const container = m.filebeat_container_name;
    const frame = FRAME_RE.test(text);
    const previous = container ? active.get(container) : null;
    const g = (previous && (nowTs - previous.last <= stackGap)) ? previous : null;
    const panic = stripped.startsWith('panic:');
    const goroutine = GOROUTINE_RE.test(stripped);
    const fn = FUNCTION_RE.test(stripped);
    let join = Boolean(g && !panic && (frame || (goroutine && g.panic) || (g.stack && (fn || !stripped))));
    if (join && ((frame && !g.stack) || fn || !stripped) && (nowTs - g.last > plainFrameGap)) join = false;
    if (join && (g.size >= maxGroupSize || (nowTs - g.firstTime > maxGroupSpan))) join = false;
    if (join) {
      g.size += 1;
      g.last = nowTs;
      g.stack = true;
      continue;
    }
    const nextG = {messageId: mid, last: nowTs, firstTime: nowTs, size: 1, panic, stack: Boolean(panic || goroutine || frame)};
    if (!groupFirst.includes(mid)) groupFirst.push(mid);
    if (container) active.set(container, nextG);
  }
  return groupFirst;
}

function toIsoEventTime(rawTime) {
  if (typeof rawTime === 'string' && rawTime.includes('T')) {
    const ms = Date.parse(rawTime);
    if (Number.isFinite(ms)) return new Date(ms).toISOString();
  }
  if (typeof rawTime === 'number' && Number.isFinite(rawTime)) {
    return new Date(rawTime > 1e12 ? rawTime : rawTime * 1000).toISOString();
  }
  return new Date().toISOString();
}

const output = [];
let annotateItems = [];
try {
  annotateItems = $('Annotate Graylog alert').all().map((entry) => entry.json || {});
} catch (_) {
  annotateItems = [];
}
const items = $input.all();
let failed = false;
function count(name) {
  try {
    const stats = $getWorkflowStaticData('global');
    stats[name] = (stats[name] || 0) + 1;
  } catch (_) { console.error('registry_' + name + '_counter_unavailable'); }
}
for (let idx = 0; idx < items.length; idx++) {
  const original = items[idx].json || {};
  // The post step keeps item order, so item idx here is the alert annotated as item idx.
  const annotated = annotateItems[idx] || {};
  if (failed) { output.push({json: original}); continue; }
  // Without a line the registry recorded no evidence the binding could resolve, so a
  // binding would only park in the inbox. Skip it and count it.
  if (annotated.registry_annotated !== true) { count('binding_skipped'); output.push({json: original}); continue; }
  try {
    const crypto = require('crypto');
    const url = $env.REGISTRY_INGEST_URL;
    const secret = $env.REGISTRY_WEBHOOK_SECRET || $env.REGISTRY_INGEST_SECRET;
    const source = $env.REGISTRY_WEBHOOK_SOURCE || 'n8n';
    const tenantId = original.tenant_id || annotated.tenant_id || $env.REGISTRY_TENANT_ID;
    const projectId = original.project_id || annotated.project_id || $env.REGISTRY_PROJECT_ID;
    const graylog = annotated.graylog || original.graylog || {};
    const backlog = Array.isArray(graylog.backlog) ? graylog.backlog : [];
    const alertEventIds = groupAlertIds(backlog);
    const channelId = original.channel_id || annotated.channel_id || $env.BUZZ_CHANNEL_ID;
    const buzzEventId = original.event_id || (original.data && original.data.event_id);
    const isoEventTime = toIsoEventTime(original.event_time || annotated.event_time || (graylog.event && graylog.event.timestamp));
    if (!url || !secret || !tenantId || !projectId || !channelId || !buzzEventId) {
      throw Error('configuration or input');
    }
    if (alertEventIds.length === 0) { count('binding_skipped'); output.push({json: original}); continue; }
    for (const alertEventId of alertEventIds) {
      if (failed) break;
      try {
        const envelope = {
          tenant_id: String(tenantId),
          project_id: String(projectId),
          source: String(source),
          payload: {
            kind: 'message_binding',
            alert_event_id: String(alertEventId),
            channel_id: String(channelId),
            buzz_event_id: String(buzzEventId),
            event_time: isoEventTime,
          },
        };
        const body = JSON.stringify(envelope);
        const timestamp = String(Math.floor(Date.now() / 1000));
        const deliveryId = crypto.createHash('sha256')
          .update(JSON.stringify([String(source), 'message_binding', String(alertEventId), String(channelId), String(buzzEventId)]))
          .digest('hex');
        const signature = crypto.createHmac('sha256', secret).update(timestamp + '.' + body).digest('hex');
        await this.helpers.httpRequest({
          method: 'POST',
          url,
          body,
          timeout: 500,
          headers: {
            'Content-Type': 'application/json',
            'X-Delivery-Id': deliveryId,
            'X-Timestamp': timestamp,
            'X-Signature': signature,
          },
          json: false,
        });
      } catch (_) {
        failed = true;
        count('binding_failures');
      }
    }
  } catch (_) {
    failed = true;
    count('binding_failures');
  }
  output.push({json: original});
}
return output;
'''.strip() + '\n'


def build():
    name = 'Annotate Graylog alert'
    return {'nodes': [{'id': str(uuid.uuid5(uuid.NAMESPACE_URL, name)), 'name': name,
                       'type': 'n8n-nodes-base.code', 'typeVersion': 2,
                       'position': [0, 0], 'parameters': {'jsCode': JS}}], 'connections': {}}


def build_test_workflow():
    """Build a complete test workflow (to reconcile with the production export before rollout)."""
    n_webhook = 'Graylog Webhook'
    n_prepare = 'Prepare Graylog alert'
    n_annotate = 'Annotate Graylog alert'
    n_post = 'Post to Buzz'
    n_bind = 'Bind Buzz message'
    return {
        'name': 'Graylog Alert to Buzz (Test)',
        'nodes': [
            {
                'id': str(uuid.uuid5(uuid.NAMESPACE_URL, n_webhook)),
                'name': n_webhook,
                'type': 'n8n-nodes-base.webhook',
                'typeVersion': 2,
                'position': [0, 0],
                'webhookId': 'graylog-error-alert',
                'parameters': {'httpMethod': 'POST', 'path': 'graylog-error-alert', 'responseMode': 'onReceived'},
            },
            {
                'id': str(uuid.uuid5(uuid.NAMESPACE_URL, n_prepare)),
                'name': n_prepare,
                'type': 'n8n-nodes-base.code',
                'typeVersion': 2,
                'position': [220, 0],
                'parameters': {'jsCode': PREPARE_JS},
            },
            {
                'id': str(uuid.uuid5(uuid.NAMESPACE_URL, n_annotate)),
                'name': n_annotate,
                'type': 'n8n-nodes-base.code',
                'typeVersion': 2,
                'position': [440, 0],
                'parameters': {'jsCode': JS},
            },
            {
                'id': str(uuid.uuid5(uuid.NAMESPACE_URL, n_post)),
                'name': n_post,
                'type': 'n8n-nodes-base.httpRequest',
                'typeVersion': 4.2,
                'position': [660, 0],
                'parameters': {
                    'method': 'POST',
                    'url': '={{ $env.BUZZ_APP_HOOK_URL }}',
                    'sendHeaders': True,
                    'headerParameters': {
                        'parameters': [
                            {'name': 'Content-Type', 'value': 'application/json'},
                            {'name': 'x-webhook-secret', 'value': '={{ $env.BUZZ_APP_SECRET }}'},
                        ],
                    },
                    'sendBody': True,
                    'specifyBody': 'json',
                    'jsonBody': '={{ JSON.stringify({channel_name: $env.BUZZ_CHANNEL_NAME || "blr-dev-fixture", event_type: "alert", content: $json.text, idempotency_key: $json.graylog && $json.graylog.event ? $json.graylog.event.id : undefined}) }}',
                },
            },
            {
                'id': str(uuid.uuid5(uuid.NAMESPACE_URL, n_bind)),
                'name': n_bind,
                'type': 'n8n-nodes-base.code',
                'typeVersion': 2,
                'position': [880, 0],
                'parameters': {'jsCode': BINDING_JS},
            },
        ],
        'connections': {
            n_webhook: {'main': [[{'node': n_prepare, 'type': 'main', 'index': 0}]]},
            n_prepare: {'main': [[{'node': n_annotate, 'type': 'main', 'index': 0}]]},
            n_annotate: {'main': [[{'node': n_post, 'type': 'main', 'index': 0}]]},
            n_post: {'main': [[{'node': n_bind, 'type': 'main', 'index': 0}]]},
        },
        'settings': {'executionOrder': 'v1'},
    }


if __name__ == '__main__':
    json.dump(build(), sys.stdout, ensure_ascii=False, indent=2)
    print()
