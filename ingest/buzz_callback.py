"""Post alert messages to a Buzz channel through the relay app sink, and reconcile lost callbacks.

The relay keys each delivery by an idempotency key and a canonical payload hash: the same key and
payload return the original event ID with replayed=true, a different payload under the key is an
idempotency conflict. So a lost answer is reconciled by sending the identical payload with the same
key again, never by posting under a new key. A binding is written only from an event ID the relay
returned; an unanswered post stays pending and then dead-letters, it is never assumed delivered.
"""
import hashlib
import json
from datetime import datetime, timezone


def utc_time(value):
    try:
        if isinstance(value, bool):
            raise ValueError()
        if isinstance(value, (int, float)):
            stamp = datetime.fromtimestamp(value, timezone.utc)
        else:
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                raise ValueError()
        return stamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, TypeError, AttributeError, OverflowError, OSError):
        raise ValueError("invalid binding time") from None


def post_key(tenant_id, alert_event_id, message_id):
    """One Buzz post per Graylog message of an alert, scoped by the relay tenant."""
    text = json.dumps(['buzz_post', tenant_id, alert_event_id, message_id], separators=(',', ':'), ensure_ascii=False)
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def binding_delivery_id(alert_event_id, channel_id, buzz_event_id):
    text = json.dumps(['n8n', 'message_binding', alert_event_id, channel_id, buzz_event_id], separators=(',', ':'), ensure_ascii=False)
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _hash(payload):
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


class Conflict(Exception):
    """The key was used for another payload; nothing is reposted."""


class Poster:
    """relay.post(idempotency_key, channel_id, payload) returns {'event_id', 'replayed'} or raises.
    A relay conflict is raised as Conflict. emit(delivery_id, binding_payload) sends the binding
    to the registry. store maps a post key to its record; the service keeps it durably."""

    def __init__(self, relay, emit, store=None, max_attempts=5, max_binding_attempts=10):
        self.relay, self.emit, self.max_attempts = relay, emit, max_attempts
        self.max_binding_attempts = max_binding_attempts
        self.store = store if store is not None else {}
        self.metrics = {'posted': 0, 'replayed': 0, 'lost_callbacks': 0, 'dead_letter': 0, 'conflicts': 0, 'binding_errors': 0, 'binding_dead_letter': 0}

    def post(self, tenant_id, alert_event_id, message_id, channel_id, payload, now):
        now = utc_time(now)
        key = post_key(tenant_id, alert_event_id, message_id)
        record = self.store.get(key)
        if record is None:
            record = {'alert_event_id': alert_event_id, 'channel_id': channel_id, 'payload': payload, 'hash': _hash(payload),
                      'state': 'pending', 'attempts': 0, 'binding_attempts': 0, 'first_attempt_at': now, 'buzz_event_id': None, 'bound_at': None}
            self.store[key] = record  # durable before the relay call, so a crash leaves it pending
        elif record['hash'] != _hash(payload) or record['channel_id'] != channel_id:
            self.metrics['conflicts'] += 1
            raise Conflict('post key reused with another payload')
        if record['state'] != 'pending':
            return record
        return self._send(key, record, now)

    def _send(self, key, record, now):
        record['attempts'] += 1
        self.store[key] = record
        try:
            answer = self.relay.post(key, record['channel_id'], record['payload'])
        except Conflict:
            record['state'] = 'conflict'; self.metrics['conflicts'] += 1
            self.store[key] = record
            return record
        except Exception:
            self.metrics['lost_callbacks'] += 1
            if record['attempts'] >= self.max_attempts:
                record['state'] = 'dead_letter'; self.metrics['dead_letter'] += 1
            self.store[key] = record
            return record
        event_id = (answer or {}).get('event_id') or ''
        if not event_id:
            # An accepted answer without an event ID proves nothing; keep it pending.
            self.metrics['lost_callbacks'] += 1
            if record['attempts'] >= self.max_attempts:
                record['state'] = 'dead_letter'; self.metrics['dead_letter'] += 1
            self.store[key] = record
            return record
        if record['buzz_event_id'] and record['buzz_event_id'] != event_id:
            # The relay answered the same key with another event: never bind either silently.
            record['state'] = 'conflict'; self.metrics['conflicts'] += 1
            self.store[key] = record
            return record
        self.metrics['replayed' if answer.get('replayed') else 'posted'] += 1
        record.update(buzz_event_id=event_id, bound_at=utc_time(answer.get('created_at') if answer.get('created_at') is not None else record['first_attempt_at']), state='binding_pending')
        self.store[key] = record
        return self._bind(key, record)

    def _bind(self, key, record):
        """Use the relay event created_at when available, otherwise the first post attempt time."""
        record['binding_attempts'] = record.get('binding_attempts', 0) + 1
        self.store[key] = record
        event_id = record['buzz_event_id']
        binding = {'kind': 'message_binding', 'alert_event_id': record['alert_event_id'], 'channel_id': record['channel_id'],
                   'buzz_event_id': event_id, 'event_time': record['bound_at']}
        try:
            self.emit(binding_delivery_id(record['alert_event_id'], record['channel_id'], event_id), binding)
        except Exception:
            self.metrics['binding_errors'] += 1
            if record['binding_attempts'] >= self.max_binding_attempts:
                record['state'] = 'binding_dead_letter'
                self.metrics['binding_dead_letter'] += 1
            self.store[key] = record
            return record
        record['state'] = 'bound'
        self.store[key] = record
        return record

    def stats(self):
        states = ("pending", "binding_pending", "dead_letter", "binding_dead_letter")
        return {state: sum(r["state"] == state for r in self.store.values()) for state in states}

    def reconcile(self, now):
        """Resend every pending post with its own key and payload; returns the records touched."""
        touched = []
        for key, record in sorted(self.store.items()):
            if record['state'] == 'pending':
                touched.append(self._send(key, record, now))
            elif record['state'] == 'binding_pending':
                touched.append(self._bind(key, record))
        return touched
