"""Extract thread identifiers and derive alert bindings from cached relay events."""
import re
import uuid
from urllib.parse import urlparse


def parse_thread(text):
    """Return the channel UUID, or raise so the caller can dead-letter the input."""
    for line in text.splitlines():
        line = line.lstrip(' >\t')
        if line.lower().startswith('buzz thread:'):
            value = line.split(':', 1)[1].strip().strip('`*_ \t')
            try:
                parsed = uuid.UUID(value)
            except (ValueError, AttributeError):
                raise ValueError('invalid Buzz thread UUID') from None
            if str(parsed) != value.lower():
                raise ValueError('invalid Buzz thread UUID')
            return str(parsed)
    raise ValueError('Buzz thread missing')


def bind_alerts(events, app_pubkey, channel, host):
    """Retain all authorized deliveries; choose the earliest relay event per message."""
    result = {}
    for event in events:
        tags = {t[0]: t[1] for t in event.get('tags', []) if len(t) >= 2}
        if event.get('kind') != 9 or event.get('pubkey') != app_pubkey or tags.get('h') != channel:
            continue
        delivery = tags.get('buzz:app-delivery')
        if not delivery:
            continue
        for url in re.findall(r'https://[^\s<>\)\]]+', event.get('content', '')):
            parsed = urlparse(url.rstrip('.,'))
            parts = parsed.path.strip('/').split('/')
            if parsed.hostname != host or len(parts) != 3 or parts[0] != 'messages':
                continue
            message = parts[2]
            group = result.setdefault(message, {'deliveries': []})
            item = {'event_id': event['id'], 'delivery_id': delivery, 'created_at': event['created_at']}
            if item not in group['deliveries']:
                group['deliveries'].append(item)
    for group in result.values():
        group['deliveries'].sort(key=lambda item: (item['created_at'], item['event_id']))
        group['selected'] = group['deliveries'][0]
        group['duplicate'] = len(group['deliveries']) > 1
    return result

def thread_binding(text):
    """Return a dead-letter outcome without copying untrusted source text."""
    try:
        return {'result': 'parsed', 'channel_id': parse_thread(text)}
    except ValueError:
        return {'result': 'dead_letter', 'reason': 'invalid_buzz_thread'}
