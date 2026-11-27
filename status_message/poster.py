"""Poster boundary. The fake models event-ID deduplication, not relay authorization."""
import hashlib
import json
from typing import Protocol


class BuzzPoster(Protocol):
    """Each operation must complete or fail within timeout; writes must not continue afterward."""
    def prepare(self, channel: str, root: str, content: str, *, timeout: float) -> tuple[str, bytes]: ...
    def send(self, serialized: bytes, *, timeout: float) -> None: ...
    def fetch(self, channel: str, event_id: str, *, timeout: float): ...
    def edit(self, channel: str, event_id: str, content: str, *, timeout: float) -> None: ...


class MemoryPoster:
    """Deterministic test double; does not sign events or emulate relay edits."""
    def __init__(self):
        self.events = {}

    def prepare(self, channel, root, content, *, timeout):
        serialized = json.dumps({'channel': channel, 'root': root, 'content': content},
                                sort_keys=True, ensure_ascii=False).encode('utf-8')
        return hashlib.sha256(serialized).hexdigest(), serialized

    def send(self, serialized, *, timeout):
        self.events.setdefault(hashlib.sha256(serialized).hexdigest(), json.loads(serialized))

    def fetch(self, channel, event_id, *, timeout):
        event = self.events.get(event_id)
        return event if event is None or event['channel'] == channel else None

    def edit(self, channel, event_id, content, *, timeout):
        event = self.events[event_id]
        if event['channel'] != channel:
            raise ValueError('channel mismatch')
        event['content'] = content
