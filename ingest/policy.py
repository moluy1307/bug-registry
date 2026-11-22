"""Off-by-default ingest policy settings for exact-signature auto-attach and daily AI run cap."""
from dataclasses import dataclass


@dataclass(frozen=True)
class IngestSettings:
    auto_attach_exact_signature: bool = False
    ai_run_cap_per_signature_per_day: int | None = None


def decide_occurrence(signature: str, existing_bug_id: str | None, settings: IngestSettings | None = None) -> dict:
    cfg = settings or IngestSettings()
    if not cfg.auto_attach_exact_signature:
        return {'action': 'candidate', 'bug_id': existing_bug_id, 'reason': 'auto_attach_disabled', 'signature': signature}
    if existing_bug_id:
        return {'action': 'attach', 'bug_id': existing_bug_id, 'reason': 'exact_signature_match', 'signature': signature}
    return {'action': 'new_bug', 'bug_id': None, 'reason': 'no_existing_bug', 'signature': signature}


class AiRunCapTracker:
    def __init__(self):
        self._counts: dict[tuple[str, str], int] = {}

    def allow_ai_run(self, signature: str, day_utc: str, settings: IngestSettings | None = None) -> tuple[bool, str]:
        cfg = settings or IngestSettings()
        cap = cfg.ai_run_cap_per_signature_per_day
        if cap is None or cap <= 0:
            return True, 'ai_cap_disabled'
        key = (signature, day_utc)
        used = self._counts.get(key, 0)
        if used >= cap:
            return False, 'ai_cap_reached'
        self._counts[key] = used + 1
        return True, 'within_cap'
