"""Settings validation for a status worker, independent of the API process."""
from dataclasses import dataclass, field
import math


@dataclass(frozen=True)
class WorkerSettings:
    relay_url: str
    bot_secret_key: str = field(repr=False)
    edit_interval: float = 30
    rate_per_minute: float = 50


def worker_settings(env):
    relay = env.get('REGISTRY_BUZZ_RELAY_URL', '').strip()
    key = env.get('REGISTRY_BOT_SECRET_KEY', '').strip()
    if not relay or not key:
        raise ValueError('status worker requires relay URL and bot key')
    interval = float(env.get('REGISTRY_STATUS_EDIT_MIN_INTERVAL', '30'))
    if not math.isfinite(interval) or interval < 0:
        raise ValueError('invalid status edit interval')
    rate = float(env.get('REGISTRY_STATUS_BOT_EVENTS_PER_MINUTE', '50'))
    if not math.isfinite(rate) or not 0 < rate < 60:
        raise ValueError('invalid status bot rate')
    return WorkerSettings(relay, key, interval, rate)
