"""Stale evidence by age, as defined for `Evidence.fresh_until` and `Evidence.stale` in openapi.yaml.

The threshold of an axis value is the first set of `REGISTRY_STALE_AFTER_SECONDS_<AXIS>_<STATE>`,
`REGISTRY_STALE_AFTER_SECONDS_<AXIS>` and `REGISTRY_STALE_AFTER_SECONDS`, else the default below. With
no threshold the value never goes stale by age. A value past its threshold is returned with stale true;
it is never dropped or replaced by a default state.
"""
import os
import math

# In-flight execution states are expected to be resolved by a callback or by reconciliation; one that
# has not moved for an hour is shown as stale. Every other state has no default threshold.
DEFAULTS = {
    ('execution', 'queued'): 3600,
    ('execution', 'start_unknown'): 3600,
    ('execution', 'running'): 3600,
}


def threshold(axis, state, env=None):
    env = os.environ if env is None else env
    for name in ('REGISTRY_STALE_AFTER_SECONDS_%s_%s' % (axis.upper(), state.upper()),
                 'REGISTRY_STALE_AFTER_SECONDS_%s' % axis.upper(),
                 'REGISTRY_STALE_AFTER_SECONDS'):
        raw = env.get(name, '').strip()
        if raw:
            value = float(raw)
            if not math.isfinite(value) or not value > 0:
                raise ValueError('%s must be a positive number of seconds' % name)
            return value
    return DEFAULTS.get((axis, state))


def freshness(axis, state, event_time, now, env=None, received_at=None):
    """Return (fresh_until, stale) for an axis value observed at event_time (Unix seconds)."""
    limit = threshold(axis, state, env)
    if event_time is None or (received_at is None and float(event_time) > float(now)):
        return None, True
    if limit is None:
        return None, False
    basis = min(float(event_time), float(received_at) if received_at is not None else float(now))
    fresh_until = basis + limit
    return fresh_until, now > fresh_until
