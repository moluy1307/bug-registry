"""Occurrence identity and replay rules, independent of storage."""
import time

class OccurrenceRejected(ValueError):
    """A bounded, expected occurrence validation failure."""

def validate(source,key,signature,observed_at,environment,group_key):
    if not source or not key or not signature or not isinstance(environment,str):raise OccurrenceRejected('missing fields')
    if group_key is not None and (not isinstance(group_key,str) or not group_key):raise OccurrenceRejected('invalid group key')
    observed_at=time.time() if observed_at is None else float(observed_at)
    if observed_at>time.time()+300:raise OccurrenceRejected('future occurrence')
    return observed_at

def validate_replay(existing,signature,environment,group_key):
    if existing['signature']!=signature or existing['environment']!=environment or existing['group_key']!=group_key:
        raise OccurrenceRejected('occurrence changed')

def graylog_counterpart(source):
    return {'graylog':'graylog_alert','graylog_alert':'graylog'}.get(source)
