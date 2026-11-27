"""Record one occurrence through a transactional repository."""
from domain.occurrence import validate

def record_occurrence(repository,source,key,signature,observed_at=None,environment='',group_key=None):
    timestamp=validate(source,key,signature,observed_at,environment,group_key)
    return repository.record(source,key,signature,timestamp,environment,group_key)
