"""Thread-safe per-process metrics shared by both HTTP boundaries."""
import copy
import threading

MEMBERSHIP=('allow','deny','unavailable','cap_hit','timeout','cache_hit','cache_miss')
INBOX=('processed','duplicate','dead_letter','quarantined','event_time_rejected','raw')

class RuntimeMetrics:
    def __init__(self):
        self.lock=threading.Lock();self.membership={k:0 for k in MEMBERSHIP};self.inbox={k:0 for k in INBOX}
    def wrap(self,membership):
        if membership is None:return None
        result=copy.copy(membership);prior=getattr(result,'metrics',lambda *args:None)
        def record(name,value):
            if name in ('membership_cap_hit','membership_timeout','membership_cache_hit','membership_cache_miss'):
                with self.lock:self.membership[name.removeprefix('membership_')]+=value
            prior(name,value)
        result.metrics=record
        return result
    def member_check(self,method,*args):
        verdict=method(*args)
        with self.lock:self.membership[verdict if verdict in self.membership else 'unavailable']+=1
        return verdict
    def count(self,name):
        with self.lock:self.inbox[name]+=1
    def render(self):
        with self.lock:
            raw=''.join('# TYPE registry_membership_%s_total counter\nregistry_membership_%s_total %d\n'%(k,k,v) for k,v in self.membership.items())
            raw+=''.join('# TYPE registry_inbox_%s_total counter\nregistry_inbox_%s_total %d\n'%(k,k,v) for k,v in self.inbox.items())
        from containment import metrics_text
        return (raw+metrics_text()).encode()
