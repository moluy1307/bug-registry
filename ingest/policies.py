"""Opt-in decisions. The backing store must enforce each operation atomically."""

class IngestPolicy:
    def __init__(self, store, auto_attach_exact_signature=False, ai_run_cap_per_signature_per_day=None):
        if ai_run_cap_per_signature_per_day is not None and (type(ai_run_cap_per_signature_per_day) is not int or ai_run_cap_per_signature_per_day < 1):
            raise ValueError('daily cap must be a positive integer or None')
        self.store = store
        self.auto_attach_exact_signature = auto_attach_exact_signature
        self.ai_run_cap_per_signature_per_day = ai_run_cap_per_signature_per_day

    def attach_exact(self, tenant, project, signature, occurrence):
        if not self.auto_attach_exact_signature:
            return None
        return self.store.attach_exact(tenant, project, signature, occurrence)

    def reserve_ai_run(self, tenant, project, signature, day):
        if self.ai_run_cap_per_signature_per_day is None:
            return True
        return self.store.reserve_ai_run(tenant, project, signature, day, self.ai_run_cap_per_signature_per_day)
