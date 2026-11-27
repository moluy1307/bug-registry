# Archon read-only reconciliation

`api/jobs.py` can poll runs already associated with a dispatch. It is disabled
by default. Configure `REGISTRY_ARCHON_RECONCILE=enabled`, an HTTPS-only
`REGISTRY_ARCHON_GATEWAY_ORIGIN`, and `REGISTRY_ARCHON_GATEWAY_TOKEN` in the
jobs process. The configured gateway must authenticate the bearer token, strip
untrusted `X-Archon-User` headers, and establish its own scoped Archon identity;
the Registry does not assert that an arbitrary HTTPS endpoint enforces this.
Use a trusted CA, a restricted service identity and a secret manager.

The reader looks up the run ID only in the tenant/project's own database,
refuses redirects and ambient proxies, bounds response size and request time,
and validates the returned run ID. Missing IDs, 404, paused/cancelled or an
unavailable gateway remain uncertain, not failed or fixed. The jobs metrics
record `archon_reconcile` failure if any lookup was unanswered. Reconciliation
does not launch Archon or verify a solution. Only sources with a persisted run
ID can be looked up; dispatches lost before the run ID was recorded require an
authoritative key-to-run lookup before automatic recovery is possible.
An overall per-lookup deadline prevents slow streaming from blocking the jobs
loop indefinitely; four bounded background slots cap lingering network calls.

The HTTPS client was exercised through an ephemeral local TLS gateway against a
real Bash-only Archon lab run; its test CA was trusted only by that test client.
An isolated jobs invocation also read that run through the gateway and updated
a separate lab PostgreSQL record from `running` to `done`. The test association
was manual and the run did not fix a bug.
`tests/e2e/test_secure_clients_live.py` reproduces the HTTPS gateway checks when
`BRC_SECURE_CLIENTS_LIVE=1`, `REGISTRY_DATABASE_URL`, `BRC_ARCHON_LAB_RUN` and
the lab-only `BRC_GITLAB_LAB_TOKEN` are provided. It also verifies rejection of
an incorrect gateway token and requires the existing isolated services.
That experiment does not validate the real environment's gateway, identity,
authorization, service secret rotation, scheduling, or failure alerts. These
must be verified before enabling the setting outside the lab. No production
configuration or credentials were changed.
