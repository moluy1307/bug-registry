# Solution verification gate — isolated adapter experiment

The optional gate binds a dispatch intent to the SHA-256 digest and revision of
one reviewed solution. It is disabled by default. With
`REGISTRY_SOLUTION_GATE=required`, the Archon adapter rejects a new dispatch
unless its `solution_sha256` exactly matches the current verified proposal.
Invalid configuration fails closed. Unknown or missing evidence is not treated
as approval.

When enabled, the payload must contain exactly `solution` (a nonempty UTF-8
string of at most 65,536 bytes) and `solution_sha256` (lowercase SHA-256 of
those exact bytes, without Unicode or newline normalization). The adapter
recomputes the digest before acquiring the bug lock and sends that same
solution string to its injected client. Extra payload fields are rejected so
unreviewed instructions cannot ride along. A superseded bug cannot start a
new gated dispatch; review must be recorded against its canonical bug.
This restricted experimental contract has not been matched against Archon's
real API and may need an authenticated content-addressed handoff.

`solution_gate.propose` and `solution_gate.verify` are internal functions. Their
caller **must** independently authenticate the actor, authorize that actor for
the tenant, project and bug, verify the content that was hashed, and sanitize
the evidence. A `Principal` value by itself is not a credential. No HTTP route
or production GoClaw integration is provided, and no claim is made that a
GoClaw response was independently verified. The summary stored as evidence is
bounded but is not automatically redacted; do not store secrets or raw logs.

Proposal changes increment the revision and revoke the previous verification.
The bug row lock serializes proposal changes, verification and dispatch-intent
creation. A new intent records the verified revision, digest and audit event
in the same PostgreSQL transaction before the external call. A repeated
dispatch key never starts another run and cannot be reused with another digest
when the gate is required.

The transaction cannot cancel an already committed intent or network call if a
proposal changes immediately afterward. The downstream worker must resolve the
exact digest and apply its own fencing or cancellation semantics before this can
be considered production-ready. A verified proposal is not proof that code was
fixed, reviewed, deployed or verified in an environment.

The issue dispatcher has a separate claim/authorize path. Its default store is
`production`, and it refuses both a new claim and a previously acquired claim
unless `REGISTRY_SOLUTION_GATE=required`, `REGISTRY_SOLUTION_HANDOFF=enabled`,
and `REGISTRY_SOLUTION_GATEWAY=enabled` are all configured. The gateway obtains
the verified solution from Registry; the dispatcher does not receive the
solution text. Invalid store values also fail closed. The legacy lab path must
explicitly set `REGISTRY_GOCLAW_REVIEW_STORE=lab` and
`REGISTRY_MIGRATION_PROFILE=all`; production deployments must not use it.
Direct callers of Archon remain outside this guard and require separate access
controls. Setting flags is not proof that the gateway or network policy is
deployed or correctly configured.

Migration `033_solution_gate` is additive and must be explicitly applied to a
disposable database before enabling the policy. The existing adapter behavior
remains unchanged when the flag is absent or `disabled`; unknown values refuse
new dispatches. Stop the gated dispatcher, disable the flag, deploy code that
does not use the new columns, and then roll back migration 033 if necessary;
rolling it back destroys this gate's audit data. No production migration has
been run.

On the isolated Kiri PostgreSQL fixture:

```powershell
$env:REGISTRY_DATABASE_URL = 'postgresql://registry:local-gui-fixture@127.0.0.1:55310/registry'
python migrate.py up
python -m unittest tests.e2e.test_solution_gate tests.integration.test_adapters tests.e2e.test_archon_inbox -v
```
