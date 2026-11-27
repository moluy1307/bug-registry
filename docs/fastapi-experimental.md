# FastAPI transition (experimental)

The local stack configuration now selects `api.fastapi_runtime:app` for the
private API; this configuration has not been deployed. The legacy `server.py`
remains available for rollback. FastAPI still requires deployment-specific
parity checks before production cutover. It contains native handlers for liveness, GUI auth config,
annotation, occurrence ingest, GitLab native and generic webhook ingestion,
channel list and snapshot, and opt-in standalone overview/list/snapshot/review.
All explicitly supported Registry GET/POST routes now use native handlers;
unmatched paths return 404 without invoking the legacy server. This does not
prove full HTTP, proxy or runtime parity. The handlers share Registry domain operations; the
channel list and standalone queries share their query modules with the legacy
server. Standalone scope and its auth must be explicitly injected; the default
FastAPI application does not expose a configured standalone GUI.

`/health/live` only reports that the process is running; it is not readiness and
does not query PostgreSQL. The default `api.fastapi_experimental:app` does not
bootstrap identity authorities. The separate, explicitly opt-in
`api.fastapi_runtime_experimental:app` uses the existing verifier, membership,
claim-authority and replay-purge bootstrap. Reads fail closed if authorities
are unavailable. Neither application is a replacement for production yet.

For isolated local use, install `deploy/requirements.txt` and
`deploy/requirements-fastapi-experimental.txt` in a virtualenv and run
`uvicorn api.fastapi_experimental:app --host 127.0.0.1 --port 56204`. Run
`python -m unittest tests.e2e.test_fastapi_experimental -v`. The optional
`tests.e2e.test_fastapi_nip98_lab` uses a lab database, real NIP-98 signatures
and fixture membership; it is not a live relay test.

Before cutover, verify every route against OpenAPI and the existing server,
including exact status and headers, duplicate headers, raw signed bytes, body
limits, NIP-98/replay and relay membership, tenant scope, CSRF, idempotency,
transaction and crash behavior, process startup/shutdown, bounded concurrency,
and metrics. Resolve any differences, exercise real service integration and
review a rollback plan. Metrics and concurrency are not proven equivalent under load.
Never expose experimental endpoints or credentials to production traffic.
