# FastAPI packaging and rollout boundary

The existing Registry API remains the default service in `stack.compose.yaml`.
The FastAPI implementation currently has incomplete route and runtime parity;
it must not replace the API or receive production traffic yet.

For an isolated evaluation, build `deploy/Dockerfile.fastapi-evaluation` from
the Registry root. The optional `deploy/fastapi-evaluation.compose.yaml` overlay
uses profile `evaluation`, binds only to loopback inside its container, and
publishes no port. Run with a disposable database and inspect `/health/live`
from within the container. The health check proves only process liveness; it
does not establish database, authentication, relay, or worker readiness.

Before a production cutover, establish OpenAPI route coverage and equivalent
authorization, signature verification, transaction semantics, ingestion,
metrics, error handling and lifecycle behavior. Validate full integration and
rollback under actual ingress/network configuration. There is no migration or
automatic cutover in the evaluation image or overlay.

The workspace currently contains untracked runtime modules and migrations.
Select and commit the required files before depending on a fresh checkout;
a locally successful container build alone does not verify Git completeness.
