# Proposed dispatcher integration

This is an integration draft inside Bug Registry. It is not installed in n8n
and does not change any existing workflow. The dispatcher owner must integrate
it only after reviewing the existing workflow and securing the network path.

For a single already-approved issue, preserve one UUID `run_id` and provide
exactly `{ "project_id": "<GitLab numeric project ID>", "issue_iid":
"<numeric IID>", "run_id": "<UUID>" }` to
`deploy/n8n/archon_gateway_caller.cjs` (Node.js) or
`deploy/n8n/archon_gateway_caller.py` on standard input. Its JSON output is
`submitted`, `hold`, or `unknown`, with the same run ID and an optional claim
ID. The caller sends a signed Registry claim, a signed one-shot authorization,
then a mutually authenticated HTTPS gateway request. It never supplies solution
text or an Archon URL from workflow input.

`hold` stops dispatch. `unknown` stops dispatch and requires a trusted operator
to reconcile the exact run ID; neither n8n node retry, workflow retry, nor a new
run ID is permitted as an automatic recovery. Even a lost response from a
claim or authorization may have committed. The Registry/Archon reconcile path
must be operated before a new attempt. `submitted` means the gateway accepted
the request, not that Archon fixed or deployed the bug.

The caller needs Node.js or Python on the dispatcher side, a private read-only copy of this
artifact, and a controlled way to pass the small JSON input. If n8n's execution
environment cannot provide that safely, use an authenticated dedicated caller
component rather than enabling shell execution in a shared workflow. Provision
`REGISTRY_ORIGIN`, `ARCHON_GATEWAY_ORIGIN` as HTTPS origins;
`REGISTRY_CA_FILE`, `ARCHON_GATEWAY_CA_FILE`,
`ARCHON_GATEWAY_CLIENT_CERT_FILE`, `ARCHON_GATEWAY_CLIENT_KEY_FILE`,
`REGISTRY_CLAIM_SECRET_FILE` and `ARCHON_GATEWAY_TOKEN_FILE` are server-owned
paths. Mount secrets with least privilege; do not store their values in workflow
JSON or print them. Separate Registry and gateway credentials.

The Registry API must be configured for the exact tenant, project and GitLab
project, with GitLab readback enabled and production solution gate/handoff and
gateway explicitly enabled. The gateway requires migration 064, a dedicated
caller CA, upstream mTLS and bearer authentication, and isolation preventing
direct Archon starts. Validate the actual Archon proxy's auth and request shape.
Do not activate until end-to-end mTLS, issuer/client identity, failure recovery,
negative network tests, and the existing dispatcher owner have been verified.
