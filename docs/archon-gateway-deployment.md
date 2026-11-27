# Archon gateway deployment design

This is a deployment design, not an approved production deployment. The
production-scoped gateway consumes a verified solution claim
once, then starts one fixed workflow using the claimed run ID. A failed or timed
out Archon request is uncertain; reconcile that run ID before any recovery.

`deploy/archon-gateway.example.compose.yaml` is a cross-host topology template.
The gateway requires both a client certificate signed by its configured caller
CA and a bearer token. Use a dedicated CA or a proxy that restricts the client
certificate identity to the dispatcher: trusting a shared CA alone admits every
certificate issued by that CA. The server certificate must contain the gateway
DNS name used by clients. For cross-host Archon, `REGISTRY_ARCHON_CA_FILE` is
mandatory and the configured Archon hostname must match its certificate. The
gateway presents a client certificate and bearer token upstream. Verify the
actual Archon authentication contract and whether an upstream proxy must check
both credentials before any deployment.

The database DSN, bearer token, private key and certificates are mounted as
secret files, not embedded in Compose or image. Provision files readable by the
image's UID 10001 and inaccessible to unrelated users. Compose `file` secrets
are bind mounts, not an encrypted secret store. Restrict host access and rotate
the token and certificate together with the dispatcher. Never put secrets in
logs. The template does not publish a host port: attach only the authenticated
dispatcher or its mutually authenticated proxy to the gateway ingress network.

Network ownership must be enforced outside this file. The platform operator owns
`registry-db` and limits DB access to scoped registry processes; the gateway
operator owns the ingress network; the Archon operator owns the private Archon
network and firewall. Only the gateway may reach the Archon start endpoint.
Compose network names alone do not enforce that policy on a shared Docker host,
and cannot restrict a cross-host destination. Apply host firewall / Kubernetes
NetworkPolicy and Archon-side authentication, remove other published Archon
ports and credentials, and prove that n8n, other containers and external hosts
cannot reach the start endpoint. Access to the Docker socket or host root can
bypass Compose isolation; those principals are outside this trust boundary.

The lab Compose file uses a separate module and table, mTLS inbound and permits HTTP to Archon **only** on
its isolated internal network. The `REGISTRY_ARCHON_PRIVATE_COMPOSE` switch is
an operator assertion, not an isolation mechanism; never set it on a shared or
cross-host network. It does not change an existing production Archon topology.

Before rollout, implement and verify a production-grade gateway and dispatcher
contract, independent operator authorization, service identity, durable recovery,
upstream authentication, same-bug/run correlation, certificate and token
rotation, monitoring, and negative network tests. The production-scoped gateway
requires migration 064; the lab endpoint and tables remain separate. Neither the
example nor the successful test harness establishes production readiness. No
migration or service starts automatically in this template.
