# GoClaw investigation integration: disabled by default

The scoped API callback and the scoped jobs worker require explicit settings in
`deploy/optional-integrations.example.yaml`. This is an integration candidate,
not an authorization to enable it. Apply migrations only in a disposable lab.

For the standalone GUI overlay, configure `REGISTRY_GUI_PUBLIC_ORIGIN` and
`REGISTRY_GUI_CHANNEL_ID` on the server to include a Registry link in alert
annotations. `REGISTRY_STORE_ALERT_TITLES`, `REGISTRY_STORE_ALERT_STACK_LOCATIONS`
and `REGISTRY_STORE_ALERT_ERROR_EXCERPT` are independently opt-in and default to
disabled. The excerpt contains a bounded, best-effort redacted error line and
recognized stack locations, not a complete original log. Existing occurrences
without saved evidence are not backfilled automatically.

The GoClaw webhook token must be independently pinned to the intended agent,
with a tool policy that prevents issue creation, writes and workflow starts.
`REGISTRY_GOCLAW_READONLY_POLICY_CONFIRMED=enabled` is an operator attestation,
not automated verification. Restrict HTTPS egress and callback ingress at the
network layer; an origin setting alone is not an egress firewall. The callback
secret must be unique and at least 32 UTF-8 bytes. The callback sender's agent
ID, scope and signing key are configured server-side, never provided by a client.

GoClaw's existing agent allow/deny settings alone are not sufficient evidence:
its resolver can add `group:mcp` or team file tools through `alsoAllow` after
filtering, and deferred MCP activation has its own policy path. Configure
least-privilege MCP grants (`tool_allow`), avoid team membership for this agent,
and independently inspect reachable tool capabilities and deployed runtime
configuration. This is a deployment condition, not a claim that a GoClaw code
change is necessary or that the flag enforces policy.

The queue claims once and does not retry an uncertain request; if a call was
bound before a crash, jobs restore its submitted state. An unbound claim needs
an independently authenticated resolver matching key, request hash and agent.
The optional PostgreSQL resolver uses a read-only GoClaw database credential,
pins GoClaw tenant, webhook and agent, and only binds a matching existing call;
absence never authorizes retry. Its credential and network access require
separate least-privilege provisioning. The async response does not attest agent identity.
By default the authenticated callback stores only an output hash. Explicit
`REGISTRY_GOCLAW_CAPTURE_DRAFT=enabled` stores a structured solution as plaintext
and creates an unverified proposal after intent matching; select
`REGISTRY_GOCLAW_REVIEW_STORE=production` consistently for review and handoff.
Review still needs a separately authenticated reviewer. Pending and proposed
drafts are retained; `RETENTION_GOCLAW_REJECTED_DRAFT_DAYS` optionally deletes
only rejected drafts after the configured age. Callback evidence is retained.
This does not establish root cause or approve a fix. Prompt text and log redaction are not security
boundaries. Auto-enqueue currently depends on enabled, scoped configuration in
the ingest process; otherwise there is no automatic submission.

Investigation sends the opt-in redacted alert title, environment and Graylog
index/message identity. A Graylog URL is built only from the configured
`REGISTRY_GRAYLOG_PUBLIC_ORIGIN`, never from the event. When
`REGISTRY_STORE_ALERT_STACK_LOCATIONS=enabled`, annotation additionally stores
up to ten code file basenames from recognized Go stack frames; full paths,
arguments and free-form lines are excluded. This is not a complete stack
trace and can still reveal repository details. It requires migration 065 and
data-policy approval, is disabled by default, and is not collected by the
separate Graylog sweep path. `REGISTRY_STORE_ALERT_TITLES=enabled` is needed
for the worker to process an occurrence. Redaction is best effort.

Before production: validate GoClaw webhook credentials/agent binding and
read-only tools in the actual deployment, approve plaintext output handling,
configure retention and database permissions, verify resolver access and handle
unmatched callbacks, rate limits,
monitoring and egress policy, and run the complete production-equivalent flow.
Do not enable the integration as a substitute for those checks.

Operator issue linking is disabled by default. To opt in, configure
`REGISTRY_OPERATOR_ISSUE_LINK=enabled`, `REGISTRY_OPERATOR_GITLAB_ORIGIN`
(HTTPS), `REGISTRY_OPERATOR_GITLAB_PROJECT` (numeric),
`REGISTRY_OPERATOR_GITLAB_ACTORS_FILE` (absolute path to trusted JSON mapping
from authenticated actor public key to `{ "user_id": <integer>, "token_file":
"<absolute path>" }`) and `REGISTRY_OPERATOR_GITLAB_READ_TOKEN_FILE` (absolute
path to the project readback token). `REGISTRY_OPERATOR_GITLAB_CA` optionally
pins a custom CA bundle. The mapping and token files are operator-provisioned
secrets and must not be committed. Each request checks the per-actor token owner
and current GitLab project permission; unavailable or unsupported permission
responses fail closed. The runtime also requires its configured verifier and
viewer-signed membership authority. Identity mapping ownership, token rotation,
revocation and inherited/group permission behavior require validation in the
target environment before use. No production setting is enabled by default.
