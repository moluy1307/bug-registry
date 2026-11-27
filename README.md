# Bug registry

A service that follows one bug from the error log to the deployed fix and shows its state on the chat message where the alert was posted. It joins error occurrences into canonical bugs (duplicates are candidates until a person confirms them), and keeps separate lifecycle axes for investigation, reproduction, agent run, code change, deployment per environment and verification. A merged change is never shown as deployed: a deployment counts only when the deployed commit contains the fix. Readers prove who they are with a signed request and must be a current member of the channel; the service fails closed when that cannot be checked.

Status: not deployed anywhere yet. Everything below runs on loopback against disposable local containers. The rollout steps and the open items before a first deployment are in [`docs/runbook.md`](docs/runbook.md). The outbox worker assumes its receiver honors `Idempotency-Key`.

Layout: `domain/` contains lifecycle and correlation rules; `application/` contains use cases and views; `infrastructure/` contains PostgreSQL and service adapters. `registry.py` remains the compatibility facade and some services are still top-level. `api/` holds HTTP boundaries and `api/openapi.yaml`; `ingest/` handles source ingestion; `identity/` handles request verification; `migrations/` contains SQL; `deploy/` contains deployment assets; `tests/` contains unit, integration and end-to-end tests. The relay build and some identity tests read the Buzz source from `BUZZ_SOURCE` (default: a `buzz` checkout next to this repository).

Requirements: Python 3.12, `psycopg[binary]==3.2.13`, Docker with Compose, the `coincurve` pinned in `identity/requirements.txt` (served verifier and membership), and PyYAML for the OpenAPI conformance test. Run every command from this directory.

## Database

`compose.yaml` starts one PostgreSQL 16 on `127.0.0.1:${REGISTRY_DB_PORT}` (default 56200). Use a `brc-core-*` project name that no one else uses. For a second project next to a running one, put another port from 56200-56299 in an env file outside the repo, for example a file that holds `REGISTRY_DB_PORT=56270`, and pass it with `--env-file`:

```powershell
docker compose -p brc-core-local -f compose.yaml up -d --wait
# or, on another port:
docker compose -p brc-core-second --env-file <path-outside-repo>\brc-core.env -f compose.yaml up -d --wait

$env:REGISTRY_DATABASE_URL='postgresql://registry:local-fixture-only@127.0.0.1:56200/registry'
```

The password is a local fixture value; use the port you chose in the URL.

## Migrations

Plain numbered SQL files in `migrations/`, each `NNN_name.up.sql` with a `NNN_name.down.sql`. `migrate.py` applies them in order, one transaction per file, records a checksum per file and refuses to run when an applied file changed. The server never runs migrations.

The default profile is `production`, including when running the script directly outside the image. Lab-only migrations require an explicit `REGISTRY_MIGRATION_PROFILE=all` and a disposable database. The runner refuses a profile switch when the database contains applied migrations outside the selected profile; it never removes them automatically. Existing migration names and checksums are unchanged.

```powershell
python migrate.py up      # apply pending production-profile migrations
python migrate.py status  # applied / pending per migration
python migrate.py down    # reverse every applied migration, newest first
python migrate.py down --to 001_outbox  # retain the named applied migration and earlier ones
```

## Outbox worker

`outbox.py` is a long-running process. There is **one worker per tenant/project**: it serves exactly one scope and claims only that scope's rows. It exits non-zero with `outbox worker not started: ... missing or empty` when `REGISTRY_DATABASE_URL`, `REGISTRY_TENANT_ID` or `REGISTRY_PROJECT_ID` is missing or empty. The registry keeps no list of known scopes, so a well-formed but unused scope starts a worker that finds no rows.

| Variable | Default | Meaning |
|---|---|---|
| `REGISTRY_DATABASE_URL` | required | PostgreSQL URL |
| `REGISTRY_TENANT_ID`, `REGISTRY_PROJECT_ID` | required | the worker's scope |
| `REGISTRY_MAX_ATTEMPTS` | 5 | attempts before a row moves to `dead_letters` |
| `REGISTRY_LEASE_SECONDS` | 30 | lease per claim; must exceed the 10 s send deadline by more than 1 s |
| `REGISTRY_METRICS_PORT` | 56202 | loopback port for Prometheus text; `0` picks a free port |

```powershell
$env:REGISTRY_TENANT_ID='fixture-tenant'
$env:REGISTRY_PROJECT_ID='fixture-project'
$env:REGISTRY_METRICS_PORT='0'
python outbox.py
```

Once metrics are served it prints one line, `ready metrics_port=<port>`. Metrics are on `http://127.0.0.1:<port>/metrics`: the counters `registry_outbox_{delivered,retried,dead_lettered,lease_lost,db_error}_total`, and gauges for the outbox backlog, the inbox, and deployment rows that wait for a recheck (`registry_deployment_containment_unchecked`, `registry_deployment_recheck_deferred`, `registry_deployment_oldest_unchecked_age_seconds`). SIGTERM or Ctrl+C stops it after the current item.

## Deployment rows and containment jobs

A bug's row per (GitLab project, environment) is derived from the merge requests linked to the bug, as the runbook section "Deployment containment rule" states (`deploy_link.derive`): merge and revert commits, GitLab merge times, ancestry facts from an injected compare client, a window of at most 100 deployments. Without an answer a row stays `unknown` with a reason; merged never implies deployed.

The work runs in containment jobs (`containment.py`): one pending and one running job per bug, a lease with fence generation, at most 5 attempts, then a dead letter that parks later triggers until a replay. A stored successful deployment bumps the pair's version, marks its rows `recheck_pending` and queues one fan-out per pair that walks the bugs by id in batches of `CONTAINMENT_FANOUT_BATCH` (default 500). Ancestry facts are stored once per commit pair and kept.

- `Registry(..., inline_containment=True)` (the default) runs queued work before each call returns. A service passes `False` and runs one worker per tenant/project: `python containment.py` with `REGISTRY_DATABASE_URL`, `REGISTRY_TENANT_ID`, `REGISTRY_PROJECT_ID`, `REGISTRY_CONTAINMENT_METRICS_PORT` (default 56204, `0` picks a free port), `RECHECK_INTERVAL_SECONDS` (default 300) and `CONTAINMENT_DEAD_LETTER_RECHECK_SECONDS` (default 3600). It prints `ready metrics_port=<port>` and serves the `containment_*` counters and backlog gauges. It has no compare client of its own; the service wires one.
- `Registry.recheck_deployments(only_unchecked=True)` is the scheduled run: it queues every bug with a pending or unsettled row and replays dead letters older than the setting above.
- Private operator commands, never on the public prefix: `python operator_cli.py supersede-mr | set-merge-time | replay-containment-dead-letter | replay-containment-fanout-dead-letter` (run with `-h` for arguments). Each needs `--actor` and `--reason`, is audited, and exits non-zero with nothing changed when refused.

## Source adapters

- `adapter_gitlab.py`: native issue, merge request, pipeline and deployment hooks into MR events, bug links (`bug-registry:<uuid>` in the MR, or an MR that closes an issue naming the bug), CI evidence and deployments; `reconcile()` re-reads linked open MRs through `GitLabMergeRequestApi`.
- `adapter_archon.py`: dispatch with a stable `Idempotency-Key`, `start_unknown` when the dispatch gives no answer, run events, and `reconcile()` by dispatch key.
- `adapter_glitchtip.py`: GlitchTip issues and events into occurrences; GlitchTip grouping only adds duplicate candidates. Sync follows bounded pages and stores cursors for later runs. Events with invalid or future timestamps are recorded in `glitchtip_rejections` and counted by `glitchtip_rejected_events_total`; processing continues. The stored cursor currently drains older pages before revisiting the head, so new events can be delayed while a backlog is draining.
- `deploy_source.py`: the deployment source interface and a fixture source. No real deployment source is read here.

The adapter tests use synthetic payloads from `adapter_payloads.py`.

## Membership

`membership.MembershipAuthority` decides bug reads from the relay's current-membership check (`identity/membership_http.MembershipClient`): bound channels in sorted order, first allow wins, at most 32 channels and 2 s per decision, positive answers cached by default for 3 s, and at most 5 s minus the configured deadline, and anything short of a complete negative answer is `unavailable` (503). `server.make_server(..., membership=...)` uses it for bug routes and serves `GET /v1/messages/{channel}/{event}`; without it bug routes, axis observations, decisions and message lookup answer 503. Membership and adapter counters are exposed at the loopback server /metrics endpoint.

## Server

`python server.py` listens on `127.0.0.1:${REGISTRY_PORT}` (default 56203). It serves the routes of `api/openapi.yaml`; `test_openapi_conformance.py` checks each route, method and status code against the spec and lists the known gaps. Startup (`server.build_runtime_from_env`):

| Variable | Meaning |
|---|---|
| `REGISTRY_RELAY_ORIGIN` | public relay origin the clients sign for. Unset: no verifier and no membership, a startup warning, and every client route answers 503 |
| `REGISTRY_PATH_PREFIX` | default `/bug-registry/`; the signed `u` must be `origin + prefix + route` |
| `REGISTRY_SERVICE_KEY` | 64 hex characters, the key that signs the relay membership check. Empty: a startup warning and 503 on every bug read, human write and message lookup |
| `REGISTRY_RELAY_ADDRESS` | IP address of the relay; needed when the origin host is a name |
| `REGISTRY_MEMBERSHIP_TIMEOUT` | socket deadline of one membership check, default 1 s |

A malformed setting stops the process at startup. NIP-98 replay keys live in `nip98_replay`; the process purges expired keys in bounded batches once a minute.

Who may call what:

- Client routes (bug read, axis observation, decision, message lookup) need a NIP-98 signature verified by `served_identity.ServedVerifier` and current membership from the relay. Tenant and project come from the path or from the channel binding, never from headers. Axis observations and decisions need an `Idempotency-Key`: the same key and body return `duplicate`, another body returns 409 `idempotency_conflict`; a second decision on a decided occurrence returns 409 `already_decided`. The server sets the time, sequence, source and actor of an observation.
- `POST .../occurrences` is for trusted ingest only: headers `X-Ingest-Source`, `X-Timestamp`, `X-Signature` (HMAC-SHA256 of `timestamp.body`), with the secret in `REGISTRY_INGEST_<SOURCE>` and its scope in `REGISTRY_INGEST_<SOURCE>_TENANT` / `_PROJECT`, which must equal the path scope. A client principal gets 403, an unsigned request 401.
- `POST /v1/webhooks/{n8n|gitlab|archon|glitchtip}` takes the signed `Delivery` envelope (`inbox.accept`): the signed scope must match the secret's (`REGISTRY_WEBHOOK_<SOURCE>`, `_TENANT`, `_PROJECT`), each delivery gets a `receipt_id`, a semantic identity seen before is `duplicate` of its first receipt, the same identity with other content is quarantined (202), and an authenticated delivery that fails the schema or the `event_time` window (`RETENTION_SEMANTIC_IDENTITY_DAYS`, 300 s ahead) is a dead letter (202). New receipts stay pending for `inbox.replay_pending` unless the host passes `make_server(..., ingest_processor=...)`. Other source names use the raw inbox path (`inbox.receive`), kept for existing tests.

## Tests

With the database up, migrations applied and `REGISTRY_DATABASE_URL` set:

```powershell
python -m unittest discover
```

Core tests live in `tests/unit` and `tests/integration`; discovery retains the
existing default suite. To run the unit subset alone, use
`python -m unittest discover -s tests/unit`. The optional end-to-end suite has
separate prerequisites and commands in `tests/e2e/test-matrix.md`.

The tests create their own rows under random tenant and project ids, start real worker processes on free ports and need no network beyond loopback.

The GlitchTip test runs only against a local GlitchTip 7.0.0 from the `glitchtip` profile (loopback port `${GLITCHTIP_PORT}`, default 56220). Start it, create the upstream development fixture (a local user, the organization `org`, the project `project` and a fixture API token printed by the command), then set the two variables and run the suite:

```powershell
docker compose -p brc-core-local -f compose.yaml --profile glitchtip up -d
docker compose -p brc-core-local -f compose.yaml --profile glitchtip exec -T -e DEBUG=True glitchtip python manage.py bootstrap_dev
$env:GLITCHTIP_URL='http://127.0.0.1:56220'
$env:GLITCHTIP_TOKEN='<token printed by bootstrap_dev>'
python -m unittest discover
```

## Teardown

Remove only the project you started:

```powershell
docker compose -p brc-core-local -f compose.yaml --profile glitchtip down --volumes
```

Add the same `--env-file` you used for `up`.

## Other parts

Each area has its own owner and docs; their commands are not repeated here.

- Identity verifier and relay membership check: [`identity/`](identity/).
- Graylog ingest and the sample sanitizer: [`ingest/`](ingest/), with sanitized data in [`fixtures/`](fixtures/).
- API contract: [`api/openapi.yaml`](api/openapi.yaml). Service layout and proxy: [`deploy/`](deploy/). End-to-end tests: [`tests/e2e/`](tests/e2e/). Rollout notes: [runbook](../../docs/runbook.md).
