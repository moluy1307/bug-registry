# Bug Registry GUI — experimental

`src/main.tsx` reads the channel-scoped Registry list and detail APIs. It requires
a NIP-07 signer and uses NIP-98 signatures including a request-body hash and
nonce. The API must independently verify current channel membership. The
`bug-list.tsx` template is unused and contains example data.

The GUI loads authorized bugs in pages of up to 100, supports local filtering by bug ID,
failure/regression and open MR, and shows overview, state history and candidate
tabs. A refresh retains the last visible data if the database is unavailable and
marks it as potentially stale; a 401/404 or unavailable identity/membership
authority clears it. These controls operate on
the returned data and do not dispatch agents or make duplicate decisions.
OCR review evidence is opt-in and checked against a pinned GitLab project,
reviewer identity, and MR head commit. A completed run is not an approval or a
verified fix; unavailable or expired evidence is unknown. The GUI shows the
commit and observation time because the head may change before the next poll.
The GitLab API integration has only been verified against a local stub.

This is **not production-ready**: a Buzz Desktop identity bridge has not been
verified in a real desktop. The production proxy,
authorization from Buzz Desktop, a complete lifecycle timeline, and operational
deployment still require implementation and verification. Do not expose this
experimental frontend as a product.

New Graylog annotations can persist a bounded, best-effort redacted first line
when `REGISTRY_STORE_ALERT_TITLES=enabled` is explicitly set; storage is disabled
by default.
This redaction does not guarantee removal of sensitive information; an approved
data policy and stronger controls are required before real production ingestion.
Graylog links are built only from the server-configured
`REGISTRY_GRAYLOG_PUBLIC_ORIGIN` and source index/document ID, and are omitted
when any component is unavailable. Existing alerts are not backfilled.

When `REGISTRY_GUI_ORIGIN` and `REGISTRY_GUI_CHANNEL_ID` are configured on the
annotation API, it appends a per-bug GUI link only if that channel is bound to
the ingest tenant and project. Use HTTPS except for an explicit loopback test
origin. Opening a link does not grant access: the user must sign with an
authorized NIP-07 identity and the API checks current channel membership.
These settings currently support one configured channel per API process.
The detail page currently shows the latest 50 recorded axis observations;
this is not yet a complete timeline of all external lifecycle events.

The checked-out Buzz relay returns 404 for `/channel-membership/check`.
For GUI reads, opt-in `REGISTRY_MEMBERSHIP_MODE=viewer` uses the relay's signed
viewer-scoped `membership_snapshot` query instead. Set `REGISTRY_RELAY_ORIGIN`,
`REGISTRY_RELAY_PUBKEY` (the independently verified relay public key), and
`REGISTRY_GUI_PUBLIC_ORIGIN` (the origin serving the GUI). The relay must enable
`BUZZ_MEMBERSHIP_SNAPSHOT_ENABLED=true`. The edge must forward both `Authorization`
and `X-Buzz-Membership-Proof`. Each read is signed by the user, is checked on
the relay, and verifies the response signature, pinned key, request ID, viewer,
host and channel. Other Registry routes fail closed in this mode. The local
browser test uses fixture NIP-07 keys with a real relay, including a revoked
member; it does not establish a Buzz Desktop-to-browser identity bridge.

For a Buzz Desktop iframe, set `REGISTRY_BUZZ_FRAME_ORIGIN` on the GUI service to
the exact desktop webview origin (`http://tauri.localhost` on the Windows lab,
or `tauri://localhost` where verified). Unset means `frame-ancestors 'none'`.
The Buzz host itself must be built with a matching Registry origin and enforce
the scoped signing policy; this setting alone does not grant access.

## Isolated browser test with Kiri

These commands create a separate local database; they do not access the lab or
production databases. Run from `bug-registry` in PowerShell. The fixture password
is only for this disposable loopback-bound database.

```powershell
$kiri = "$env:LOCALAPPDATA\Kiri\bin\docker.exe"
& $kiri --context kiri run -d --name brc-gui-lab-db -p 127.0.0.1:55310:5432 -e POSTGRES_USER=registry -e POSTGRES_PASSWORD=local-gui-fixture -e POSTGRES_DB=registry postgres:16
$env:REGISTRY_DATABASE_URL = 'postgresql://registry:local-gui-fixture@127.0.0.1:55310/registry'
python migrate.py up
npm.cmd --prefix gui ci
npm.cmd --prefix gui run build
$env:PYTHONIOENCODING = 'utf-8'
python -m unittest tests.e2e.test_gui_browser -v
```

Wait for PostgreSQL to become ready before running migrations. The browser test
requires the Python dependencies of the Registry, Playwright, and Chrome at the
path specified in the test. The test starts an HTTP API and frontend on local
ephemeral ports, injects a test signing key, and checks allowed and denied users.
It posts a Graylog-shaped event to the authenticated annotation HTTP endpoint,
follows the resulting link with a test signer, and checks a persisted simulated
Archon failure and open MR. The OCR observation is reconciled through an
authenticated loopback GitLab API stub and persisted before rendering. This
does **not** prove the Buzz identity integration works or that the simulated
Archon/GitLab events came from real services.

For real-relay delivery and authorization checks, build/start the fixture relay through
the Kiri Docker-compatible CLI, then run from `tests/buzz_relay` with Kiri first
on `PATH`, `DOCKER_CONTEXT=kiri`, and the disposable `REGISTRY_DATABASE_URL`:
`python -m unittest test_relay_proof.TestBuzzRelayBotProof.test_browser_registry_with_actual_relay_membership -v`.
That test ingests a Graylog-shaped HTTP event ten times, posts the linked alert
to a real local relay, processes signed mock n8n binding, Archon and GitLab webhooks, and
opens the linked bug in Chrome with relay-verified fixture keys. It checks MR
merge does not claim a deployment and verifies revocation against the relay.

The optional `deploy/gui-viewer.compose.yaml` adds a GUI service to the private
`ingest` network without publishing a port. It requires a separately configured
trusted TLS edge and pinned relay key. It is a proposed deployment layout, not
evidence of a production deployment. To verify the built GUI proxy itself on
Kiri, set `BRC_GUI_IMAGE=brc-gui-lab:local` and run
`python -m unittest tests.e2e.test_gui_proxy_kiri -v` from the registry directory.
The test creates and removes uniquely named containers and a network.
Set `REGISTRY_GUI_INTERACTIVE=1` before running that test to leave a visible
Chrome window open for inspection. The signer is a temporary fixture identity,
not the user's Buzz Desktop account; closing the window allows the test to clean
up its relay containers. Do not use the fixture identity outside this lab.

To remove only the disposable database and its data:

```powershell
& $kiri --context kiri rm -f brc-gui-lab-db
```
