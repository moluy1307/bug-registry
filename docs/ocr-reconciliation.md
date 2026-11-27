# OCR review evidence — experimental

The optional scoped jobs worker can read GitLab commit status `ocr-review` for
the current head of a linked MR. This is **review-chain evidence**, not proof
that the fix is correct, approved, deployed, or verified. The OCR service's
report-only round can end successfully while findings remain.

The reader pins the GitLab origin, numeric project ID and OCR bot's numeric user
ID, reads the MR head, reads status pages, and reads the head again. A changed
head, malformed or incomplete response, unexpected bot, unknown status, timeout,
or HTTP error produces `unknown`. Redirects and ambient HTTP proxy settings are
disabled. HTTPS is mandatory except for explicit loopback lab URLs. A read has a
five-second overall deadline and at most four background requests per process.
The selected status is associated with a SHA, MR, project and observation time.

State expires after `REGISTRY_OCR_FRESH_SECONDS` (default 60, maximum 300);
after expiry snapshots return `unknown`. A head can change just after the second
read. Until another reconciliation or expiry, a result only describes the SHA
shown in the response; it must not be treated as a result for a different head.
There is not yet a webhook-triggered invalidation for new commits. The scheduler
checks at most five MRs per cycle, oldest first; polling interval and batch size
must be planned for the expected MR count and freshness. The ordinary jobs
interval is `RECHECK_INTERVAL_SECONDS` and defaults to 300 seconds, so change it
in a lab if more frequent OCR observations are required.

`REGISTRY_OCR_RECONCILE=enabled` opts in. Required values are
`REGISTRY_OCR_GITLAB_ORIGIN`, `REGISTRY_OCR_GITLAB_TOKEN`,
`REGISTRY_OCR_GITLAB_PROJECT_ID` and `REGISTRY_OCR_GITLAB_AUTHOR_ID`. The token
needs only read access to the relevant MR and commit statuses, and must be
provided through the deployment secret mechanism; never place a real token in
the repository or a command line. `deploy/ocr-reconcile.example.yaml` shows an
overlay for one scoped worker; it is not a production deployment. A normal
stop-the-worker/disable flag rollback is available. Schema migration 032 is
explicit and must precede the new snapshot code; its down migration drops the
cached OCR evidence and requires the old snapshot code to be deployed first.

Proof on disposable PostgreSQL and loopback HTTP stub:

```powershell
$env:REGISTRY_DATABASE_URL = 'postgresql://registry:local-gui-fixture@127.0.0.1:55310/registry'
python -m unittest tests.e2e.test_ocr_reconciler tests.e2e.test_ocr_status_proof tests.e2e.test_ocr_sync -v
```

This has not been verified against the project's actual GitLab/OCR deployment;
the lab GitLab at `192.168.56.101:8929` was unreachable during this test. Do not
enable the worker in production until the bot identity, MR/project mapping,
GitLab API response, revocation, migration, and rollback are independently
verified. Evidence currently persists until the MR is removed or migration 032 is
rolled back; no automatic retention purge is implemented for these records.
