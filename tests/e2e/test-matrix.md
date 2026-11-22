# Fault and access test matrix

Each row is one fault or access case, the behaviour the contract requires (`api/openapi.yaml` and the runbook at `docs/runbook.md`), and the test that checks it against the registry code on a real local PostgreSQL. Status:

- **pass**: the registry does what the contract says.
- **gap**: the test skips only the specific known missing behavior; other failures remain failures.
- **model**: checked on the reference model only (`containment_model.py`), because the case cannot be driven through the registry's public calls.

Run from the repository root, with Docker running:

```powershell
python -m unittest discover -s tests/e2e -p "test_*.py" -v
```

The suite starts `tests/e2e/db.compose.yaml` under a `brc-e2e-db-<hex>` project on a free loopback port in 56420-56449, applies every migration, and runs `docker compose down --volumes` for that project when the process exits. `test_proxy.py` starts its own `brc-e2e-probe-*` project on 56400. In-process stubs (receivers, GitLab, relay membership) listen on loopback ports 56450-56499. Set `BRC_E2E_DATABASE_URL` to reuse a running, migrated local database instead. Nothing leaves loopback.

## Access

| Case | Required | Test | Status |
|---|---|---|---|
| Member reads a bug bound to its channel, request signed NIP-98 | 200 | `test_e2e_access.AccessE2E.test_member_reads_a_bug_bound_to_its_channel` | pass |
| Same tenant and project, bug bound to another channel | denied, no ID in the body | `...test_same_project_other_channel_is_denied` | pass |
| Path with another tenant or another project | denied | `...test_cross_tenant_and_cross_project_paths_are_denied` | pass |
| Bug bound to no channel | denied | `...test_unbound_bug_is_denied` | pass |
| Membership revoked | denied within 5 s including a cached allow | `...test_revocation_takes_effect_on_the_next_request` | pass |
| Membership authority unavailable | never allowed | `...test_unavailable_membership_authority_never_allows` | pass |
| Membership authority unavailable | 503 | `...test_unavailable_authority_is_503` | pass |
| Replayed signed event, missing signature, URL of another origin or of the relay | denied | `...test_replayed_signature_is_denied`, `...test_missing_or_foreign_url_signature_is_denied` | pass |
| Cross-channel, cross-tenant and unbound answer like a missing bug | same 404 | `...test_denials_are_indistinguishable_from_a_missing_bug` | gap (registry core: 403 today) |
| Message lookup `/v1/messages/{channel}/{event}` | route exists, membership of the channel required | `...test_message_lookup_route_exists` | pass |
| Two tenants with the same GitLab project, environment and signature | no candidate, read, write, decision or derived row crosses | `TenantIsolationE2E.test_reads_writes_and_derived_rows_stay_in_their_tenant` | pass |
| Webhook scope comes from the source secret, same delivery ID in two sources | one row per scope; one source's secret never authenticates another | `TenantIsolationE2E.test_webhook_scope_comes_from_the_source_secret` | pass |
| Outbox worker of one scope | claims only its scope's rows; a crash in one scope does not stall another | `test_e2e_delivery.OutboxCrashE2E.test_crash_after_send_before_ack_gives_one_effect_and_leaves_other_scopes_alone` | pass |

The registry server does not parse the `Authorization` header yet. The access tests put a test-only glue (`NostrHeaderGlue`) in front of the real identity verifier and its registry adapter. The server uses `MembershipAuthority` and stored channel and message bindings; the verifier fixture checks identity independently of the server membership check.

## Correlation

| Case | Required | Test | Status |
|---|---|---|---|
| 8 concurrent requests with one occurrence key | one occurrence, one bug | `test_e2e_correlation...test_same_occurrence_key_at_once_is_one_occurrence` | pass |
| Same key with different content at once | first kept, the others refused | `...test_same_key_with_other_content_at_once_keeps_the_first` | pass |
| 8 concurrent occurrences of one signature | 8 bugs, candidates only (k-th sees min(k, 5) older bugs), no merge, no decision | `...test_same_signature_at_once_gives_candidates_and_no_merge` | pass |
| Concurrent confirmations of one occurrence to different bugs | exactly one wins | `...test_concurrent_confirmations_of_one_occurrence_have_one_winner` | pass |
| Confirm without evidence, with a blank reason, without actor, or with a foreign principal | refused | `...test_confirm_and_reject_need_evidence_and_an_actor_of_the_scope` | pass |
| Same signature in 4 scopes at once | candidates stay in their scope | `...test_concurrent_scopes_never_correlate` | pass |

## Delivery faults

| Case | Required | Test | Status |
|---|---|---|---|
| Worker killed after the receiver applied the effect, before the ack | redelivery with the same `Idempotency-Key`, one effect, attempts and fence generation 2 | `OutboxCrashE2E.test_crash_after_send_before_ack_...` | pass |
| Ack or fail from a worker whose lease was taken over | refused (`lease_lost`), one delivered mark | `OutboxCrashE2E.test_fenced_ack_after_lease_loss_never_marks_delivered_twice` | pass |
| Webhook with a bad signature, a timestamp older than 300 s or another source's secret | 403, nothing stored | `WebhookE2E.test_bad_signature_stale_timestamp_and_unknown_source_are_refused_and_not_stored` | pass |
| Duplicate delivery | stored result, one row | `WebhookE2E.test_duplicate_delivery_returns_the_stored_result_once` | pass |
| Changed body under one delivery ID | refused, one row | `WebhookE2E.test_changed_body_under_the_same_delivery_is_refused` | pass |
| Changed body under one delivery ID | 409 | `WebhookE2E.test_changed_body_is_409` | gap (registry core: 400 today) |
| Out-of-order deliveries (newest first) | final state by event time, older ones `stale` | `WebhookE2E.test_out_of_order_deliveries_end_in_event_time_order` | pass |
| Process dies after the effect, before the inbox ack | replay applies nothing twice; inbox processed on the next run | `WebhookE2E.test_crash_after_the_effect_before_the_inbox_ack_applies_once` | pass |
| Delivery that keeps failing | parked after 5 attempts, `registry_inbox_parked` 1 | `WebhookE2E.test_a_delivery_that_keeps_failing_is_parked_and_counted` | pass |
| Crash inside `receive` before commit | nothing stored; the retry is processed | `WebhookE2E.test_crash_inside_receive_before_commit_...` | pass |
| Merge webhook missing, deployment arrives | no `deployed` claim; reconciliation's event settles it | `WebhookE2E.test_missing_merge_webhook_leaves_no_deployed_claim_until_it_is_reconciled` | pass (the reconciliation job itself is registry core and ingest; the test supplies its event) |

## Deployment, stale data, regression and revert

| Case | Required | Test | Status |
|---|---|---|---|
| Every case of `containment_cases.json`, as listed and reversed | the model's row | `test_e2e_deployment.TruthTableE2E.test_every_case_in_every_arrival_order` | pass (19 of 20 cases; `unknown merge time does not block deployed` is model only: every way in records a merge time) |
| 10 deployments in a row | one pending job, one pending fan-out, each fact asked at most once | `TruthTableE2E.test_ten_deployments_in_a_row_cost_one_compare_per_distinct_fact` | pass |
| No compare client | `unknown` / `current_undetermined`, never `deployed` | `UnknownAndStaleE2E.test_no_compare_client_leaves_the_row_unknown_never_deployed` | pass |
| Compare source down across two scheduled runs | `unknown`, `unchecked_since` fixed, age gauge > 0; settled when compare is back | `UnknownAndStaleE2E.test_compare_outage_is_unknown_and_settles_on_the_scheduled_recheck` | pass |
| `running`, `failed`, `canceled` deployment containing the fix | never current | `UnknownAndStaleE2E.test_unsuccessful_deployments_never_become_current` | pass |
| Pair with only failed deployments | no row | `UnknownAndStaleE2E.test_a_pair_without_any_successful_deployment_has_no_row` | pass |
| New deployment while the job is pending | old row kept, `stale` and `recheck_pending` true; settled by the job | `UnknownAndStaleE2E.test_a_pending_row_is_kept_and_rendered_stale_until_its_job_runs` | pass |
| 5 lease expiries, then more triggers, then replay | dead letter, row `unknown` / `containment_dead_letter` stale; triggers parked; replay settles | `UnknownAndStaleE2E.test_dead_lettered_containment_key_is_parked_and_replayed` | pass |
| Axis value older than its threshold | returned with `stale: true` | `UnknownAndStaleE2E.test_axis_older_than_its_threshold_is_returned_stale` | gap (registry core: axis evidence not exposed) |
| New occurrence after `verified_fixed` | `suspected_regression`, AI runs | `RegressionAndRevertE2E.test_new_occurrence_after_verified_fixed_is_a_suspected_regression` | pass |
| Occurrence while the fix runs in that environment | regression candidate, AI runs once confirmed | `...test_occurrence_while_the_fix_runs_is_a_regression_candidate_and_runs_ai` | pass |
| Confirmed duplicate, fix deployed, then rolled back | AI skipped, then runs | `...test_confirmed_duplicate_with_the_fix_deployed_skips_ai_until_rolled_back` | pass |
| Revert deployed (fix still an ancestor) through the GitLab client, then a revert of the revert via a superseding MR | `rolled_back`, then `deployed`; token only in the header | `...test_revert_deployed_through_the_gitlab_client_is_rolled_back_and_a_revert_of_the_revert_redeploys` | pass |
| Revert merged but not yet deployed | fix still counts until the revert is deployed | `...test_a_merged_revert_counts_only_once_it_is_deployed` | pass |

The containment queue cases that need precise crash timing (abandon with a coalesced pending fan-out, cursor reset, lost lease mid fan-out, reclaim dead-letter fence on `rev(bug)`) are pinned on the model in `test_containment_rule.py` (**model**).

## Migrations

| Case | Required | Test | Status |
|---|---|---|---|
| Empty database: up, down, up | every migration applied, all tables gone after down, same tables after up | `test_e2e_migrations...test_up_down_up_on_an_empty_database` | pass |
| Database at `013` with rows, roll out the newer migrations, roll them back one at a time, roll out again | no row lost at any step | `...test_rollout_over_baseline_rows_then_step_rollback_keeps_them` | pass |
| Each newer migration down and up alone | clean | `...test_each_newer_migration_rolls_back_and_forward_alone` | pass |
| An applied migration file edited | `up` and `down` refused | `...test_a_changed_applied_migration_is_refused` | pass |
| An `up` file without its `down` | refused before any change | `...test_an_unpaired_migration_is_refused_before_touching_the_database` | pass |
| Three rollouts at once | each migration applied once | `...test_concurrent_rollouts_apply_each_migration_once` | pass |

`migrate.py down` reverses every applied migration; it has no target level. The one-step rollback above runs each `.down.sql` with its bookkeeping in one transaction, as `migrate.py` does.

## Service jobs and layout

| Case | Required | Test | Status |
|---|---|---|---|
| GitLab compare: answer, memo, timeout, HTTP error, malformed body, short SHA, missing token, shared request, failed shared request | answer or `CompareUnavailable`, never a guess; one request per fact at a time; token never in an error | `test_api_services.GitLabCompareTest` | pass |
| Stale thresholds | per state, per axis, global, defaults; invalid refused | `test_api_services.FreshnessTest` | pass |
| Retention with no period | deletes nothing | `RetentionE2E.test_no_period_set_deletes_nothing` | pass |
| Retention with periods | only expired rows of the scope; pending and undelivered rows kept | `RetentionE2E.test_set_periods_delete_only_expired_rows_of_the_scope` | pass |
| Invalid period, inbox shorter than identity period, empty scope | refused, nothing deleted | `RetentionE2E.test_invalid_settings_refuse_and_delete_nothing` | pass |
| Dead letters and quarantined receipts | kept by the inbox period, removed only by their own period | `RetentionE2E.test_receipts_held_for_an_operator_follow_their_own_period` | pass |
| Semantic identities and idempotency keys | identity removed only after `retain_until` and only with the period set; none without `retain_until` | `RetentionE2E.test_identities_go_only_after_retain_until_and_only_with_the_period_set` | pass |
| Jobs process | replays and purges per scope, one failure does not skip the other, metrics served, refuses without scope | `test_api_services.JobsE2E` | pass |
| Jobs process inbox replay | `REGISTRY_INBOX_REPLAY` must be chosen; `enabled` applies a stored GitLab receipt; Buzz reconcile refused | `JobsE2E.test_the_process_replays_gitlab_receipts_when_enabled`, `JobsE2E.test_process_refuses_an_unchosen_replay_or_an_unwired_reconcile` | pass |
| Contract webhooks | gitlab and n8n Delivery envelopes: bad signature, stale timestamp, other source's secret refused; duplicate and semantic duplicate; changed body 409; out-of-order MR events; crash after effect; kind without consumer parks | `test_e2e_delivery.WebhookE2E` | pass |
| Stack layout | `deploy/stack.compose.yaml`: one outbox worker, containment worker and jobs process per scope; private internal database and monitoring networks; no published port; secrets only from the stack environment; migrations only under the `ops` profile | `test_deploy_layout.LayoutTest` | pass |
| Bind launcher | `deploy/bind.py` moves a loopback bind to `REGISTRY_BIND_HOST`, keeps other addresses, refuses a name | `test_deploy_layout.BindLauncherTest` | pass |
| Alert rules | cover the runbook's alerts | `test_deploy_layout.AlertRulesTest` | pass |
| Relay-origin proxy | routes, header hygiene, membership path and registry metrics blocked, capability probe, 64 KiB cap, registry down is 503 | `test_proxy` | pass |
| Release rehearsal | extracted repo, image, explicit migrations, full stack with the real relay, signed member/non-member/replay through the origin, revocation, fail closed, backup, schema rollback, restore, rollout rollback | `test_release_rehearsal` (`rehearse.py run`) | pass (opt-in) |

## Ingest recovery and independent sweep

| Case | Required | Test | Status |
|---|---|---|---|
| Lost relay answer | Retry the same post key and bind the original event | `test_ingest_recovery.RecoveryTest.test_lost_relay_answer_reconciles_same_message` | adapter test; durable runtime wiring pending |
| Held merge hook | Retry after source recovery | `test_ingest_recovery.RecoveryTest.test_held_merge_can_be_retried_when_source_recovers` | adapter test; durable runtime wiring pending |
| Revert before merge | Recover the reverted fact | `test_ingest_recovery.RecoveryTest.test_revert_arriving_before_merge_is_reconciled` | pass on the current L3 tree |
| Independent Graylog sweep | Authenticated independent search, persisted watermark, retry and monitoring | `test_graylog_sweep` | local HTTP and database retry/overlap test; bounded retries and parked-window recovery; real Graylog compatibility unverified |

Graylog sweep recovery uses a configurable settling delay and a bounded row limit. Deterministic failures park immediately; an operator can raise the row limit for replay. The focused tests check late-window deferral, recovery, three-window catch-up, alert-age values, explicit disablement and grouped metrics. Windows exceeding the maximum row limit still require a split-capable recovery procedure.
