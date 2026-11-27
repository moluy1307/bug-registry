"""Structural checks of the registry HTTP contract against the lifecycle state sets.

This is not full OpenAPI validation; it pins the rules clients and the server rely on.
"""
import sys
import unittest
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
CORE = HERE.parents[1]
sys.path.insert(0, str(CORE))
sys.path.insert(0, str(HERE))
from domain.lifecycle import STATES  # noqa: E402
import containment_model  # noqa: E402

SPEC = yaml.safe_load((CORE / 'api/openapi.yaml').read_text(encoding='utf8'))
S = SPEC['components']['schemas']
P = SPEC['paths']
RUNBOOK = (CORE / 'docs/runbook.md').read_text(encoding='utf8')
RULE_REF = 'runbook.md section Deployment containment rule'
RULE_HEADING = '### Deployment containment rule\n'
# Phrases that state the deployment rule. Only the rule section may contain them: a second copy
# elsewhere is how two descriptions of the rule drifted apart before.
RULE_ONLY = ('Strict precedence', 'first matching row wins', 'merged/reverted event_time', 'at or after the anchor',
             'max 100 deployments', '100 most recent', 'compare-and-set', 'merge_commit commit time')


def rule_section():
    start = RUNBOOK.index(RULE_HEADING)
    end = RUNBOOK.index('\n### ', start + len(RULE_HEADING))
    return RUNBOOK[start:end]


def axis_enums(schema):
    return {i['if']['properties']['axis']['const']: set(i['then']['properties']['state']['enum']) for i in schema['allOf']}


class ContractTest(unittest.TestCase):
    def test_version_and_paths(self):
        self.assertEqual(SPEC['openapi'], '3.1.0')
        self.assertEqual(set(P), {
            '/v1/tenants/{tenant}/projects/{project}/alerts/annotate',
            '/v1/tenants/{tenant}/projects/{project}/occurrences',
            '/v1/tenants/{tenant}/projects/{project}/bugs/{bug}',
            '/v1/messages/{channel}/{event}',
            '/v1/tenants/{tenant}/projects/{project}/decisions',
            '/v1/tenants/{tenant}/projects/{project}/bugs/{bug}/axes',
            '/v1/webhooks/{source}',
        })

    def test_merge_request_view_exposes_event_outcome(self):
        event = S['MergeRequest']
        self.assertEqual(set(event['properties']['outcome']['enum']), {'applied', 'evidence'})
        self.assertIn('503', P['/v1/tenants/{tenant}/projects/{project}/bugs/{bug}']['get']['responses'])

    def test_occurrence_creation_requires_service_principal(self):
        operation = P['/v1/tenants/{tenant}/projects/{project}/occurrences']['post']
        self.assertEqual(operation['security'], [{'IngestService': []}])
        scheme = SPEC['components']['securitySchemes']['IngestService']
        self.assertEqual((scheme['type'], scheme['in'], scheme['name']), ('apiKey', 'header', 'X-Signature'))
        self.assertIn('timestamp', scheme['description'].lower())
        self.assertEqual({p['name'] for p in operation['parameters']}, {'X-Ingest-Source', 'X-Timestamp', 'X-Signature'})
        self.assertEqual(operation['requestBody']['content']['application/json']['schema']['$ref'], '#/components/schemas/OccurrenceRequest')
        for code in ('400', '401', '403', '503'):
            self.assertIn(code, operation['responses'])

    def test_no_key_parses_to_null(self):
        # An unquoted comma inside a flow mapping splits a description into stray null keys.
        found = []

        def walk(node, path):
            if isinstance(node, dict):
                for key, value in node.items():
                    if value is None and key not in ('null',):
                        found.append(path + [key])
                    walk(value, path + [key])
            elif isinstance(node, list):
                for i, value in enumerate(node):
                    walk(value, path + [i])
        walk(SPEC, [])
        self.assertEqual(found, [])

    def test_conformance_gaps_now_in_the_contract(self):
        # Statuses the server already answers; the server-side gap list must drop them.
        for path, method, code in (('/v1/tenants/{tenant}/projects/{project}/bugs/{bug}', 'get', '400'),
                                   ('/v1/tenants/{tenant}/projects/{project}/bugs/{bug}/axes', 'post', '401'),
                                   ('/v1/tenants/{tenant}/projects/{project}/decisions', 'post', '401')):
            self.assertIn(code, P[path][method]['responses'], (path, method))

    def test_capability_probe_is_an_edge_route(self):
        edge = SPEC['x-edge-routes']
        probe = edge['/v1/capabilities']['get']
        self.assertEqual(probe['security'], [])
        body = probe['responses']['200']['content']['application/json']['schema']
        self.assertEqual(body['properties']['bug_registry'], {'const': True})
        self.assertNotIn('/v1/capabilities', P)
        self.assertFalse((CORE / 'deploy' / 'Caddyfile').exists())
        self.assertNotIn('/bug-registry/', (CORE / 'deploy' / 'stack.compose.yaml').read_text(encoding='utf8'))

    def test_axes_match_lifecycle_without_deployment(self):
        expected = {k: v for k, v in STATES.items() if k != 'deployment'}
        self.assertEqual(axis_enums(S['Axis']), expected)
        self.assertEqual(set(S['Axis']['properties']['axis']['enum']), set(expected))

    def test_human_observation_axes(self):
        self.assertEqual(set(S['AxisObservation']['properties']['axis']['enum']), {'investigation', 'reproduction', 'verification'})
        for axis, states in axis_enums(S['AxisObservation']).items():
            self.assertEqual(states, STATES[axis])

    def test_deployment_rows_are_the_only_deployment_state(self):
        dep = S['Deployment']
        self.assertEqual(set(dep['properties']['state']['enum']), STATES['deployment'] | {'not_deployed'})
        self.assertIs(dep.get('additionalProperties'), False)
        for field in ('gitlab_project_id', 'environment', 'commit', 'evidence'):
            self.assertIn(field, dep['required'])
        self.assertIn('deployments', S['BugView']['required'])
        self.assertEqual(S['BugView']['properties']['deployments']['items']['$ref'], '#/components/schemas/Deployment')

    def test_source_scoping(self):
        for name in ('Pipeline', 'DeploymentEvent', 'MergeRequest'):
            self.assertIn('gitlab_project_id', S[name]['required'], name)
        self.assertIn('merge_requests', S['BugView']['required'])
        dep_ev = S['DeploymentEvent']
        self.assertIn('native_status', dep_ev['required'])
        self.assertEqual(set(dep_ev['properties']['state']['enum']), {'deployed', 'unknown'})
        self.assertEqual(len(dep_ev['allOf']), 2)
        self.assertIn('[gitlab_project_id, deployment_id, state, native_status]', dep_ev['description'])
        self.assertIn('Only a successful deployment', dep_ev['description'])
        mr = S['MergeRequest']
        self.assertIn('revert_commit', mr['properties'])
        self.assertIn('merged_at', mr['properties'])
        self.assertNotIn('superseded_by', mr['properties'])
        lmr = S['LinkedMergeRequest']
        self.assertIn('superseded_by', lmr['properties'])
        self.assertIn('superseded_at', lmr['properties'])
        self.assertEqual(S['BugView']['properties']['merge_requests']['items']['$ref'], '#/components/schemas/LinkedMergeRequest')
        self.assertEqual(len(mr['allOf']), 2)
        self.assertIn('[gitlab_project_id, mr_id, state, merge_commit]', mr['description'])
        self.assertIn('unlinking, relinking, superseding', mr['description'])
        self.assertIn('merge-time evidence', mr['description'])
        self.assertIn('dead_letter unprocessable', mr['description'])
        self.assertIn('event_time order', mr['description'])

    def test_deployment_rule_has_one_source(self):
        section = rule_section()
        self.assertEqual(RUNBOOK.count(RULE_HEADING), 1)
        self.assertIn(RULE_REF, SPEC['info']['description'])
        for name in ('DeploymentEvent', 'Deployment', 'MergeRequest'):
            text = S[name]['description']
            self.assertIn(RULE_REF, text, name)
            for phrase in RULE_ONLY:
                self.assertNotIn(phrase, text, (name, phrase))
        outside = RUNBOOK.replace(section, '')
        for phrase in RULE_ONLY:
            self.assertNotIn(phrase, outside, phrase)
        self.assertEqual(section.count('first matching row wins'), 1)
        for stale in ('merged/reverted event_time', 'merge_commit commit time', 'max 100 deployments'):
            self.assertNotIn(stale, section, stale)

    def test_rule_section_names_the_moving_parts(self):
        section = rule_section()
        for part in ('merged_at', 'set-merge-time', 'window_cap_exceeded', 'merge_time_unknown', 'containment_window_cap_hits_total',
                      '`(tenant_id, project_id, bug_id)`', 'containment_jobs', 'containment_leases_reclaimed_total', 'upsert on the `pending` row',
                      'containment_triggers_coalesced_total', 'CONTAINMENT_FANOUT_BATCH', 'single flight', 'mr_supersessions_total',
                      'cleared_by_unlink', 'Chains and fan-in are allowed', '`dead_letter` `unprocessable`',
                      'Open item, waiting on the retention decision', 'containment_model.py', 'containment_cases.json', 'is **not** used'):
            self.assertIn(part, section, part)
        for step in range(1, 10):
            self.assertIn('| %d |' % step, section)

    def test_deployment_reasons_match_the_model(self):
        ev = S['DeploymentEvidence']
        self.assertEqual(S['Deployment']['properties']['evidence']['$ref'], '#/components/schemas/DeploymentEvidence')
        self.assertEqual(ev['allOf'][0]['$ref'], '#/components/schemas/Evidence')
        props = ev['allOf'][1]['properties']
        self.assertEqual(set(props['reason']['enum']), set(containment_model.REASONS) | {'recheck_pending', None})
        self.assertEqual(set(props['containment']['enum']),
                         {containment_model.EFFECTIVE, containment_model.NOT_EFFECTIVE, containment_model.UNDETERMINED, None})
        for field in ('contained_merge_commit', 'contained_revert_commit', 'recheck_pending', 'unchecked_since', 'evaluated_at'):
            self.assertIn(field, props)
        self.assertIn('stale is recheck_pending OR now > fresh_until', ev['description'])
        self.assertIn('received_at is the registry receipt time', ev['description'])

    def test_stale_and_pending_are_defined_where_clients_read_them(self):
        ev = S['Evidence']
        self.assertIn('REGISTRY_STALE_AFTER_SECONDS', ev['description'])
        self.assertIn('never dropped', ev['description'])
        self.assertIn('### Stale evidence', RUNBOOK)
        pending = S['DeploymentEvidence']['allOf'][1]['properties']['recheck_pending']['description']
        # The field itself names both reasons a row is pending, not only the bug-side job.
        self.assertIn('containment job', pending)
        self.assertIn('fan-out', pending)

    def test_retention_deletes_nothing_by_default(self):
        self.assertIn('deletes nothing unless a period is set explicitly', RUNBOOK)
        for fixed in ('(30 days)', '(90 days)', '(7 days)', '90-day semantic-identity retention'):
            self.assertNotIn(fixed, RUNBOOK, fixed)
        self.assertNotIn('older than 90 days', P['/v1/webhooks/{source}']['post']['description'])

    def test_dead_letter_reasons(self):
        dl = S['DeadLetterResult']
        self.assertIs(dl.get('additionalProperties'), False)
        self.assertIn('reason', dl['required'])
        self.assertEqual(set(dl['properties']['reason']['enum']), {'event_outside_retention_window', 'event_time_in_future', 'unprocessable'})
        self.assertEqual(dl['properties']['event_time_delta_s']['type'], 'integer')
        hook = P['/v1/webhooks/{source}']['post']
        self.assertEqual([s['$ref'] for s in hook['responses']['202']['content']['application/json']['schema']['oneOf']],
                         ['#/components/schemas/DeadLetterResult', '#/components/schemas/QuarantineResult'])
        q = S['QuarantineResult']
        self.assertIs(q.get('additionalProperties'), False)
        self.assertEqual(set(q['required']), {'result', 'receipt_id', 'reason', 'existing_receipt_id'})
        self.assertEqual(q['properties']['result']['const'], 'quarantined')
        self.assertIn('event_time_in_future', hook['description'])
        self.assertIn('never via this endpoint', hook['description'])

    def test_decision_conflicts(self):
        self.assertIs(S['Decision'].get('additionalProperties'), False)
        self.assertEqual(set(S['DecisionConflict']['properties']['code']['enum']), {'already_decided', 'idempotency_conflict'})
        self.assertIn('existing_decision', S['DecisionConflict']['properties'])
        dec = P['/v1/tenants/{tenant}/projects/{project}/decisions']['post']
        self.assertIn('Idempotency-Key', [p['name'] for p in dec['parameters']])
        self.assertEqual(dec['responses']['409']['content']['application/json']['schema']['$ref'], '#/components/schemas/DecisionConflict')
        axes = P['/v1/tenants/{tenant}/projects/{project}/bugs/{bug}/axes']['post']
        self.assertIn('Idempotency-Key', [p['name'] for p in axes['parameters']])
        self.assertEqual(axes['responses']['409']['content']['application/json']['schema']['properties']['code']['const'], 'idempotency_conflict')

    def test_message_lookup_scope_errors(self):
        msg = P['/v1/messages/{channel}/{event}']['get']
        self.assertEqual(msg['responses']['500']['content']['application/json']['schema']['properties']['code']['const'], 'scope_ambiguous')
        for code in ('401', '404', '503'):
            self.assertIn(code, msg['responses'])


if __name__ == '__main__':
    unittest.main()
