import unittest

from status_message.render import render


class RenderTest(unittest.TestCase):
    def test_ocr_review_is_not_a_verified_fix_and_includes_source_sha(self):
        text = render({'bug_id':'BUG-1','ocr':{'state':'completed','head_sha':'a'*40,
            'mr_id':'7','gitlab_project_id':'17','source':'gitlab_commit_status',
            'observed_at':'2026-11-25T00:00:00+00:00','stale_since':None}})
        self.assertIn('OCR',text)
        self.assertIn('a'*40,text)
        self.assertNotIn('Chưa có dữ liệu: OCR',text)
        self.assertNotIn('verified_fixed',text)
    def test_open_mr_summary_does_not_claim_deployment_or_solution_verified(self):
        text = render({'bug_id':'BUG-23', 'occurrences':1,
            'axes':{'execution':{'state':'done'}, 'code_change':{'state':'open'}},
            'merge_requests':[{'mr_id':'1','state':'opened','url':'https://gitlab.invalid/mr/1'}]})
        self.assertIn('Đang chờ merge', text)
        self.assertIn('chưa có dữ liệu xác nhận', text)
        self.assertNotIn('đã deploy', text.lower())

    def test_failed_archon_has_priority_over_unrelated_open_mr(self):
        text = render({'axes':{'execution':{'state':'failed','reason':'reproduce-gate timeout'},
                               'code_change':{'state':'open'}}})
        self.assertIn('Archon thất bại', text.split('\n')[0])

    def test_status_uses_buzz_markdown_emphasis_and_named_link(self):
        text = render({'bug_id':'BUG-23','occurrences':1,
            'axes':{'investigation':{'state':'root_cause_confirmed','reason':'missing guard'}},
            'merge_requests':[{'gitlab_project_id':'1','mr_id':'1','state':'opened',
                               'url':'https://gitlab.invalid/project/-/merge_requests/1'}]})
        self.assertIn('**BUG-23**', text)
        self.assertIn('**Điều tra:**', text)
        self.assertIn('[Xem MR](https://gitlab.invalid/project/-/merge_requests/1)', text)

    def test_status_fields_are_separated_by_lines_for_narrow_thread(self):
        text = render({'bug_id': 'BUG-23', 'occurrences': 1,
                       'axes': {'investigation': {'state': 'root_cause_confirmed',
                                                 'reason': 'missing guard', 'evidence': 'timer.js:37'}}})
        self.assertNotIn(' · ', text)
        self.assertIn('lý do: missing guard\n', text)
        self.assertIn('bằng chứng: timer.js:37', text)

    def test_long_internal_identifiers_are_not_displayed_as_links_or_labels(self):
        ident = 'demo-run-0123456789abcdef0123456789abcdef'
        mr_id = '396721dc-e364-4713-a7c4-53d15bcd1032'
        text = render({'axes': {'execution': {'state': 'failed', 'run_id': ident, 'reason': 'timeout'}},
                       'archon_run': {'state': 'failed', 'run_id': ident},
                       'merge_requests': [{'gitlab_project_id': 'lab-demo', 'mr_id': mr_id, 'state': 'opened'}]})
        self.assertNotIn(ident, text)
        self.assertNotIn(mr_id, text)
        self.assertIn('timeout', text)
        self.assertIn('chưa có link', text)

    def test_same_archon_run_is_not_rendered_twice(self):
        text = render({'axes': {'execution': {'state': 'failed', 'run_id': 'run-1', 'failure_node': 'reproduce'}},
                       'archon_run': {'run_id': 'run-1', 'state': 'failed', 'failure_kind': 'timeout'}})
        self.assertEqual(text.count('run-1'), 1)
        self.assertIn('reproduce', text)

    def test_empty_evidence_is_explained_without_unknown_flood_or_fake_links(self):
        text = render({'bug_id': 'BUG-22', 'occurrences': 0})
        self.assertIn('BUG-22', text)
        self.assertIn('chưa có dữ liệu', text.lower())
        self.assertNotIn('unknown', text.lower())
        self.assertNotIn('http', text)

    def test_mr_link_is_only_rendered_when_safe(self):
        mr = {'gitlab_project_id': '42', 'mr_id': '7', 'state': 'opened',
              'url': 'https://gitlab.invalid/group/p/-/merge_requests/7'}
        self.assertIn(mr['url'], render({'merge_requests': [mr]}))
        mr['url'] = 'https://user:secret@gitlab.invalid/mr/7'
        self.assertNotIn('secret', render({'merge_requests': [mr]}))

    def test_many_candidates_are_summarized(self):
        text = render({'candidates': [{'bug_id': 'BUG-'+str(n), 'reason': 'possible'} for n in range(1, 8)]})
        self.assertIn('Có thể trùng BUG-1', text)
        self.assertIn('+4', text)
        self.assertNotIn('Có thể trùng BUG-7', text)

    def test_zero_count_explains_no_graylog_events_are_recorded(self):
        self.assertIn('chưa ghi nhận log', render({'occurrences': 0}))

    def test_displays_persisted_archon_run_without_overwriting_axis(self):
        text = render({'axes': {'execution': {'state': 'running'}},
                       'archon_run': {'run_id': 'run-42', 'state': 'failed', 'failure_kind': 'quota'}})
        for value in ('running', 'run-42', 'failed', 'quota'):
            self.assertIn(value, text)

    def test_untrusted_fields_stay_on_one_line_and_invalid_urls_are_not_linked(self):
        text = render({'axes': {'investigation': {'state': 'investigating', 'reason': 'first\nforged line'}},
                       'issues': [{'gitlab_project_id': 'p\nother', 'issue_iid': '3', 'state': 'opened'}],
                       'ci': {'state': 'failed', 'pipeline_id': '42', 'url': 'https://user:pass@example.invalid/path'}})
        self.assertNotIn('\nforged line', text)
        self.assertNotIn('\nother', text)
        self.assertNotIn('user:pass', text)

    def test_shows_persisted_evidence_without_invented_links(self):
        text = render({'axes': {'investigation': {'state': 'root_cause_confirmed', 'reason': 'missing guard', 'evidence': 'timer.js:42'},
                                'execution': {'state': 'failed', 'run_id': 'run-1', 'failure_node': 'reproduce-gate', 'kind': 'timeout',
                                              'source': 'archon', 'observed_at': '2026-11-24T00:00:00Z'}},
                       'issues': [{'gitlab_project_id': 'project-1', 'issue_iid': '3', 'state': 'opened'}],
                       'merge_requests': [{'gitlab_project_id': 'project-1', 'mr_id': '7', 'state': 'opened'}],
                       'ci': {'state': 'failed', 'pipeline_id': '42', 'url': 'https://gitlab.invalid/pipeline/42'}})
        for value in ('missing guard', 'timer.js:42', 'run-1', 'reproduce-gate', 'timeout',
                      'archon', '2026-11-24T00:00:00Z', 'project-1', '#3', '!7', 'failed', 'https://gitlab.invalid/pipeline/42'):
            self.assertIn(value, text)
        self.assertNotIn('/merge_requests/', text)

    def test_verification_axis_shows_regression(self):
        text = render({'axes': {'verification': {'state': 'suspected_regression'}}})
        self.assertIn('suspected_regression', text)

    def test_deterministic_lifecycle_and_stale_deployment(self):
        snapshot = {
            'bug_id': 'BUG-1', 'occurrences': 2, 'first_seen': '2026-01-01T00:00:00Z',
            'last_seen': '2026-01-02T00:00:00Z',
            'axes': {'investigation': {'state': 'investigating'},
                     'reproduction': {'state': 'failed', 'reason': 'timeout'},
                     'execution': {'state': 'failed', 'failure_node': 'runner'},
                     'code_change': {'state': 'open'}},
            'deployments': [{'environment': 'test', 'state': 'unknown', 'stale_since': '2026-01-01T00:00:00Z'}],
            'candidates': [{'bug_id': 'BUG-2', 'reason': 'similar'}],
            'ai_skip_reason': 'active fix', 'updated_at': '2026-01-02T00:00:00Z',
        }
        text = render(snapshot)
        for value in ('BUG-1', '2', 'investigating', 'failed', 'timeout', 'runner', 'open',
                      'test', 'unknown', 'stale since', 'BUG-2', 'active fix', snapshot['updated_at']):
            self.assertIn(value, text)
        self.assertEqual(text, render(snapshot))

    def test_deployment_and_candidates_order_is_stable(self):
        data = {'bug_id': 'BUG-1', 'deployments': [{'environment': 'z'}, {'environment': 'a'}],
                'candidates': [{'bug_id': 'z'}, {'bug_id': 'a'}]}
        expected = render(data)
        data['deployments'].reverse()
        data['candidates'].reverse()
        self.assertEqual(expected, render(data))
