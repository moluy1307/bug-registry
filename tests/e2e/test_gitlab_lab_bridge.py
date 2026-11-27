"""Contract checks for the isolated GitLab lab bridge, not production ingress."""
import copy
import hashlib
import hmac
import unittest
from unittest.mock import Mock
try:
    from deploy.staging.gitlab_lab_bridge import GitLabAPI, LabBridge, Rejected
except ModuleNotFoundError as exc:
    if exc.name not in ('deploy.staging', 'deploy.staging.gitlab_lab_bridge'):
        raise
    GitLabAPI = LabBridge = Rejected = None


class API:
    def __init__(self, merged_at='2026-11-26T01:39:21Z'):
        self.merged_at = merged_at
        self.calls = []

    def merge_request(self, project, mr):
        self.calls.append((project, mr))
        return {'merged_at': self.merged_at, 'merge_commit_sha': 'a'*40}

    def merge_request_commits(self, project, mr):
        return [{'id':'a'*40, 'message':'lab change'}]


def hook():
    return {'object_kind':'merge_request', 'project':{'id':42}, 'object_attributes':{
        'iid':7, 'action':'merge', 'state':'merged', 'merged_at':None,
        'updated_at':'2026-11-26 01:39:20 UTC', 'merge_commit_sha':'a'*40}}


@unittest.skipUnless(LabBridge is not None, 'local GitLab lab bridge is unavailable')
class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.api = API()
        self.sent = []
        self.bridge = LabBridge('hook-secret','42','tenant','project','registry-secret',
                                self.api, lambda *args: self.sent.append(args), now=lambda: 12345)

    def test_token_and_project_are_required(self):
        with self.assertRaises(Rejected): self.bridge.process('wrong',hook())
        with self.assertRaises(Rejected): self.bridge.process('hook-secret',{**hook(), 'project':{'id':43}})
        self.assertEqual(self.api.calls, [])
        self.assertEqual(self.sent, [])

    def test_merge_reads_authoritative_time_and_redelivery_keeps_identity(self):
        self.bridge.process('hook-secret',hook())
        self.bridge.process('hook-secret',copy.deepcopy(hook()))
        self.assertEqual(self.api.calls,[('42','7'),('42','7')])
        self.assertEqual(len(self.sent),2)
        delivery, body, timestamp, signature = self.sent[0]
        self.assertEqual((delivery,body),self.sent[1][:2])
        self.assertIn(b'2026-11-26T01:39:21Z',body)
        self.assertEqual(signature,hmac.new(b'registry-secret',timestamp.encode()+b'.'+body,hashlib.sha256).hexdigest())

    def test_missing_authoritative_merge_time_does_not_send(self):
        self.api.merged_at=None
        with self.assertRaises(Exception): self.bridge.process('hook-secret',hook())
        self.assertEqual(self.sent,[])

    def test_unavailable_api_does_not_send(self):
        self.api.merge_request=lambda *_: (_ for _ in ()).throw(TimeoutError())
        with self.assertRaises(Exception): self.bridge.process('hook-secret',hook())
        self.assertEqual(self.sent,[])

    def test_api_pins_project_and_passes_timeout(self):
        api=GitLabAPI('http://gitlab.example.invalid','token','42',timeout=3)
        api.opener=Mock()
        with self.assertRaises(Rejected): api.merge_request('43','7')
        api.opener.open.assert_not_called()
        api.opener.open.side_effect=TimeoutError()
        with self.assertRaises(TimeoutError): api.merge_request('42','7')
        self.assertEqual(api.opener.open.call_args.kwargs['timeout'],3)

    def test_rejects_credentialed_or_path_origin(self):
        for origin in ('http://u:p@example.invalid','http://example.invalid/subpath'):
            with self.assertRaises(ValueError): GitLabAPI(origin,'token','42')


if __name__ == '__main__': unittest.main()
