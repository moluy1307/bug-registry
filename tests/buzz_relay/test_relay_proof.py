"""Integration proof against a real local Buzz relay (project brc-relay-proof)."""
from __future__ import annotations

import time
import unittest
import os
import sys
import json
import hashlib
import base64
import urllib.request
import urllib.error
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from harness import SeededRelay, seed_fixture, start_relay, teardown_relay, _http_post_event
from nostr_bot import NostrBotClient, fetch_effective_edit, fetch_thread_window, sign_event, nip98_auth_header


class TestBuzzRelayBotProof(unittest.TestCase):
    relay: SeededRelay

    @classmethod
    def setUpClass(cls) -> None:
        cls.reuse_relay = os.environ.get('BRC_RELAY_REUSE') == '1'
        if not cls.reuse_relay:
            start_relay()
        cls.relay = seed_fixture()

    @classmethod
    def tearDownClass(cls) -> None:
        if not cls.reuse_relay:
            teardown_relay()

    @unittest.skipUnless(os.environ.get('REGISTRY_DATABASE_URL'), 'isolated registry database required')
    def test_registry_annotation_link_is_delivered_to_relay(self) -> None:
        from registry import Registry
        from server import make_server
        from api.ingest_processor import processor
        import adapter_archon
        from tests.support import hmac_headers, http, serve
        dsn = os.environ['REGISTRY_DATABASE_URL']
        project = 'relay-' + uuid.uuid4().hex
        store = Registry(dsn, 'lab', project)
        store.bind_channel(self.relay.channel_id)
        api, stop = serve(make_server(dsn, port=0))
        self.addCleanup(stop)
        payload = json.dumps({'backlog': [{'message': {'gl2_message_id': uuid.uuid4().hex,
            'message': 'TypeError: fixture', 'timestamp': '2026-11-25T00:00:00Z'}}]}).encode()
        headers = dict(hmac_headers('local-test-secret', payload), **{'X-Ingest-Source': 'demo'})
        env = {'REGISTRY_INGEST_DEMO': 'local-test-secret', 'REGISTRY_INGEST_DEMO_TENANT': 'lab',
               'REGISTRY_INGEST_DEMO_PROJECT': project, 'REGISTRY_INGEST_DEMO_ENVIRONMENT': 'lab',
               'REGISTRY_GUI_ORIGIN': 'https://bugs.example', 'REGISTRY_GUI_CHANNEL_ID': self.relay.channel_id}
        with patch.dict(os.environ, env):
            status, annotation = http(api + '/v1/tenants/lab/projects/' + project + '/alerts/annotate', payload, headers, 'POST')
        self.assertEqual(status, 200)
        self.assertIn('https://bugs.example/?', annotation['line'])
        self.assertIn('bug=' + annotation['bug_id'], annotation['line'])
        sent = self.relay.post_app_alert('Graylog fixture\n' + annotation['line'])
        event_id = sent.get('event_id') or sent.get('id')
        with NostrBotClient(self.relay.ws_url, self.relay.bot_secret) as bot:
            bot.authenticate()
            events = bot.fetch_by_id(self.relay.channel_id, event_id)
        self.assertEqual(len(events), 1)
        self.assertIn(annotation['line'], events[0]['content'])

    def test_signed_viewer_membership_snapshot_is_authoritative(self) -> None:
        """Explore the relay-native viewer-scoped alternative; not a service-key lookup."""
        from coincurve import PublicKeyXOnly
        url = self.relay.http_origin + '/query'
        body = json.dumps([{'kinds': [39008], '#p': [self.relay.member_pubkey],
                           '#t': ['dm', 'forum', 'stream', 'system', 'workflow'],
                           'membership_snapshot': 1}], separators=(',', ':')).encode()
        proof = nip98_auth_header(self.relay.member_secret, url, 'POST', body)
        proof_event = json.loads(base64.b64decode(proof.split(' ', 1)[1]))
        req = urllib.request.Request(url, data=body, headers={'Content-Type': 'application/json',
            'Authorization': proof}, method='POST')
        with urllib.request.urlopen(req, timeout=5) as response:
            result = json.load(response)
        event = result['event']
        serial = json.dumps([0, event['pubkey'], event['created_at'], event['kind'], event['tags'], event['content']],
                            ensure_ascii=False, separators=(',', ':')).encode()
        digest = hashlib.sha256(serial).digest()
        self.assertEqual(event['id'], digest.hex())
        self.assertEqual(event['pubkey'], PublicKeyXOnly.from_secret(bytes.fromhex('00' * 31 + '02')).format().hex())
        self.assertTrue(PublicKeyXOnly(bytes.fromhex(event['pubkey'])).verify(bytes.fromhex(event['sig']), digest))
        content = json.loads(event['content'])
        self.assertEqual(content['viewer'], self.relay.member_pubkey)
        self.assertEqual(content['request_id'], proof_event['id'])
        self.assertTrue(content['complete'])
        self.assertIn(self.relay.channel_id, [channel['id'] for channel in content['channels']])
        forged = urllib.request.Request(url, data=body, headers={'Content-Type': 'application/json',
            'Authorization': nip98_auth_header(self.relay.non_member_secret, url, 'POST', body)}, method='POST')
        with self.assertRaises(urllib.error.HTTPError) as denied:
            urllib.request.urlopen(forged, timeout=5)
        self.assertIn(denied.exception.code, (400, 401, 403, 404))

    @unittest.skipUnless(os.environ.get('REGISTRY_DATABASE_URL'), 'isolated registry database required')
    def test_browser_registry_with_actual_relay_membership(self) -> None:
        from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
        from coincurve import PrivateKey
        from playwright.sync_api import sync_playwright
        from identity.viewer_membership import ViewerMembership
        from registry import Registry
        from served_identity import ServedVerifier
        from server import make_server
        from api.ingest_processor import processor
        import adapter_archon
        from tests.support import free_port, serve, http, hmac_headers
        dsn = os.environ['REGISTRY_DATABASE_URL']
        project = 'gui-relay-' + uuid.uuid4().hex
        store = Registry(dsn, 'lab', project)
        store.bind_channel(self.relay.channel_id)
        front = ThreadingHTTPServer(('127.0.0.1', 0), SimpleHTTPRequestHandler)
        self.addCleanup(front.server_close)
        origin = 'http://127.0.0.1:%s' % front.server_port
        relay_key = 'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5'
        authority = ViewerMembership(self.relay.http_origin, relay_key)
        from identity.viewer_membership import query_body
        from email.message import Message
        from membership import ALLOW, DENY, UNAVAILABLE
        def relay_proof():
            query = query_body(self.relay.member_pubkey)
            event = sign_event(self.relay.member_secret, 27235, '', [
                ['u', self.relay.http_origin + '/query'], ['method', 'POST'],
                ['payload', hashlib.sha256(query).hexdigest()], ['nonce', uuid.uuid4().hex]])
            headers = Message()
            headers['X-Buzz-Membership-Proof'] = 'Nostr ' + base64.b64encode(json.dumps(event, separators=(',', ':')).encode()).decode()
            return headers
        proof_headers = relay_proof()
        self.assertEqual(authority.member_with_proof(self.relay.member_pubkey, self.relay.channel_id, proof_headers), ALLOW)
        self.assertEqual(authority.member_with_proof(self.relay.member_pubkey, self.relay.channel_id, proof_headers), DENY)
        self.assertEqual(authority.member_with_proof(self.relay.non_member_pubkey, self.relay.channel_id, relay_proof()), DENY)
        wrong_key = ViewerMembership(self.relay.http_origin, self.relay.member_pubkey)
        self.assertEqual(wrong_key.member_with_proof(self.relay.member_pubkey, self.relay.channel_id, relay_proof()), UNAVAILABLE)
        api, stop = serve(make_server(dsn, ServedVerifier(dsn, origin, rate_limit=lambda req: True),
                                      port=free_port(), membership=authority, ingest_processor=processor(dsn)))
        self.addCleanup(stop)
        payload = json.dumps({'backlog': [{'message': {'gl2_message_id': 'event', 'message': 'fixture failure',
                                  'timestamp': '2026-11-25T00:00:00Z'}}]}).encode()
        request_headers = dict(hmac_headers('local-test-secret', payload), **{'X-Ingest-Source': 'demo'})
        env = {'REGISTRY_INGEST_DEMO': 'local-test-secret', 'REGISTRY_INGEST_DEMO_TENANT': 'lab',
               'REGISTRY_INGEST_DEMO_PROJECT': project, 'REGISTRY_INGEST_DEMO_ENVIRONMENT': 'lab',
               'REGISTRY_GUI_ORIGIN': origin, 'REGISTRY_GUI_CHANNEL_ID': self.relay.channel_id}
        with patch.dict(os.environ, env):
            status, annotation = http(api + '/v1/tenants/lab/projects/' + project + '/alerts/annotate', payload, request_headers, 'POST')
            for _ in range(9):
                replay_status, replay = http(api + '/v1/tenants/lab/projects/' + project + '/alerts/annotate', payload, request_headers, 'POST')
                self.assertEqual((replay_status, replay['bug_id']), (200, annotation['bug_id']))
        self.assertEqual(status, 200)
        with store.connect() as db:
            count = db.execute("SELECT count(*) AS n FROM occurrences WHERE tenant_id=%s AND project_id=%s AND source='graylog_alert'", ('lab',project)).fetchone()
            self.assertEqual(count['n'], 1)
        bug = annotation['bug_id']
        alert = self.relay.post_app_alert('Graylog fixture\n' + annotation['line'])
        binding = {'tenant_id':'lab','project_id':project,'source':'n8n','payload':{
            'kind':'message_binding','alert_event_id':'event','channel_id':self.relay.channel_id,
            'buzz_event_id':alert['event_id'],'event_time':datetime.now(timezone.utc).isoformat()}}
        binding_body = json.dumps(binding).encode()
        binding_env = {'REGISTRY_WEBHOOK_N8N':'local-webhook','REGISTRY_WEBHOOK_N8N_TENANT':'lab',
                       'REGISTRY_WEBHOOK_N8N_PROJECT':project}
        with patch.dict(os.environ, binding_env):
            binding_headers = hmac_headers('local-webhook',binding_body,**{'X-Delivery-Id':'fixture-n8n-binding'})
            code, result = http(api+'/v1/webhooks/n8n',binding_body,binding_headers,'POST')
            self.assertEqual((code,result['result']),(200,'processed'))
            self.assertEqual(http(api+'/v1/webhooks/n8n',binding_body,binding_headers,'POST')[0],200)
        self.assertEqual(store.message_bugs(self.relay.channel_id,alert['event_id']),[bug])
        class MockArchon:
            def start(self, key, payload): return {'run_id': 'fixture-run', 'status': 'queued'}
        _, dispatch_key = adapter_archon.dispatch(store, bug, MockArchon())
        store.link_merge_request(bug, 'fixture-app', '7', 'fixture', 'local test')
        now = datetime.now(timezone.utc).isoformat()
        events = [('archon', {'kind':'archon_event', 'event_id':'fixture-archon', 'event_time':now,
                   'data':{'dispatch_key':dispatch_key,'run_id':'fixture-run','status':'failed',
                           'failure_kind':'timeout','failure_node':'reproduce-gate',
                           'reason':'local reproduce timeout','sequence':1}}),
                  ('gitlab', {'kind':'merge_request','gitlab_project_id':'fixture-app','mr_id':'7',
                   'state':'opened','event_time':now,'url':'https://gitlab.example/fixture-app/-/merge_requests/7'})]
        for source, data in events:
            body = json.dumps({'tenant_id':'lab','project_id':project,'source':source,'payload':data}).encode()
            webhook_env = {'REGISTRY_WEBHOOK_'+source.upper():'local-webhook',
                           'REGISTRY_WEBHOOK_'+source.upper()+'_TENANT':'lab',
                           'REGISTRY_WEBHOOK_'+source.upper()+'_PROJECT':project}
            with patch.dict(os.environ, webhook_env):
                headers = hmac_headers('local-webhook', body, **{'X-Delivery-Id':'fixture-'+source})
                code, result = http(api+'/v1/webhooks/'+source, body, headers, 'POST')
                self.assertEqual((code,result['result']), (200,'processed'))
        class Front(SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, directory=str(ROOT / 'gui' / 'dist'), **kwargs)
            def do_GET(self):
                if not self.path.startswith('/bug-registry/'):
                    return super().do_GET()
                headers = {name: self.headers[name] for name in ('Authorization', 'X-Buzz-Membership-Proof') if name in self.headers}
                req = urllib.request.Request(api + self.path[len('/bug-registry'):], headers=headers)
                try:
                    with urllib.request.urlopen(req, timeout=5) as response:
                        code, data = response.status, response.read()
                except urllib.error.HTTPError as error:
                    code, data = error.code, error.read()
                self.send_response(code); self.send_header('Content-Type', 'application/json'); self.end_headers(); self.wfile.write(data)
            def log_message(self, *args): pass
        front.RequestHandlerClass = Front
        threading.Thread(target=front.serve_forever, daemon=True).start()
        self.addCleanup(front.shutdown)
        url = origin + '/?tenant=lab&project=' + project + '&channel=' + self.relay.channel_id + '&bug=' + bug
        self.assertIn(url, annotation['line'])
        with sync_playwright() as playwright:
            interactive = os.environ.get('REGISTRY_GUI_INTERACTIVE') == '1'
            browser = playwright.chromium.launch(executable_path=r'C:\Program Files\Google\Chrome\Application\chrome.exe', headless=not interactive)
            for index, (secret, pubkey, allowed) in enumerate(((self.relay.member_secret, self.relay.member_pubkey, True),
                                            (self.relay.non_member_secret, self.relay.non_member_pubkey, False),
                                            (self.relay.member_secret, self.relay.member_pubkey, False))):
                if index == 2:
                    _http_post_event(self.relay.owner_secret, 9001, '',
                                     [['h', self.relay.channel_id], ['p', self.relay.member_pubkey]])
                context = browser.new_context(); page = context.new_page()
                def sign(event):
                    serial = json.dumps([0, pubkey, event['created_at'], event['kind'], event['tags'], event['content']], ensure_ascii=False, separators=(',', ':')).encode()
                    digest = hashlib.sha256(serial).digest()
                    return dict(event, pubkey=pubkey, id=digest.hex(), sig=PrivateKey(secret).sign_schnorr(digest).hex())
                page.expose_function('labPubkey', lambda: pubkey)
                page.expose_function('labSign', sign)
                page.add_init_script('window.nostr={getPublicKey:()=>window.labPubkey(),signEvent:e=>window.labSign(e)}')
                page.goto(url)
                page.get_by_role('button', name='Kết nối và tải danh sách').click()
                if allowed:
                    page.get_by_role('heading', name='BUG-1').wait_for()
                    self.assertIn('Chưa đối soát', page.locator('body').inner_text())
                    self.assertIn('local reproduce timeout', page.locator('body').inner_text())
                    self.assertIn('reproduce-gate', page.locator('body').inner_text())
                    self.assertIn('fixture-run', page.locator('body').inner_text())
                    self.assertIn('MR !7: Đang mở', page.locator('body').inner_text())
                    self.assertIn('Triển khai: Chưa có bằng chứng', page.locator('body').inner_text())
                    merged_time = datetime.now(timezone.utc).isoformat()
                    merged = {'tenant_id':'lab','project_id':project,'source':'gitlab','payload':{
                        'kind':'merge_request','gitlab_project_id':'fixture-app','mr_id':'7',
                        'state':'merged','event_time':merged_time,'merged_at':merged_time,
                        'merge_commit':'a'*40}}
                    body = json.dumps(merged).encode()
                    webhook_env = {'REGISTRY_WEBHOOK_GITLAB':'local-webhook',
                                   'REGISTRY_WEBHOOK_GITLAB_TENANT':'lab','REGISTRY_WEBHOOK_GITLAB_PROJECT':project}
                    with patch.dict(os.environ, webhook_env):
                        headers = hmac_headers('local-webhook',body,**{'X-Delivery-Id':'fixture-gitlab-merged'})
                        code, result = http(api+'/v1/webhooks/gitlab',body,headers,'POST')
                    self.assertEqual((code,result['result']),(200,'processed'))
                    page.get_by_role('button', name='Làm mới danh sách').click()
                    page.get_by_text('MR !7: Đã merge', exact=False).wait_for()
                    self.assertIn('Triển khai: Chưa có bằng chứng', page.locator('body').inner_text())
                    if os.environ.get('REGISTRY_GUI_SCREENSHOT'):
                        page.screenshot(path=os.environ['REGISTRY_GUI_SCREENSHOT'], full_page=True)
                    if interactive:
                        print('Isolated lab GUI is open; close its Chrome window to finish the test.', flush=True)
                        page.wait_for_event('close', timeout=0)
                else:
                    page.get_by_text('Không thể tải dữ liệu (HTTP 404).').wait_for()
                    self.assertEqual(page.get_by_role('heading', name='BUG-1').count(), 0)
                context.close()
            browser.close()

    def test_01_app_alert_and_bot_thread_reply(self) -> None:
        alert = self.relay.post_app_alert("BUG-101 · investigating · 3")
        alert_id = alert.get("event_id") or alert.get("id")
        self.assertTrue(alert_id, f"Expected event_id in app callback response: {alert}")

        with NostrBotClient(self.relay.ws_url, self.relay.bot_secret) as bot:
            bot.authenticate()
            reply, accepted, msg = bot.post_thread_reply(
                self.relay.channel_id,
                alert_id,
                "Status: investigating (1/3)",
            )
            self.assertTrue(accepted, f"Bot thread reply rejected: {msg}")
            fetched = bot.fetch_by_id(self.relay.channel_id, reply["id"])
            self.assertEqual(len(fetched), 1)
            self.assertIn(["e", alert_id, "", "reply"], fetched[0]["tags"])

        status, tw = fetch_thread_window(
            self.relay.http_origin,
            self.relay.member_secret,
            self.relay.channel_id,
            alert_id,
        )
        self.assertEqual(status, 200, f"thread_window failed: {tw}")
        tw_ids = [ev.get("id") for ev in (tw if isinstance(tw, list) else tw.get("events", []))]
        self.assertIn(reply["id"], tw_ids, f"Bot reply missing from thread_window: {tw}")

    def test_02_bot_edit_and_ten_edits_latest_effective(self) -> None:
        alert = self.relay.post_app_alert("BUG-102 · triaged · 1")
        alert_id = alert.get("event_id") or alert.get("id")
        self.assertTrue(alert_id)

        with NostrBotClient(self.relay.ws_url, self.relay.bot_secret) as bot:
            bot.authenticate()
            reply, accepted, _ = bot.post_thread_reply(
                self.relay.channel_id,
                alert_id,
                "Status: initial",
            )
            self.assertTrue(accepted)

            base_ts = int(time.time())
            last_edit_id = None
            for i in range(1, 11):
                edit_ev, ok, emsg = bot.edit_message(
                    self.relay.channel_id,
                    reply["id"],
                    f"Status: step {i}",
                    created_at=base_ts + i,
                )
                self.assertTrue(ok, f"Edit {i} failed: {emsg}")
                last_edit_id = edit_ev["id"]

            status, data = fetch_effective_edit(
                self.relay.http_origin,
                self.relay.member_secret,
                self.relay.channel_id,
                reply["id"],
            )
            self.assertEqual(status, 200, f"effective_edit failed: {data}")
            self.assertEqual(data["original"]["id"], reply["id"])
            self.assertIsNotNone(data["edit"])
            self.assertEqual(data["edit"]["id"], last_edit_id)
            self.assertEqual(data["edit"]["content"], "Status: step 10")

    def test_03_other_member_cannot_edit_and_non_member_cannot_read(self) -> None:
        alert = self.relay.post_app_alert("BUG-103 · open · 1")
        alert_id = alert.get("event_id") or alert.get("id")
        self.assertTrue(alert_id)

        with NostrBotClient(self.relay.ws_url, self.relay.bot_secret) as bot:
            bot.authenticate()
            reply, accepted, _ = bot.post_thread_reply(
                self.relay.channel_id,
                alert_id,
                "Bot-owned status",
            )
            self.assertTrue(accepted)

        with NostrBotClient(self.relay.ws_url, self.relay.member_secret) as member:
            member.authenticate()
            _, ok, msg = member.edit_message(
                self.relay.channel_id,
                reply["id"],
                "Hijacked status",
            )
            self.assertFalse(ok, "Another member must not be able to edit bot's message")
            self.assertIn("not editable", msg.lower())

        with NostrBotClient(self.relay.ws_url, self.relay.non_member_secret) as stranger:
            stranger.authenticate()
            fetched = stranger.fetch_by_id(self.relay.channel_id, reply["id"])
            self.assertEqual(fetched, [], "Non-member must not read private channel reply")

        status, _ = fetch_effective_edit(
            self.relay.http_origin,
            self.relay.non_member_secret,
            self.relay.channel_id,
            reply["id"],
        )
        self.assertEqual(status, 404, "Non-member must get 404 on effective_edit")

    def test_04_event_id_dedup_on_resend(self) -> None:
        alert = self.relay.post_app_alert("BUG-104 · open · 1")
        alert_id = alert.get("event_id") or alert.get("id")
        self.assertTrue(alert_id)

        ev = sign_event(
            self.relay.bot_secret,
            9,
            "Idempotent reply",
            [["h", self.relay.channel_id], ["e", alert_id, "", "reply"]],
        )
        with NostrBotClient(self.relay.ws_url, self.relay.bot_secret) as bot:
            bot.authenticate()
            ok1, _ = bot.publish(ev)
            ok2, _ = bot.publish(ev)
            self.assertTrue(ok1)
            self.assertTrue(ok2)
            fetched = bot.fetch_by_id(self.relay.channel_id, ev["id"])
            self.assertEqual(len(fetched), 1)

    def test_05_edit_flood_and_max_content_size(self) -> None:
        alert = self.relay.post_app_alert("BUG-105 · open · 1")
        alert_id = alert.get("event_id") or alert.get("id")
        self.assertTrue(alert_id)

        with NostrBotClient(self.relay.ws_url, self.relay.bot_secret) as bot:
            bot.authenticate()
            reply, ok, _ = bot.post_thread_reply(
                self.relay.channel_id,
                alert_id,
                "Flood target",
            )
            self.assertTrue(ok)

            base_ts = int(time.time())
            # 70,000 B is under MAX_EVENT_CONTENT_BYTES (256 KiB = 262,144 B, ingest.rs:2804)
            _, big_ok, big_msg = bot.edit_message(
                self.relay.channel_id,
                reply["id"],
                "x" * 70000,
                created_at=base_ts + 1,
            )
            self.assertTrue(big_ok, f"70,000 B edit should be accepted: {big_msg}")

            # Over 256 KiB must be rejected
            _, over_ok, over_msg = bot.edit_message(
                self.relay.channel_id,
                reply["id"],
                "x" * 262145,
                created_at=base_ts + 2,
            )
            self.assertFalse(over_ok, "Over 256 KiB edit must be rejected")
            self.assertIn("exceeds maximum size", over_msg.lower())

            accepted_count = 0
            rejected_msgs: list[str] = []
            # Human rate limit is 60/min (buzz-auth/src/rate_limit.rs:92) and 10/sec WS.
            for i in range(65):
                _, eok, emsg = bot.edit_message(
                    self.relay.channel_id,
                    reply["id"],
                    f"Flood edit {i}",
                    created_at=base_ts + 10 + i,
                )
                if eok:
                    accepted_count += 1
                else:
                    rejected_msgs.append(emsg)
            self.assertGreaterEqual(accepted_count, 1)
            self.assertLessEqual(accepted_count, 60, "Expected per-minute or per-second rate limit")
            self.assertTrue(rejected_msgs, "Expected at least one rate-limited rejection in 65-edit burst")
            self.assertIn("rate-limited", rejected_msgs[0].lower())


if __name__ == "__main__":
    unittest.main()
