"""Browser-to-Registry lab test. The signer and membership directory are test doubles."""
import hashlib
import json
import os
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from membership import MembershipAuthority
from registry import Registry
from served_identity import ServedVerifier
from server import make_server
from tests.support import TestKey, free_port, serve, hmac_headers, http
from api.alert_annotation import bug_gui_link

DSN = os.environ.get('REGISTRY_DATABASE_URL')
ROOT = Path(__file__).resolve().parents[2]
CHROME = r'C:\Program Files\Google\Chrome\Application\chrome.exe'


@unittest.skipUnless(DSN and Path(CHROME).exists(), 'local PostgreSQL and Chrome required')
class GuiBrowserTest(unittest.TestCase):
    def test_signed_browser_reads_visible_bug_and_denies_other_user(self):
        from playwright.sync_api import sync_playwright
        project = 'gui-' + uuid.uuid4().hex
        channel = 'channel-' + uuid.uuid4().hex
        registry = Registry(DSN, 'lab', project)
        registry.bind_channel(channel)
        key, other = TestKey(), TestKey()
        # Bind the frontend first; probing a free port without reserving it can
        # select the same port twice on Windows.
        front = ThreadingHTTPServer(('127.0.0.1', 0), SimpleHTTPRequestHandler)
        port = front.server_port
        origin = 'http://127.0.0.1:%d' % port
        verifier = ServedVerifier(DSN, origin, rate_limit=lambda req: True)
        members = {key.pubkey}
        membership = MembershipAuthority(lambda origin, ch, who: ch == channel and who in members, origin, positive_ttl=0)
        api, stop = serve(make_server(DSN, verifier, port=free_port(), membership=membership))
        self.addCleanup(stop)
        fixture_env = {'REGISTRY_INGEST_DEMO': 'fixture-secret', 'REGISTRY_INGEST_DEMO_TENANT': 'lab',
                       'REGISTRY_INGEST_DEMO_PROJECT': project, 'REGISTRY_INGEST_DEMO_ENVIRONMENT': 'lab',
                       'REGISTRY_GUI_ORIGIN': origin, 'REGISTRY_GUI_CHANNEL_ID': channel,
                       'REGISTRY_STORE_ALERT_TITLES': 'enabled',
                       'REGISTRY_GRAYLOG_PUBLIC_ORIGIN': 'https://graylog.example'}
        body = json.dumps({'backlog': [{'index': 'graylog_7', 'message': {'id': 'document-1', 'gl2_message_id': 'event', 'message': 'fixture error',
                                  'timestamp': '2026-11-25T00:00:00Z'}}]}).encode()
        headers = dict(hmac_headers('fixture-secret', body), **{'X-Ingest-Source': 'demo'})
        with patch.dict(os.environ, fixture_env):
            status, annotation = http(api + '/v1/tenants/lab/projects/' + project + '/alerts/annotate', body, headers, 'POST')
        self.assertEqual(status, 200)
        bug = annotation['bug_id']
        registry.bind_message('event', channel, 'message', bug, 1)
        now = time.time()
        self.assertTrue(registry.axis(bug, 'execution', 'failed', 'archon', now, 1,
                                      {'reason': 'reproduce-gate timeout', 'kind': 'timeout'}))
        registry.merge_request_event('17', '7', 'opened', now,
                                     url='https://gitlab.example/demo-app/-/merge_requests/7')
        registry.link_merge_request(bug, '17', '7', 'fixture', 'local scenario')
        from http.server import BaseHTTPRequestHandler
        from api.ocr_reconciler import OCRReconciler
        from api.ocr_sync import OCRSync
        class GitLabFixture(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.headers.get('PRIVATE-TOKEN') != 'fixture-token': self.send_error(401); return
                if self.path == '/api/v4/projects/17/merge_requests/7': body={'sha':'a'*40}
                elif self.path.startswith('/api/v4/projects/17/repository/commits/'+'a'*40+'/statuses?'):
                    body=[{'id':1,'name':'ocr-review','sha':'a'*40,'author':{'id':42},'status':'success'}]
                else: self.send_error(404); return
                raw=json.dumps(body).encode(); self.send_response(200); self.send_header('X-Next-Page','')
                self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)
            def log_message(self, *args): pass
        gitlab = ThreadingHTTPServer(('127.0.0.1',0),GitLabFixture)
        threading.Thread(target=gitlab.serve_forever,daemon=True).start()
        self.addCleanup(gitlab.server_close); self.addCleanup(gitlab.shutdown)
        client = OCRReconciler('http://127.0.0.1:%d' % gitlab.server_port,'fixture-token',17,42,enabled=True,fresh_for=300)
        self.assertEqual(OCRSync(registry,client).run_once(),1)
        other_bug = registry.occurrence('graylog', 'other-event', 'different-signature')['bug_id']
        registry.bind_message('other-alert', channel, 'other-message', other_bug, now)
        self.assertTrue(registry.axis(other_bug, 'execution', 'start_unknown', 'archon', now, 1, {}))
        registry_available = threading.Event()
        registry_available.set()
        membership_available = threading.Event()
        membership_available.set()
        slow_detail = threading.Event()

        class Front(SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, directory=str(ROOT / 'gui' / 'dist'), **kwargs)
            def do_GET(self):
                if not self.path.startswith('/bug-registry/'):
                    return super().do_GET()
                if not registry_available.is_set() and '/bugs' in self.path:
                    data = b'{"error":"database_unavailable"}'
                    self.send_response(503); self.send_header('Content-Type', 'application/json')
                    self.end_headers(); self.wfile.write(data)
                    return
                if not membership_available.is_set() and '/bugs' in self.path:
                    data = b'{"error":"membership_unavailable"}'
                    self.send_response(503); self.send_header('Content-Type', 'application/json')
                    self.end_headers(); self.wfile.write(data)
                    return
                if slow_detail.is_set() and self.path.endswith('/' + bug + '/snapshot'):
                    time.sleep(.75)
                request = urllib.request.Request(api + self.path[len('/bug-registry'):],
                    headers={'Authorization': self.headers.get('Authorization', '')})
                try:
                    with urllib.request.urlopen(request, timeout=10) as response:
                        status, data = response.status, response.read()
                except urllib.error.HTTPError as error:
                    status, data = error.code, error.read()
                self.send_response(status); self.send_header('Content-Type', 'application/json')
                self.end_headers(); self.wfile.write(data)
            def log_message(self, *args): pass
        front.RequestHandlerClass = Front
        threading.Thread(target=front.serve_forever, daemon=True).start()
        self.addCleanup(front.server_close); self.addCleanup(front.shutdown)
        url = bug_gui_link(origin, 'lab', project, channel, bug)
        self.assertIn(url, annotation['line'])

        def sign(event, signer):
            serial = json.dumps([0, signer.pubkey, event['created_at'], event['kind'], event['tags'], event['content']], ensure_ascii=False, separators=(',', ':')).encode()
            digest = hashlib.sha256(serial).digest()
            return dict(event, pubkey=signer.pubkey, id=digest.hex(), sig=signer.private.sign_schnorr(digest).hex())
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=CHROME, headless=True)
            for signer, allowed in ((key, True), (other, False)):
                context = browser.new_context()
                page = context.new_page()
                errors = []
                page.on('pageerror', lambda error: errors.append(str(error)))
                page.expose_function('labPubkey', lambda: signer.pubkey)
                page.expose_function('labSign', lambda event: sign(event, signer))
                page.add_init_script('window.nostr={getPublicKey:()=>window.labPubkey(),signEvent:e=>window.labSign(e)}')
                page.goto(url)
                page.wait_for_timeout(1000)
                if errors: self.fail('Browser error: ' + '; '.join(errors))
                if not page.get_by_role('button').count(): self.fail('No button; body: ' + page.locator('body').inner_text())
                with patch.dict(os.environ, {'REGISTRY_GRAYLOG_PUBLIC_ORIGIN': 'https://graylog.example'}):
                    page.get_by_role('button', name='Kết nối và tải danh sách').click()
                    if allowed:
                        page.get_by_role('heading', name='BUG-1').wait_for()
                if allowed:
                    self.assertIn('fixture error', page.locator('body').inner_text())
                    self.assertIn('Chưa xác định run đã bắt đầu', page.locator('body').inner_text())
                    self.assertEqual(page.get_by_role('link', name='Xem log gốc trên Graylog').get_attribute('href'), 'https://graylog.example/messages/graylog_7/document-1')
                    self.assertIn('Chưa đối soát', page.locator('body').inner_text())
                    self.assertIn('reproduce-gate timeout', page.locator('body').inner_text())
                    self.assertIn('MR !7: Đang mở', page.locator('body').inner_text())
                    self.assertIn('OCR: Đã hoàn tất review', page.locator('body').inner_text())
                    self.assertIn('Commit review: aaaaaaaaaaaa', page.locator('body').inner_text())
                    self.assertIn('Có MR đang chờ merge', page.locator('body').inner_text())
                    self.assertIn('Archon thất bại', page.locator('body').inner_text())
                    self.assertIn('Triển khai: Chưa có bằng chứng', page.locator('body').inner_text())
                    self.assertIn('Lịch sử cập nhật', page.locator('body').inner_text())
                    self.assertIn('archon', page.locator('body').inner_text())
                    if os.environ.get('REGISTRY_GUI_SCREENSHOT'):
                        page.screenshot(path=os.environ['REGISTRY_GUI_SCREENSHOT'], full_page=True)
                    overview_tab = page.get_by_role('tab', name='Tổng quan')
                    self.assertEqual(overview_tab.get_attribute('aria-selected'), 'true')
                    self.assertEqual(overview_tab.get_attribute('aria-controls'), 'bug-panel')
                    self.assertEqual(page.locator('#bug-panel').get_attribute('role'), 'tabpanel')
                    page.get_by_role('tab', name='Liên quan').click()
                    self.assertIn('Chưa có ứng viên trùng', page.locator('body').inner_text())
                    page.get_by_role('tab', name='Lịch sử').click()
                    self.assertIn('reproduce-gate timeout', page.locator('body').inner_text())
                    page.get_by_label('Tìm theo mã bug').fill('BUG-999')
                    self.assertIn('Không có bug phù hợp', page.locator('body').inner_text())
                    page.get_by_label('Tìm theo mã bug').fill('BUG-1')
                    self.assertEqual(page.get_by_role('button', name='BUG-1').count(), 1)
                    self.assertEqual(page.get_by_role('button', name='BUG-2').count(), 0)
                    page.get_by_label('Tìm theo mã bug').fill('')
                    page.get_by_role('button', name='Chờ merge').click()
                    self.assertEqual(page.get_by_role('button', name='BUG-1').count(), 1)
                    self.assertEqual(page.get_by_role('button', name='BUG-2').count(), 0)
                    page.get_by_role('button', name='Cần chú ý').click()
                    self.assertEqual(page.get_by_role('button', name='BUG-1').count(), 1)
                    page.set_viewport_size({'width': 390, 'height': 844})
                    page.wait_for_function('document.documentElement.scrollWidth <= window.innerWidth')
                    self.assertLessEqual(page.evaluate('document.documentElement.scrollWidth'), 390)
                    page.set_viewport_size({'width': 1280, 'height': 720})
                    registry_available.clear()
                    page.get_by_role('button', name='Làm mới danh sách').click()
                    page.get_by_text('Không thể tải dữ liệu (HTTP 503).').wait_for()
                    self.assertIn('thông tin đang hiển thị có thể đã cũ', page.locator('body').inner_text())
                    self.assertEqual(page.get_by_role('heading', name='BUG-1').count(), 1)
                    registry_available.set()
                    membership_available.clear()
                    page.get_by_role('button', name='Làm mới danh sách').click()
                    page.get_by_text('Không thể xác minh quyền truy cập Buzz.').wait_for()
                    self.assertEqual(page.get_by_role('heading', name='BUG-1').count(), 0)
                    membership_available.set()
                    page.get_by_role('button', name='Làm mới danh sách').click()
                    page.get_by_role('heading', name='BUG-1').wait_for()
                    page.get_by_role('button', name='Tất cả').click()
                    slow_detail.set()
                    page.get_by_role('button', name='BUG-1').click()
                    page.get_by_role('button', name='BUG-2').click()
                    page.get_by_role('heading', name='BUG-2').wait_for()
                    page.wait_for_timeout(1000)
                    self.assertEqual(page.get_by_role('heading', name='BUG-2').count(), 1)
                    slow_detail.clear()
                    page.get_by_role('button', name='BUG-1').click()
                    page.get_by_role('heading', name='BUG-1').wait_for()
                    members.clear()
                    page.get_by_role('button', name='Làm mới danh sách').click()
                    page.get_by_text('Không thể tải dữ liệu (HTTP 404).').wait_for()
                    self.assertEqual(page.get_by_role('heading', name='BUG-1').count(), 0)
                    members.add(key.pubkey)
                else:
                    page.get_by_text('Không thể tải dữ liệu (HTTP 404).').wait_for()
                    self.assertEqual(page.get_by_role('button', name='BUG-1').count(), 0)
                context.close()
            context = browser.new_context()
            page = context.new_page()
            page.goto(url)
            page.get_by_role('button', name='Kết nối và tải danh sách').click()
            page.get_by_text('Cần kết nối bộ ký Nostr hỗ trợ NIP-07.').wait_for()
            self.assertEqual(page.get_by_role('button', name='BUG-1').count(), 0)
            context.close()
            # Exercise the real child postMessage client with a separate parent
            # origin. The parent signer is a fixture, not the Buzz Desktop host.
            parent = ThreadingHTTPServer(('127.0.0.1', 0), SimpleHTTPRequestHandler)
            threading.Thread(target=parent.serve_forever, daemon=True).start()
            self.addCleanup(parent.server_close); self.addCleanup(parent.shutdown)
            parent_origin = 'http://127.0.0.1:%d' % parent.server_port
            context = browser.new_context(); page = context.new_page()
            page.expose_function('labPubkey', lambda: key.pubkey)
            page.expose_function('labSign', lambda event: sign(event, key))
            page.add_init_script('''if (window === window.top) window.addEventListener('message', async e => {
                if (e.data?.type !== 'registry-signer') return;
                const result = e.data.method === 'getPublicKey' ? await window.labPubkey() : await window.labSign(e.data.event);
                e.source.postMessage({type:'registry-signer-result', id:e.data.id, result}, e.origin);
            });''')
            page.goto(parent_origin)
            with patch.dict(os.environ, {'REGISTRY_GRAYLOG_PUBLIC_ORIGIN':'https://graylog.example'}):
                page.evaluate('(url) => {const frame=document.createElement("iframe"); frame.src=url; document.body.appendChild(frame)}',
                              url + '&host_origin=' + urllib.parse.quote(parent_origin,safe=''))
                frame = page.frame_locator('iframe')
                frame.get_by_role('button',name='Kết nối và tải danh sách').click()
                frame.get_by_role('heading',name='BUG-1').wait_for()
                self.assertIn('fixture error',frame.locator('body').inner_text())
            context.close()
            browser.close()
