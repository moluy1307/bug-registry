import base64
import http.client
import threading
import unittest
import urllib.error
import urllib.request

from standalone_gui_lab import make_server


class StandaloneGuiAuthTest(unittest.TestCase):
    def test_ambiguous_authorization_is_rejected(self):
        server = make_server('unused', 'tenant', 'project', 'viewer', 'lab-password-16-bytes', 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)
        self.addCleanup(connection.close)
        connection.putrequest('GET', '/standalone')
        connection.putheader('Authorization', 'Basic ' + base64.b64encode(b'viewer:lab-password-16-bytes').decode())
        connection.putheader('Authorization', 'Basic invalid')
        connection.endheaders()
        self.assertEqual(connection.getresponse().status, 400)

    def test_requires_credentials_and_has_no_write_route(self):
        server = make_server('unused', 'tenant', 'project', 'viewer', 'lab-password-16-bytes', 0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = 'http://127.0.0.1:' + str(server.server_port)
        with self.assertRaises(urllib.error.HTTPError) as missing:
            urllib.request.urlopen(base + '/standalone/api/bugs')
        self.assertEqual(missing.exception.code, 401)
        token = base64.b64encode(b'viewer:lab-password-16-bytes').decode()
        request = urllib.request.Request(base + '/standalone/api/bugs', method='POST',
                                         headers={'Authorization': 'Basic ' + token})
        with self.assertRaises(urllib.error.HTTPError) as write:
            urllib.request.urlopen(request)
        self.assertEqual(write.exception.code, 403)
        request = urllib.request.Request(base + '/standalone', headers={'Authorization': 'Basic ' + token})
        with urllib.request.urlopen(request) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers['Cache-Control'], 'no-store')
        query = '?tenant=lab&project=demo&channel=chan&bug=12345678-1234-1234-1234-123456789abc'
        request = urllib.request.Request(base + '/' + query, headers={'Authorization': 'Basic ' + token})
        with urllib.request.urlopen(request) as response:
            self.assertEqual(response.geturl(), base + '/standalone' + query)

    def test_rejects_weak_or_missing_configuration(self):
        with self.assertRaises(ValueError):
            make_server('dsn', 't', 'p', 'viewer', 'short')
        with self.assertRaises(ValueError):
            make_server('dsn', 't', 'p', 'viewer', 'lab-password-16-bytes', host='0.0.0.0')

    def test_repeated_bad_credentials_are_rate_limited(self):
        server = make_server('unused', 'tenant', 'project', 'viewer', 'lab-password-16-bytes', 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = 'http://127.0.0.1:' + str(server.server_port) + '/standalone'
        for expected in (401, 401, 401, 401, 401, 429):
            with self.assertRaises(urllib.error.HTTPError) as response:
                urllib.request.urlopen(url)
            self.assertEqual(response.exception.code, expected)


if __name__ == '__main__':
    unittest.main()
