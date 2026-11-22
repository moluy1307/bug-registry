"""Bounded Graylog absolute search; credentials are sent only as headers."""
import base64
import json
import os
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('Graylog redirect refused')

class GraylogSearch:
    def __init__(self, url, token, timeout=10, page_size=500):
        parsed = urlsplit(url)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.query or parsed.fragment:
            raise ValueError('invalid Graylog URL')
        if parsed.scheme == 'http' and parsed.hostname not in ('localhost', '127.0.0.1', '::1'):
            raise ValueError('http requires loopback')
        if not token or timeout <= 0 or page_size < 1: raise ValueError('invalid search settings')
        self.url, self.token, self.timeout, self.page_size = url.rstrip('/'), token, timeout, page_size
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def search(self, replay, offset):
        stream = replay['streams'][0]
        if not stream.isalnum(): raise ValueError('invalid stream ID')
        query = urlencode({'query': 'streams:' + stream, 'from': replay['timerange_start'], 'to': replay['timerange_end'], 'limit': self.page_size, 'offset': offset})
        credential = base64.b64encode((self.token + ':token').encode()).decode()
        request = Request(self.url + '/api/search/universal/absolute?' + query, headers={'Authorization': 'Basic ' + credential, 'Accept': 'application/json'})
        with self.opener.open(request, timeout=self.timeout) as response:
            body = json.loads(response.read(16 * 1024 * 1024))
        if not isinstance(body.get('messages'), list) or not isinstance(body.get('total_results'), int): raise ValueError('invalid search result')
        return body
