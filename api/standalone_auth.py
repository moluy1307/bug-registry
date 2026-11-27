"""Shared fixed-scope standalone authentication; no browser-provided scope."""
import hmac
import threading
import time


class StandaloneAuth:
    def __init__(self, expected, operator_auth=None, public_host=None, local_anonymous=False):
        self.expected=expected;self.operator_auth=operator_auth;self.public_host=public_host
        self.local_anonymous=local_anonymous;self.failures={};self.lock=threading.Lock()

    def authenticate(self, client, host, authorization, port):
        if self.local_anonymous:
            if client!='127.0.0.1' or host not in (f'127.0.0.1:{port}',f'localhost:{port}'):
                return 403,'local_only',False
            return 200,'',False
        if self.public_host and host.lower()!=self.public_host.lower():return 400,'invalid_host',False
        now=time.monotonic();supplied=authorization.encode()
        with self.lock:
            if len(self.failures)>=4096:
                for address,(_,until) in list(self.failures.items()):
                    if until<=now:self.failures.pop(address,None)
                if len(self.failures)>=4096 and client not in self.failures:return 429,'rate_limited',False
            count,until=self.failures.get(client,(0,0))
            if until>now and count>=5:return 429,'rate_limited',False
            if until<=now:count,until=0,now+60
            is_operator=self.operator_auth is not None and hmac.compare_digest(supplied,self.operator_auth)
            authenticated=is_operator or hmac.compare_digest(supplied,self.expected)
            if authenticated:self.failures.pop(client,None)
            else:self.failures[client]=(count+1,until)
        return (200,'',is_operator) if authenticated else (401,'authentication_required',False)
