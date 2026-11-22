"""Bug-level read authorization against the relay's current-membership check.

The check is injected as check(origin, channel, pubkey) -> True | False | None, the interface of
identity.membership_http.MembershipClient, which signs with the registry's service key and calls
the relay over the private network. None means the relay did not answer.

A bug is readable when the caller is a current member of at least one channel the bug is bound
to. Channels are checked in a fixed order (sorted), the first allow stops the walk, at most
MAX_CHANNELS are checked and the whole walk has DEADLINE_SECONDS. Only a complete negative walk
is a denial; a cap hit, a deadline or any unanswered check without an allow is 'unavailable', so
the caller answers 503 and never 404 on an incomplete check. Only positive answers are cached, for
at most POSITIVE_TTL_SECONDS, so a revoked member loses access within that time.
"""
import queue
import threading
import time

MAX_CHANNELS = 32
DEADLINE_SECONDS = 2.0
POSITIVE_TTL_SECONDS = 3.0
ALLOW, DENY, UNAVAILABLE = 'allow', 'deny', 'unavailable'


class MembershipAuthority:
    def __init__(self, check, origin, max_channels=MAX_CHANNELS, deadline=DEADLINE_SECONDS,
                 positive_ttl=POSITIVE_TTL_SECONDS, clock=time.monotonic, metrics=None):
        if check is None or not callable(check):
            raise ValueError('membership check required')
        if not 1 <= max_channels <= MAX_CHANNELS or not 0 < deadline <= DEADLINE_SECONDS or not 0 <= positive_ttl <= 5.0 - deadline:
            raise ValueError('membership bounds above the allowed maximum')
        self.check, self.origin = check, origin
        self.max_channels, self.deadline, self.positive_ttl = max_channels, deadline, positive_ttl
        self.clock = clock
        self.metrics = metrics or (lambda *args: None)
        self._cache = {}
        self._lock = threading.Lock()

    def _metric(self, *args):
        try:
            self.metrics(*args)
        except Exception:
            pass

    def _cached(self, channel, pubkey, now):
        with self._lock:
            until = self._cache.get((channel, pubkey))
            if until is not None and until > now:
                return True
            self._cache.pop((channel, pubkey), None)
            return False

    def _one(self, channel, pubkey, timeout):
        """One relay check on its own thread, so a hung client cannot hold the walk past the deadline."""
        result = queue.Queue(maxsize=1)

        def run():
            try:
                result.put(self.check(self.origin, channel, pubkey))
            except Exception:
                result.put(None)
        threading.Thread(target=run, daemon=True).start()
        try:
            return result.get(timeout=timeout)
        except queue.Empty:
            return None

    def any_member(self, pubkey, channels):
        """ALLOW, DENY or UNAVAILABLE for 'pubkey is a member of at least one of channels'."""
        if not isinstance(pubkey, str) or not pubkey:
            return DENY
        ordered = sorted(set(c for c in channels if isinstance(c, str) and c))
        if not ordered:
            return DENY  # an unbound bug is readable by nobody
        start = self.clock()
        incomplete = False
        for index, channel in enumerate(ordered):
            if index >= self.max_channels:
                self._metric('membership_cap_hit', 1)
                return UNAVAILABLE
            now = self.clock()
            if self._cached(channel, pubkey, now):
                self._metric('membership_cache_hit', 1)
                return ALLOW
            self._metric('membership_cache_miss', 1)
            remaining = self.deadline - (now - start)
            if remaining <= 0:
                self._metric('membership_timeout', 1)
                return UNAVAILABLE
            began = time.monotonic()
            member = self._one(channel, pubkey, remaining)
            self._metric('membership_latency', time.monotonic() - began)
            if member is True:
                if self.positive_ttl > 0:
                    with self._lock:
                        self._cache[(channel, pubkey)] = self.clock() + self.positive_ttl
                return ALLOW
            if member is not False:
                incomplete = True
                if self.clock() - start >= self.deadline:
                    self._metric('membership_timeout', 1)
                    return UNAVAILABLE
        return UNAVAILABLE if incomplete else DENY

    def member(self, pubkey, channel):
        return self.any_member(pubkey, [channel])
