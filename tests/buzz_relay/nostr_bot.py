"""Reusable Nostr bot helper for Buzz relay integration and tests.

Uses only Python stdlib + coincurve (no external websocket package required).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from coincurve import PrivateKey, PublicKeyXOnly

KIND_STREAM_MESSAGE = 9
KIND_STREAM_MESSAGE_EDIT = 40003
KIND_NIP42_AUTH = 22242
KIND_NIP98_AUTH = 27235
EDIT_GOVERNED_KINDS = [9, 40002, 40008, 45001, 45003]


def generate_keypair() -> tuple[bytes, str]:
    """Generate a throwaway 32-byte secret key and 64-char x-only hex pubkey."""
    secret = os.urandom(32)
    return secret, pubkey_hex(secret)


def pubkey_hex(secret: bytes) -> str:
    """Return 64-char lowercase x-only pubkey hex for a 32-byte secret."""
    return PublicKeyXOnly.from_secret(secret).format().hex()


def sign_event(
    secret: bytes,
    kind: int,
    content: str,
    tags: list[list[str]],
    created_at: int | None = None,
) -> dict[str, Any]:
    """Build and Schnorr-sign a Nostr event."""
    pub = pubkey_hex(secret)
    ts = int(time.time()) if created_at is None else int(created_at)
    serialized = json.dumps(
        [0, pub, ts, kind, tags, content],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    digest = hashlib.sha256(serialized).digest()
    sig = PrivateKey(secret).sign_schnorr(digest).hex()
    return {
        "id": digest.hex(),
        "pubkey": pub,
        "created_at": ts,
        "kind": kind,
        "tags": tags,
        "content": content,
        "sig": sig,
    }


def nip98_auth_header(
    secret: bytes,
    url: str,
    method: str,
    body: bytes = b"",
) -> str:
    """Build a `Nostr <base64>` NIP-98 Authorization header."""
    tags = [["u", url], ["method", method.upper()]]
    if body:
        tags.append(["payload", hashlib.sha256(body).hexdigest()])
    event = sign_event(secret, KIND_NIP98_AUTH, "", tags)
    token = base64.b64encode(
        json.dumps(event, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    return f"Nostr {token}"


class _SimpleWebSocket:
    """Minimal RFC 6455 text WebSocket client over stdlib socket."""

    def __init__(self, url: str, timeout: float = 5.0) -> None:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("ws", "http"):
            raise ValueError(f"Unsupported scheme for local ws client: {parsed.scheme}")
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._sock.settimeout(timeout)
        self._buf = bytearray()

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        ).encode("ascii")
        self._sock.sendall(req)

        while b"\r\n\r\n" not in self._buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise ConnectionError("WebSocket handshake closed unexpectedly")
            self._buf.extend(chunk)

        header_end = self._buf.index(b"\r\n\r\n") + 4
        header_bytes = bytes(self._buf[:header_end])
        del self._buf[:header_end]
        status_line = header_bytes.split(b"\r\n", 1)[0]
        if b"101" not in status_line:
            raise ConnectionError(f"WebSocket handshake failed: {status_line!r}")

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise ConnectionError("WebSocket connection closed")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])  # FIN + text frame
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def recv_text(self) -> str:
        while True:
            b1, b2 = self._read_exact(2)
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else b""
            payload = self._read_exact(length)
            if masked:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:  # close
                raise ConnectionError("WebSocket closed by server")
            if opcode == 0x9:  # ping -> pong
                self._send_pong(payload)
                continue
            if opcode == 0xA:  # pong
                continue
            if opcode == 0x1:  # text
                return payload.decode("utf-8")

    def _send_pong(self, payload: bytes) -> None:
        mask = os.urandom(4)
        header = bytearray([0x8A, 0x80 | len(payload)])
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


class NostrBotClient:
    """Nostr WebSocket + HTTP client for Buzz relay."""

    def __init__(self, ws_url: str, secret: bytes, timeout: float = 5.0) -> None:
        self.ws_url = ws_url
        self.secret = secret
        self.pubkey = pubkey_hex(secret)
        self._ws = _SimpleWebSocket(ws_url, timeout=timeout)
        self._sub_counter = 0

    def close(self) -> None:
        self._ws.close()

    def __enter__(self) -> "NostrBotClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def authenticate(self, relay_url: str | None = None) -> str:
        """Wait for NIP-42 AUTH challenge and reply with signed kind 22242."""
        target_url = relay_url or self.ws_url
        while True:
            msg = json.loads(self._ws.recv_text())
            if isinstance(msg, list) and len(msg) >= 2 and msg[0] == "AUTH":
                challenge = msg[1]
                auth_event = sign_event(
                    self.secret,
                    KIND_NIP42_AUTH,
                    "",
                    [["relay", target_url], ["challenge", challenge]],
                )
                self._ws.send_text(json.dumps(["AUTH", auth_event], separators=(",", ":")))
                ok_msg = self._wait_ok(auth_event["id"])
                if not ok_msg[2]:
                    raise RuntimeError(f"NIP-42 auth rejected: {ok_msg}")
                return challenge

    def _wait_ok(self, event_id: str) -> list[Any]:
        while True:
            msg = json.loads(self._ws.recv_text())
            if isinstance(msg, list) and len(msg) >= 4 and msg[0] == "OK" and msg[1] == event_id:
                return msg

    def publish(self, event: dict[str, Any]) -> tuple[bool, str]:
        """Publish a signed event and return (accepted, message)."""
        self._ws.send_text(json.dumps(["EVENT", event], separators=(",", ":")))
        ok = self._wait_ok(event["id"])
        return bool(ok[2]), str(ok[3])

    def post_thread_reply(
        self,
        channel_id: str,
        root_event_id: str,
        content: str,
        parent_event_id: str | None = None,
        parent_author_pubkey: str | None = None,
        created_at: int | None = None,
    ) -> tuple[dict[str, Any], bool, str]:
        """Post a kind 9 reply in a message's thread using desktop threading tags."""
        tags: list[list[str]] = []
        if parent_author_pubkey:
            tags.append(["p", parent_author_pubkey])
        tags.append(["h", channel_id])
        if parent_event_id and parent_event_id != root_event_id:
            tags.append(["e", root_event_id, "", "root"])
            tags.append(["e", parent_event_id, "", "reply"])
        else:
            tags.append(["e", root_event_id, "", "reply"])
        event = sign_event(self.secret, KIND_STREAM_MESSAGE, content, tags, created_at=created_at)
        accepted, msg = self.publish(event)
        return event, accepted, msg

    def edit_message(
        self,
        channel_id: str,
        target_event_id: str,
        content: str,
        created_at: int | None = None,
    ) -> tuple[dict[str, Any], bool, str]:
        """Edit a message with kind 40003."""
        tags = [
            ["h", channel_id],
            ["e", target_event_id],
        ]
        event = sign_event(
            self.secret, KIND_STREAM_MESSAGE_EDIT, content, tags, created_at=created_at
        )
        accepted, msg = self.publish(event)
        return event, accepted, msg

    def fetch_by_id(self, channel_id: str, event_id: str) -> list[dict[str, Any]]:
        """Fetch events by ID in a channel via REQ/EOSE."""
        self._sub_counter += 1
        sub_id = f"sub-{self._sub_counter}"
        self._ws.send_text(
            json.dumps(["REQ", sub_id, {"ids": [event_id], "#h": [channel_id]}], separators=(",", ":"))
        )
        events: list[dict[str, Any]] = []
        while True:
            msg = json.loads(self._ws.recv_text())
            if not isinstance(msg, list) or len(msg) < 2:
                continue
            if msg[0] == "EVENT" and msg[1] == sub_id and len(msg) >= 3:
                events.append(msg[2])
            elif msg[0] == "EOSE" and msg[1] == sub_id:
                break
            elif msg[0] == "CLOSED" and msg[1] == sub_id:
                break
        self._ws.send_text(json.dumps(["CLOSE", sub_id], separators=(",", ":")))
        return events


def fetch_effective_edit(
    http_origin: str,
    secret: bytes,
    channel_id: str,
    target_event_id: str,
    timeout: float = 5.0,
) -> tuple[int, dict[str, Any]]:
    """Query the relay's effective_edit bridge endpoint with NIP-98 auth."""
    url = http_origin.rstrip("/") + "/query"
    payload = [
        {
            "kinds": EDIT_GOVERNED_KINDS,
            "ids": [target_event_id],
            "#h": [channel_id],
            "effective_edit": 1,
            "consistency": "strong",
        }
    ]
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Authorization": nip98_auth_header(secret, url, "POST", body),
    }
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = {"error": raw}
        return exc.code, data


def fetch_thread_window(
    http_origin: str,
    secret: bytes,
    channel_id: str,
    root_event_id: str,
    timeout: float = 5.0,
) -> tuple[int, Any]:
    """Query the relay's thread_window bridge endpoint with NIP-98 auth."""
    url = http_origin.rstrip("/") + "/query"
    payload = [
        {
            "kinds": [KIND_STREAM_MESSAGE],
            "#h": [channel_id],
            "#e": [root_event_id],
            "thread_window": True,
            "limit": 50,
        }
    ]
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Authorization": nip98_auth_header(secret, url, "POST", body),
    }
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = {"error": raw}
        return exc.code, data
