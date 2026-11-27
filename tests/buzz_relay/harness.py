"""Reusable local Buzz relay harness for integration tests (project brc-relay-proof)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from nostr_bot import generate_keypair, nip98_auth_header, sign_event

COMPOSE_FILE = Path(__file__).with_name("compose.yaml")
PROJECT_NAME = os.environ.get("BRC_RELAY_PROJECT", "brc-relay-proof")
_DEFAULT_PORT = os.environ.get("BRC_RELAY_PORT", "56600")
HTTP_ORIGIN = os.environ.get("BRC_RELAY_HTTP_ORIGIN", f"http://127.0.0.1:{_DEFAULT_PORT}")
WS_URL = os.environ.get("BRC_RELAY_WS_URL", f"ws://127.0.0.1:{_DEFAULT_PORT}")


def _compose(*args: str, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess[str]:
    cmd = ["docker", "compose", "-p", PROJECT_NAME, "-f", str(COMPOSE_FILE), *args]
    return subprocess.run(
        cmd,
        check=check,
        text=True,
        capture_output=capture,
    )


def _psql(sql: str) -> str:
    res = subprocess.run(
        [
            "docker",
            "compose",
            "-p",
            PROJECT_NAME,
            "-f",
            str(COMPOSE_FILE),
            "exec",
            "-T",
            "relay-postgres",
            "psql",
            "-U",
            "buzz",
            "-d",
            "buzz",
            "-tAc",
            sql,
        ],
        check=True,
        text=True,
        capture_output=True,
    )
    return res.stdout.strip()


def _http_post_event(secret: bytes, kind: int, content: str, tags: list[list[str]]) -> dict[str, Any]:
    event = sign_event(secret, kind, content, tags)
    body = json.dumps(event, separators=(",", ":")).encode("utf-8")
    url = f"{HTTP_ORIGIN}/events"
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-Pubkey": event["pubkey"],
            "Authorization": nip98_auth_header(secret, url, "POST", body),
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not data.get("accepted"):
        raise RuntimeError(f"Event kind={kind} rejected: {data}")
    return event


@dataclass
class SeededRelay:
    http_origin: str
    ws_url: str
    channel_id: str
    channel_name: str
    app_id: str
    app_secret_hex: str
    owner_secret: bytes
    owner_pubkey: str
    bot_secret: bytes
    bot_pubkey: str
    member_secret: bytes
    member_pubkey: str
    non_member_secret: bytes
    non_member_pubkey: str

    def post_app_alert(self, content: str, idempotency_key: str | None = None) -> dict[str, Any]:
        """Post a top-level alert through POST /hooks/apps/{app_id}."""
        url = f"{self.http_origin}/hooks/apps/{self.app_id}"
        payload: dict[str, Any] = {
            "channel_name": self.channel_name,
            "event_type": "alert",
            "content": content,
            "idempotency_key": idempotency_key or str(uuid.uuid4()),
        }
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "x-webhook-secret": self.app_secret_hex,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))


def start_relay(build_if_missing: bool = True) -> None:
    """Start postgres, redis, and relay, waiting until relay responds."""
    res = _compose("up", "-d", "--wait", check=False)
    if res.returncode != 0:
        if build_if_missing:
            _compose("--profile", "build", "up", "--exit-code-from", "relay-build", "relay-build")
            _compose("up", "-d", "--wait")
        else:
            raise RuntimeError(f"docker compose up failed (exit {res.returncode}); run with build_if_missing=True")
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{HTTP_ORIGIN}/", timeout=2) as resp:
                if resp.status < 500:
                    return
        except urllib.error.HTTPError as exc:
            if exc.code < 500:
                return
        except Exception:
            pass
        time.sleep(0.3)
    raise TimeoutError("Relay did not become ready in 30s")


def teardown_relay() -> None:
    """Stop and remove all containers and networks for brc-relay-proof (keep build volumes)."""
    _compose("down", "--remove-orphans", check=False)


def seed_fixture() -> SeededRelay:
    """Seed a private channel, bot member, human member, non-member, and app."""
    owner_secret, owner_pubkey = generate_keypair()
    bot_secret, bot_pubkey = generate_keypair()
    member_secret, member_pubkey = generate_keypair()
    non_member_secret, non_member_pubkey = generate_keypair()

    channel_id = str(uuid.uuid4())
    channel_name = 'blr-dev-fixture-' + uuid.uuid4().hex[:12]
    _http_post_event(
        owner_secret,
        9007,
        "",
        [
            ["h", channel_id],
            ["name", channel_name],
            ["channel_type", "stream"],
            ["visibility", "private"],
        ],
    )
    _http_post_event(owner_secret, 9000, "", [["h", channel_id], ["p", bot_pubkey]])
    _http_post_event(owner_secret, 9000, "", [["h", channel_id], ["p", member_pubkey]])

    # Seed an app + route for POST /hooks/apps/{app_id}
    app_id = str(uuid.uuid4())
    app_secret_bytes = os.urandom(32)
    app_secret_hex = base64.urlsafe_b64encode(app_secret_bytes).rstrip(b"=").decode("ascii")
    secret_hash_hex = hashlib.sha256(app_secret_bytes).hexdigest()

    community_id = _psql("SELECT id FROM communities LIMIT 1;")
    if not community_id:
        raise RuntimeError("No community found in relay-postgres")

    _psql(
        f"INSERT INTO apps (id, community_id, name, secret_hash, status, created_by) "
        f"VALUES ('{app_id}', '{community_id}', 'graylog-fixture', decode('{secret_hash_hex}', 'hex'), 'active', decode('{owner_pubkey}', 'hex'));"
    )

    return SeededRelay(
        http_origin=HTTP_ORIGIN,
        ws_url=WS_URL,
        channel_id=channel_id,
        channel_name=channel_name,
        app_id=app_id,
        app_secret_hex=app_secret_hex,
        owner_secret=owner_secret,
        owner_pubkey=owner_pubkey,
        bot_secret=bot_secret,
        bot_pubkey=bot_pubkey,
        member_secret=member_secret,
        member_pubkey=member_pubkey,
        non_member_secret=non_member_secret,
        non_member_pubkey=non_member_pubkey,
    )
