"""Signed agent identity tokens.

Agents never present a bare name. They present a short-lived, HMAC-signed token
that binds agent_id, a scope ceiling and an expiry. The gateway trusts the token,
never the agent's self-description inside a prompt.

Format: base64url(json payload) + "." + base64url(hmac_sha256(payload)).
In production the signer is the workload identity provider (SPIFFE, OIDC, STS);
the verification contract stays the same.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field


class TokenError(Exception):
    """Raised when a token is malformed, tampered with or expired."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


@dataclass(frozen=True)
class AgentIdentity:
    agent_id: str
    scopes: frozenset[str] = field(default_factory=frozenset)
    expires_at: int = 0
    session_id: str | None = None


def issue_token(
    secret: bytes,
    agent_id: str,
    scopes: list[str],
    ttl_seconds: int = 900,
    session_id: str | None = None,
    now: int | None = None,
) -> str:
    issued = int(now if now is not None else time.time())
    payload = {
        "sub": agent_id,
        "scp": sorted(set(scopes)),
        "iat": issued,
        "exp": issued + ttl_seconds,
    }
    if session_id:
        payload["sid"] = session_id
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    sig = hmac.new(secret, body, hashlib.sha256).digest()
    return f"{_b64e(body)}.{_b64e(sig)}"


def verify_token(secret: bytes, token: str, now: int | None = None) -> AgentIdentity:
    try:
        body_b64, sig_b64 = token.split(".", 1)
        body = _b64d(body_b64)
        sig = _b64d(sig_b64)
    except (ValueError, TypeError) as exc:
        raise TokenError("malformed token") from exc

    expected = hmac.new(secret, body, hashlib.sha256).digest()
    if not hmac.compare_digest(sig, expected):
        raise TokenError("invalid signature")

    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        raise TokenError("malformed payload") from exc

    current = int(now if now is not None else time.time())
    exp = int(payload.get("exp", 0))
    if exp <= current:
        raise TokenError("token expired")

    return AgentIdentity(
        agent_id=str(payload["sub"]),
        scopes=frozenset(payload.get("scp", [])),
        expires_at=exp,
        session_id=payload.get("sid"),
    )
