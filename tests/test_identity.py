import pytest

from agentgate import TokenError, issue_token, verify_token

from .conftest import NOW, SECRET


def test_roundtrip():
    t = issue_token(SECRET, "a1", ["x:read", "x:read", "y:write"], 60, "s1", now=NOW)
    ident = verify_token(SECRET, t, now=NOW + 10)
    assert ident.agent_id == "a1"
    assert ident.scopes == {"x:read", "y:write"}
    assert ident.session_id == "s1"


def test_expired():
    t = issue_token(SECRET, "a1", [], 60, now=NOW)
    with pytest.raises(TokenError, match="expired"):
        verify_token(SECRET, t, now=NOW + 60)


def test_wrong_key():
    t = issue_token(b"other-key", "a1", [], 60, now=NOW)
    with pytest.raises(TokenError, match="signature"):
        verify_token(SECRET, t, now=NOW)


def test_tampered_payload():
    t = issue_token(SECRET, "a1", ["a"], 60, now=NOW)
    body, sig = t.split(".")
    with pytest.raises(TokenError):
        verify_token(SECRET, body[:-2] + "AA." + sig, now=NOW)


@pytest.mark.parametrize("bad", ["", "nodot", "a.b.c", "!!!.???"])
def test_malformed(bad):
    with pytest.raises(TokenError):
        verify_token(SECRET, bad, now=NOW)
