import pytest

from agentgate import PolicyError, parse_policy
from agentgate.policy import check_constraints


def _policy(**tool):
    return parse_policy({"version": 1, "tools": {"t": {"scope": "s", **tool}}, "agents": {"a": {"tools": ["t"]}}})


def test_fail_closed_on_bad_version():
    with pytest.raises(PolicyError):
        parse_policy({"version": 2})


def test_unknown_constraint_rejected():
    with pytest.raises(PolicyError, match="unknown constraint"):
        _policy(constraints={"magic": {}})


def test_agent_with_undeclared_tool_rejected():
    with pytest.raises(PolicyError, match="undeclared"):
        parse_policy({"version": 1, "tools": {}, "agents": {"a": {"tools": ["ghost"]}}})


def test_critical_defaults_to_approval_and_egress_to_taint_approval():
    p = _policy(risk="critical", egress=True)
    assert p.tools["t"].require_approval is True
    assert p.tools["t"].on_tainted == "require_approval"


@pytest.mark.parametrize(
    "path,ok",
    [
        ("/srv/ws/a.txt", True),
        ("/srv/ws", True),
        ("/srv/ws/../etc/passwd", False),
        ("/srv/ws-evil/a", False),
        ("relative/a", False),
        ("/srv/ws/a\x00.txt", False),
        ("//srv/ws/a", True),
    ],
)
def test_path_prefix(path, ok):
    t = _policy(constraints={"path_prefix_allow": {"path": ["/srv/ws"]}}).tools["t"]
    assert (check_constraints(t, {"path": path}) == []) is ok


@pytest.mark.parametrize(
    "value,ok",
    [
        ("a@example.com", True),
        ("a@sub.example.com", True),
        ("a@example.com.evil.io", False),
        ("a@notexample.com", False),
        ("https://example.com/x", True),
        ("https://example.com@evil.io/", False),
        ("ftp://example.com/", False),
        ("http://169.254.169.254/", False),
    ],
)
def test_domain_allow(value, ok):
    t = _policy(constraints={"domain_allow": {"to": ["example.com"]}}).tools["t"]
    assert (check_constraints(t, {"to": value}) == []) is ok


def test_domain_allow_list_value_checks_every_item():
    t = _policy(constraints={"domain_allow": {"to": ["example.com"]}}).tools["t"]
    assert check_constraints(t, {"to": ["a@example.com", "b@evil.io"]})


@pytest.mark.parametrize("amount,ok", [(10, True), (1000, True), (1000.01, False), (-1, False), ("nan", False), ("x", False)])
def test_max(amount, ok):
    t = _policy(constraints={"max": {"amount": 1000}}).tools["t"]
    assert (check_constraints(t, {"amount": amount}) == []) is ok


def test_missing_required_arg():
    t = _policy(constraints={"regex_allow": {"id": ["X-[0-9]+"]}}).tools["t"]
    assert check_constraints(t, {}) == ["required argument 'id' missing"]


def test_regex_allow_is_full_match():
    t = _policy(constraints={"regex_allow": {"id": ["X-[0-9]+"]}}).tools["t"]
    assert check_constraints(t, {"id": "X-12; DROP TABLE"})
