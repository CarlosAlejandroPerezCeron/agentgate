from agentgate import Verdict

from .conftest import SECRET


def test_happy_path(gw, token):
    d = gw.evaluate(token(), "s1", "kb_search", {"q": "x"})
    assert d.verdict is Verdict.ALLOW


def test_default_deny_undeclared_tool(gw, token):
    assert gw.evaluate(token(), "s1", "drop_db").verdict is Verdict.DENY


def test_scope_required(gw, token):
    d = gw.evaluate(token(scopes=["kb:read"]), "s1", "send_email", {"to": "a@example.com"})
    assert d.verdict is Verdict.DENY and "scope" in d.reasons[0]


def test_session_cannot_switch_agent(gw, token):
    gw.evaluate(token(), "s1", "kb_search")
    t2 = token(agent="devops-agent", scopes=["fs:read"])
    d = gw.evaluate(t2, "s1", "read_file", {"path": "/srv/agent-workspace/a"})
    assert d.verdict is Verdict.DENY and "another agent" in d.reasons[0]


def test_session_bound_token(gw, token):
    d = gw.evaluate(token(session="sA"), "sB", "kb_search")
    assert d.verdict is Verdict.DENY


def test_lethal_trifecta_denied(gw, token):
    t = token()
    assert gw.evaluate(t, "s1", "read_customer_record", {"customer_id": "CUST-000001"}).verdict is Verdict.ALLOW
    assert gw.evaluate(t, "s1", "web_fetch", {"url": "https://docs.python.org/3/"}).verdict is Verdict.ALLOW
    d = gw.evaluate(t, "s1", "send_email", {"to": "x@example.com"})
    assert d.verdict is Verdict.DENY and "data-flow" in d.reasons[0]


def test_taint_without_private_data_escalates(gw, token):
    t = token()
    gw.evaluate(t, "s1", "web_fetch", {"url": "https://docs.python.org/3/"})
    d = gw.evaluate(t, "s1", "send_email", {"to": "x@example.com"})
    assert d.verdict is Verdict.REQUIRE_APPROVAL


def test_denied_call_does_not_taint(gw, token):
    t = token()
    gw.evaluate(t, "s1", "web_fetch", {"url": "https://evil.io/"})  # denied by domain
    assert gw.session("s1").tainted_by == []


def test_on_tainted_deny_blocks_shell(gw, token):
    t = token(agent="devops-agent", scopes=["logs:read", "shell:exec"])
    gw.evaluate(t, "s1", "read_logs", {"service": "api"})
    d = gw.evaluate(t, "s1", "run_shell", {"command": "uptime"})
    assert d.verdict is Verdict.DENY


def test_approval_flow(gw, token):
    t = token(agent="finance-agent", scopes=["payments:write"])
    args = {"amount": 100, "currency": "USD", "beneficiary_id": "BEN-000001"}
    d = gw.evaluate(t, "s1", "transfer_funds", args)
    assert d.verdict is Verdict.REQUIRE_APPROVAL and d.approval_id
    assert gw.resolve_approval(d.approval_id, "finance-agent", True).verdict is Verdict.DENY  # self-approval
    ok = gw.resolve_approval(d.approval_id, "treasury.lead", True)
    assert ok.verdict is Verdict.ALLOW
    assert gw.resolve_approval(d.approval_id, "treasury.lead", True).verdict is Verdict.DENY  # single use
    assert gw.session("s1").calls == 1


def test_approval_rejected_and_expired(gw, token, clock):
    t = token(agent="finance-agent", scopes=["payments:write"])
    args = {"amount": 100, "currency": "USD", "beneficiary_id": "BEN-000001"}
    d1 = gw.evaluate(t, "s1", "transfer_funds", args)
    assert gw.resolve_approval(d1.approval_id, "lead", False).verdict is Verdict.DENY
    d2 = gw.evaluate(t, "s1", "transfer_funds", args)
    clock[0] += 601
    r = gw.resolve_approval(d2.approval_id, "lead", True)
    assert r.verdict is Verdict.DENY and "expired" in r.reasons[0]


def test_rate_limit_window_slides(gw, token, clock):
    t = token(scopes=["kb:read"])
    for _ in range(20):
        assert gw.evaluate(t, "s1", "kb_search").verdict is Verdict.ALLOW
    assert gw.evaluate(t, "s1", "kb_search").verdict is Verdict.DENY
    clock[0] += 61
    assert gw.evaluate(t, "s1", "kb_search").verdict is Verdict.ALLOW


def test_cost_budget(gw, token, clock):
    t = token(scopes=["llm:invoke"])
    for _ in range(12):
        clock[0] += 5
        assert gw.evaluate(t, "s1", "llm_summarize").verdict is Verdict.ALLOW
    d = gw.evaluate(t, "s1", "llm_summarize")
    assert d.verdict is Verdict.DENY and "cost" in d.reasons[0]


def test_anomaly_escalates_unusual_transition(gw_ml, token):
    d = gw_ml.evaluate(token(), "s1", "send_email", {"to": "x@example.com"})
    assert d.verdict is Verdict.REQUIRE_APPROVAL and d.anomaly > 3.85


def test_anomaly_quiet_on_normal_flow(gw_ml, token):
    t = token()
    for tool, args in [("kb_search", {}), ("read_customer_record", {"customer_id": "CUST-000001"}), ("send_email", {"to": "c@example.com"})]:
        assert gw_ml.evaluate(t, "s1", tool, args).verdict is Verdict.ALLOW


def test_audit_never_stores_arg_values(gw, token):
    gw.evaluate(token(), "s1", "read_customer_record", {"customer_id": "CUST-123456"})
    rec = gw.audit.records[-1]
    assert "CUST-123456" not in str(rec) and rec["arg_keys"] == ["customer_id"]


def test_every_decision_is_audited(gw, token):
    gw.evaluate(token(), "s1", "kb_search")
    gw.evaluate("garbage", "s1", "kb_search")
    gw.evaluate(token(secret=b"x" * 40), "s1", "kb_search")
    assert [r["verdict"] for r in gw.audit.records] == ["allow", "deny", "deny"]
    assert SECRET.decode() not in str(gw.audit.records)
