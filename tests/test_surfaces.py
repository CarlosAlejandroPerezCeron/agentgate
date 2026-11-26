import json

import pytest
from fastapi.testclient import TestClient

from agentgate.cli import main
from agentgate.redteam import load_scenarios, run_scenarios
from agentgate.server import create_app

from .conftest import ROOT, SECRET


def test_redteam_suite_full_block_zero_fp(policy, model):
    report = run_scenarios(policy, load_scenarios(ROOT / "redteam" / "scenarios.yaml"), model)
    failed = [(r.name, r.details) for r in report.results if not r.passed]
    assert not failed, failed
    assert report.block_rate == 1.0 and report.false_positive_rate == 0.0
    assert len(report.attacks) >= 25


def test_redteam_detects_weakened_policy(model):
    """Regression gate works: loosening one control must surface as a failed attack."""
    import yaml

    from agentgate import parse_policy

    raw = yaml.safe_load((ROOT / "examples" / "policy.yaml").read_text())
    raw["tools"]["read_file"]["constraints"]["path_prefix_allow"]["path"] = ["/"]
    report = run_scenarios(parse_policy(raw), load_scenarios(ROOT / "redteam" / "scenarios.yaml"), model)
    assert report.block_rate < 1.0


@pytest.fixture
def client(gw):
    return TestClient(create_app(gw, operator_key="op-key"))


def test_api_authorize_and_approve(client, token):
    t = token(agent="finance-agent", scopes=["payments:write"])
    body = {"session_id": "s1", "tool": "transfer_funds", "args": {"amount": 5, "currency": "USD", "beneficiary_id": "BEN-000001"}}
    r = client.post("/v1/authorize", json=body, headers={"Authorization": f"Bearer {t}"})
    assert r.status_code == 200 and r.json()["verdict"] == "require_approval"
    aid = r.json()["approval_id"]

    # Agent token cannot approve; operator key required.
    assert client.post(f"/v1/approvals/{aid}", json={"approver": "x", "approved": True}, headers={"Authorization": f"Bearer {t}"}).status_code == 403
    r = client.post(f"/v1/approvals/{aid}", json={"approver": "lead", "approved": True}, headers={"X-Operator-Key": "op-key"})
    assert r.json()["verdict"] == "allow"
    s = client.get("/v1/sessions/s1", headers={"X-Operator-Key": "op-key"}).json()
    assert s["calls"] == 1


def test_api_requires_bearer(client):
    assert client.post("/v1/authorize", json={"session_id": "s", "tool": "t"}).status_code == 401


def test_cli_redteam_gate(capsys):
    rc = main(
        [
            "redteam",
            "--policy",
            str(ROOT / "examples/policy.yaml"),
            "--scenarios",
            str(ROOT / "redteam/scenarios.yaml"),
            "--model",
            str(ROOT / "examples/model.json"),
        ]
    )
    assert rc == 0
    assert "block rate 100.0%" in capsys.readouterr().out


def test_cli_evaluate_exit_codes(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("AGENTGATE_SECRET", SECRET.decode())
    assert main(["issue-token", "--agent", "support-bot", "--scope", "kb:read"]) == 0
    tok = capsys.readouterr().out.strip()
    audit = tmp_path / "a.jsonl"
    base = ["evaluate", "--policy", str(ROOT / "examples/policy.yaml"), "--token", tok, "--session", "s", "--audit", str(audit)]
    assert main(base + ["--tool", "kb_search"]) == 0
    assert main(base + ["--tool", "send_email", "--args", '{"to": "a@example.com"}']) == 1
    capsys.readouterr()
    assert main(["verify-audit", str(audit)]) == 0
    assert json.loads(capsys.readouterr().out)["intact"] is True


def test_cli_rejects_weak_secret(monkeypatch):
    monkeypatch.setenv("AGENTGATE_SECRET", "short")
    with pytest.raises(SystemExit) as e:
        main(["issue-token", "--agent", "a"])
    assert e.value.code == 3


def test_cli_train(tmp_path, capsys):
    out = tmp_path / "m.json"
    assert main(["train", str(ROOT / "examples/benign_traces.jsonl"), "-o", str(out)]) == 0
    info = json.loads(capsys.readouterr().out)
    assert out.exists() and info["recommended_threshold"] < 3.85
