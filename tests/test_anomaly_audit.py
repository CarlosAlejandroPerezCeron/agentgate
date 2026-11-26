import json

from agentgate import AnomalyModel, AuditLog, verify_chain, verify_file
from agentgate.anomaly import START


def test_markov_scores_seen_lower_than_unseen():
    m = AnomalyModel()
    m.fit({"a": [["x", "y"]] * 50})
    assert m.score("a", None, "x") < m.score("a", None, "y")
    assert m.score("a", "x", "y") < m.score("a", "x", "z")
    assert m.score("unknown-agent", None, "x") is None


def test_calibrate_has_no_false_positives_on_training_data():
    traces = {"a": [["x", "y"], ["x", "z"], ["y"]] * 20}
    m = AnomalyModel()
    m.fit(traces)
    thr = m.calibrate(traces)
    for trace in traces["a"]:
        prev = START
        for tool in trace:
            assert m.score("a", prev, tool) < thr
            prev = tool


def test_model_roundtrip(tmp_path):
    m = AnomalyModel()
    m.fit({"a": [["x", "y"]]})
    p = tmp_path / "m.json"
    m.save(p)
    m2 = AnomalyModel.load(p)
    assert m2.score("a", "x", "y") == m.score("a", "x", "y")


def test_audit_chain_detects_tampering(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for i in range(5):
        log.append({"i": i, "verdict": "allow"})
    assert verify_file(path) == (True, None)

    lines = path.read_text().splitlines()
    rec = json.loads(lines[2])
    rec["verdict"] = "deny"
    lines[2] = json.dumps(rec)
    path.write_text("\n".join(lines) + "\n")
    assert verify_file(path) == (False, 2)


def test_audit_chain_detects_deletion():
    log = AuditLog()
    for i in range(4):
        log.append({"i": i})
    recs = log.records
    del recs[1]
    assert verify_chain(recs) == (False, 1)


def test_audit_resumes_chain_from_disk(tmp_path):
    path = tmp_path / "a.jsonl"
    AuditLog(path).append({"i": 0})
    AuditLog(path).append({"i": 1})
    assert verify_file(path) == (True, None)
