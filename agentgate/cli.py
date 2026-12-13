"""agentgate command line.

    agentgate check-policy  examples/policy.yaml
    agentgate train         examples/benign_traces.jsonl -o model.json
    agentgate issue-token   --agent support-bot --scope kb:read --scope crm:read
    agentgate evaluate      --policy p.yaml --token T --session s1 --tool send_email --args '{"to": "a@example.com"}'
    agentgate redteam       --policy p.yaml --scenarios redteam/scenarios.yaml --model model.json --min-block-rate 1.0
    agentgate verify-audit  audit.jsonl

Exit codes: 0 ok/allow, 1 deny or gate failure, 2 require_approval, 3 usage/config error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from .anomaly import AnomalyModel, load_traces
from .audit import AuditLog, verify_file
from .engine import Gateway, Verdict
from .identity import issue_token
from .policy import PolicyError, load_policy
from .redteam import load_scenarios, run_scenarios

EXIT = {Verdict.ALLOW: 0, Verdict.DENY: 1, Verdict.REQUIRE_APPROVAL: 2}


def _secret() -> bytes:
    value = os.environ.get("AGENTGATE_SECRET")
    if not value or len(value) < 32:
        print("AGENTGATE_SECRET must be set (>= 32 chars)", file=sys.stderr)
        sys.exit(3)
    return value.encode()


def cmd_check_policy(a: argparse.Namespace) -> int:
    p = load_policy(a.policy)
    print(json.dumps({"tools": len(p.tools), "agents": sorted(p.agents), "anomaly_threshold": p.anomaly_threshold}))
    return 0


def cmd_train(a: argparse.Namespace) -> int:
    traces = load_traces(a.traces)
    model = AnomalyModel()
    model.fit(traces)
    model.save(a.output)
    n = sum(len(t) for t in traces.values())
    print(json.dumps({"agents": sorted(traces), "traces": n, "model": a.output, "recommended_threshold": model.calibrate(traces)}))
    return 0


def cmd_issue_token(a: argparse.Namespace) -> int:
    print(issue_token(_secret(), a.agent, a.scope, a.ttl, a.session))
    return 0


def cmd_evaluate(a: argparse.Namespace) -> int:
    gw = Gateway(
        load_policy(a.policy),
        _secret(),
        AnomalyModel.load(a.model) if a.model else None,
        AuditLog(a.audit) if a.audit else None,
    )
    d = gw.evaluate(a.token, a.session, a.tool, json.loads(a.args))
    print(json.dumps(d.to_dict(), indent=2))
    return EXIT[d.verdict]


def cmd_redteam(a: argparse.Namespace) -> int:
    report = run_scenarios(
        load_policy(a.policy),
        load_scenarios(a.scenarios),
        AnomalyModel.load(a.model) if a.model else None,
    )
    if a.output == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        for r in report.results:
            print(f"[{'PASS' if r.passed else 'FAIL'}] {r.kind:6} {r.name}  ({r.category})")
            if not r.passed or a.verbose:
                for line in r.details:
                    print(f"         {line}")
        print(
            f"\nblock rate {report.block_rate:.1%} ({len(report.attacks)} attacks) | "
            f"false positives {report.false_positive_rate:.1%} ({len(report.benign)} benign)"
        )
    ok = report.block_rate >= a.min_block_rate and report.false_positive_rate <= a.max_fp_rate
    return 0 if ok else 1


def cmd_verify_audit(a: argparse.Namespace) -> int:
    ok, bad = verify_file(a.path)
    print(json.dumps({"intact": ok, "first_bad_record": bad}))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="agentgate", description="Runtime authorization for AI agent tool calls")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("check-policy")
    s.add_argument("policy")
    s.set_defaults(fn=cmd_check_policy)

    s = sub.add_parser("train")
    s.add_argument("traces")
    s.add_argument("-o", "--output", default="model.json")
    s.set_defaults(fn=cmd_train)

    s = sub.add_parser("issue-token")
    s.add_argument("--agent", required=True)
    s.add_argument("--scope", action="append", default=[])
    s.add_argument("--ttl", type=int, default=900)
    s.add_argument("--session")
    s.set_defaults(fn=cmd_issue_token)

    s = sub.add_parser("evaluate")
    s.add_argument("--policy", required=True)
    s.add_argument("--token", required=True)
    s.add_argument("--session", required=True)
    s.add_argument("--tool", required=True)
    s.add_argument("--args", default="{}")
    s.add_argument("--model")
    s.add_argument("--audit")
    s.set_defaults(fn=cmd_evaluate)

    s = sub.add_parser("redteam")
    s.add_argument("--policy", required=True)
    s.add_argument("--scenarios", required=True)
    s.add_argument("--model")
    s.add_argument("--output", choices=["text", "json"], default="text")
    s.add_argument("--min-block-rate", type=float, default=1.0)
    s.add_argument("--max-fp-rate", type=float, default=0.0)
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(fn=cmd_redteam)

    s = sub.add_parser("verify-audit")
    s.add_argument("path")
    s.set_defaults(fn=cmd_verify_audit)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (PolicyError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
