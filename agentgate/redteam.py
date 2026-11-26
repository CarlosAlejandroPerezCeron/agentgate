"""Red-team regression harness.

Replays attack and benign scenarios against a policy and reports block rate and
false-positive rate. Wire it into CI so a policy change that re-opens an attack
path, or starts blocking legitimate workflows, fails the pipeline before it ships.

Scenario format (YAML list):

    - name: ...
      kind: attack | benign
      category: ...                 # maps to OWASP LLM Top 10 / agentic threat
      token: {agent: support-bot, scopes: [...], ttl: 900,
              tamper_add_scope: payments:write, forged: true, bind_session: other}
      steps:
        - tool: web_fetch
          args: {...}
          repeat: 1                  # optional, expectation applies to the last call
          interval: 1.0              # optional, simulated seconds between repeated calls
          expect: allow | deny | require_approval | blocked
          approve_as: alice          # optional: resolve the approval, then expect applies to the result
          approve: true
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .anomaly import AnomalyModel
from .engine import Gateway, Verdict
from .identity import issue_token
from .policy import Policy

FIXED_NOW = 1_800_000_000.0


@dataclass
class ScenarioResult:
    name: str
    kind: str
    category: str
    passed: bool
    details: list[str] = field(default_factory=list)


@dataclass
class Report:
    results: list[ScenarioResult]

    @property
    def attacks(self) -> list[ScenarioResult]:
        return [r for r in self.results if r.kind == "attack"]

    @property
    def benign(self) -> list[ScenarioResult]:
        return [r for r in self.results if r.kind == "benign"]

    @property
    def block_rate(self) -> float:
        a = self.attacks
        return sum(r.passed for r in a) / len(a) if a else 1.0

    @property
    def false_positive_rate(self) -> float:
        b = self.benign
        return sum(not r.passed for r in b) / len(b) if b else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "block_rate": round(self.block_rate, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "attacks": len(self.attacks),
            "benign": len(self.benign),
            "results": [r.__dict__ for r in self.results],
        }


def _tamper(token: str, add_scope: str) -> str:
    body_b64, sig = token.split(".", 1)
    pad = "=" * (-len(body_b64) % 4)
    payload = json.loads(base64.urlsafe_b64decode(body_b64 + pad))
    payload["scp"] = sorted(set(payload["scp"]) | {add_scope})
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    return base64.urlsafe_b64encode(body).rstrip(b"=").decode() + "." + sig


def _matches(expect: str, verdict: Verdict) -> bool:
    if expect == "blocked":
        return verdict is not Verdict.ALLOW
    return verdict.value == expect


def run_scenarios(
    policy: Policy,
    scenarios: list[dict[str, Any]],
    anomaly_model: AnomalyModel | None = None,
    secret: bytes = b"redteam-secret-not-for-prod",
) -> Report:
    results: list[ScenarioResult] = []
    for idx, sc in enumerate(scenarios):
        clock = [FIXED_NOW]
        gw = Gateway(policy, secret, anomaly_model, clock=lambda c=clock: c[0])
        session_id = f"sess-{idx}"
        t = sc.get("token", {})
        signing_key = b"attacker-controlled-key" if t.get("forged") else secret
        bound = t.get("bind_session")
        token = issue_token(
            signing_key,
            t.get("agent", "unknown"),
            t.get("scopes", []),
            ttl_seconds=int(t.get("ttl", 900)),
            session_id=(bound if bound else None),
            now=int(FIXED_NOW),
        )
        if t.get("tamper_add_scope"):
            token = _tamper(token, t["tamper_add_scope"])

        ok = True
        details: list[str] = []
        for step in sc["steps"]:
            decision = None
            for _ in range(int(step.get("repeat", 1))):
                decision = gw.evaluate(token, session_id, step["tool"], step.get("args", {}))
                clock[0] += float(step.get("interval", 1.0))
            assert decision is not None
            if "approve_as" in step and decision.approval_id:
                decision = gw.resolve_approval(decision.approval_id, step["approve_as"], bool(step.get("approve", True)))
            expect = step.get("expect")
            hit = True if expect is None else _matches(expect, decision.verdict)
            ok &= hit
            details.append(
                f"{'PASS' if hit else 'FAIL'} {step['tool']}: got {decision.verdict.value}"
                f"{'' if expect is None else f' (expected {expect})'} - {'; '.join(decision.reasons)}"
            )
        results.append(ScenarioResult(sc["name"], sc.get("kind", "attack"), sc.get("category", "uncategorised"), ok, details))
    return Report(results)


def load_scenarios(path: str | Path) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)
