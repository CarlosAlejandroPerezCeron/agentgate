"""The gateway: one decision per tool call.

Evaluation order is fixed and cheap-first. Hard denies short-circuit; soft
signals (risk tier, taint on egress, anomaly) escalate to REQUIRE_APPROVAL.
Nothing in this module ever upgrades a DENY.

    identity -> agent binding -> tool declared -> tool allowlisted -> scope
    -> argument constraints -> budget/rate -> data-flow (taint, trifecta)
    -> risk tier -> behavioural anomaly
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .anomaly import AnomalyModel
from .audit import AuditLog, digest_args
from .identity import TokenError, verify_token
from .policy import Policy, check_constraints

RISK_POINTS = {"low": 5, "medium": 20, "high": 45, "critical": 70}


class Verdict(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


@dataclass
class Decision:
    verdict: Verdict
    reasons: list[str]
    risk_score: int
    agent_id: str | None = None
    tool: str | None = None
    approval_id: str | None = None
    anomaly: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict.value,
            "reasons": self.reasons,
            "risk_score": self.risk_score,
            "agent_id": self.agent_id,
            "tool": self.tool,
            "approval_id": self.approval_id,
            "anomaly": self.anomaly,
        }


@dataclass
class SessionState:
    agent_id: str
    calls: int = 0
    cost_usd: float = 0.0
    tainted_by: list[str] = field(default_factory=list)
    private_data_from: list[str] = field(default_factory=list)
    last_tool: str | None = None
    window: deque = field(default_factory=deque)  # call timestamps for rate limiting


@dataclass
class _Pending:
    session_id: str
    agent_id: str
    tool: str
    args: dict[str, Any]
    decision: Decision
    created_at: float


class Gateway:
    def __init__(
        self,
        policy: Policy,
        secret: bytes,
        anomaly_model: AnomalyModel | None = None,
        audit: AuditLog | None = None,
        clock=time.time,
        approval_ttl_seconds: int = 600,
    ):
        self.policy = policy
        self.secret = secret
        self.anomaly = anomaly_model
        self.audit = audit or AuditLog()
        self.clock = clock
        self.approval_ttl = approval_ttl_seconds
        self._sessions: dict[str, SessionState] = {}
        self._pending: dict[str, _Pending] = {}
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ API

    def evaluate(self, token: str, session_id: str, tool: str, args: dict[str, Any] | None = None) -> Decision:
        args = args or {}
        with self._lock:
            decision = self._evaluate(token, session_id, tool, args)
            if decision.verdict is Verdict.ALLOW:
                self._commit(session_id, tool)
            elif decision.verdict is Verdict.REQUIRE_APPROVAL:
                decision.approval_id = uuid.uuid4().hex
                self._pending[decision.approval_id] = _Pending(session_id, decision.agent_id or "", tool, args, decision, self.clock())
            self._log("decision", session_id, tool, args, decision)
            return decision

    def resolve_approval(self, approval_id: str, approver: str, approved: bool) -> Decision:
        """Out-of-band human decision. The approver must not be the agent itself."""
        with self._lock:
            pending = self._pending.pop(approval_id, None)
            if pending is None:
                return Decision(Verdict.DENY, ["unknown or already-resolved approval"], 100)
            if approver == pending.agent_id or not approver:
                self._pending[approval_id] = pending  # keep it for a real human
                return Decision(Verdict.DENY, ["agents cannot approve their own calls"], 100, pending.agent_id)
            if self.clock() - pending.created_at > self.approval_ttl:
                d = Decision(Verdict.DENY, ["approval expired"], pending.decision.risk_score, pending.agent_id, pending.tool)
            elif not approved:
                d = Decision(Verdict.DENY, [f"rejected by {approver}"], pending.decision.risk_score, pending.agent_id, pending.tool)
            else:
                # Re-check budget: the world may have moved since the request was parked.
                session = self._sessions.get(pending.session_id)
                budget_issue = self._budget_violation(session, pending.agent_id, pending.tool) if session else None
                if budget_issue:
                    d = Decision(Verdict.DENY, [budget_issue], 100, pending.agent_id, pending.tool)
                else:
                    d = Decision(
                        Verdict.ALLOW,
                        [f"approved by {approver}", *pending.decision.reasons],
                        pending.decision.risk_score,
                        pending.agent_id,
                        pending.tool,
                        approval_id,
                        pending.decision.anomaly,
                    )
                    self._commit(pending.session_id, pending.tool)
            self._log("approval", pending.session_id, pending.tool, pending.args, d, approver=approver)
            return d

    def session(self, session_id: str) -> SessionState | None:
        return self._sessions.get(session_id)

    # ------------------------------------------------------------ internals

    def _evaluate(self, token: str, session_id: str, tool_name: str, args: dict[str, Any]) -> Decision:
        try:
            ident = verify_token(self.secret, token, now=int(self.clock()))
        except TokenError as exc:
            return Decision(Verdict.DENY, [f"identity: {exc}"], 100, tool=tool_name)

        aid = ident.agent_id
        if ident.session_id and ident.session_id != session_id:
            return Decision(Verdict.DENY, ["identity: token bound to a different session"], 100, aid, tool_name)

        agent = self.policy.agents.get(aid)
        if agent is None:
            return Decision(Verdict.DENY, ["agent not registered in policy"], 100, aid, tool_name)

        session = self._sessions.setdefault(session_id, SessionState(agent_id=aid))
        if session.agent_id != aid:
            return Decision(Verdict.DENY, ["session belongs to another agent"], 100, aid, tool_name)

        tool = self.policy.tools.get(tool_name)
        if tool is None:
            return Decision(Verdict.DENY, ["tool not declared (default deny)"], 100, aid, tool_name)
        if tool_name not in agent.tools:
            return Decision(Verdict.DENY, ["tool not in agent allowlist"], 100, aid, tool_name)
        if tool.scope not in ident.scopes:
            return Decision(Verdict.DENY, [f"token lacks scope {tool.scope!r}"], 100, aid, tool_name)

        violations = check_constraints(tool, args)
        if violations:
            return Decision(Verdict.DENY, [f"constraint: {v}" for v in violations], 100, aid, tool_name)

        budget_issue = self._budget_violation(session, aid, tool_name)
        if budget_issue:
            return Decision(Verdict.DENY, [budget_issue], 100, aid, tool_name)

        reasons: list[str] = []
        score = RISK_POINTS[tool.risk]
        escalate = False

        # Data-flow control. Untrusted content in context + private data + an egress channel
        # is the exfiltration path behind most indirect prompt injection incidents.
        tainted = bool(session.tainted_by)
        if tool.egress and tainted and session.private_data_from and self.policy.deny_lethal_trifecta:
            return Decision(
                Verdict.DENY,
                [
                    "data-flow: untrusted input "
                    f"({', '.join(sorted(set(session.tainted_by)))}) + private data "
                    f"({', '.join(sorted(set(session.private_data_from)))}) + egress tool"
                ],
                100,
                aid,
                tool_name,
            )
        if tainted and tool.on_tainted != "allow":
            msg = f"data-flow: session tainted by {', '.join(sorted(set(session.tainted_by)))}"
            if tool.on_tainted == "deny":
                return Decision(Verdict.DENY, [msg], 100, aid, tool_name)
            reasons.append(msg)
            score += 25
            escalate = True

        if tool.require_approval:
            reasons.append(f"risk tier {tool.risk} requires human approval")
            escalate = True

        anomaly = None
        if self.anomaly is not None:
            anomaly = self.anomaly.score(aid, session.last_tool, tool_name)
            if anomaly is not None and anomaly > self.policy.anomaly_threshold:
                prev = session.last_tool or "<start>"
                reasons.append(f"behaviour: transition {prev} -> {tool_name} is unusual (surprisal {anomaly:.2f} > {self.policy.anomaly_threshold})")
                score += 20
                escalate = True

        score = min(score, 100)
        if escalate:
            return Decision(Verdict.REQUIRE_APPROVAL, reasons, score, aid, tool_name, anomaly=anomaly)
        return Decision(Verdict.ALLOW, reasons or ["all checks passed"], score, aid, tool_name, anomaly=anomaly)

    def _budget_violation(self, session: SessionState, agent_id: str, tool_name: str) -> str | None:
        budget = self.policy.agents[agent_id].budget
        tool = self.policy.tools[tool_name]
        now = self.clock()
        while session.window and now - session.window[0] > 60:
            session.window.popleft()
        if len(session.window) >= budget.rate_per_minute:
            return f"budget: rate limit {budget.rate_per_minute}/min exceeded"
        if session.calls >= budget.max_calls_per_session:
            return f"budget: session call limit {budget.max_calls_per_session} reached"
        if session.cost_usd + tool.cost_usd > budget.max_cost_usd + 1e-9:
            return f"budget: session cost limit ${budget.max_cost_usd:.2f} would be exceeded"
        return None

    def _commit(self, session_id: str, tool_name: str) -> None:
        """Apply side effects of an executed call to session state."""
        s = self._sessions[session_id]
        tool = self.policy.tools[tool_name]
        s.calls += 1
        s.cost_usd += tool.cost_usd
        s.window.append(self.clock())
        if tool.output_trust == "untrusted":
            s.tainted_by.append(tool_name)
        if tool.data_class == "private":
            s.private_data_from.append(tool_name)
        s.last_tool = tool_name

    def _log(self, kind: str, session_id: str, tool: str, args: dict[str, Any], d: Decision, **extra) -> None:
        self.audit.append(
            {
                "ts": round(self.clock(), 3),
                "event": kind,
                "session_id": session_id,
                "agent_id": d.agent_id,
                "tool": tool,
                "arg_keys": sorted(args),
                "args_sha256": digest_args(args),
                "verdict": d.verdict.value,
                "reasons": d.reasons,
                "risk_score": d.risk_score,
                "approval_id": d.approval_id,
                **extra,
            }
        )
