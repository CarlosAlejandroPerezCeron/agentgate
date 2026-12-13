"""HTTP decision point (PDP). Agent runtimes / MCP proxies call it before executing a tool.

    AGENTGATE_SECRET=... AGENTGATE_POLICY=examples/policy.yaml \
    AGENTGATE_MODEL=examples/model.json uvicorn agentgate.server:app

The agent token travels in the Authorization header; approvals use a separate
operator credential so an agent holding its own token can never resolve them.
"""

from __future__ import annotations

import hmac
import os
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from .anomaly import AnomalyModel
from .audit import AuditLog
from .engine import Gateway, Verdict


class ToolCall(BaseModel):
    session_id: str = Field(min_length=1, max_length=128)
    tool: str = Field(min_length=1, max_length=128)
    args: dict[str, Any] = Field(default_factory=dict)


class ApprovalIn(BaseModel):
    approver: str = Field(min_length=1, max_length=128)
    approved: bool


def build_gateway() -> Gateway:
    from .policy import load_policy

    secret = os.environ.get("AGENTGATE_SECRET", "")
    if len(secret) < 32:
        raise RuntimeError("AGENTGATE_SECRET must be set (>= 32 chars)")
    model_path = os.environ.get("AGENTGATE_MODEL")
    return Gateway(
        load_policy(os.environ.get("AGENTGATE_POLICY", "examples/policy.yaml")),
        secret.encode(),
        AnomalyModel.load(model_path) if model_path else None,
        AuditLog(os.environ.get("AGENTGATE_AUDIT", "audit.jsonl")),
    )


def create_app(gateway: Gateway | None = None, operator_key: str | None = None) -> FastAPI:
    app = FastAPI(title="agentgate", version="0.1.0")
    gw = gateway or build_gateway()
    op_key = operator_key if operator_key is not None else os.environ.get("AGENTGATE_OPERATOR_KEY", "")

    def bearer(authorization: str = Header(default="")) -> str:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise HTTPException(401, "missing bearer token")
        return token

    def operator(x_operator_key: str = Header(default="")) -> None:
        if not op_key or not hmac.compare_digest(x_operator_key, op_key):
            raise HTTPException(403, "operator credential required")

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/authorize")
    def authorize(call: ToolCall, token: str = Depends(bearer)) -> dict[str, Any]:
        d = gw.evaluate(token, call.session_id, call.tool, call.args)
        # 200 for every decision: the verdict is data, not a transport error.
        return d.to_dict()

    @app.post("/v1/approvals/{approval_id}", dependencies=[Depends(operator)])
    def approve(approval_id: str, body: ApprovalIn) -> dict[str, Any]:
        return gw.resolve_approval(approval_id, body.approver, body.approved).to_dict()

    @app.get("/v1/sessions/{session_id}", dependencies=[Depends(operator)])
    def session(session_id: str) -> dict[str, Any]:
        s = gw.session(session_id)
        if s is None:
            raise HTTPException(404, "unknown session")
        return {
            "agent_id": s.agent_id,
            "calls": s.calls,
            "cost_usd": round(s.cost_usd, 4),
            "tainted_by": sorted(set(s.tainted_by)),
            "private_data_from": sorted(set(s.private_data_from)),
            "last_tool": s.last_tool,
        }

    app.state.gateway = gw
    app.state.verdicts = [v.value for v in Verdict]
    return app


def __getattr__(name: str):  # lazy app so importing the module never needs env vars
    if name == "app":
        return create_app()
    raise AttributeError(name)
