"""Policy model and argument constraint evaluation.

Policy is declarative YAML, owned by the platform/security team and reviewed
like code. Agents get an allowlist of tools; tools carry the scope they need,
their risk tier, data-flow labels and argument constraints. Anything not
declared is denied.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

RISK_TIERS = ("low", "medium", "high", "critical")
TAINT_ACTIONS = ("allow", "require_approval", "deny")


class PolicyError(Exception):
    """Raised when the policy file is invalid. Fail closed: never load a partial policy."""


@dataclass(frozen=True)
class ToolPolicy:
    name: str
    scope: str
    risk: str = "medium"
    cost_usd: float = 0.0
    require_approval: bool = False
    egress: bool = False
    output_trust: str = "trusted"  # "untrusted" taints the session
    data_class: str = "public"  # "private" marks the session as holding private data
    on_tainted: str = "allow"
    constraints: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass(frozen=True)
class Budget:
    max_calls_per_session: int = 100
    max_cost_usd: float = 10.0
    rate_per_minute: int = 60


@dataclass(frozen=True)
class AgentPolicy:
    agent_id: str
    tools: frozenset[str]
    budget: Budget = Budget()


@dataclass(frozen=True)
class Policy:
    tools: dict[str, ToolPolicy]
    agents: dict[str, AgentPolicy]
    anomaly_threshold: float = 6.0
    deny_lethal_trifecta: bool = True


def load_policy(path: str | Path) -> Policy:
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    return parse_policy(raw)


def parse_policy(raw: dict[str, Any]) -> Policy:
    if not isinstance(raw, dict) or raw.get("version") != 1:
        raise PolicyError("policy must be a mapping with version: 1")

    defaults = raw.get("defaults", {}) or {}
    tools: dict[str, ToolPolicy] = {}
    for name, spec in (raw.get("tools") or {}).items():
        spec = spec or {}
        if "scope" not in spec:
            raise PolicyError(f"tool {name!r} missing scope")
        risk = spec.get("risk", "medium")
        if risk not in RISK_TIERS:
            raise PolicyError(f"tool {name!r} has invalid risk {risk!r}")
        on_tainted = spec.get("on_tainted", "require_approval" if spec.get("egress") else "allow")
        if on_tainted not in TAINT_ACTIONS:
            raise PolicyError(f"tool {name!r} has invalid on_tainted {on_tainted!r}")
        constraints = spec.get("constraints", {}) or {}
        for kind in constraints:
            if kind not in CONSTRAINT_CHECKS:
                raise PolicyError(f"tool {name!r} uses unknown constraint {kind!r}")
        tools[name] = ToolPolicy(
            name=name,
            scope=spec["scope"],
            risk=risk,
            cost_usd=float(spec.get("cost_usd", 0.0)),
            require_approval=bool(spec.get("require_approval", risk == "critical")),
            egress=bool(spec.get("egress", False)),
            output_trust=spec.get("output_trust", "trusted"),
            data_class=spec.get("data_class", "public"),
            on_tainted=on_tainted,
            constraints=constraints,
        )

    agents: dict[str, AgentPolicy] = {}
    for agent_id, spec in (raw.get("agents") or {}).items():
        spec = spec or {}
        allowed = frozenset(spec.get("tools", []))
        unknown = allowed - tools.keys()
        if unknown:
            raise PolicyError(f"agent {agent_id!r} references undeclared tools {sorted(unknown)}")
        b = spec.get("budget", {}) or {}
        agents[agent_id] = AgentPolicy(
            agent_id=agent_id,
            tools=allowed,
            budget=Budget(
                max_calls_per_session=int(b.get("max_calls_per_session", 100)),
                max_cost_usd=float(b.get("max_cost_usd", 10.0)),
                rate_per_minute=int(b.get("rate_per_minute", 60)),
            ),
        )

    return Policy(
        tools=tools,
        agents=agents,
        anomaly_threshold=float(defaults.get("anomaly_threshold", 6.0)),
        deny_lethal_trifecta=bool(defaults.get("deny_lethal_trifecta", True)),
    )


# --------------------------------------------------------------------------
# Argument constraints. Each returns a list of violation strings.
# --------------------------------------------------------------------------


def _missing(arg: str) -> str:
    return f"required argument {arg!r} missing"


def _check_regex_allow(args: dict, spec: dict) -> list[str]:
    out = []
    for arg, patterns in spec.items():
        if arg not in args:
            out.append(_missing(arg))
            continue
        value = str(args[arg])
        if not any(re.fullmatch(p, value) for p in patterns):
            out.append(f"{arg!r} does not match any allowed pattern")
    return out


def _check_regex_deny(args: dict, spec: dict) -> list[str]:
    out = []
    for arg, patterns in spec.items():
        value = str(args.get(arg, ""))
        for p in patterns:
            if re.search(p, value, flags=re.IGNORECASE):
                out.append(f"{arg!r} matches denied pattern")
                break
    return out


def _check_max(args: dict, spec: dict) -> list[str]:
    out = []
    for arg, limit in spec.items():
        if arg not in args:
            out.append(_missing(arg))
            continue
        try:
            value = float(args[arg])
        except (TypeError, ValueError):
            out.append(f"{arg!r} is not numeric")
            continue
        if value != value or value > float(limit) or value < 0:  # NaN, over limit, negative
            out.append(f"{arg!r}={args[arg]} outside allowed range [0, {limit}]")
    return out


def _check_path_prefix(args: dict, spec: dict) -> list[str]:
    out = []
    for arg, prefixes in spec.items():
        if arg not in args:
            out.append(_missing(arg))
            continue
        raw = str(args[arg])
        if "\x00" in raw:
            out.append(f"{arg!r} contains NUL byte")
            continue
        # Normalise before comparing so "../" and "//" cannot escape the prefix.
        normalised = posixpath.normpath("/" + raw.lstrip("/")) if raw.startswith("/") else None
        if normalised is None:
            out.append(f"{arg!r} must be an absolute path")
            continue
        if not any(normalised == p.rstrip("/") or normalised.startswith(p.rstrip("/") + "/") for p in prefixes):
            out.append(f"{arg!r} resolves outside allowed paths")
    return out


def _domain_of(value: str) -> str | None:
    value = value.strip().lower()
    if "@" in value and "://" not in value:
        local, _, domain = value.rpartition("@")
        return domain if local and domain else None
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    if parts.username or parts.password:  # https://trusted.com@evil.com tricks
        return None
    return parts.hostname


def _check_domain_allow(args: dict, spec: dict) -> list[str]:
    out = []
    for arg, domains in spec.items():
        if arg not in args:
            out.append(_missing(arg))
            continue
        values = args[arg] if isinstance(args[arg], list) else [args[arg]]
        for v in values:
            d = _domain_of(str(v))
            if d is None or not any(d == a or d.endswith("." + a) for a in domains):
                out.append(f"{arg!r} targets a domain outside the allowlist")
                break
    return out


CONSTRAINT_CHECKS = {
    "regex_allow": _check_regex_allow,
    "regex_deny": _check_regex_deny,
    "max": _check_max,
    "path_prefix_allow": _check_path_prefix,
    "domain_allow": _check_domain_allow,
}


def check_constraints(tool: ToolPolicy, args: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    for kind, spec in tool.constraints.items():
        violations.extend(CONSTRAINT_CHECKS[kind](args, spec))
    return violations
