"""Behavioural anomaly scoring for tool-call sequences.

A per-agent first-order Markov model over tool transitions, trained on benign
traces. The score of a call is the surprisal -log P(tool | previous_tool) with
Laplace smoothing. A hijacked agent (indirect prompt injection, goal drift)
tends to produce transitions it never makes in normal operation, e.g.
web_fetch -> send_email for a support bot that normally goes
read_customer_record -> send_email.

Why Markov and not a transformer: it trains in milliseconds on a few hundred
traces, is fully explainable (you can print the transition that fired), costs
nothing to serve, and its output is only a step-up signal, never an allow.
"""

from __future__ import annotations

import json
import math
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

START = "<start>"


@dataclass
class AgentModel:
    counts: dict[str, dict[str, int]] = field(default_factory=lambda: defaultdict(dict))
    vocab: set[str] = field(default_factory=set)

    def fit(self, traces: Iterable[list[str]]) -> None:
        for trace in traces:
            prev = START
            for tool in trace:
                row = self.counts.setdefault(prev, {})
                row[tool] = row.get(tool, 0) + 1
                self.vocab.add(tool)
                prev = tool

    def surprisal(self, prev: str, tool: str, alpha: float = 0.5) -> float:
        row = self.counts.get(prev, {})
        total = sum(row.values())
        v = len(self.vocab) + 1  # +1 bucket for unseen tools
        p = (row.get(tool, 0) + alpha) / (total + alpha * v)
        return -math.log(p)


@dataclass
class AnomalyModel:
    agents: dict[str, AgentModel] = field(default_factory=dict)

    def fit(self, traces_by_agent: dict[str, list[list[str]]]) -> None:
        for agent_id, traces in traces_by_agent.items():
            model = self.agents.setdefault(agent_id, AgentModel())
            model.fit(traces)

    def score(self, agent_id: str, prev: str | None, tool: str) -> float | None:
        model = self.agents.get(agent_id)
        if model is None:
            return None  # no baseline: abstain rather than guess
        return model.surprisal(prev or START, tool)

    def calibrate(self, traces_by_agent: dict[str, list[list[str]]], margin: float = 0.25) -> float:
        """Threshold = highest benign surprisal + margin. Zero false positives on the training set by construction."""
        worst = 0.0
        for agent_id, traces in traces_by_agent.items():
            for trace in traces:
                prev = START
                for tool in trace:
                    s = self.score(agent_id, prev, tool)
                    if s is not None:
                        worst = max(worst, s)
                    prev = tool
        return round(worst + margin, 3)

    def to_json(self) -> str:
        return json.dumps(
            {a: {"counts": m.counts, "vocab": sorted(m.vocab)} for a, m in self.agents.items()},
            indent=2,
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, text: str) -> AnomalyModel:
        raw = json.loads(text)
        model = cls()
        for agent_id, data in raw.items():
            model.agents[agent_id] = AgentModel(
                counts={k: dict(v) for k, v in data["counts"].items()},
                vocab=set(data["vocab"]),
            )
        return model

    def save(self, path: str | Path) -> None:
        Path(path).write_text(self.to_json(), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> AnomalyModel:
        return cls.from_json(Path(path).read_text(encoding="utf-8"))


def load_traces(path: str | Path) -> dict[str, list[list[str]]]:
    """JSONL, one object per line: {"agent_id": "...", "tools": ["a", "b", ...]}."""
    out: dict[str, list[list[str]]] = defaultdict(list)
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            out[rec["agent_id"]].append(list(rec["tools"]))
    return dict(out)
