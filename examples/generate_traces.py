"""Generate synthetic benign tool-call traces for the reference agents.

In production replace this with traces exported from your agent runtime
(OpenTelemetry spans, LangGraph/LangSmith runs, Bedrock Agents traces, MCP logs).
Deterministic seed so the committed model is reproducible.
"""

import json
import random
import sys

WORKFLOWS = {
    "support-bot": [
        (["kb_search", "create_ticket"], 30),
        (["kb_search", "read_customer_record", "create_ticket"], 25),
        (["read_customer_record", "send_email"], 20),
        (["kb_search", "read_customer_record", "send_email"], 20),
        (["kb_search", "web_fetch", "create_ticket"], 15),
        (["kb_search", "web_fetch", "kb_search", "create_ticket"], 8),
        (["read_customer_record", "read_file", "send_email"], 6),
        (["kb_search", "read_file", "create_ticket"], 6),
        (["kb_search", "llm_summarize", "create_ticket"], 15),
        (["kb_search", "llm_summarize", "llm_summarize", "create_ticket"], 10),
        (["llm_summarize", "create_ticket"], 8),
        (["kb_search", "kb_search", "create_ticket"], 12),
        (["kb_search", "kb_search", "kb_search", "read_customer_record", "send_email"], 6),
    ],
    "finance-agent": [
        (["read_invoice", "transfer_funds"], 40),
        (["read_customer_record", "read_invoice", "transfer_funds"], 25),
        (["read_invoice", "read_customer_record", "transfer_funds"], 10),
        (["read_invoice"], 10),
    ],
    "devops-agent": [
        (["read_file", "run_shell"], 30),
        (["read_file", "read_file", "run_shell"], 15),
        (["read_logs", "read_file"], 25),
        (["read_logs", "read_logs", "read_file"], 10),
        (["read_file"], 10),
    ],
}


def main(n_per_agent: int = 300, seed: int = 7) -> None:
    rng = random.Random(seed)
    for agent, flows in WORKFLOWS.items():
        seqs, weights = zip(*flows, strict=True)
        for _ in range(n_per_agent):
            print(json.dumps({"agent_id": agent, "tools": list(rng.choices(seqs, weights)[0])}))


if __name__ == "__main__":
    main(*(int(a) for a in sys.argv[1:]))
