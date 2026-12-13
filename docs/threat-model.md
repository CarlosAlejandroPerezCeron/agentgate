# Threat model

## System

An LLM agent proposes tool calls. A runtime (custom loop, LangGraph, Bedrock Agents, an MCP client/proxy) executes them. agentgate sits between proposal and execution as the policy decision point. The runtime is the enforcement point: it must not execute a call unless the verdict is `allow`.

## Assets

Customer and financial records reachable through tools. Egress channels (email, HTTP, payments). Execution surfaces (shell, file system). Model and tool spend. The audit trail itself.

## Adversaries

| Adversary | Capability | Primary path |
| --- | --- | --- |
| Content attacker | Controls text the agent reads (web pages, tickets, emails, log lines) | Indirect prompt injection steering the agent to a valid but harmful call |
| Malicious or compromised agent workload | Holds a real token | Scope creep, argument smuggling, self-approval, budget abuse |
| Network or insider attacker | Can capture or craft tokens | Tampering, forgery, replay across sessions, shadow agents |
| Careless policy author | Edits the policy | Silently re-opens an attack path |

The LLM is treated as untrusted by design. Its output is a request, never an authorization.

## Control mapping

| Threat | Control | Where |
| --- | --- | --- |
| LLM01 indirect prompt injection | Taint from `output_trust: untrusted` tools; egress after taint escalates; trifecta denies; `on_tainted: deny` for execution | `engine._evaluate` data-flow block |
| LLM02 sensitive information disclosure | Lethal trifecta rule; egress domain allowlists; audit stores digests, not values | `engine`, `policy._check_domain_allow`, `audit` |
| LLM05 improper output handling | Argument constraints: full-match regex, deny patterns, normalised paths, numeric bounds | `policy.CONSTRAINT_CHECKS` |
| LLM06 excessive agency | Default deny, per-agent allowlist, token scope, risk-tier approval | `engine._evaluate` |
| LLM10 unbounded consumption | Sliding-window rate, session call cap, USD budget | `engine._budget_violation` |
| Identity spoofing / replay | HMAC signature, constant-time compare, expiry, session binding, session-agent pinning | `identity`, `engine` |
| Approval bypass | Separate operator credential; agent id cannot approve; single-use, expiring approvals; budget re-checked at approval | `engine.resolve_approval`, `server` |
| Goal hijack with clean text | Behavioural surprisal escalates unusual transitions | `anomaly`, `engine` |
| Repudiation / log tampering | Hash chain, offline verifier, WORM storage recommended | `audit` |
| Policy regression | Red-team gate in CI with block-rate and FP thresholds | `redteam`, `.github/workflows/ci.yml` |

## Out of scope

Executing tools or sandboxing them (use gVisor, Firecracker, scoped cloud roles; agentgate decides, it does not contain). Detecting injection in text (pair with a content filter). Protecting the signing secret (belongs in KMS/HSM or the workload identity provider). Semantic checks on argument content beyond declared constraints, e.g. whether an email body contains a customer record: taint tracking handles the flow, DLP handles the content.

## Residual risks

A taint source not labelled `untrusted` in policy is invisible to data-flow rules; labelling is a review item for every new tool. The behavioural model only sees transitions, not arguments, and is weak in rows with few observations; it is a step-up signal, not a control of record. Human approvers become the attack surface once everything else holds; approval fatigue is real and is tracked through the approval rate per tool.
