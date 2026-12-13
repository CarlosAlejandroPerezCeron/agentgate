# Design and trade-offs

## Decide, don't execute

agentgate is a PDP, not a proxy that runs tools. Keeping execution out keeps the blast radius small, the latency flat (one in-memory evaluation, no network hops in the library path) and the component easy to reason about. The cost is that the runtime must enforce the verdict. In practice you put the check inside the one function that dispatches tools, or in an MCP proxy, so there is a single choke point to review.

## Fixed, cheap-first pipeline

Identity and allowlist checks are O(1) dictionary lookups and kill most bad calls before regex or model work. Hard denies short-circuit. Soft signals accumulate into `require_approval`. Nothing downstream can upgrade a deny. That last rule is the important one: it means the ML component cannot be turned into a bypass, so it can be simple.

## Data-flow over content inspection

Classifying every argument for "is this exfiltration?" is expensive, noisy and evadable. Tracking where data came from is cheap and deterministic. Two labels per tool (`output_trust`, `data_class`) plus an `egress` flag cover the dominant indirect-injection incident pattern. Taint is session-scoped and monotonic; it never clears. That is conservative on purpose. If a workflow legitimately needs fetch-then-email, split it into two sessions with an explicit hand-off a human or a deterministic step controls.

Only executed calls change state. A denied `web_fetch` does not taint the session; a call parked for approval does not count against budget until approved. Budget is re-checked at approval time because the session may have moved on while the request waited.

## Why a Markov model

A transformer over traces would score better on paper. It would also need a GPU or a paid endpoint in the hot path, a feature pipeline, drift monitoring and an explanation story for every alert. A transition table answers "why did this fire" with one line, retrains in CI from committed traces, and the committed model is reproducible byte for byte. When the signal plateaus, the upgrade path is an n-gram or argument-aware model behind the same `score()` interface.

Known weakness: rows with few observations produce low surprisal for unseen tools because the smoothing mass is spread over a small total. Monitor per-row support and set a minimum support before trusting the score for that state.

## Audit without creating a new leak

Logging full arguments turns the audit log into the most sensitive dataset in the system. agentgate logs argument keys and a SHA-256 digest. Investigators can confirm "was this exact payload sent" by hashing a candidate; they cannot browse payloads. The chain proves order and integrity; WORM storage and periodic hash anchoring prove the file was not swapped wholesale.

## What breaks at scale and what to change

| Concern | Reference implementation | Production change |
| --- | --- | --- |
| Session state | In-process dict, single worker | Redis with per-session key TTL; Lua script for atomic budget check-and-commit |
| Approvals | In-process, TTL 10 min | Durable queue, approver identity from SSO, four-eyes for `critical`, approval-rate SLO per tool |
| Identity | HMAC shared secret | Verify SPIFFE SVIDs or OIDC tokens from the workload IdP; rotate keys with `kid` |
| Policy delivery | File on disk | Signed bundle from Git, hot reload with last-known-good fallback, version stamped in every audit record |
| Audit | Local JSONL | Stream to S3 Object Lock / immutable blob; hourly anchor of chain head |
| Observability | Audit only | OpenTelemetry metrics: decisions by verdict and reason, p99 latency, approval queue age, anomaly score distribution |
| Model lifecycle | Committed JSON | Retrain weekly from production allow-only traces, gate on red-team suite plus a holdout FP budget |

## Cost

The library path adds microseconds per call and no infrastructure. The server is a single small container; at thousands of decisions per second the dominant cost becomes the Redis round trip, not compute. The real FinOps win is the budget layer: per-session USD caps turn an agent loop bug from an open-ended bill into a bounded, alerting event.
