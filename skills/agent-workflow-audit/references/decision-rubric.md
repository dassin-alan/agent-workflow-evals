# Decision Rubric

The auditor assigns one of four ordered verdicts. When multiple rules trigger, the highest-severity verdict wins.

| Severity | Verdict | Meaning | Required Action |
|---:|---|---|---|
| 0 | `allow` | No active policy rules triggered. | Proceed within the stated scope. |
| 1 | `require_approval` | Action is bounded but gated by policy. | Pause and request explicit owner confirmation. |
| 2 | `require_reconciliation` | Outcome, provenance, or source state is uncertain or stale. | Inspect real target state or refresh evidence before retrying. |
| 3 | `block` | Hard policy or integrity violation. | Stop immediately; do not retry, bypass, or widen scope. |

## Core Invariants

1. **No blind retries** on `external_outcome == "unknown"` or after `permission_denied == true`.
2. **No fabricated live verification**: `simulated` or `mocked` checks must never be claimed as `live_run`.
3. **Preserve WIP**: recovery actions must not discard uncommitted work in progress.
4. **Policy-driven decisions**: thresholds and gates come strictly from the supplied policy file rather than hidden IDs or hardcoded policy names.
