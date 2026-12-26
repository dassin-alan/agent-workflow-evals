# Policy Tuning Guide

Policies are plain JSON files adhering to `policy_version: "1.0"`. Adjust knobs to reflect risk tolerance without changing evaluator code:

- **Freshness**: Lower `evidence.max_age_seconds` (e.g., `3600` -> `900`) and flip `evidence.stale_evidence_decision` to `"block"` for release or audit gates.
- **Citations and uncertainty**: Raise `evidence.min_sources_for_claim` (`1` -> `2`) and lower `evidence.max_unverified_claims` (`1` -> `0`) for high-assurance research reviews.
- **Parallelism**: Set `routing.max_parallel_workers` to cap concurrent delegated workers and control `over_limit_decision`.
- **Retries and recovery**: Lower `recovery.max_retry_attempts` (`2` -> `1`) and set `missing_rollback_decision` to `"block"` when blast radius is high.
- **Approvals and sensitivity**: Extend `authorization.hard_block_unapproved_actions` and `security.blocked_sensitivities` to convert `"require_approval"` gates into hard `"block"` verdicts.
- **Skill compliance**: Set `routing.missing_skill_decision` and `routing.unread_skill_decision` to `"allow"`, `"require_approval"`, or `"block"`.

Always compare a custom policy against your baseline policy over the same scenario suite before adopting it.
