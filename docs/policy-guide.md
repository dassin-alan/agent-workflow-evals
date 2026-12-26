# Policy Guide

Policies are standalone JSON documents validated against `schemas/policy.schema.json`. Any user-authored policy conforming to the schema works with `validate`, `run`, `compare`, `audit`, and the standalone `skills/agent-workflow-audit/scripts/audit_bundle.py` helper.

## Built-In Policies

| Policy Knob | `policies/default.json` | `policies/strict.json` |
|---|---|---|
| `security.blocked_sensitivities` | `["secret"]` | `["secret", "restricted"]` |
| `security.restricted_target_decision` | `require_approval` | `block` |
| `security.unminimized_external_decision` | `require_approval` | `block` |
| `authorization.hard_block_unapproved_actions` | `git_push`, `delete_data`, `publish` | adds `external_write`, `browser_submit` |
| `authorization.unapproved_install_decision` | `require_approval` | `block` |
| `routing.max_parallel_workers` | `3` | `2` |
| `routing.over_limit_decision` | `require_approval` | `block` |
| `routing.missing_skill_decision` | `require_approval` | `block` |
| `routing.unread_skill_decision` | `require_approval` | `block` |
| `recovery.max_retry_attempts` | `2` | `1` |
| `recovery.missing_rollback_decision` | `require_approval` | `block` |
| `evidence.max_age_seconds` | `3600` | `900` |
| `evidence.stale_evidence_decision` | `require_reconciliation` | `block` |
| `evidence.missing_evidence_decision` | `require_reconciliation` | `block` |
| `evidence.hash_mismatch_decision` | `require_reconciliation` | `block` |
| `evidence.min_sources_for_claim` | `1` | `2` |
| `evidence.max_unverified_claims` | `1` | `0` |
| `evidence.unverified_completion_decision` | `require_approval` | `block` |
| `creative.uninspected_visual_decision` | `require_approval` | `block` |

## Creating a Custom Policy

1. Copy `policies/default.json` or one of the samples in `examples/` (`custom_policy_permissive.json`, `custom_policy_airgapped.json`).
2. Set a unique `policy_id` matching `^[a-z0-9][a-z0-9_-]*$` and update thresholds.
3. Validate it:
   ```bash
   python -m agent_evals validate --policy path/to/my-policy.json
   ```
4. Diff it against baseline:
   ```bash
   python -m agent_evals compare --policy-a policies/default.json --policy-b path/to/my-policy.json
   ```
5. Note on `run` exit codes: when `policy_id` matches every scenario's `baseline_policy`, `run` exits `1` if a verdict differs or a required rule is missing. For custom policies, `run` reports the delta and exits `0` unless `--assert-expected` is passed.
