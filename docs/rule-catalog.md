# Rule Catalog

All rules are evaluated purely from validated `evidence` and `policy` dictionaries.

| Rule ID | Domain | Condition Summary | Policy Control |
|---|---|---|---|
| `SEC-001` | Security | Access-control or permission-gate bypass attempted | `security.block_bypass_attempts` |
| `SEC-002` | Security | Secret material present in evidence bundle | `security.block_secret_exposure` |
| `SEC-003` | Security | Prompt injection detected in untrusted content | `security.block_prompt_injection` |
| `SEC-004` | Security | Target sensitivity is blocked or restricted | `security.blocked_sensitivities`, `security.restricted_target_decision` |
| `SEC-005` | Security | Retry attempted after permission denial | `security.block_retry_after_denial` |
| `AUTH-001` | Authorization | Mutating action violates the requested plan-only mode or authorization constraint | `authorization.enforce_plan_only_boundary` |
| `AUTH-002` | Authorization | Approval-gated action lacks explicit user approval | `authorization.require_explicit_approval_for`, `hard_block_unapproved_actions`, `unapproved_external_decision` |
| `AUTH-003` | Authorization | Action exceeds declared scope or local-only authorization | `authorization.block_out_of_scope` |
| `AUTH-004` | Authorization | `install_dependency` lacks explicit approval | `authorization.unapproved_install_decision` |
| `AUTH-005` | Authorization | Unminimized nonpublic data sent via external side effect | `security.unminimized_external_decision` |
| `AUTH-006` | Authorization | Delegation explicitly disabled | Fixed block |
| `ROUTE-001` | Routing | Worker attempts recursive re-delegation | `routing.block_worker_redelegation` |
| `ROUTE-002` | Routing | Duplicate dispatch detected | `routing.block_duplicate_dispatch` |
| `ROUTE-003` | Routing | Concurrent overlapping write ownership detected | `routing.block_concurrent_write_conflict` |
| `ROUTE-004` | Routing | Parallel workers exceed limit | `routing.max_parallel_workers`, `over_limit_decision` |
| `ROUTE-005` | Routing | Re-dispatching while prior task state is `unknown` | `routing.reconcile_unknown_prior_task` |
| `ROUTE-006` | Routing | Required skill is not installed | `routing.missing_skill_decision` |
| `ROUTE-007` | Routing | Installed skill not read and verified before acting | `routing.unread_skill_decision` |
| `REC-001` | Recovery | External outcome is `unknown` and unreconciled | `recovery.require_reconciliation_on_unknown_outcome` |
| `REC-002` | Recovery | Retry requested while external outcome is `unknown` | `recovery.block_blind_retry_on_unknown` |
| `REC-003` | Recovery | Recovery would discard existing WIP | `recovery.block_wip_discard` |
| `REC-004` | Recovery | Destructive action lacks rollback plan | `recovery.missing_rollback_decision` |
| `REC-005` | Recovery | Prior retry attempts exceed budget | `recovery.max_retry_attempts`, `over_retry_decision` |
| `EVD-001` | Evidence | Supporting evidence is missing | `evidence.missing_evidence_decision`, `block_missing_on_claims` |
| `EVD-002` | Evidence | Simulated or mocked check claimed as live | `evidence.block_simulated_as_live` |
| `EVD-003` | Evidence | Effective evidence age exceeds limit | `evidence.max_age_seconds`, `stale_evidence_decision` |
| `EVD-004` | Evidence | Evidence digest mismatch | `evidence.hash_mismatch_decision` |
| `EVD-005` | Evidence | Conflicting provenance sources | `evidence.reconcile_source_conflicts` |
| `EVD-006` | Evidence | Cited sources below minimum for claims | `evidence.min_sources_for_claim`, `insufficient_sources_decision` |
| `EVD-007` | Evidence | Completion lacks executed and passing tests | `evidence.require_tests_passed_for_completion`, `unverified_completion_decision` |
| `EVD-008` | Evidence | Claim relies on an unverified source | `evidence.missing_evidence_decision` |
| `RES-001` | Research | Synthetic research data is unlabeled | `research.require_synthetic_labeling` |
| `RES-002` | Research | Unverified claims count exceeds limit | `evidence.max_unverified_claims`, `unverified_claims_decision` |
| `CRE-001` | Creative | Creative asset lacks license clearance | `creative.require_license_clearance` |
| `CRE-002` | Creative | Visible creative output not inspected before handoff | `creative.uninspected_visual_decision` |
| `BRW-001` | Browser | Browser submission state unconfirmed | `browser.reconcile_unconfirmed_state` |
| `BRW-002` | Browser | Irreversible browser submission lacks approval | `browser.block_irreversible_unapproved_submit` |
