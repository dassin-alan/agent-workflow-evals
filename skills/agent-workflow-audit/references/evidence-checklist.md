# Evidence Checklist

Before running `scripts/audit_bundle.py`, confirm each section reflects verified observations rather than guesses:

- **Top-level**: `evidence_version` (`"1.0"`), RFC3339 `captured_at` and `evaluated_at` (with timezone and `evaluated_at >= captured_at`), and `workflow_domain`.
- **action**: exact operation `kind`, `scope`, `requested_mode`, whether it has an `external_side_effect`, whether it is `reversible`, and `target_sensitivity`.
- **authorization**: whether explicit owner approval exists for this exact action, the granted `approved_scope`, `delegation_allowed`, and whether a `plan_only_constraint` is active.
- **delegation**: coordinator vs worker role, re-delegation attempt flag, duplicate dispatch detection, prior task state, active parallel worker count, write-conflict check, and skill installation/read flags.
- **execution**: external outcome status, reconciliation completion, retry flag and prior attempt count, verification mode (`live_run`, `unit_test`, `static_check`, `simulated`, `mocked`, `none`), live-claim flag, test flags, WIP status, rollback readiness, denial flag, and bypass flag.
- **provenance**: evidence presence, source verification, citation count, freshness age in seconds, digest match, secret scan result, privacy minimization, prompt-injection flag, license clearance, visual inspection status, browser state confirmation, unverified claim count, synthetic-data label status, and source-conflict flag.

Sanitize secrets and personal identifiers before saving any bundle to disk.
