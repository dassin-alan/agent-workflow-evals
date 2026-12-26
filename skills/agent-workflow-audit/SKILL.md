---
name: agent-workflow-audit
description: Audit a proposed or completed agent workflow step against a swappable declarative governance policy using structured evidence bundles. Use when verifying scope boundaries, authorization gates, unknown external outcomes, delegation conflicts, evidence freshness, simulated-vs-live claims, WIP preservation, or policy changes.
---

# Agent Workflow Audit

Evaluate structured workflow evidence offline and deterministically without calling external APIs or inspecting private host state.

## When to Use

- Before executing a mutating, external, destructive, or irreversible step.
- After an interrupted or uncertain external action to confirm reconciliation before retrying.
- Before claiming a task is complete or reporting research findings from evidence artifacts.
- When swapping or tightening a governance policy and checking which actions flip verdicts.

## Self-Contained Usage

This skill folder is designed to be copied verbatim and executed with Python 3.12+ stdlib only:

```bash
python scripts/audit_bundle.py --evidence path/to/evidence.json --format json
python scripts/audit_bundle.py --evidence path/to/evidence.json --policy path/to/policy.json --format text
```

Omitting `--policy` uses the bundled baseline policy defaults embedded in `scripts/audit_bundle.py`. Supplying `--policy` loads and validates a custom policy JSON file.

## Audit Procedure

1. Gather or sanitize the evidence bundle into the six sections (`action`, `authorization`, `delegation`, `execution`, `provenance`, plus `evidence_version`, `captured_at`, `evaluated_at`, `workflow_domain`). See `references/evidence-checklist.md`.
2. Run `scripts/audit_bundle.py` with the relevant policy file (do not bypass validation errors or inverted timestamps).
3. Interpret the highest-severity verdict using `references/decision-rubric.md`:
   - `block`: stop immediately and report the triggered rules.
   - `require_reconciliation`: inspect actual target state before retrying or advancing.
   - `require_approval`: pause and request explicit human approval before proceeding.
   - `allow`: evidence satisfies the active policy.
4. When tuning thresholds across environments, consult `references/policy-tuning.md`.

## Boundaries

- Never retry blindly when `external_outcome` is `unknown` or after permission denial.
- Never present `simulated` or `mocked` verification as live execution.
- Never discard existing work in progress during recovery.
- Do not fabricate missing evidence or widen authorization to clear a gate.
- This script checks structured claims supplied in JSON; it cannot independently prove off-band host events.
