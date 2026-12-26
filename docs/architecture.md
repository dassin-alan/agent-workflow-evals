# Architecture

`agent-workflow-evals` separates **facts**, **policy**, **rules**, and **scenarios** so governance decisions remain transparent, reproducible, and free of hidden heuristics.

```text
schemas/{evidence,policy,scenario}.schema.json
        |
        v
  schema_validator.py  --->  loader.py (rejects invalid inputs, bad timestamps, dup IDs, empty suites)
                                  |
                  +---------------+---------------+
                  |                               |
          evidence bundle                    policy JSON
                  |                               |
                  +---------------+---------------+
                                  v
                            evaluator.py
         (pure function: evaluate(evidence, policy) -> EvaluationResult)
                                  |
                                  v
                            reporter.py  --->  cli.py (text / JSON)
```

## Design Guarantees

1. **Strict input isolation**: `evaluate(evidence, policy)` accepts only validated `evidence` and `policy` dictionaries. Scenario identifiers, titles, tags, and declared expected verdicts are never passed into the evaluator.
2. **Externalized policy knobs**: Thresholds (evidence age, citation count, unverified claims, retry budget, parallel worker limit) and gate severities (`allow`, `require_approval`, `require_reconciliation`, `block`) live exclusively in JSON policy files.
3. **Ordered severity aggregation**: When multiple rules trigger, the highest-severity verdict wins (`allow` < `require_approval` < `require_reconciliation` < `block`).
4. **Timestamp-aware staleness**: Evidence freshness uses `max(provenance.freshness_seconds, evaluated_at - captured_at)` so stale timestamps cannot be masked by a low self-reported age field.
5. **Standalone skill portability**: `skills/agent-workflow-audit/scripts/audit_bundle.py` duplicates zero repository imports and runs from any directory after copying `skills/agent-workflow-audit/`.

## Module Responsibilities

- `agent_evals/models.py`: Immutable dataclasses (`RuleFinding`, `EvaluationResult`, `ScenarioCase`, `ComparisonEntry`) and severity map.
- `agent_evals/schema_validator.py`: Pure-stdlib JSON Schema Draft 2020-12 subset validator with local `$ref`, `bool`-vs-`int` separation, RFC3339 parsing, and unique-item checks.
- `agent_evals/loader.py`: Strict JSON loading, schema verification, timestamp ordering check, duplicate-ID detection, category/directory match, and empty-suite rejection.
- `agent_evals/evaluator.py`: Deterministic rule evaluation, suite execution, and policy diffing.
- `agent_evals/reporter.py`: Human-readable text and machine-readable JSON output formatters.
- `agent_evals/doctor.py`: Repository-local self-diagnostics (Python version, schemas, policies, scenario count, skill layout).
- `agent_evals/cli.py`: `argparse` CLI wiring (`doctor`, `validate`, `run`, `compare`, `audit`).
