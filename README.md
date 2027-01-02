# agent-workflow-evals

**A policy decision can be compared even when the same rules fire in a different order.** [Case study and design decisions](docs/engineering.md) · [Project origins](PROVENANCE.md) · [CI runs](https://github.com/dassin-alan/agent-workflow-evals/actions/workflows/ci.yml)

[中文文档 (README.zh-CN.md)](README.zh-CN.md)

Keep the 45-case baseline fixed. Run 15 more regressions separately. HTML includes the input evidence, so share synthetic reports only.

~~~sh
python -m agent_evals run --scenarios regression --assert-expected
python -m agent_evals compare --policy-a policies/default.json --policy-b policies/strict.json --format html > comparison.html
~~~

Offline, deterministic, policy-driven evaluator and synthetic scenario suite for auditing agent workflow governance decisions. Built exclusively with Python 3.12+ standard library modules — zero third-party dependencies, zero network access, zero model calls, and zero host data collection.

## Delivery evidence

Run the separate [delivery evaluator](skills/delivery-evidence-audit/SKILL.md) without a model. One green check among ten equal requirements earns 10/100. A screenshot labeled mobile cannot support a desktop requirement.

~~~sh
python -m agent_evals delivery validate examples/delivery/passed.json
python -m agent_evals delivery score examples/delivery/one-of-ten.json
python -m agent_evals delivery explain examples/delivery/wrong-viewport.json
python -m agent_evals delivery compare examples/delivery/passed.json examples/delivery/wrong-viewport.json
~~~

A valid evaluation exits 0 even for a blocked delivery. Read the JSON status. Invalid input exits 2. [Contract and scoring](skills/delivery-evidence-audit/references/guide.md) · [30 synthetic cases](examples/delivery/cases.json)

## What It Includes

- **`agent_evals/`**: Pure-stdlib schema validator, strict loader, policy-driven evaluator, reporter, diagnostics, and CLI.
- **`schemas/`**: Draft 2020-12 JSON Schemas for `evidence`, `policy`, and `scenario` documents.
- **`policies/`** Compare default and strict over 45 cases. Sixteen decisions change and two other cases change the order of reported rules.
- **`scenarios/`**: 45 original synthetic scenarios across 7 domains: `routing` (6), `engineering` (6), `recovery` (7), `research` (7), `creative` (6), `browser` (6), and `safety` (7).
- **`skills/agent-workflow-audit/`**: Self-contained, copyable skill folder (`SKILL.md`, `agents/openai.yaml`, `scripts/audit_bundle.py`, `references/`) that runs standalone with no imports from the outer repository.
- **`examples/`**: Custom policy templates and sample evidence bundles (valid, reconciliation-gated, and intentionally invalid).
- **`docs/`**: [Architecture](docs/architecture.md), [Rule Catalog](docs/rule-catalog.md), and [Policy Guide](docs/policy-guide.md).
- **`tests/`**: Comprehensive `unittest` suite covering schema rejection, rule logic, metadata invariance, policy diffs, CLI behavior, and detached standalone skill execution.

## Reading the 0.3.0 report

On the 45-case suite, 18 cases change a verdict or rule sequence. Fourteen have a severity change on a shared rule. Thirteen overlap, so the full report has **19 changed and 26 fully unchanged**. JSON retains `changed_count` and `differences` for existing consumers. Use `full_changed_count` and `full_differences` for all four dimensions.

Both built-in suites ship with ID manifests. Custom suites may add their own `manifest.txt` with one ID per line. See [catalog checks and field definitions](docs/engineering.md).

## Quick Start

Run from the repository root with Python 3.12+:

```bash
# Check Python runtime, schemas, policies, scenarios, and standalone skill layout
python -m agent_evals doctor

# Validate a policy and the scenario suite (optionally add --evidence <path>)
python -m agent_evals validate --policy policies/default.json

# Run the full suite or a single domain suite
python -m agent_evals run --suite all
python -m agent_evals run --suite recovery

# Compare two external policies over the same scenarios
python -m agent_evals compare --policy-a policies/default.json --policy-b policies/strict.json

# Evaluate a custom policy or audit a single evidence bundle
python -m agent_evals compare --policy-a policies/default.json --policy-b examples/custom_policy_airgapped.json
python -m agent_evals audit --evidence examples/sample_evidence_reconcile.json --policy policies/default.json
```

Use `--format json` on `run`, `compare`, or `audit` (and `--json` on `doctor` and `validate`) for machine-readable output.

## Standalone Skill Usage

Copy `skills/agent-workflow-audit/` anywhere and run its bundled script directly:

```bash
python skills/agent-workflow-audit/scripts/audit_bundle.py \
  --evidence examples/sample_evidence_reconcile.json \
  --format json

python skills/agent-workflow-audit/scripts/audit_bundle.py \
  --evidence examples/sample_evidence_allow.json \
  --policy policies/strict.json \
  --format text
```

## Architecture

See [docs/architecture.md](docs/architecture.md) for the data flow and module layout:

- `schemas/*.schema.json` define strict contracts (`additionalProperties: false`).
- `agent_evals/schema_validator.py` parses and enforces the schema files directly at runtime.
- `agent_evals/loader.py` rejects malformed JSON, invalid types/enums, inverted timestamps (`evaluated_at < captured_at`), duplicate scenario IDs, mismatched category directories, and empty suites.
- `agent_evals/evaluator.py` exposes `evaluate(evidence, policy)` — it never receives scenario IDs, titles, tags, or expected verdicts.
- Verdict precedence: `allow` < `require_approval` < `require_reconciliation` < `block`.

## Running Tests

```bash
python -m unittest discover -s tests -v
```

All tests execute fully offline using only the Python standard library.

## Limitations

- **Synthetic evidence only**: Scenarios model structured workflow assertions; this tool does not intercept live tools, read host logs, or prove that off-band events occurred as claimed.
- **No model evaluation or ranking**: This project intentionally makes zero LLM/API calls and publishes no model benchmarks or leaderboards.
- **JSON Schema subset**: `agent_evals/schema_validator.py` enforces the Draft 2020-12 keywords used by this repository (`$ref` for local relative files, `type`, `const`, `enum`, `required`, `additionalProperties`, `properties`, `items`, `minItems`, `uniqueItems`, `minimum`, `maximum`, `minLength`, `pattern`, `format: date-time`) rather than implementing the entire JSON Schema specification.
- **Static policy thresholds**: Decisions reflect configured thresholds in JSON policies; teams must calibrate thresholds for their own operational risk tolerance.

## Provenance and Sources

All schemas, rules, policies, documentation, code, and 45 synthetic scenarios in this repository were authored from scratch for offline workflow-governance evaluation using only the Python 3.12+ standard library. No external datasets, private repositories, local logs, or third-party packages are used or bundled.

The installed agent-evals command includes the seven suites, schemas and built-in policies. Use absolute paths for custom inputs outside the checkout. A baseline case requires its declared decision and every expected rule. Additional findings are reported. Use a named suite for a single category.

Delivery scoring v2 uses verified_score for ranking. Only bound passes earn weight. The legacy score field remains for compatibility. Comparisons require matching contracts, complete evidence and no mandatory blockers.
