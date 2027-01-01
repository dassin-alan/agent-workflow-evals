# Changelog

All notable changes to this project are documented in this file.

## 0.3.0 (unreleased)

- Verify the two bundled catalogs against independent ID manifests and flag misplaced files.
- Keep legacy comparison counts and report per-rule severity changes and the full union in JSON, text and HTML.
- Check numeric policy boundaries and per-rule severity parity with the standalone tool.

## 0.2.0

- Split policy differences by verdict, rule set and rule order. Keep changed_count compatible.
- Include per-rule severity and evidence paths. Export a searchable HTML report with synthetic inputs.
- Ship 15 separate regression cases and compare all 60 cases with the standalone tool under both policies.

## 0.1.0

- Added pure Python 3.12+ standard-library evaluator (`agent_evals`) with CLI subcommands: `doctor`, `validate`, `run`, `compare`, and `audit`.
- Added Draft 2020-12 subset JSON Schemas in `schemas/{evidence,policy,scenario}.schema.json` and a schema-driven validator enforcing types, enums, constants, bounds, patterns, RFC3339 date-times, unique items, and local `$ref` resolution.
- Added two swappable declarative policies (`policies/default.json`, `policies/strict.json`) plus custom policy examples in `examples/`.
- Added 45 original synthetic evaluation scenarios across `routing`, `engineering`, `recovery`, `research`, `creative`, `browser`, and `safety`.
- Added standalone copyable skill `skills/agent-workflow-audit/` (`SKILL.md`, `agents/openai.yaml`, `scripts/audit_bundle.py`, `references/`).
- Added unit tests in `tests/`, documentation in `docs/`, and bilingual `README.md` / `README.zh-CN.md`.
