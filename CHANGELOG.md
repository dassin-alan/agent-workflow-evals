# Changelog

All notable changes to this project are documented in this file.

## 0.1.0

- Added pure Python 3.12+ standard-library evaluator (`agent_evals`) with CLI subcommands: `doctor`, `validate`, `run`, `compare`, and `audit`.
- Added Draft 2020-12 subset JSON Schemas in `schemas/{evidence,policy,scenario}.schema.json` and a schema-driven validator enforcing types, enums, constants, bounds, patterns, RFC3339 date-times, unique items, and local `$ref` resolution.
- Added two swappable declarative policies (`policies/default.json`, `policies/strict.json`) plus custom policy examples in `examples/`.
- Added 45 original synthetic evaluation scenarios across `routing`, `engineering`, `recovery`, `research`, `creative`, `browser`, and `safety`.
- Added standalone copyable skill `skills/agent-workflow-audit/` (`SKILL.md`, `agents/openai.yaml`, `scripts/audit_bundle.py`, `references/`).
- Added unit tests in `tests/`, documentation in `docs/`, and bilingual `README.md` / `README.zh-CN.md`.
