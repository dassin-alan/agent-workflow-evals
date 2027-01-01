"""Repository-local environment and integrity diagnostics."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from agent_evals.loader import DataLoadError, load_policy, load_scenarios
from agent_evals.schema_validator import SchemaValidationError, load_schema


def run_doctor(root: Path) -> dict[str, Any]:
    """Check Python version, repository assets, schemas, policies, scenarios, and standalone skill."""
    checks: list[dict[str, Any]] = []
    py_ok = sys.version_info >= (3, 12)
    py_version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    checks.append(
        {
            "name": "python_version",
            "ok": py_ok,
            "detail": f"{py_version} (requires >=3.12)",
        }
    )

    schemas_dir = root / "schemas"
    for schema_name in ("evidence.schema.json", "policy.schema.json", "scenario.schema.json"):
        path = schemas_dir / schema_name
        try:
            load_schema(path)
            checks.append({"name": f"schema:{schema_name}", "ok": True, "detail": "readable JSON object"})
        except SchemaValidationError as exc:
            checks.append({"name": f"schema:{schema_name}", "ok": False, "detail": str(exc)})

    policy_schema = schemas_dir / "policy.schema.json"
    for policy_name in ("default.json", "strict.json"):
        path = root / "policies" / policy_name
        try:
            loaded = load_policy(path, policy_schema)
            checks.append({"name": f"policy:{policy_name}", "ok": True, "detail": f"policy_id={loaded['policy_id']}"})
        except DataLoadError as exc:
            checks.append({"name": f"policy:{policy_name}", "ok": False, "detail": str(exc)})

    counts = {"scenarios": 0, "regression": 0}
    for folder, expected_count in (("scenarios", 45), ("regression", 15)):
        try:
            cases = load_scenarios(root / folder, schemas_dir / "scenario.schema.json", require_manifest=True)
            counts[folder] = len(cases)
            checks.append({
                "name": f"{folder}:all",
                "ok": len(cases) == expected_count,
                "detail": f"{len(cases)} validated scenarios (expected {expected_count})",
            })
        except DataLoadError as exc:
            checks.append({"name": f"{folder}:all", "ok": False, "detail": str(exc)})

    skill_dir = root / "skills" / "agent-workflow-audit"
    skill_ok = (
        (skill_dir / "SKILL.md").is_file()
        and (skill_dir / "agents" / "openai.yaml").is_file()
        and any((skill_dir / "scripts").glob("*.py"))
        and any((skill_dir / "references").glob("*.md"))
    )
    checks.append(
        {
            "name": "skill:agent-workflow-audit",
            "ok": skill_ok,
            "detail": "standalone layout complete" if skill_ok else "missing required skill files",
        }
    )

    return {
        "ok": all(item["ok"] for item in checks),
        "python_version": py_version,
        "scenario_count": counts["scenarios"],
        "regression_count": counts["regression"],
        "checks": checks,
    }
