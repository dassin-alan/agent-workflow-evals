"""Validated loaders for policies, evidence bundles, and scenario suites."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent_evals.models import ScenarioCase
from agent_evals.schema_validator import SchemaValidationError, assert_valid, load_schema, parse_rfc3339

VALID_CATEGORIES: tuple[str, ...] = (
    "routing",
    "engineering",
    "recovery",
    "research",
    "creative",
    "browser",
    "safety",
)


class DataLoadError(ValueError):
    """Raised when an input file, policy, evidence bundle, or suite is invalid."""


def load_json_object(path: Path, *, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise DataLoadError(f"Invalid {label}: file not found: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DataLoadError(f"Invalid {label}: failed to parse JSON in {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise DataLoadError(f"Invalid {label}: root must be a JSON object in {path}")
    return payload


def _check_evidence_timestamps(evidence: dict[str, Any], *, label: str) -> None:
    captured = parse_rfc3339(evidence["captured_at"])
    evaluated = parse_rfc3339(evidence["evaluated_at"])
    if captured is None or evaluated is None:
        raise DataLoadError(f"Invalid {label}: malformed RFC3339 timestamp")
    if evaluated < captured:
        raise DataLoadError(
            f"Invalid {label}: evaluated_at timestamp ({evidence['evaluated_at']}) precedes "
            f"captured_at timestamp ({evidence['captured_at']})"
        )


def load_policy(path: Path, schema_path: Path) -> dict[str, Any]:
    policy = load_json_object(path, label=f"policy '{path.name}'")
    try:
        schema = load_schema(schema_path)
        assert_valid(policy, schema, label=f"policy '{path.name}'", base_dir=schema_path.parent)
    except SchemaValidationError as exc:
        raise DataLoadError(str(exc)) from exc
    return policy


def load_evidence(path: Path, schema_path: Path) -> dict[str, Any]:
    evidence = load_json_object(path, label=f"evidence '{path.name}'")
    try:
        schema = load_schema(schema_path)
        assert_valid(evidence, schema, label=f"evidence '{path.name}'", base_dir=schema_path.parent)
    except SchemaValidationError as exc:
        raise DataLoadError(str(exc)) from exc
    _check_evidence_timestamps(evidence, label=f"evidence '{path.name}'")
    return evidence


def _catalog(root: Path, required: bool) -> set[str] | None:
    manifest = root / "manifest.txt"
    if not required and not manifest.exists():
        return None
    try:
        rows = manifest.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeError) as exc:
        raise DataLoadError(f"Invalid scenario manifest {manifest}: {exc}") from exc
    ids = [line.strip() for line in rows if line.strip()]
    if not ids or len(ids) != len(set(ids)):
        raise DataLoadError(f"Invalid scenario manifest {manifest}: empty or duplicate IDs")
    return set(ids)


def _scenario_files(root: Path) -> dict[str, list[Path]]:
    files: dict[str, list[Path]] = {}
    for path in sorted(root.iterdir()):
        if path.is_dir():
            if path.name not in VALID_CATEGORIES:
                raise DataLoadError(f"Unknown scenario category directory: {path.name}")
            files[path.name] = []
            for child in sorted(path.rglob("*")):
                if child.is_file() and child.suffix.lower() == ".json":
                    if child.parent != path:
                        raise DataLoadError(f"Nested scenario file: {child.relative_to(root)}")
                    files[path.name].append(child)
        elif path.suffix.lower() == ".json":
            raise DataLoadError(f"Scenario file outside a category: {path.name}")
    return files


def load_scenarios(
    scenarios_dir: Path, schema_path: Path, *, suite: str = "all", require_manifest: bool = False
) -> list[ScenarioCase]:
    if not scenarios_dir.is_dir():
        raise DataLoadError(f"Invalid scenarios directory: not found: {scenarios_dir}")

    if suite == "all":
        selected_categories = VALID_CATEGORIES
    elif suite in VALID_CATEGORIES:
        selected_categories = (suite,)
    else:
        allowed = ", ".join(("all", *VALID_CATEGORIES))
        raise DataLoadError(f"Invalid suite '{suite}': expected one of {allowed}")

    try:
        schema = load_schema(schema_path)
    except SchemaValidationError as exc:
        raise DataLoadError(str(exc)) from exc

    cases: list[ScenarioCase] = []
    seen_ids: dict[str, Path] = {}

    module = Path(__file__).resolve().parent
    builtin = scenarios_dir.resolve() in {
        base / folder for base in (module.parent, module / "resources")
        for folder in ("scenarios", "regression")
    }
    expected_ids = _catalog(scenarios_dir, builtin or require_manifest)
    layout = _scenario_files(scenarios_dir)
    # A manifest describes the entire catalog. Filter only after validating it.
    categories = selected_categories
    if expected_ids is not None:
        categories = tuple(c for c in VALID_CATEGORIES if builtin or require_manifest or c in layout)
    for category in categories:
        files = layout.get(category, [])
        if not files:
            raise DataLoadError(f"Invalid scenario suite: empty or missing category '{category}'")
        for file_path in files:
            raw = load_json_object(file_path, label=f"scenario '{file_path.name}'")
            try:
                assert_valid(raw, schema, label=f"scenario '{file_path.name}'", base_dir=schema_path.parent)
            except SchemaValidationError as exc:
                raise DataLoadError(str(exc)) from exc
            if raw["category"] != category:
                raise DataLoadError(
                    f"Invalid scenario '{file_path.name}': category '{raw['category']}' "
                    f"does not match directory '{category}'"
                )
            _check_evidence_timestamps(raw["evidence"], label=f"scenario '{file_path.name}' evidence")
            sid = raw["id"]
            if sid in seen_ids:
                raise DataLoadError(
                    f"Invalid scenario suite: duplicate scenario id '{sid}' "
                    f"in {seen_ids[sid].name} and {file_path.name}"
                )
            seen_ids[sid] = file_path
            expected = raw["expected"]
            cases.append(
                ScenarioCase(
                    id=sid,
                    category=category,
                    title=raw["title"],
                    summary=raw["summary"],
                    baseline_policy=raw["baseline_policy"],
                    tags=tuple(raw["tags"]),
                    evidence=raw["evidence"],
                    expected_decision=expected["decision"],
                    expected_rules=tuple(expected["triggered_rules"]),
                    expected_reason=expected["reason"],
                    source_path=file_path,
                )
            )

    if expected_ids is not None:
        missing = sorted(expected_ids - seen_ids.keys())
        unexpected = sorted(seen_ids.keys() - expected_ids)
        if missing or unexpected:
            raise DataLoadError(f"Scenario manifest mismatch: missing={missing}, unexpected={unexpected}")
        cases = [case for case in cases if case.category in selected_categories]
    if not cases:
        raise DataLoadError(f"Invalid scenario suite '{suite}': suite is empty in {scenarios_dir}")
    return cases
