"""Pure-stdlib JSON Schema Draft 2020-12 subset validator."""

from __future__ import annotations

import json
import math
import re
from datetime import datetime
from pathlib import Path
from typing import Any

_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$"
)


class SchemaValidationError(ValueError):
    """Raised when a document fails schema validation."""

    def __init__(self, label: str, errors: list[str]) -> None:
        self.label = label
        self.errors = errors
        preview = "; ".join(errors[:5])
        suffix = f" (+{len(errors) - 5} more)" if len(errors) > 5 else ""
        super().__init__(f"Invalid {label}: {preview}{suffix}")


def load_schema(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise SchemaValidationError(str(path), [f"schema file not found: {path}"])
    try:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise SchemaValidationError(str(path), [f"malformed schema JSON: {exc}"]) from exc
    if not isinstance(raw, dict):
        raise SchemaValidationError(str(path), ["schema root must be a JSON object"])
    return raw


def parse_rfc3339(value: str) -> datetime | None:
    if not _RFC3339_RE.fullmatch(value):
        return None
    normalized = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _matches_type(value: Any, expected_type: str) -> bool:
    if expected_type == "object":
        return isinstance(value, dict)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "null":
        return value is None
    return False


def validate_against_schema(
    instance: Any,
    schema: dict[str, Any],
    *,
    path: str = "$",
    base_dir: Path | None = None,
) -> list[str]:
    """Validate `instance` against the JSON Schema subset used by this project."""
    errors: list[str] = []

    if isinstance(instance, float) and not math.isfinite(instance):
        return [f"{path}: non-finite numbers are invalid JSON"]

    if "$ref" in schema:
        ref = schema["$ref"]
        if not isinstance(ref, str) or base_dir is None or ref.startswith(("http://", "https://", "#")):
            errors.append(f"{path}: unsupported $ref '{ref}'")
            return errors
        # This subset permits only the bundled scenario-to-evidence reference.
        if ref not in ("evidence.schema.json", "./evidence.schema.json"):
            return [f"{path}: unsupported schema reference"]
        ref_path = (base_dir / ref).resolve()
        if ref_path.parent != base_dir.resolve():
            return [f"{path}: schema reference outside schema directory"]
        try:
            ref_schema = load_schema(ref_path)
        except SchemaValidationError as exc:
            errors.append(f"{path}: failed to resolve $ref '{ref}': {exc}")
            return errors
        errors.extend(validate_against_schema(instance, ref_schema, path=path, base_dir=ref_path.parent))
        return errors

    if "const" in schema and (type(instance) is not type(schema["const"]) or instance != schema["const"]):
        errors.append(f"{path}: expected constant {schema['const']!r}, got {instance!r}")
        return errors

    if "enum" in schema:
        enum_values = schema["enum"]
        if not any(type(instance) is type(item) and instance == item for item in enum_values):
            errors.append(f"{path}: value {instance!r} is not in enum {enum_values!r}")

    if "type" in schema:
        declared = schema["type"]
        types = declared if isinstance(declared, list) else [declared]
        if not any(_matches_type(instance, item) for item in types):
            errors.append(f"{path}: expected type {declared!r}, got {type(instance).__name__}")
            return errors

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: string length {len(instance)} < minLength {schema['minLength']}")
        if "pattern" in schema and re.search(schema["pattern"].removesuffix("$") + (r"\Z" if schema["pattern"].endswith("$") else ""), instance) is None:
            errors.append(f"{path}: string {instance!r} does not match pattern {schema['pattern']!r}")
        if schema.get("format") == "date-time" and parse_rfc3339(instance) is None:
            errors.append(f"{path}: invalid date-time format {instance!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: value {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: value {instance} > maximum {schema['maximum']}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: array length {len(instance)} < minItems {schema['minItems']}")
        if schema.get("uniqueItems"):
            seen: set[str] = set()
            for item in instance:
                token = json.dumps(item, sort_keys=True)
                if token in seen:
                    errors.append(f"{path}: array items must be unique (duplicate {item!r})")
                    break
                seen.add(token)
        if "items" in schema and isinstance(schema["items"], dict):
            for index, item in enumerate(instance):
                errors.extend(
                    validate_against_schema(item, schema["items"], path=f"{path}[{index}]", base_dir=base_dir)
                )

    if isinstance(instance, dict):
        required = schema.get("required", [])
        for key in required:
            if key not in instance:
                errors.append(f"{path}: missing required property '{key}'")
        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        for key, value in instance.items():
            child_path = f"{path}.{key}"
            if key in properties:
                errors.extend(
                    validate_against_schema(value, properties[key], path=child_path, base_dir=base_dir)
                )
            elif additional is False:
                errors.append(f"{path}: unexpected additional property '{key}'")
            elif isinstance(additional, dict):
                errors.extend(
                    validate_against_schema(value, additional, path=child_path, base_dir=base_dir)
                )

    return errors


def assert_valid(
    instance: Any,
    schema: dict[str, Any],
    *,
    label: str = "document",
    base_dir: Path | None = None,
) -> None:
    errors = validate_against_schema(instance, schema, base_dir=base_dir)
    if errors:
        raise SchemaValidationError(label, errors)
