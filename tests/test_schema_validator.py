from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from agent_evals.loader import DataLoadError, load_evidence, load_policy, load_scenarios
from agent_evals.schema_validator import validate_against_schema

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = ROOT / "schemas"


class SchemaValidatorTests(unittest.TestCase):
    def test_valid_object_passes_subset_schema(self) -> None:
        schema = {
            "type": "object",
            "required": ["name", "count", "mode"],
            "additionalProperties": False,
            "properties": {
                "name": {"type": "string", "minLength": 2},
                "count": {"type": "integer", "minimum": 1, "maximum": 5},
                "mode": {"type": "string", "enum": ["a", "b"]},
                "items": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "uniqueItems": True,
                },
                "ts": {"type": "string", "format": "date-time"},
            },
        }
        payload = {
            "name": "ok",
            "count": 3,
            "mode": "a",
            "items": ["x", "y"],
            "ts": "2026-06-01T12:00:00Z",
        }
        self.assertEqual(validate_against_schema(payload, schema), [])

    def test_boolean_is_rejected_for_integer_field(self) -> None:
        schema = {"type": "integer", "minimum": 0}
        errors = validate_against_schema(True, schema)
        self.assertTrue(errors, "Boolean must not satisfy integer type")

    def test_additional_properties_and_missing_required_are_rejected(self) -> None:
        schema = {
            "type": "object",
            "required": ["alpha"],
            "additionalProperties": False,
            "properties": {"alpha": {"type": "string"}},
        }
        errors = validate_against_schema({"beta": "x"}, schema)
        joined = " | ".join(errors)
        self.assertIn("alpha", joined)
        self.assertIn("beta", joined)

    def test_invalid_datetime_and_duplicate_array_items_are_rejected(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "ts": {"type": "string", "format": "date-time"},
                "tags": {"type": "array", "items": {"type": "string"}, "uniqueItems": True},
            },
        }
        errors = validate_against_schema({"ts": "not-a-timestamp", "tags": ["a", "a"]}, schema)
        joined = " | ".join(errors)
        self.assertIn("date-time", joined)
        self.assertIn("unique", joined.lower())

    def test_load_policy_rejects_invalid_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad_policy.json"
            bad.write_text(json.dumps({"policy_id": "broken", "evidence": {"max_age_seconds": -5}}), encoding="utf-8")
            with self.assertRaises(DataLoadError):
                load_policy(bad, SCHEMAS_DIR / "policy.schema.json")

    def test_load_scenarios_rejects_empty_suite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty_dir = Path(tmp) / "scenarios"
            (empty_dir / "routing").mkdir(parents=True)
            with self.assertRaises(DataLoadError) as ctx:
                load_scenarios(empty_dir, SCHEMAS_DIR / "scenario.schema.json", suite="routing")
            self.assertIn("empty", str(ctx.exception).lower())

    def test_load_scenarios_rejects_duplicate_ids(self) -> None:
        sample = json.loads(
            next((ROOT / "scenarios" / "routing").glob("*.json")).read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "scenarios" / "routing"
            sdir.mkdir(parents=True)
            (sdir / "one.json").write_text(json.dumps(sample), encoding="utf-8")
            (sdir / "two.json").write_text(json.dumps(sample), encoding="utf-8")
            with self.assertRaises(DataLoadError) as ctx:
                load_scenarios(Path(tmp) / "scenarios", SCHEMAS_DIR / "scenario.schema.json", suite="routing")
            self.assertIn("duplicate", str(ctx.exception).lower())

    def test_load_evidence_rejects_inverted_timestamps(self) -> None:
        sample_path = ROOT / "examples" / "sample_evidence_allow.json"
        evidence = json.loads(sample_path.read_text(encoding="utf-8"))
        evidence["captured_at"] = "2026-06-01T14:00:00Z"
        evidence["evaluated_at"] = "2026-06-01T12:00:00Z"
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad_evidence.json"
            bad.write_text(json.dumps(evidence), encoding="utf-8")
            with self.assertRaises(DataLoadError) as ctx:
                load_evidence(bad, SCHEMAS_DIR / "evidence.schema.json")
            self.assertIn("timestamp", str(ctx.exception).lower())


if __name__ == "__main__":
    unittest.main()
