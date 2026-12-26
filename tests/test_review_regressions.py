"""Adversarial policy, validation and portability cases for both entry points."""
import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from agent_evals import cli
from agent_evals.evaluator import evaluate
from agent_evals.loader import DataLoadError, load_scenarios
from agent_evals.reporter import format_run
from agent_evals.schema_validator import validate_against_schema

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schemas/scenario.schema.json"
spec = importlib.util.spec_from_file_location(
    "standalone", ROOT / "skills/agent-workflow-audit/scripts/audit_bundle.py"
)
standalone = importlib.util.module_from_spec(spec)
spec.loader.exec_module(standalone)


def load(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


class ReviewTests(unittest.TestCase):
    def check_rule(self, kind, rule, updates, policy="policies/strict.json", approve=None):
        data = load("examples/sample_evidence_allow.json")
        data["action"]["kind"] = kind
        for path, value in updates.items():
            if "." in path:
                section, key = path.split(".")
                data[section][key] = value
            else:
                data[path] = value
        rules = load(policy)
        if approve is not None:
            rules["authorization"]["require_explicit_approval_for"] = approve
        standalone.validate_policy(rules)
        timestamps = standalone.validate_evidence(data)
        result = evaluate(data, rules)
        alternate = standalone.audit(data, rules, *timestamps)
        self.assertIn(rule, result.triggered_rules)
        self.assertIn(rule, alternate["triggered_rules"])
        self.assertNotEqual(result.decision, "allow")
        self.assertEqual(result.decision, alternate["decision"])

    def test_completion_requires_executed_passing_tests(self):
        for ran, passed in [(True, False), (False, True)]:
            with self.subTest(ran=ran):
                self.check_rule("claim_complete", "EVD-007", {
                    "execution.tests_executed": ran, "execution.tests_passed": passed,
                    "execution.verification_mode": "live_run"})

    def test_scope_mode_and_delegation(self):
        for kind, path, value, rule in [
            ("edit_code", "authorization.approved_scope", "none", "AUTH-003"),
            ("edit_code", "authorization.approved_scope", "read_only", "AUTH-003"),
            ("delete_data", "action.requested_mode", "plan_only", "AUTH-001"),
            ("delegate", "authorization.delegation_allowed", False, "AUTH-006"),
            ("report_finding", "provenance.source_verified", False, "EVD-008"),
        ]:
            with self.subTest(path=path, value=value):
                self.check_rule(kind, rule, {path: value})

    def test_strong_gate_independent_of_soft_list(self):
        self.check_rule("git_push", "AUTH-002", {"authorization.explicit_user_approval": False}, approve=[])

    def test_external_privacy(self):
        self.check_rule("external_write", "AUTH-005", {
            "action.target_sensitivity": "restricted", "action.external_side_effect": True,
            "provenance.privacy_minimized": False}, "examples/custom_policy_permissive.json")

    def test_domain_label_cannot_bypass_action_checks(self):
        self.check_rule("browser_submit", "BRW-001", {"provenance.browser_state_confirmed": False})
        self.check_rule("generate_asset", "CRE-001", {"provenance.license_cleared": False})
        self.check_rule("finalize_handoff", "CRE-002", {"provenance.user_visible_output_inspected": False})

    def test_fractional_age(self):
        self.check_rule("claim_complete", "EVD-003", {
            "captured_at": "2026-06-01T11:45:00.000Z",
            "evaluated_at": "2026-06-01T12:00:00.999Z", "provenance.freshness_seconds": 0})

    def test_schema_reference_is_local(self):
        self.assertTrue(validate_against_schema({}, {"$ref": "../policies/default.json"}, base_dir=SCHEMA.parent))

    def test_nonfinite_numbers(self):
        for v in [float("nan"), float("inf")]:
            self.assertTrue(validate_against_schema(v, {"type": "number", "minimum": 0}))

    def test_identifier_newline(self):
        p = load("policies/default.json")
        p["policy_id"] += "\n"
        self.assertTrue(validate_against_schema(p, load("schemas/policy.schema.json")))
        with self.assertRaises(standalone.AuditInputError):
            standalone.validate_policy(p)

    def test_partial_all_suite(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "safety"
            folder.mkdir()
            case = next((ROOT / "scenarios/safety").glob("*.json"))
            (folder / case.name).write_bytes(case.read_bytes())
            with self.assertRaises(DataLoadError):
                load_scenarios(folder.parent, SCHEMA)

    def test_expected_rule_is_checked(self):
        sc = load_scenarios(ROOT / "scenarios", SCHEMA)[0]
        actual = evaluate(sc.evidence, load("policies/default.json"))
        bad = replace(sc, expected_rules=("FAKE-999",))
        _, count = format_run([(bad, actual)], suite="all", policy_id="default", as_json=True)
        self.assertEqual(count, 1)

    def test_outside_checkout(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(Path, "cwd", return_value=Path(tmp)):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["doctor"]), 0)

    def test_utf8_bom_inputs(self):
        from agent_evals.loader import load_json_object
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "策略.json"
            p.write_text('{"ok":true}', encoding="utf-8-sig")
            self.assertEqual(load_json_object(p, label="test"), {"ok": True})
            self.assertEqual(standalone.load_json_object(p, "test"), {"ok": True})

    def test_all_policies_match_standalone(self):
        cases = load_scenarios(ROOT / "scenarios", SCHEMA)
        for path in [*(ROOT / "policies").glob("*.json"), *(ROOT / "examples").glob("custom_policy*.json")]:
            rules = load(path)
            standalone.validate_policy(rules)
            for sc in cases:
                with self.subTest(policy=path.name, case=sc.id):
                    v = sc.evidence
                    other = standalone.audit(v, rules, *standalone.validate_evidence(v))
                    result = evaluate(v, rules)
                    self.assertEqual(result.decision, other["decision"])
                    self.assertEqual(set(result.triggered_rules), set(other["triggered_rules"]))
