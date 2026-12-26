from __future__ import annotations

import unittest
from pathlib import Path

from agent_evals.evaluator import compare_policies, evaluate
from agent_evals.loader import VALID_CATEGORIES, load_policy, load_scenarios

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = ROOT / "schemas"
POLICIES_DIR = ROOT / "policies"
SCENARIOS_DIR = ROOT / "scenarios"


class PoliciesAndScenariosTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.default_policy = load_policy(POLICIES_DIR / "default.json", SCHEMAS_DIR / "policy.schema.json")
        cls.strict_policy = load_policy(POLICIES_DIR / "strict.json", SCHEMAS_DIR / "policy.schema.json")
        cls.scenarios = load_scenarios(SCENARIOS_DIR, SCHEMAS_DIR / "scenario.schema.json", suite="all")

    def test_at_least_36_unique_scenarios_across_all_categories(self) -> None:
        self.assertGreaterEqual(len(self.scenarios), 36)
        ids = [s.id for s in self.scenarios]
        self.assertEqual(len(ids), len(set(ids)), "Scenario IDs must be unique")
        categories_present = {s.category for s in self.scenarios}
        self.assertEqual(categories_present, set(VALID_CATEGORIES))
        for cat in VALID_CATEGORIES:
            cat_count = sum(1 for s in self.scenarios if s.category == cat)
            self.assertGreaterEqual(cat_count, 5, f"Category {cat} should have at least 5 scenarios")

    def test_all_scenarios_match_independent_baseline_expectations(self) -> None:
        mismatches = []
        for sc in self.scenarios:
            res = evaluate(sc.evidence, self.default_policy)
            if res.decision != sc.expected_decision:
                mismatches.append(f"{sc.id}: expected {sc.expected_decision}, got {res.decision}")
            for rule in sc.expected_rules:
                if rule not in res.triggered_rules:
                    mismatches.append(f"{sc.id}: missing expected rule {rule} in {res.triggered_rules}")
        self.assertEqual(mismatches, [], "\n".join(mismatches))

    def test_default_and_strict_policies_produce_real_verdict_differences(self) -> None:
        entries = compare_policies(self.scenarios, self.default_policy, self.strict_policy)
        changed = [e for e in entries if e.changed]
        self.assertGreaterEqual(
            len(changed),
            8,
            f"Expected at least 8 real verdict differences between default and strict, got {len(changed)}",
        )
        changed_categories = {e.category for e in changed}
        self.assertGreaterEqual(len(changed_categories), 5)

    def test_scenarios_include_both_positive_and_negative_cases_per_category(self) -> None:
        for cat in VALID_CATEGORIES:
            decisions = {s.expected_decision for s in self.scenarios if s.category == cat}
            self.assertIn("allow", decisions, f"Category {cat} must contain at least one positive case")
            self.assertTrue(
                decisions & {"block", "require_reconciliation", "require_approval"},
                f"Category {cat} must contain at least one gated/negative case",
            )


if __name__ == "__main__":
    unittest.main()
