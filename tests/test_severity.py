import json
import unittest
from dataclasses import replace
from pathlib import Path

from agent_evals import compare_policies, load_policy, load_scenarios
from agent_evals.reporter import format_compare

ROOT = Path(__file__).resolve().parents[1]
ONLY = "engineering-simulated-as-live-block"


def render(entries, fmt):
    return format_compare(entries, suite="all", policy_a="default", policy_b="strict",
                          as_json=fmt == "json", as_html=fmt == "html")


class SeverityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cases = load_scenarios(ROOT / "scenarios", ROOT / "schemas/scenario.schema.json")
        policies = [load_policy(ROOT / f"policies/{p}.json", ROOT / "schemas/policy.schema.json")
                    for p in ("default", "strict")]
        cls.entries = compare_policies(cases, *policies)

    def test_old_counts_are_stable_and_full_counts_include_severity(self):
        data = json.loads(render(self.entries, "json"))
        self.assertEqual((data["changed_count"], data["unchanged_count"]), (18, 27))
        self.assertEqual(len(data["differences"]), 18)
        self.assertEqual((data["full_changed_count"], data["fully_unchanged_count"]), (19, 26))
        self.assertEqual(data["severity_only_count"], 1)
        self.assertEqual(len(data["full_differences"]), 19)
        changed = [row for row in data["full_differences"] if row["severity_changes"]]
        self.assertEqual(len(changed), data["severity_changed_count"])
        self.assertEqual(len(changed), 14)
        only = [row for row in changed if row["change_kind"] == "severity"]
        self.assertEqual([row["id"] for row in only], [ONLY])
        self.assertEqual(only[0]["severity_changes"], {"EVD-007": ["require_approval", "block"]})
        self.assertTrue(all("evidence" not in row for row in data["full_differences"]))
        for fmt in ("text", "html"):
            output = render(self.entries, fmt)
            for label in ["Full changes: 19", "Severity only: 1", "Fully unchanged: 26",
                          f"Severity changes: {len(changed)}", ONLY, "EVD-007", "require_approval"]:
                self.assertIn(label, output, label)

    def test_severity_only_does_not_claim_zero_differences(self):
        entry = next(e for e in self.entries if e.scenario_id == ONLY)
        html = render([replace(entry, scenario_id="<i>unsafe</i>")], "html")
        self.assertNotIn("<i>unsafe</i>", html)
        self.assertIn("&lt;i&gt;unsafe&lt;/i&gt;", html)
        self.assertNotIn("Zero differences detected", html)
        self.assertIn("Full changes: 1", html)
        self.assertIn("EVD-007: require_approval -> block", render([entry], "text"))
