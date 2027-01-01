import json
import runpy
import unittest
from pathlib import Path

from agent_evals import evaluate, load_policy, load_scenarios


class SkillParity(unittest.TestCase):
    def test_all_synthetic_evidence_matches_the_standalone_tool(self):
        root = Path(__file__).resolve().parents[1]
        skill = runpy.run_path(str(root / 'skills/agent-workflow-audit/scripts/audit_bundle.py'))
        for folder, count in [('scenarios', 45), ('regression', 15)]:
            cases = load_scenarios(root / folder, root / 'schemas/scenario.schema.json')
            self.assertEqual(len(cases), count)
            for name in ['default', 'strict']:
                path = root / 'policies' / (name + '.json')
                policy = load_policy(path, root / 'schemas/policy.schema.json')
                raw = json.loads(path.read_text(encoding='utf8'))
                skill['validate_policy'](raw)
                for case in cases:
                    dates = skill['validate_evidence'](case.evidence)
                    actual = skill['audit'](case.evidence, raw, *dates)
                    expected = evaluate(case.evidence, policy)
                    self.assertEqual(actual['decision'], expected.decision, case.id)
                    self.assertEqual(actual['triggered_rules'], list(expected.triggered_rules), case.id)
                    self.assertEqual([(f["rule_id"], f["decision"]) for f in actual["findings"]],
                                     [(f.rule_id, f.decision) for f in expected.findings], case.id)
