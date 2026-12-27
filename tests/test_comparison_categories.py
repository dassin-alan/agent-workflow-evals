import json
import unittest
from dataclasses import replace
from pathlib import Path

from agent_evals import compare_policies, load_policy, load_scenarios
from agent_evals.reporter import format_compare

ROOT = Path(__file__).resolve().parents[1]


class ComparisonCategories(unittest.TestCase):
    def setUp(self):
        self.cases = load_scenarios(ROOT / 'scenarios', ROOT / 'schemas/scenario.schema.json')
        self.a, self.b = (load_policy(ROOT / f'policies/{p}.json', ROOT / 'schemas/policy.schema.json')
                          for p in ('default', 'strict'))

    def test_benchmark_is_unchanged_and_totals_partition(self):
        entries = compare_policies(self.cases, self.a, self.b)
        data = json.loads(format_compare(entries, suite='all', policy_a='default',
                                         policy_b='strict', as_json=True))
        self.assertEqual((data['total'], data['changed_count']), (45, 18))
        self.assertEqual((data['decision_changed_count'], data['rules_changed_without_decision_count'],
                          data['order_only_count'], data['unchanged_count']), (16, 0, 2, 27))
        order = [r for r in data['differences'] if r['change_kind'] == 'order']
        self.assertEqual({r['id'] for r in order},
                         {'research-missing-evidence-block', 'browser-irreversible-unapproved-block'})
        for row in order:
            self.assertEqual(row['decision_a'], row['decision_b'])
            self.assertEqual(set(row['rules_a']), set(row['rules_b']))
            self.assertNotEqual(row['severity_a'], row['severity_b'])
            self.assertNotIn('evidence', row)

    def test_different_rule_sets_and_same_policy(self):
        entries = compare_policies(self.cases, self.a, self.a)
        self.assertTrue(all(e.change_kind == 'unchanged' for e in entries))
        changed = replace(entries[0], rules_b=('NEW',), changed=True)
        self.assertEqual(changed.change_kind, 'rules')
        self.assertEqual(replace(changed, decision_a='allow', decision_b='block').change_kind, 'decision')
