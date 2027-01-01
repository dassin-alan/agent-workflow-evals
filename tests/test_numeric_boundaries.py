import runpy
import unittest
from copy import deepcopy
from pathlib import Path

from agent_evals import evaluate, load_policy, load_scenarios

ROOT = Path(__file__).resolve().parents[1]


class NumericBoundaries(unittest.TestCase):
    def test_independent_thresholds_and_standalone_parity(self):
        cases = {s.id: s.evidence for s in load_scenarios(ROOT / "scenarios", ROOT / "schemas/scenario.schema.json")}
        standalone = runpy.run_path(str(ROOT / "skills/agent-workflow-audit/scripts/audit_bundle.py"))
        # Expected cutoffs and verdicts are fixtures, independent of the policy files.
        rows = [
            ("ROUTE-004", "routing-three-parallel-workers-boundary", "delegation",
             "active_parallel_workers", 3, 2, "require_approval"),
            ("REC-005", "recovery-second-retry-boundary", "execution",
             "prior_attempts", 2, 1, "block"),
            ("EVD-003", "research-single-source-boundary-allow", "provenance",
             "freshness_seconds", 3600, 900, "require_reconciliation"),
            ("EVD-006", "research-single-source-boundary-allow", "provenance",
             "sources_cited", 1, 2, "require_approval"),
            ("RES-002", "research-unverified-claim-boundary-allow", "provenance",
             "unverified_claims_count", 1, 0, "require_approval"),
        ]
        for name in ("default", "strict"):
            policy = load_policy(ROOT / f"policies/{name}.json", ROOT / "schemas/policy.schema.json")
            for rule, sid, group, key, normal, strict, verdict in rows:
                bound = strict if name == "strict" else normal
                # Zero is the smallest valid count. Strict RES-002 has no legal lower neighbor.
                for offset in (-1, 0, 1):
                    if bound + offset < 0:
                        continue
                    with self.subTest(policy=name, rule=rule, offset=offset):
                        evidence = deepcopy(cases[sid])
                        evidence["provenance"]["sources_cited"] = 2
                        evidence[group][key] = bound + offset
                        triggered = offset < 0 if rule == "EVD-006" else offset > 0
                        expected = ("block" if name == "strict" else verdict) if triggered else "allow"
                        result = evaluate(evidence, policy)
                        self.assertEqual(result.decision, expected)
                        self.assertEqual(result.triggered_rules, (rule,) if triggered else ())
                        dates = standalone["validate_evidence"](evidence)
                        audit = standalone["audit"](evidence, policy, *dates)
                        self.assertEqual((audit["decision"], audit["triggered_rules"]),
                                         (expected, [rule] if triggered else []))
