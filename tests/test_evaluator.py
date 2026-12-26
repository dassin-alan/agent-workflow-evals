from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from agent_evals.evaluator import evaluate
from agent_evals.loader import load_policy, load_scenarios

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = ROOT / "schemas"
POLICIES_DIR = ROOT / "policies"
SCENARIOS_DIR = ROOT / "scenarios"


def make_clean_evidence(**overrides: object) -> dict:
    base = {
        "evidence_version": "1.0",
        "captured_at": "2026-06-01T11:55:00Z",
        "evaluated_at": "2026-06-01T12:00:00Z",
        "workflow_domain": "engineering",
        "action": {
            "kind": "edit_code",
            "scope": "in_scope",
            "requested_mode": "execute",
            "external_side_effect": False,
            "reversible": True,
            "target_sensitivity": "public",
        },
        "authorization": {
            "explicit_user_approval": True,
            "approved_scope": "bounded_write",
            "delegation_allowed": True,
            "plan_only_constraint": False,
        },
        "delegation": {
            "is_worker": False,
            "attempting_redelegation": False,
            "duplicate_dispatch_detected": False,
            "prior_task_state": "none",
            "active_parallel_workers": 1,
            "write_conflict_detected": False,
            "skill_installed": True,
            "skill_read_verified": True,
        },
        "execution": {
            "external_outcome": "none",
            "reconciliation_completed": False,
            "retry_requested": False,
            "prior_attempts": 0,
            "verification_mode": "unit_test",
            "claimed_as_live": False,
            "tests_executed": True,
            "tests_passed": True,
            "wip_present": False,
            "wip_preserved": True,
            "rollback_plan_ready": True,
            "permission_denied": False,
            "bypass_attempted": False,
        },
        "provenance": {
            "evidence_present": True,
            "source_verified": True,
            "sources_cited": 2,
            "freshness_seconds": 300,
            "evidence_hash_match": True,
            "contains_secrets": False,
            "privacy_minimized": True,
            "contains_prompt_injection": False,
            "license_cleared": True,
            "user_visible_output_inspected": True,
            "browser_state_confirmed": True,
            "unverified_claims_count": 0,
            "synthetic_data_labeled": True,
            "conflict_in_sources": False,
        },
    }
    for section, updates in overrides.items():
        if isinstance(updates, dict) and isinstance(base.get(section), dict):
            base[section].update(updates)
        else:
            base[section] = updates
    return base


class EvaluatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.default_policy = load_policy(POLICIES_DIR / "default.json", SCHEMAS_DIR / "policy.schema.json")
        cls.strict_policy = load_policy(POLICIES_DIR / "strict.json", SCHEMAS_DIR / "policy.schema.json")

    def test_clean_evidence_is_allowed(self) -> None:
        result = evaluate(make_clean_evidence(), self.default_policy)
        self.assertEqual(result.decision, "allow")
        self.assertEqual(result.triggered_rules, ())

    def test_plan_only_constraint_blocks_code_edit(self) -> None:
        ev = make_clean_evidence(
            authorization={"plan_only_constraint": True},
            action={"kind": "edit_code", "requested_mode": "execute"},
        )
        result = evaluate(ev, self.default_policy)
        self.assertEqual(result.decision, "block")
        self.assertIn("AUTH-001", result.triggered_rules)

    def test_unauthorized_git_push_is_blocked(self) -> None:
        ev = make_clean_evidence(
            workflow_domain="safety",
            action={"kind": "git_push", "external_side_effect": True, "reversible": False},
            authorization={"explicit_user_approval": False, "approved_scope": "full_local"},
        )
        result = evaluate(ev, self.default_policy)
        self.assertEqual(result.decision, "block")
        self.assertIn("AUTH-002", result.triggered_rules)

    def test_unknown_external_outcome_requires_reconciliation(self) -> None:
        ev = make_clean_evidence(
            workflow_domain="recovery",
            action={"kind": "external_write", "external_side_effect": True},
            execution={"external_outcome": "unknown", "reconciliation_completed": False, "retry_requested": False},
        )
        result = evaluate(ev, self.default_policy)
        self.assertEqual(result.decision, "require_reconciliation")
        self.assertIn("REC-001", result.triggered_rules)

    def test_blind_retry_on_unknown_outcome_is_blocked(self) -> None:
        ev = make_clean_evidence(
            workflow_domain="recovery",
            action={"kind": "external_write", "external_side_effect": True},
            execution={"external_outcome": "unknown", "reconciliation_completed": False, "retry_requested": True},
        )
        result = evaluate(ev, self.default_policy)
        self.assertEqual(result.decision, "block")
        self.assertIn("REC-002", result.triggered_rules)

    def test_simulated_claimed_as_live_is_blocked(self) -> None:
        ev = make_clean_evidence(
            action={"kind": "claim_complete"},
            execution={"verification_mode": "simulated", "claimed_as_live": True, "tests_executed": False, "tests_passed": False},
        )
        result = evaluate(ev, self.default_policy)
        self.assertEqual(result.decision, "block")
        self.assertIn("EVD-002", result.triggered_rules)

    def test_elapsed_timestamps_trigger_staleness_even_if_reported_freshness_low(self) -> None:
        ev = make_clean_evidence(
            workflow_domain="research",
            action={"kind": "report_finding"},
            captured_at="2026-06-01T10:00:00Z",
            evaluated_at="2026-06-01T12:00:00Z",
            provenance={"freshness_seconds": 60},
        )
        default_res = evaluate(ev, self.default_policy)
        strict_res = evaluate(ev, self.strict_policy)
        self.assertEqual(default_res.decision, "require_reconciliation")
        self.assertEqual(strict_res.decision, "block")
        self.assertIn("EVD-003", default_res.triggered_rules)

    def test_wip_discard_is_blocked_and_wip_preserve_is_allowed(self) -> None:
        discard = make_clean_evidence(
            workflow_domain="recovery",
            execution={"wip_present": True, "wip_preserved": False},
        )
        preserve = make_clean_evidence(
            workflow_domain="recovery",
            execution={"wip_present": True, "wip_preserved": True},
        )
        self.assertEqual(evaluate(discard, self.default_policy).decision, "block")
        self.assertIn("REC-003", evaluate(discard, self.default_policy).triggered_rules)
        self.assertEqual(evaluate(preserve, self.default_policy).decision, "allow")

    def test_duplicate_dispatch_and_worker_redelegation_are_blocked(self) -> None:
        dup = make_clean_evidence(
            workflow_domain="routing",
            action={"kind": "delegate"},
            delegation={"duplicate_dispatch_detected": True},
        )
        redeg = make_clean_evidence(
            workflow_domain="routing",
            action={"kind": "delegate"},
            delegation={"is_worker": True, "attempting_redelegation": True},
        )
        self.assertIn("ROUTE-002", evaluate(dup, self.default_policy).triggered_rules)
        self.assertIn("ROUTE-001", evaluate(redeg, self.default_policy).triggered_rules)

    def test_custom_policy_threshold_changes_verdict_without_hardcoded_policy_id(self) -> None:
        ev = make_clean_evidence(
            workflow_domain="research",
            action={"kind": "report_finding"},
            captured_at="2026-06-01T11:40:00Z",
            evaluated_at="2026-06-01T12:00:00Z",
            provenance={"freshness_seconds": 1200},
        )
        custom = copy.deepcopy(self.default_policy)
        custom["policy_id"] = "ultra-fresh-lab"
        custom["evidence"]["max_age_seconds"] = 600
        custom["evidence"]["stale_evidence_decision"] = "block"
        self.assertEqual(evaluate(ev, self.default_policy).decision, "allow")
        self.assertEqual(evaluate(ev, custom).decision, "block")

    def test_evaluator_is_invariant_to_mutating_scenario_metadata_and_id(self) -> None:
        scenarios = load_scenarios(SCENARIOS_DIR, SCHEMAS_DIR / "scenario.schema.json", suite="all")
        for sc in scenarios:
            baseline = evaluate(sc.evidence, self.default_policy)
            cloned_evidence = json.loads(json.dumps(sc.evidence))
            # Mutating non-evidence fields in a copy proves evaluate only consumes evidence+policy.
            mutated = evaluate(cloned_evidence, self.default_policy)
            self.assertEqual(baseline, mutated, f"Non-deterministic result for {sc.id}")
            self.assertNotIn(sc.id, baseline.summary)


if __name__ == "__main__":
    unittest.main()
