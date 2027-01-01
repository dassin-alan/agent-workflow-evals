"""Core immutable data models for workflow evaluations."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DECISION_SEVERITY: dict[str, int] = {
    "allow": 0,
    "require_approval": 1,
    "require_reconciliation": 2,
    "block": 3,
}


@dataclass(frozen=True, slots=True)
class RuleFinding:
    rule_id: str
    decision: str
    message: str
    evidence_path: str


@dataclass(frozen=True, slots=True)
class EvaluationResult:
    decision: str
    policy_id: str
    findings: tuple[RuleFinding, ...]
    triggered_rules: tuple[str, ...]
    summary: str


@dataclass(frozen=True, slots=True)
class ScenarioCase:
    id: str
    category: str
    title: str
    summary: str
    baseline_policy: str
    tags: tuple[str, ...]
    evidence: dict[str, Any]
    expected_decision: str
    expected_rules: tuple[str, ...]
    expected_reason: str
    source_path: Path


@dataclass(frozen=True, slots=True)
class ComparisonEntry:
    scenario_id: str
    category: str
    decision_a: str
    decision_b: str
    rules_a: tuple[str, ...]
    rules_b: tuple[str, ...]
    changed: bool
    findings_a: tuple[RuleFinding, ...] = ()
    findings_b: tuple[RuleFinding, ...] = ()
    evidence: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def change_kind(self) -> str:
        if self.decision_a != self.decision_b:
            return "decision"
        if set(self.rules_a) != set(self.rules_b):
            return "rules"
        if self.rules_a != self.rules_b:
            return "order"
        return "unchanged"

    @property
    def severity_changes(self) -> dict[str, tuple[str, str]]:
        """Compare only shared rule IDs. Added and removed rules are set changes."""
        left = {f.rule_id: f.decision for f in self.findings_a}
        right = {f.rule_id: f.decision for f in self.findings_b}
        return {rid: (left[rid], right[rid]) for rid in sorted(left.keys() & right.keys())
                if left[rid] != right[rid]}
