"""Offline policy-driven governance evaluator for agent workflows."""

from agent_evals.evaluator import compare_policies, evaluate, run_suite
from agent_evals.loader import DataLoadError, VALID_CATEGORIES, load_evidence, load_policy, load_scenarios
from agent_evals.models import ComparisonEntry, EvaluationResult, RuleFinding, ScenarioCase

__version__ = "0.2.0"

__all__ = [
    "ComparisonEntry",
    "DataLoadError",
    "EvaluationResult",
    "RuleFinding",
    "ScenarioCase",
    "VALID_CATEGORIES",
    "__version__",
    "compare_policies",
    "evaluate",
    "load_evidence",
    "load_policy",
    "load_scenarios",
    "run_suite",
]
