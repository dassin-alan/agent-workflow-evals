"""Command-line interface for agent-workflow-evals."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from agent_evals.doctor import run_doctor
from agent_evals.evaluator import compare_policies, evaluate, run_suite
from agent_evals.loader import DataLoadError, load_evidence, load_policy, load_scenarios
from agent_evals.reporter import (
    format_audit,
    format_compare,
    format_doctor,
    format_run,
    format_validation,
)


def _resolve_path(raw: str, root: Path) -> Path:
    candidate = Path(raw)
    if candidate.is_absolute():
        return candidate
    if raw in {"scenarios", "regression", "policies/default.json", "policies/strict.json"}:
        return root / candidate
    return Path.cwd() / candidate


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m agent_evals",
        description="Offline policy-driven evaluator for agent workflow governance evidence.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("delivery", help="Validate, score, compare or explain delivery evidence.")
    p_doctor = sub.add_parser("doctor", help="Verify local repo assets and Python runtime.")
    p_doctor.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_validate = sub.add_parser("validate", help="Validate policy, scenarios, and optional evidence.")
    p_validate.add_argument("--policy", required=True, help="Path to a policy JSON file.")
    p_validate.add_argument("--scenarios", default="scenarios", help="Path to scenarios directory.")
    p_validate.add_argument("--suite", default="all", help="Suite name (all or single category).")
    p_validate.add_argument("--evidence", help="Optional path to an evidence JSON file.")
    p_validate.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_run = sub.add_parser("run", help="Evaluate a scenario suite under a policy.")
    p_run.add_argument("--suite", default="all", help="Suite name (all or single category).")
    p_run.add_argument("--policy", default="policies/default.json", help="Path to policy JSON.")
    p_run.add_argument("--scenarios", default="scenarios", help="Path to scenarios directory.")
    p_run.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    p_run.add_argument(
        "--assert-expected",
        action="store_true",
        help="Return exit code 1 if any scenario differs from its declared baseline expectation.",
    )

    p_cmp = sub.add_parser("compare", help="Compare two policies over the same scenario suite.")
    p_cmp.add_argument("--policy-a", required=True, help="Path to first policy JSON.")
    p_cmp.add_argument("--policy-b", required=True, help="Path to second policy JSON.")
    p_cmp.add_argument("--suite", default="all", help="Suite name (all or single category).")
    p_cmp.add_argument("--scenarios", default="scenarios", help="Path to scenarios directory.")
    p_cmp.add_argument("--format", choices=("text", "json", "html"), default="text", help="Output format.")

    p_audit = sub.add_parser("audit", help="Evaluate a single standalone evidence JSON file.")
    p_audit.add_argument("--evidence", required=True, help="Path to evidence JSON.")
    p_audit.add_argument("--policy", default="policies/default.json", help="Path to policy JSON.")
    p_audit.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")

    return parser


def main(argv: list[str] | None = None, *, root: Path | None = None) -> int:
    args_in = sys.argv[1:] if argv is None else argv
    if args_in[:1] == ["delivery"]:
        from agent_evals.delivery import main as delivery_main
        return delivery_main(args_in[1:])
    module_dir = Path(__file__).resolve().parent
    bundled = module_dir / "resources"
    repo_root = (root or (bundled if bundled.is_dir() else module_dir.parent)).resolve()
    parser = build_parser()
    args = parser.parse_args(argv)
    schemas_dir = repo_root / "schemas"
    policy_schema = schemas_dir / "policy.schema.json"
    scenario_schema = schemas_dir / "scenario.schema.json"
    evidence_schema = schemas_dir / "evidence.schema.json"

    try:
        if args.command == "doctor":
            report = run_doctor(repo_root)
            print(format_doctor(report, as_json=args.json))
            return 0 if report["ok"] else 1

        if args.command == "validate":
            policy = load_policy(_resolve_path(args.policy, repo_root), policy_schema)
            scenarios = load_scenarios(_resolve_path(args.scenarios, repo_root), scenario_schema, suite=args.suite)
            summary = {
                "valid": True,
                "policy_id": policy["policy_id"],
                "suite": args.suite,
                "scenario_count": len(scenarios),
            }
            if args.evidence:
                evidence = load_evidence(_resolve_path(args.evidence, repo_root), evidence_schema)
                summary["evidence_domain"] = evidence["workflow_domain"]
            print(format_validation(summary, as_json=args.json))
            return 0

        if args.command == "run":
            policy = load_policy(_resolve_path(args.policy, repo_root), policy_schema)
            scenarios = load_scenarios(_resolve_path(args.scenarios, repo_root), scenario_schema, suite=args.suite)
            results = run_suite(scenarios, policy)
            text, mismatches = format_run(
                results,
                suite=args.suite,
                policy_id=policy["policy_id"],
                as_json=(args.format == "json"),
            )
            print(text)
            matches_baseline_policy = all(sc.baseline_policy == policy["policy_id"] for sc in scenarios)
            if (args.assert_expected or matches_baseline_policy) and mismatches > 0:
                return 1
            return 0

        if args.command == "compare":
            policy_a = load_policy(_resolve_path(args.policy_a, repo_root), policy_schema)
            policy_b = load_policy(_resolve_path(args.policy_b, repo_root), policy_schema)
            scenarios = load_scenarios(_resolve_path(args.scenarios, repo_root), scenario_schema, suite=args.suite)
            entries = compare_policies(scenarios, policy_a, policy_b)
            print(
                format_compare(
                    entries,
                    suite=args.suite,
                    policy_a=policy_a["policy_id"],
                    policy_b=policy_b["policy_id"],
                    as_html=(args.format == "html"),
                    as_json=(args.format == "json"),
                )
            )
            return 0

        if args.command == "audit":
            policy = load_policy(_resolve_path(args.policy, repo_root), policy_schema)
            evidence = load_evidence(_resolve_path(args.evidence, repo_root), evidence_schema)
            result = evaluate(evidence, policy)
            print(format_audit(result, as_json=(args.format == "json")))
            return 0

    except DataLoadError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    return 2
