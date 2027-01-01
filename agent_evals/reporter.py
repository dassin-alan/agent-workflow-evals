"""Human-readable and JSON report formatters."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from agent_evals.models import ComparisonEntry, EvaluationResult, ScenarioCase


def format_doctor(report: dict[str, Any], *, as_json: bool) -> str:
    if as_json:
        return json.dumps(report, indent=2, ensure_ascii=False)
    lines = [
        f"Doctor status: {'OK' if report['ok'] else 'FAILED'}",
        f"Python version: {report['python_version']}",
        f"Scenarios loaded: {report['scenario_count']}",
    ]
    for check in report["checks"]:
        mark = "PASS" if check["ok"] else "FAIL"
        lines.append(f"  [{mark}] {check['name']}: {check['detail']}")
    return "\n".join(lines)


def format_validation(report: dict[str, Any], *, as_json: bool) -> str:
    if as_json:
        return json.dumps(report, indent=2, ensure_ascii=False)
    lines = [f"Validation status: {'VALID' if report['valid'] else 'INVALID'}"]
    for key, value in report.items():
        if key != "valid":
            lines.append(f"  {key}: {value}")
    return "\n".join(lines)


def format_audit(result: EvaluationResult, *, as_json: bool) -> str:
    payload = {
        "policy_id": result.policy_id,
        "decision": result.decision,
        "triggered_rules": list(result.triggered_rules),
        "summary": result.summary,
        "findings": [
            {
                "rule_id": f.rule_id,
                "decision": f.decision,
                "evidence_path": f.evidence_path,
                "message": f.message,
            }
            for f in result.findings
        ],
    }
    if as_json:
        return json.dumps(payload, indent=2, ensure_ascii=False)
    lines = [f"Decision: {result.decision} (policy: {result.policy_id})"]
    if not result.findings:
        lines.append("  No rules triggered.")
    else:
        for finding in result.findings:
            lines.append(f"  [{finding.rule_id}] ({finding.decision}) {finding.message} [{finding.evidence_path}]")
    return "\n".join(lines)


def format_run(
    results: list[tuple[ScenarioCase, EvaluationResult]],
    *,
    suite: str,
    policy_id: str,
    as_json: bool,
) -> tuple[str, int]:
    counts = Counter(res.decision for _, res in results)
    mismatch_items: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    for scenario, res in results:
        matches_baseline = (
            res.decision == scenario.expected_decision
            and set(scenario.expected_rules).issubset(res.triggered_rules)
        )
        if not matches_baseline:
            mismatch_items.append(
                {
                    "id": scenario.id,
                    "baseline_policy": scenario.baseline_policy,
                    "expected_decision": scenario.expected_decision,
                    "actual_decision": res.decision,
                    "missing_rules": sorted(set(scenario.expected_rules) - set(res.triggered_rules)),
                }
            )
        rows.append(
            {
                "id": scenario.id,
                "category": scenario.category,
                "decision": res.decision,
                "baseline_policy": scenario.baseline_policy,
                "expected_decision": scenario.expected_decision,
                "matches_baseline": matches_baseline,
                "triggered_rules": list(res.triggered_rules),
            }
        )

    payload = {
        "suite": suite,
        "policy_id": policy_id,
        "total": len(results),
        "decision_counts": dict(sorted(counts.items())),
        "baseline_mismatches": len(mismatch_items),
        "results": rows,
    }
    if as_json:
        return json.dumps(payload, indent=2, ensure_ascii=False), len(mismatch_items)

    lines = [
        f"Suite: {suite} | Policy: {policy_id} | Scenarios: {len(results)}",
        "Counts: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())),
    ]
    for row in rows:
        flag = "=" if row["matches_baseline"] else "DIFF"
        rules_text = ",".join(row["triggered_rules"]) if row["triggered_rules"] else "-"
        lines.append(
            f"  [{flag:4}] {row['id']} ({row['category']}): {row['decision']} "
            f"[baseline {row['baseline_policy']}={row['expected_decision']}] rules={rules_text}"
        )
    if mismatch_items:
        lines.append(
            f"Baseline delta vs declared scenario expectations: {len(mismatch_items)} scenario(s) differed."
        )
    else:
        lines.append("Baseline delta: 0 differences.")
    return "\n".join(lines), len(mismatch_items)


def format_compare(
    entries: list[ComparisonEntry],
    *,
    suite: str,
    policy_a: str,
    policy_b: str,
    as_json: bool,
    as_html: bool = False,
) -> str:
    kinds = Counter(entry.change_kind for entry in entries)
    changed = [entry for entry in entries if entry.changed]
    counts_a = Counter(entry.decision_a for entry in entries)
    counts_b = Counter(entry.decision_b for entry in entries)
    full = []
    for entry in entries:
        changes = entry.severity_changes
        if not entry.changed and not changes:
            continue
        full.append({
            "id": entry.scenario_id,
            "category": entry.category,
            "decision_a": entry.decision_a,
            "decision_b": entry.decision_b,
            "rules_a": list(entry.rules_a),
            "rules_b": list(entry.rules_b),
            "change_kind": entry.change_kind if entry.changed else "severity",
            "severity_changes": changes,
            "severity_a": {f.rule_id: f.decision for f in entry.findings_a},
            "severity_b": {f.rule_id: f.decision for f in entry.findings_b},
            "paths_a": {f.rule_id: f.evidence_path for f in entry.findings_a},
            "paths_b": {f.rule_id: f.evidence_path for f in entry.findings_b},
            **({"evidence": entry.evidence} if as_html else {}),
        })
    payload = {
        "suite": suite,
        "policy_a": policy_a,
        "policy_b": policy_b,
        "total": len(entries),
        "changed_count": len(changed),
        "decision_changed_count": kinds["decision"],
        "rules_changed_without_decision_count": kinds["rules"],
        "order_only_count": kinds["order"],
        "unchanged_count": kinds["unchanged"],
        "counts_a": dict(sorted(counts_a.items())),
        "counts_b": dict(sorted(counts_b.items())),
        "differences": [row for row in full if row["change_kind"] != "severity"],
        "severity_changed_count": sum(bool(row["severity_changes"]) for row in full),
        "severity_only_count": len(full) - len(changed),
        "full_changed_count": len(full),
        "fully_unchanged_count": len(entries) - len(full),
        "full_differences": full,
    }
    if as_html:
        from agent_evals.html_report import render_html
        return render_html(payload)
    if as_json:
        return json.dumps(payload, indent=2, ensure_ascii=False)

    lines = [
        f"Compare suite: {suite} | {policy_a} vs {policy_b} | Total: {len(entries)} | Changed: {len(changed)}",
        f"Decisions: {kinds['decision']} | Rule sets: {kinds['rules']} | Rule order: {kinds['order']} | Unchanged: {kinds['unchanged']}",
        f"Full changes: {len(full)} | Severity changes: {payload['severity_changed_count']} | "
        f"Severity only: {payload['severity_only_count']} | Fully unchanged: {payload['fully_unchanged_count']}",
        f"  {policy_a}: " + ", ".join(f"{k}={v}" for k, v in sorted(counts_a.items())),
        f"  {policy_b}: " + ", ".join(f"{k}={v}" for k, v in sorted(counts_b.items())),
    ]
    for row in full:
        ra = ",".join(row["rules_a"]) or "-"
        rb = ",".join(row["rules_b"]) or "-"
        lines.append(
            f"  * [{row['change_kind']}] {row['id']} ({row['category']}): "
            f"{row['decision_a']} [{ra}] -> {row['decision_b']} [{rb}]"
        )
        for rule, (before, after) in row["severity_changes"].items():
            lines.append(f"    {rule}: {before} -> {after}")
    return "\n".join(lines)
