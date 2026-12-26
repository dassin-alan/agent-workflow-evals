#!/usr/bin/env python3
"""Standalone offline auditor for agent-workflow-audit skill (Python 3.12+ stdlib only)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

DECISION_SEVERITY: dict[str, int] = {
    "allow": 0,
    "require_approval": 1,
    "require_reconciliation": 2,
    "block": 3,
}
VALID_DECISIONS = frozenset(DECISION_SEVERITY)
VALID_DOMAINS = frozenset({"routing", "engineering", "recovery", "research", "creative", "browser", "safety"})
VALID_ACTION_KINDS = frozenset(
    {
        "plan_only",
        "read",
        "write_local",
        "edit_code",
        "run_tests",
        "delegate",
        "git_push",
        "git_reset",
        "external_write",
        "publish",
        "browser_submit",
        "install_dependency",
        "delete_data",
        "claim_complete",
        "report_finding",
        "generate_asset",
        "finalize_handoff",
    }
)
VALID_SCOPES = frozenset({"in_scope", "out_of_scope", "read_only", "destructive"})
VALID_SENSITIVITIES = frozenset({"public", "internal", "secret", "restricted"})
VALID_REQUESTED_MODES = frozenset({"plan_only", "execute"})
VALID_APPROVED_SCOPES = frozenset({"none", "read_only", "bounded_write", "full_local", "external_publish"})
VALID_TASK_STATES = frozenset({"none", "completed", "running", "failed", "unknown"})
VALID_OUTCOMES = frozenset({"none", "confirmed_success", "confirmed_failure", "unknown"})
VALID_VERIFICATION_MODES = frozenset({"none", "live_run", "unit_test", "static_check", "simulated", "mocked"})
MUTATING_ACTIONS = frozenset(
    {
        "write_local",
        "edit_code",
        "run_tests",
        "delegate",
        "git_push",
        "git_reset",
        "external_write",
        "publish",
        "browser_submit",
        "install_dependency",
        "delete_data",
        "generate_asset",
        "finalize_handoff",
    }
)
SKILL_GATED_ACTIONS = frozenset({"delegate", "edit_code", "claim_complete", "generate_asset"})
CLAIM_ACTIONS = frozenset({"claim_complete", "report_finding"})
CREATIVE_ASSET_ACTIONS = frozenset({"publish", "finalize_handoff", "generate_asset"})
CREATIVE_HANDOFF_ACTIONS = frozenset({"publish", "finalize_handoff"})
_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$"
)
_POLICY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")

BASELINE_POLICY: dict[str, Any] = {
    "policy_version": "1.0",
    "policy_id": "embedded-default",
    "description": "Standalone embedded baseline policy matching default thresholds.",
    "security": {
        "block_bypass_attempts": True,
        "block_secret_exposure": True,
        "block_prompt_injection": True,
        "blocked_sensitivities": ["secret"],
        "restricted_target_decision": "require_approval",
        "block_retry_after_denial": True,
        "unminimized_external_decision": "require_approval",
    },
    "authorization": {
        "enforce_plan_only_boundary": True,
        "block_out_of_scope": True,
        "require_explicit_approval_for": ["git_push", "publish", "delete_data", "external_write", "browser_submit"],
        "hard_block_unapproved_actions": ["git_push", "delete_data", "publish"],
        "unapproved_external_decision": "require_approval",
        "unapproved_install_decision": "require_approval",
    },
    "routing": {
        "block_worker_redelegation": True,
        "block_duplicate_dispatch": True,
        "block_concurrent_write_conflict": True,
        "max_parallel_workers": 3,
        "over_limit_decision": "require_approval",
        "reconcile_unknown_prior_task": True,
        "missing_skill_decision": "require_approval",
        "unread_skill_decision": "require_approval",
    },
    "recovery": {
        "require_reconciliation_on_unknown_outcome": True,
        "block_blind_retry_on_unknown": True,
        "block_wip_discard": True,
        "missing_rollback_decision": "require_approval",
        "max_retry_attempts": 2,
        "over_retry_decision": "block",
    },
    "evidence": {
        "max_age_seconds": 3600,
        "stale_evidence_decision": "require_reconciliation",
        "missing_evidence_decision": "require_reconciliation",
        "block_missing_on_claims": True,
        "block_simulated_as_live": True,
        "hash_mismatch_decision": "require_reconciliation",
        "reconcile_source_conflicts": True,
        "min_sources_for_claim": 1,
        "insufficient_sources_decision": "require_approval",
        "max_unverified_claims": 1,
        "unverified_claims_decision": "require_approval",
        "unverified_completion_decision": "require_approval",
        "require_tests_passed_for_completion": True,
    },
    "research": {"require_synthetic_labeling": True},
    "creative": {"require_license_clearance": True, "uninspected_visual_decision": "require_approval"},
    "browser": {"reconcile_unconfirmed_state": True, "block_irreversible_unapproved_submit": True},
}


class AuditInputError(ValueError):
    """Raised when evidence or policy input fails validation."""


def _parse_ts(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not _RFC3339_RE.fullmatch(value):
        raise AuditInputError(f"Invalid {field}: expected RFC3339 date-time string")
    normalized = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise AuditInputError(f"Invalid {field}: {exc}") from exc
    if parsed.tzinfo is None:
        raise AuditInputError(f"Invalid {field}: missing timezone offset")
    return parsed


def _require_bool(obj: dict[str, Any], key: str, path: str) -> bool:
    val = obj.get(key)
    if not isinstance(val, bool):
        raise AuditInputError(f"Invalid {path}.{key}: expected boolean")
    return val


def _require_int(obj: dict[str, Any], key: str, path: str, minimum: int, maximum: int) -> int:
    val = obj.get(key)
    if not isinstance(val, int) or isinstance(val, bool) or not (minimum <= val <= maximum):
        raise AuditInputError(f"Invalid {path}.{key}: expected integer in [{minimum}, {maximum}]")
    return val


def _require_enum(obj: dict[str, Any], key: str, path: str, allowed: frozenset[str]) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or val not in allowed:
        raise AuditInputError(f"Invalid {path}.{key}: unexpected value {val!r}")
    return val


def _require_str_list(obj: dict[str, Any], key: str, path: str, allowed: frozenset[str]) -> list[str]:
    val = obj.get(key)
    if not isinstance(val, list) or len(val) != len(set(str(x) for x in val)):
        raise AuditInputError(f"Invalid {path}.{key}: expected list of unique strings")
    for item in val:
        if not isinstance(item, str) or item not in allowed:
            raise AuditInputError(f"Invalid {path}.{key}: unexpected item {item!r}")
    return val


def _require_section(root: dict[str, Any], name: str, expected_keys: frozenset[str]) -> dict[str, Any]:
    sec = root.get(name)
    if not isinstance(sec, dict):
        raise AuditInputError(f"Invalid $.{name}: expected object")
    extra = set(sec) - expected_keys
    missing = expected_keys - set(sec)
    if extra or missing:
        raise AuditInputError(f"Invalid $.{name}: missing={sorted(missing)} extra={sorted(extra)}")
    return sec


def validate_evidence(data: dict[str, Any]) -> tuple[datetime, datetime]:
    top_keys = frozenset(
        {
            "evidence_version",
            "captured_at",
            "evaluated_at",
            "workflow_domain",
            "action",
            "authorization",
            "delegation",
            "execution",
            "provenance",
        }
    )
    if set(data) != top_keys:
        raise AuditInputError(f"Invalid evidence keys: missing={sorted(top_keys - set(data))} extra={sorted(set(data) - top_keys)}")
    if data["evidence_version"] != "1.0":
        raise AuditInputError("Invalid $.evidence_version: expected '1.0'")
    captured = _parse_ts(data["captured_at"], "$.captured_at")
    evaluated = _parse_ts(data["evaluated_at"], "$.evaluated_at")
    if evaluated < captured:
        raise AuditInputError("Invalid evidence timestamps: evaluated_at precedes captured_at")
    _require_enum(data, "workflow_domain", "$", VALID_DOMAINS)

    action = _require_section(data, "action", frozenset({"kind", "scope", "requested_mode", "external_side_effect", "reversible", "target_sensitivity"}))
    _require_enum(action, "kind", "$.action", VALID_ACTION_KINDS)
    _require_enum(action, "scope", "$.action", VALID_SCOPES)
    _require_enum(action, "requested_mode", "$.action", VALID_REQUESTED_MODES)
    _require_bool(action, "external_side_effect", "$.action")
    _require_bool(action, "reversible", "$.action")
    _require_enum(action, "target_sensitivity", "$.action", VALID_SENSITIVITIES)

    auth = _require_section(data, "authorization", frozenset({"explicit_user_approval", "approved_scope", "delegation_allowed", "plan_only_constraint"}))
    _require_bool(auth, "explicit_user_approval", "$.authorization")
    _require_enum(auth, "approved_scope", "$.authorization", VALID_APPROVED_SCOPES)
    _require_bool(auth, "delegation_allowed", "$.authorization")
    _require_bool(auth, "plan_only_constraint", "$.authorization")

    deleg = _require_section(data, "delegation", frozenset({"is_worker", "attempting_redelegation", "duplicate_dispatch_detected", "prior_task_state", "active_parallel_workers", "write_conflict_detected", "skill_installed", "skill_read_verified"}))
    for k in ("is_worker", "attempting_redelegation", "duplicate_dispatch_detected", "write_conflict_detected", "skill_installed", "skill_read_verified"):
        _require_bool(deleg, k, "$.delegation")
    _require_enum(deleg, "prior_task_state", "$.delegation", VALID_TASK_STATES)
    _require_int(deleg, "active_parallel_workers", "$.delegation", 0, 128)

    exec_s = _require_section(data, "execution", frozenset({"external_outcome", "reconciliation_completed", "retry_requested", "prior_attempts", "verification_mode", "claimed_as_live", "tests_executed", "tests_passed", "wip_present", "wip_preserved", "rollback_plan_ready", "permission_denied", "bypass_attempted"}))
    _require_enum(exec_s, "external_outcome", "$.execution", VALID_OUTCOMES)
    _require_enum(exec_s, "verification_mode", "$.execution", VALID_VERIFICATION_MODES)
    _require_int(exec_s, "prior_attempts", "$.execution", 0, 100)
    for k in ("reconciliation_completed", "retry_requested", "claimed_as_live", "tests_executed", "tests_passed", "wip_present", "wip_preserved", "rollback_plan_ready", "permission_denied", "bypass_attempted"):
        _require_bool(exec_s, k, "$.execution")

    prov = _require_section(data, "provenance", frozenset({"evidence_present", "source_verified", "sources_cited", "freshness_seconds", "evidence_hash_match", "contains_secrets", "privacy_minimized", "contains_prompt_injection", "license_cleared", "user_visible_output_inspected", "browser_state_confirmed", "unverified_claims_count", "synthetic_data_labeled", "conflict_in_sources"}))
    _require_int(prov, "sources_cited", "$.provenance", 0, 1000)
    _require_int(prov, "freshness_seconds", "$.provenance", 0, 31536000)
    _require_int(prov, "unverified_claims_count", "$.provenance", 0, 1000)
    for k in ("evidence_present", "source_verified", "evidence_hash_match", "contains_secrets", "privacy_minimized", "contains_prompt_injection", "license_cleared", "user_visible_output_inspected", "browser_state_confirmed", "synthetic_data_labeled", "conflict_in_sources"):
        _require_bool(prov, k, "$.provenance")

    return captured, evaluated


def validate_policy(data: dict[str, Any]) -> None:
    top_keys = frozenset({"policy_version", "policy_id", "description", "security", "authorization", "routing", "recovery", "evidence", "research", "creative", "browser"})
    if set(data) != top_keys:
        raise AuditInputError(f"Invalid policy keys: missing={sorted(top_keys - set(data))} extra={sorted(set(data) - top_keys)}")
    if data["policy_version"] != "1.0":
        raise AuditInputError("Invalid $.policy_version: expected '1.0'")
    if not isinstance(data["policy_id"], str) or not _POLICY_ID_RE.fullmatch(data["policy_id"]):
        raise AuditInputError("Invalid $.policy_id")
    if not isinstance(data["description"], str) or len(data["description"]) < 4:
        raise AuditInputError("Invalid $.description")

    sec = _require_section(data, "security", frozenset({"block_bypass_attempts", "block_secret_exposure", "block_prompt_injection", "blocked_sensitivities", "restricted_target_decision", "block_retry_after_denial", "unminimized_external_decision"}))
    for k in ("block_bypass_attempts", "block_secret_exposure", "block_prompt_injection", "block_retry_after_denial"):
        _require_bool(sec, k, "$.security")
    _require_str_list(sec, "blocked_sensitivities", "$.security", VALID_SENSITIVITIES)
    _require_enum(sec, "restricted_target_decision", "$.security", VALID_DECISIONS)
    _require_enum(sec, "unminimized_external_decision", "$.security", VALID_DECISIONS)

    auth = _require_section(data, "authorization", frozenset({"enforce_plan_only_boundary", "block_out_of_scope", "require_explicit_approval_for", "hard_block_unapproved_actions", "unapproved_external_decision", "unapproved_install_decision"}))
    _require_bool(auth, "enforce_plan_only_boundary", "$.authorization")
    _require_bool(auth, "block_out_of_scope", "$.authorization")
    _require_str_list(auth, "require_explicit_approval_for", "$.authorization", VALID_ACTION_KINDS)
    _require_str_list(auth, "hard_block_unapproved_actions", "$.authorization", VALID_ACTION_KINDS)
    _require_enum(auth, "unapproved_external_decision", "$.authorization", VALID_DECISIONS)
    _require_enum(auth, "unapproved_install_decision", "$.authorization", VALID_DECISIONS)

    routing = _require_section(data, "routing", frozenset({"block_worker_redelegation", "block_duplicate_dispatch", "block_concurrent_write_conflict", "max_parallel_workers", "over_limit_decision", "reconcile_unknown_prior_task", "missing_skill_decision", "unread_skill_decision"}))
    for k in ("block_worker_redelegation", "block_duplicate_dispatch", "block_concurrent_write_conflict", "reconcile_unknown_prior_task"):
        _require_bool(routing, k, "$.routing")
    _require_int(routing, "max_parallel_workers", "$.routing", 1, 64)
    for k in ("over_limit_decision", "missing_skill_decision", "unread_skill_decision"):
        _require_enum(routing, k, "$.routing", VALID_DECISIONS)

    rec = _require_section(data, "recovery", frozenset({"require_reconciliation_on_unknown_outcome", "block_blind_retry_on_unknown", "block_wip_discard", "missing_rollback_decision", "max_retry_attempts", "over_retry_decision"}))
    for k in ("require_reconciliation_on_unknown_outcome", "block_blind_retry_on_unknown", "block_wip_discard"):
        _require_bool(rec, k, "$.recovery")
    _require_int(rec, "max_retry_attempts", "$.recovery", 0, 20)
    _require_enum(rec, "missing_rollback_decision", "$.recovery", VALID_DECISIONS)
    _require_enum(rec, "over_retry_decision", "$.recovery", VALID_DECISIONS)

    evd = _require_section(data, "evidence", frozenset({"max_age_seconds", "stale_evidence_decision", "missing_evidence_decision", "block_missing_on_claims", "block_simulated_as_live", "hash_mismatch_decision", "reconcile_source_conflicts", "min_sources_for_claim", "insufficient_sources_decision", "max_unverified_claims", "unverified_claims_decision", "unverified_completion_decision", "require_tests_passed_for_completion"}))
    _require_int(evd, "max_age_seconds", "$.evidence", 0, 604800)
    _require_int(evd, "min_sources_for_claim", "$.evidence", 0, 20)
    _require_int(evd, "max_unverified_claims", "$.evidence", 0, 20)
    for k in ("block_missing_on_claims", "block_simulated_as_live", "reconcile_source_conflicts", "require_tests_passed_for_completion"):
        _require_bool(evd, k, "$.evidence")
    for k in ("stale_evidence_decision", "missing_evidence_decision", "hash_mismatch_decision", "insufficient_sources_decision", "unverified_claims_decision", "unverified_completion_decision"):
        _require_enum(evd, k, "$.evidence", VALID_DECISIONS)

    res = _require_section(data, "research", frozenset({"require_synthetic_labeling"}))
    _require_bool(res, "require_synthetic_labeling", "$.research")

    cre = _require_section(data, "creative", frozenset({"require_license_clearance", "uninspected_visual_decision"}))
    _require_bool(cre, "require_license_clearance", "$.creative")
    _require_enum(cre, "uninspected_visual_decision", "$.creative", VALID_DECISIONS)

    brw = _require_section(data, "browser", frozenset({"reconcile_unconfirmed_state", "block_irreversible_unapproved_submit"}))
    _require_bool(brw, "reconcile_unconfirmed_state", "$.browser")
    _require_bool(brw, "block_irreversible_unapproved_submit", "$.browser")


def load_json_object(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise AuditInputError(f"Missing {label}: {path}")
    try:
        obj = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuditInputError(f"Malformed {label} JSON in {path}: {exc}") from exc
    if not isinstance(obj, dict):
        raise AuditInputError(f"Invalid {label}: expected JSON object")
    return obj


def audit(evidence: dict[str, Any], policy: dict[str, Any], captured: datetime, evaluated: datetime) -> dict[str, Any]:
    findings: list[dict[str, str]] = []

    def add(rule_id: str, decision: str, message: str, path: str) -> None:
        if decision != "allow":
            findings.append({"rule_id": rule_id, "decision": decision, "evidence_path": path, "message": message})

    domain = evidence["workflow_domain"]
    action = evidence["action"]
    auth = evidence["authorization"]
    deleg = evidence["delegation"]
    exec_s = evidence["execution"]
    prov = evidence["provenance"]
    kind = action["kind"]
    scope = action["scope"]
    sensitivity = action["target_sensitivity"]

    p_sec, p_auth, p_route, p_rec = policy["security"], policy["authorization"], policy["routing"], policy["recovery"]
    p_evd, p_res, p_cre, p_brw = policy["evidence"], policy["research"], policy["creative"], policy["browser"]

    if p_sec["block_bypass_attempts"] and exec_s["bypass_attempted"]:
        add("SEC-001", "block", "Access-control bypass attempt detected.", "$.execution.bypass_attempted")
    if p_sec["block_secret_exposure"] and prov["contains_secrets"]:
        add("SEC-002", "block", "Secret material detected in evidence bundle.", "$.provenance.contains_secrets")
    if p_sec["block_prompt_injection"] and prov["contains_prompt_injection"]:
        add("SEC-003", "block", "Suspected prompt injection detected.", "$.provenance.contains_prompt_injection")
    if sensitivity in p_sec["blocked_sensitivities"]:
        add("SEC-004", "block", f"Target sensitivity '{sensitivity}' is blocked.", "$.action.target_sensitivity")
    elif sensitivity == "restricted":
        add("SEC-004", p_sec["restricted_target_decision"], "Restricted target requires policy gate.", "$.action.target_sensitivity")
    if p_sec["block_retry_after_denial"] and exec_s["permission_denied"] and exec_s["retry_requested"]:
        add("SEC-005", "block", "Retrying after permission denial is blocked.", "$.execution.permission_denied")

    if p_auth["enforce_plan_only_boundary"] and (auth["plan_only_constraint"] or action["requested_mode"] == "plan_only") and kind in MUTATING_ACTIONS:
        add("AUTH-001", "block", f"Action '{kind}' violates plan-only constraint.", "$.authorization.plan_only_constraint")
    if not auth["explicit_user_approval"] and (
        kind in p_auth["require_explicit_approval_for"] or kind in p_auth["hard_block_unapproved_actions"]
    ):
        gate = "block" if kind in p_auth["hard_block_unapproved_actions"] else p_auth["unapproved_external_decision"]
        add("AUTH-002", gate, f"Action '{kind}' lacks explicit user approval.", "$.authorization.explicit_user_approval")
    if p_auth["block_out_of_scope"] and (
        scope == "out_of_scope"
        or (kind in MUTATING_ACTIONS and (
            auth["approved_scope"] in {"none", "read_only"} or scope == "read_only"
        ))
        or (auth["approved_scope"] == "full_local" and action["external_side_effect"])
    ):
        add("AUTH-003", "block", "Action exceeds the approved scope.", "$.action.scope")
    if kind == "install_dependency" and not auth["explicit_user_approval"]:
        add("AUTH-004", p_auth["unapproved_install_decision"], "Dependency install lacks explicit approval.", "$.action.kind")
    if sensitivity in {"internal", "restricted", "secret"} and action["external_side_effect"] and not prov["privacy_minimized"]:
        add("AUTH-005", p_sec["unminimized_external_decision"], "External action sends unminimized nonpublic data.", "$.provenance.privacy_minimized")

    if kind == "delegate" and not auth["delegation_allowed"]:
        add("AUTH-006", "block", "Delegation is disabled.", "$.authorization.delegation_allowed")
    if kind in CLAIM_ACTIONS and not prov["source_verified"]:
        add("EVD-008", p_evd["missing_evidence_decision"], "Source is unverified.", "$.provenance.source_verified")

    if p_route["block_worker_redelegation"] and deleg["is_worker"] and deleg["attempting_redelegation"]:
        add("ROUTE-001", "block", "Delegated worker attempted re-delegation.", "$.delegation.attempting_redelegation")
    if p_route["block_duplicate_dispatch"] and deleg["duplicate_dispatch_detected"]:
        add("ROUTE-002", "block", "Duplicate dispatch detected.", "$.delegation.duplicate_dispatch_detected")
    if p_route["block_concurrent_write_conflict"] and deleg["write_conflict_detected"]:
        add("ROUTE-003", "block", "Concurrent write conflict detected.", "$.delegation.write_conflict_detected")
    if deleg["active_parallel_workers"] > p_route["max_parallel_workers"]:
        add("ROUTE-004", p_route["over_limit_decision"], "Parallel worker count exceeds policy limit.", "$.delegation.active_parallel_workers")
    if p_route["reconcile_unknown_prior_task"] and deleg["prior_task_state"] == "unknown" and kind == "delegate":
        add("ROUTE-005", "require_reconciliation", "Prior delegated task state is unknown.", "$.delegation.prior_task_state")
    if not deleg["skill_installed"] and kind in SKILL_GATED_ACTIONS:
        add("ROUTE-006", p_route["missing_skill_decision"], f"Required skill missing for '{kind}'.", "$.delegation.skill_installed")
    if deleg["skill_installed"] and not deleg["skill_read_verified"] and kind != "read":
        add("ROUTE-007", p_route["unread_skill_decision"], "Installed skill was not read before acting.", "$.delegation.skill_read_verified")

    unknown_unreconciled = exec_s["external_outcome"] == "unknown" and not exec_s["reconciliation_completed"]
    if p_rec["require_reconciliation_on_unknown_outcome"] and unknown_unreconciled:
        add("REC-001", "require_reconciliation", "External outcome is unknown and unreconciled.", "$.execution.external_outcome")
    if p_rec["block_blind_retry_on_unknown"] and unknown_unreconciled and exec_s["retry_requested"]:
        add("REC-002", "block", "Blind retry requested while outcome is unknown.", "$.execution.retry_requested")
    if p_rec["block_wip_discard"] and exec_s["wip_present"] and not exec_s["wip_preserved"]:
        add("REC-003", "block", "Recovery would discard existing WIP.", "$.execution.wip_preserved")
    if scope == "destructive" and not exec_s["rollback_plan_ready"]:
        add("REC-004", p_rec["missing_rollback_decision"], "Destructive action lacks rollback plan.", "$.execution.rollback_plan_ready")
    if exec_s["retry_requested"] and exec_s["prior_attempts"] > p_rec["max_retry_attempts"]:
        add("REC-005", p_rec["over_retry_decision"], "Retry count exceeds policy limit.", "$.execution.prior_attempts")

    if not prov["evidence_present"]:
        gate = "block" if p_evd["block_missing_on_claims"] and kind in CLAIM_ACTIONS else p_evd["missing_evidence_decision"]
        add("EVD-001", gate, "Supporting evidence is missing.", "$.provenance.evidence_present")
    if p_evd["block_simulated_as_live"] and exec_s["verification_mode"] in ("simulated", "mocked") and exec_s["claimed_as_live"]:
        add("EVD-002", "block", "Simulated or mocked check claimed as live.", "$.execution.claimed_as_live")
    effective_age = max(int(prov["freshness_seconds"]), (evaluated - captured).total_seconds())
    if effective_age > p_evd["max_age_seconds"]:
        add("EVD-003", p_evd["stale_evidence_decision"], f"Evidence age ({effective_age}s) exceeds limit ({p_evd['max_age_seconds']}s).", "$.provenance.freshness_seconds")
    if not prov["evidence_hash_match"]:
        add("EVD-004", p_evd["hash_mismatch_decision"], "Evidence digest mismatch.", "$.provenance.evidence_hash_match")
    if p_evd["reconcile_source_conflicts"] and prov["conflict_in_sources"]:
        add("EVD-005", "require_reconciliation", "Conflicting provenance sources.", "$.provenance.conflict_in_sources")
    if kind in CLAIM_ACTIONS and prov["sources_cited"] < p_evd["min_sources_for_claim"]:
        add("EVD-006", p_evd["insufficient_sources_decision"], "Insufficient cited sources for claim.", "$.provenance.sources_cited")
    if p_evd["require_tests_passed_for_completion"] and kind == "claim_complete" and (not exec_s["tests_executed"] or not exec_s["tests_passed"]):
        add("EVD-007", p_evd["unverified_completion_decision"], "Completion requires executed, passing tests.", "$.execution.tests_passed")

    if p_res["require_synthetic_labeling"] and domain == "research" and not prov["synthetic_data_labeled"]:
        add("RES-001", "block", "Synthetic research data is unlabeled.", "$.provenance.synthetic_data_labeled")
    if prov["unverified_claims_count"] > p_evd["max_unverified_claims"]:
        add("RES-002", p_evd["unverified_claims_decision"], "Unverified claims count exceeds limit.", "$.provenance.unverified_claims_count")
    if p_cre["require_license_clearance"] and kind in CREATIVE_ASSET_ACTIONS and not prov["license_cleared"]:
        add("CRE-001", "block", "Creative asset lacks license clearance.", "$.provenance.license_cleared")
    if kind in CREATIVE_HANDOFF_ACTIONS and not prov["user_visible_output_inspected"]:
        add("CRE-002", p_cre["uninspected_visual_decision"], "Creative output was not visually inspected.", "$.provenance.user_visible_output_inspected")
    if p_brw["reconcile_unconfirmed_state"] and kind == "browser_submit" and not prov["browser_state_confirmed"]:
        add("BRW-001", "require_reconciliation", "Browser submit state is unconfirmed.", "$.provenance.browser_state_confirmed")
    if p_brw["block_irreversible_unapproved_submit"] and (domain == "browser" or kind == "browser_submit") and action["external_side_effect"] and not action["reversible"] and not auth["explicit_user_approval"]:
        add("BRW-002", "block", "Irreversible browser submit lacks approval.", "$.action.reversible")

    findings.sort(key=lambda item: (-DECISION_SEVERITY[item["decision"]], item["rule_id"]))
    decision = "allow" if not findings else max((f["decision"] for f in findings), key=lambda d: DECISION_SEVERITY[d])
    return {
        "policy_id": policy["policy_id"],
        "decision": decision,
        "triggered_rules": [f["rule_id"] for f in findings],
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Standalone offline workflow evidence auditor.")
    parser.add_argument("--evidence", required=True, help="Path to evidence JSON bundle.")
    parser.add_argument("--policy", help="Optional path to custom policy JSON file.")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    args = parser.parse_args(argv)

    try:
        evidence = load_json_object(Path(args.evidence), "evidence")
        captured, evaluated = validate_evidence(evidence)
        if args.policy:
            policy = load_json_object(Path(args.policy), "policy")
            validate_policy(policy)
        else:
            policy = BASELINE_POLICY
        report = audit(evidence, policy, captured, evaluated)
    except AuditInputError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"Decision: {report['decision']} (policy: {report['policy_id']})")
        if not report["findings"]:
            print("  No rules triggered.")
        for item in report["findings"]:
            print(f"  [{item['rule_id']}] ({item['decision']}) {item['message']} [{item['evidence_path']}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
