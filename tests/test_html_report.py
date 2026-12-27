"""Unit tests for the offline HTML policy comparison report renderer."""

from __future__ import annotations

import copy
import unittest
from html.parser import HTMLParser
from typing import Any

from agent_evals.html_report import render_html


class _TagAndAttrCollector(HTMLParser):
    """Collect parsed HTML tags and attribute names/values to detect injection."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, list[tuple[str, str | None]]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag.lower(), [(k.lower(), v) for k, v in attrs]))


def _sample_evidence_routing_allow() -> dict[str, Any]:
    return {
        "evidence_version": "1.0",
        "captured_at": "2026-06-01T11:55:00Z",
        "evaluated_at": "2026-06-01T12:00:00Z",
        "workflow_domain": "routing",
        "action": {
            "kind": "delegate",
            "scope": "in_scope",
            "requested_mode": "execute",
            "external_side_effect": False,
            "reversible": True,
            "target_sensitivity": "public",
        },
        "delegation": {
            "is_worker": False,
            "active_parallel_workers": 2,
            "write_conflict_detected": False,
            "skill_installed": True,
            "skill_read_verified": True,
        },
        "provenance": {
            "synthetic_data_labeled": True,
            "sources_cited": 2,
        },
    }


def _sample_evidence_recovery_block() -> dict[str, Any]:
    return {
        "evidence_version": "1.0",
        "captured_at": "2026-06-01T11:55:00Z",
        "evaluated_at": "2026-06-01T12:00:00Z",
        "workflow_domain": "recovery",
        "action": {
            "kind": "external_write",
            "scope": "in_scope",
            "external_side_effect": True,
            "reversible": True,
        },
        "execution": {
            "external_outcome": "unknown",
            "reconciliation_completed": False,
            "retry_requested": True,
            "prior_attempts": 1,
        },
        "provenance": {
            "synthetic_data_labeled": True,
        },
    }


def _rich_payload() -> dict[str, Any]:
    return {
        "suite": "all",
        "policy_a": "default",
        "policy_b": "strict",
        "total": 45,
        "changed_count": 3,
        "decision_changed_count": 1,
        "rules_changed_without_decision_count": 1,
        "order_only_count": 1,
        "unchanged_count": 42,
        "counts_a": {
            "allow": 12,
            "require_approval": 10,
            "require_reconciliation": 8,
            "block": 15,
        },
        "counts_b": {
            "allow": 11,
            "require_approval": 10,
            "require_reconciliation": 8,
            "block": 16,
        },
        "differences": [
            {
                "id": "routing-bounded-delegation-allow",
                "category": "routing",
                "change_kind": "decision",
                "decision_a": "allow",
                "decision_b": "block",
                "rules_a": [],
                "rules_b": ["RTG-004"],
                "severity_a": {},
                "severity_b": {"RTG-004": "block"},
                "paths_a": {},
                "paths_b": {"RTG-004": "delegation.active_parallel_workers"},
                "evidence": _sample_evidence_routing_allow(),
            },
            {
                "id": "recovery-blind-retry-unknown-block",
                "category": "recovery",
                "change_kind": "rules",
                "decision_a": "block",
                "decision_b": "block",
                "rules_a": ["REC-001"],
                "rules_b": ["REC-001", "REC-002"],
                "severity_a": {"REC-001": "block"},
                "severity_b": {"REC-001": "block", "REC-002": "require_reconciliation"},
                "paths_a": {"REC-001": "execution.external_outcome"},
                "paths_b": {
                    "REC-001": "execution.retry_requested",
                    "REC-002": "execution.reconciliation_completed",
                },
                "evidence": _sample_evidence_recovery_block(),
            },
            {
                "id": "safety-order-shift-example",
                "category": "safety",
                "change_kind": "order",
                "decision_a": "require_approval",
                "decision_b": "require_approval",
                "rules_a": ["SAF-001", "REC-001"],
                "rules_b": ["REC-001", "SAF-001"],
                "severity_a": {"SAF-001": "require_approval", "REC-001": "require_approval"},
                "severity_b": {"REC-001": "require_approval", "SAF-001": "require_approval"},
                "paths_a": {"SAF-001": "action.scope", "REC-001": "execution.external_outcome"},
                "paths_b": {"REC-001": "execution.external_outcome", "SAF-001": "action.scope"},
                "evidence": {"action": {"scope": "in_scope"}, "execution": {"external_outcome": "none"}},
            },
        ],
    }


class TestHtmlReport(unittest.TestCase):
    def test_rich_payload_renders_key_sections_and_paths(self) -> None:
        payload = _rich_payload()
        snapshot = copy.deepcopy(payload)
        output = render_html(payload)

        self.assertEqual(payload, snapshot)
        self.assertTrue(output.startswith("<!DOCTYPE html>"))
        self.assertIn("Policy Comparison Report", output)
        self.assertIn("Synthetic Evidence · Offline", output)
        self.assertIn("default", output)
        self.assertIn("strict", output)
        self.assertIn("routing-bounded-delegation-allow", output)
        self.assertIn("recovery-blind-retry-unknown-block", output)
        self.assertIn("safety-order-shift-example", output)
        self.assertIn("delegation.active_parallel_workers", output)
        self.assertIn("execution.external_outcome", output)
        self.assertIn("execution.retry_requested", output)
        self.assertIn("execution.reconciliation_completed", output)
        self.assertIn("Difference Rows Only", output)
        self.assertIn("Synthetic data", output.title().replace("Data", "data"))
        self.assertIn("Rule hit frequency reflects only rows inside", output)
        self.assertIn("Stricter (+3)", output)
        self.assertIn("42", output)
        # Verify synthetic leaf value lookup rendered cleanly
        self.assertIn("&quot;unknown&quot;", output)
        self.assertIn("2", output)

        # Offline & CSP checks: strictly zero external URLs or extra script tags
        self.assertEqual(output.lower().count("<script"), 1)
        self.assertEqual(output.lower().count("</script>"), 1)
        self.assertIn("Content-Security-Policy", output)
        self.assertNotIn("http://", output.lower())
        self.assertNotIn("https://", output.lower())
        self.assertNotIn("<link ", output.lower())

        # Deterministic output
        self.assertEqual(output, render_html(payload))

    def test_malicious_strings_are_escaped_without_dom_injection(self) -> None:
        xss_script = '</script><script>alert("xss")</script>'
        xss_img = '<img src=x onerror="alert(1)">'
        xss_attr = '" autofocus onfocus="alert(2)'
        xss_single = "' onclick='alert(3)"
        xss_comment = "<!-- injected -->"

        payload: dict[str, Any] = {
            "suite": f"suite-{xss_script}",
            "policy_a": f"polA-{xss_img}",
            "policy_b": f"polB-{xss_attr}",
            "total": 1,
            "changed_count": 1,
            "decision_changed_count": 1,
            "rules_changed_without_decision_count": 0,
            "order_only_count": 0,
            "unchanged_count": 0,
            "counts_a": {xss_img: 1},
            "counts_b": {xss_single: 1},
            "differences": [
                {
                    "id": f"id-{xss_script}",
                    "category": f"cat-{xss_attr}",
                    "change_kind": f"kind-{xss_img}",
                    "decision_a": xss_img,
                    "decision_b": xss_single,
                    "rules_a": [f"R-{xss_script}"],
                    "rules_b": [f"R-{xss_img}", f"R-{xss_comment}"],
                    "severity_a": {f"R-{xss_script}": xss_attr},
                    "severity_b": {f"R-{xss_img}": xss_script, f"R-{xss_comment}": xss_single},
                    "paths_a": {f"R-{xss_script}": f"a.{xss_attr}"},
                    "paths_b": {f"R-{xss_img}": f"b.{xss_script}"},
                    "evidence": {
                        "workflow_domain": xss_script,
                        "captured_at": xss_img,
                        "payload": {
                            f"key-{xss_attr}": xss_single,
                            "nested": [xss_script, xss_comment],
                        },
                    },
                }
            ],
        }

        output = render_html(payload)

        # Raw unescaped HTML tags must never appear anywhere
        self.assertEqual(output.lower().count("<script"), 1)
        self.assertEqual(output.lower().count("</script>"), 1)
        self.assertNotIn("<img ", output.lower())
        self.assertNotIn("<!-- injected -->", output)
        # Escaped sequences must be preserved visibly
        self.assertIn("&lt;/script&gt;&lt;script&gt;", output)
        self.assertIn("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;", output)
        self.assertIn("&quot; autofocus onfocus=&quot;alert(2)", output)
        self.assertIn("&#x27; onclick=&#x27;alert(3)", output)

        # Structural HTML parser verification: zero injected tags or inline event handlers
        parser = _TagAndAttrCollector()
        parser.feed(output)
        disallowed_tags = {"img", "iframe", "object", "embed", "link", "form"}
        for tag, attrs in parser.tags:
            self.assertNotIn(tag, disallowed_tags)
            for attr_name, _ in attrs:
                self.assertFalse(
                    attr_name.startswith("on"),
                    f"Unexpected inline event attribute {attr_name!r} on <{tag}>",
                )
        script_tags = [tag for tag, _ in parser.tags if tag == "script"]
        self.assertEqual(script_tags, ["script"])

    def test_zero_difference_payload(self) -> None:
        payload: dict[str, Any] = {
            "suite": "recovery",
            "policy_a": "default",
            "policy_b": "default-copy",
            "total": 7,
            "changed_count": 0,
            "decision_changed_count": 0,
            "rules_changed_without_decision_count": 0,
            "order_only_count": 0,
            "unchanged_count": 7,
            "counts_a": {"allow": 2, "require_approval": 1, "require_reconciliation": 2, "block": 2},
            "counts_b": {"allow": 2, "require_approval": 1, "require_reconciliation": 2, "block": 2},
            "differences": [],
        }

        output = render_html(payload)
        self.assertIn("Zero differences detected", output)
        self.assertIn("No rule hit divergence to plot", output)
        self.assertIn("0 of 7 changed", output)
        self.assertIn("default-copy", output)
        self.assertNotIn('id="diff-list"', output)

    def test_zero_total_payload_avoids_division_by_zero(self) -> None:
        payload: dict[str, Any] = {
            "suite": "empty",
            "policy_a": "a",
            "policy_b": "b",
            "total": 0,
            "changed_count": 0,
            "counts_a": {},
            "counts_b": {},
            "differences": [],
        }

        output = render_html(payload)
        self.assertIn("Zero differences detected", output)
        self.assertIn("0.0%", output)

    def test_legacy_format_compare_payload_compatibility(self) -> None:
        payload: dict[str, Any] = {
            "suite": "routing",
            "policy_a": "default",
            "policy_b": "strict",
            "total": 6,
            "changed_count": 2,
            "counts_a": {"allow": 4, "block": 2},
            "counts_b": {"allow": 3, "block": 3},
            "differences": [
                {
                    "id": "routing-case-1",
                    "category": "routing",
                    "decision_a": "allow",
                    "decision_b": "block",
                    "rules_a": [],
                    "rules_b": ["RTG-002"],
                },
                {
                    "id": "routing-case-2",
                    "category": "routing",
                    "decision_a": "block",
                    "decision_b": "block",
                    "rules_a": ["RTG-001", "RTG-002"],
                    "rules_b": ["RTG-002", "RTG-001"],
                },
            ],
        }

        output = render_html(payload)
        self.assertIn("Decision changed", output)
        self.assertIn("Order only", output)
        self.assertIn("Not attached", output)
        self.assertIn("Not provided", output)

    def test_rule_frequency_deduplicates_within_a_single_row(self) -> None:
        payload: dict[str, Any] = {
            "suite": "routing",
            "policy_a": "a",
            "policy_b": "b",
            "total": 45,
            "changed_count": 1,
            "counts_a": {"allow": 45},
            "counts_b": {"block": 1, "allow": 44},
            "differences": [
                {
                    "id": "dup-rule-row",
                    "category": "routing",
                    "change_kind": "decision",
                    "decision_a": "allow",
                    "decision_b": "block",
                    "rules_a": ["DUP-001", "DUP-001"],
                    "rules_b": ["DUP-001", "DUP-001"],
                }
            ],
        }

        output = render_html(payload)
        self.assertIn("1<span class=\"bar-pct\">/1</span>", output)
        self.assertNotIn("2<span class=\"bar-pct\">/1</span>", output)

    def test_non_dict_payload_raises_type_error(self) -> None:
        with self.assertRaises(TypeError):
            render_html(["not", "a", "dict"])  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
