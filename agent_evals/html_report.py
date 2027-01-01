"""Self-contained offline HTML report renderer for policy comparisons.

Uses exclusively Python standard library modules. All dynamic values from the
comparison payload are HTML-escaped before insertion into markup or attributes;
the inline script contains only static DOM filtering/sorting logic and reads no
interpolated payload strings.
"""

from __future__ import annotations

import html
import json
from collections import Counter
from typing import Any

DECISION_ORDER: tuple[str, ...] = (
    "allow",
    "require_approval",
    "require_reconciliation",
    "block",
)

DECISION_SEVERITY: dict[str, int] = {
    name: idx for idx, name in enumerate(DECISION_ORDER)
}

_KNOWN_KINDS: tuple[str, ...] = ("decision", "rules", "order", "severity")

_KIND_META: dict[str, tuple[str, str]] = {
    "decision": ("Decision changed", "kind-decision"),
    "rules": ("Rules changed", "kind-rules"),
    "order": ("Order only", "kind-order"),
    "severity": ("Severity only", "kind-other"),
    "other": ("Other change", "kind-other"),
}

_MAX_INLINE_VALUE_LEN = 120
_MAX_STAGGER_ROWS = 12


def _esc(value: Any) -> str:
    """Escape any value for safe inclusion in HTML text or double-quoted attributes."""
    return html.escape(str(value), quote=True)


def _safe_int(value: Any, default: int = 0) -> int:
    """Parse an integer value safely, rejecting booleans and malformed types."""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return default
    return default


def _str_list(value: Any) -> list[str]:
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    return []


def _str_dict(value: Any) -> dict[str, str]:
    if isinstance(value, dict):
        return {str(k): str(v) for k, v in value.items()}
    return {}


def _int_dict(value: Any) -> dict[str, int]:
    if isinstance(value, dict):
        return {str(k): max(0, _safe_int(v, 0)) for k, v in value.items()}
    return {}


def _verdict_token(verdict: str) -> str:
    return verdict if verdict in DECISION_SEVERITY else "custom"


def _format_verdict_label(verdict: str) -> str:
    if verdict in DECISION_SEVERITY:
        return verdict.replace("_", " ")
    return verdict


def _classify_change(
    raw_kind: Any,
    decision_a: str,
    decision_b: str,
    rules_a: list[str],
    rules_b: list[str],
) -> tuple[str, str]:
    """Return (filter_bucket, display_label) for a difference row."""
    if isinstance(raw_kind, str) and raw_kind.strip():
        kind_text = raw_kind.strip()
        if kind_text in _KNOWN_KINDS:
            return kind_text, _KIND_META[kind_text][0]
        return "other", kind_text
    if decision_a != decision_b:
        return "decision", _KIND_META["decision"][0]
    if set(rules_a) != set(rules_b):
        return "rules", _KIND_META["rules"][0]
    if rules_a != rules_b:
        return "order", _KIND_META["order"][0]
    return "other", "Unchanged"


def _shift_info(decision_a: str, decision_b: str) -> tuple[str, str, int]:
    """Return (shift_bucket, shift_label, abs_severity_jump)."""
    if decision_a == decision_b:
        return "same", "Same verdict", 0
    if decision_a in DECISION_SEVERITY and decision_b in DECISION_SEVERITY:
        delta = DECISION_SEVERITY[decision_b] - DECISION_SEVERITY[decision_a]
        if delta > 0:
            return "stricter", f"Stricter (+{delta})", abs(delta)
        return "relaxed", f"Relaxed ({delta})", abs(delta)
    return "changed", "Verdict shifted", 1


def _lookup_evidence_path(evidence: Any, path: str) -> tuple[bool, Any]:
    """Safely resolve a dotted evidence path against a synthetic evidence dict."""
    if not path or not isinstance(evidence, dict):
        return False, None
    current: Any = evidence
    for part in path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit():
            idx = int(part)
            if 0 <= idx < len(current):
                current = current[idx]
            else:
                return False, None
        else:
            return False, None
    return True, current


def _format_inline_value(value: Any) -> str:
    """Format a synthetic evidence leaf value compactly for table preview."""
    try:
        rendered = json.dumps(value, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        rendered = str(value)
    if len(rendered) > _MAX_INLINE_VALUE_LEN:
        return rendered[: _MAX_INLINE_VALUE_LEN - 1] + "…"
    return rendered


def _format_json_pretty(value: Any) -> str:
    try:
        return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        return str(value)


def _signed_delta(delta: int) -> str:
    if delta > 0:
        return f"+{delta}"
    return str(delta)


def _ordered_verdict_keys(counts_a: dict[str, int], counts_b: dict[str, int]) -> list[str]:
    extras = sorted((set(counts_a) | set(counts_b)) - set(DECISION_ORDER))
    return list(DECISION_ORDER) + extras


def _normalize_row(index: int, raw: Any) -> dict[str, Any]:
    entry = raw if isinstance(raw, dict) else {}
    scenario_id = str(entry.get("id", f"row-{index + 1}"))
    category = str(entry.get("category", "uncategorized"))
    decision_a = str(entry.get("decision_a", ""))
    decision_b = str(entry.get("decision_b", ""))
    rules_a = _str_list(entry.get("rules_a"))
    rules_b = _str_list(entry.get("rules_b"))
    severity_a = _str_dict(entry.get("severity_a"))
    severity_b = _str_dict(entry.get("severity_b"))
    paths_a = _str_dict(entry.get("paths_a"))
    paths_b = _str_dict(entry.get("paths_b"))
    evidence = entry.get("evidence")
    has_evidence = "evidence" in entry and entry.get("evidence") is not None

    kind_bucket, kind_label = _classify_change(
        entry.get("change_kind"), decision_a, decision_b, rules_a, rules_b
    )
    shift_bucket, shift_label, severity_jump = _shift_info(decision_a, decision_b)

    pos_a: dict[str, int] = {}
    for pos, rule_id in enumerate(rules_a, start=1):
        pos_a.setdefault(rule_id, pos)
    pos_b: dict[str, int] = {}
    for pos, rule_id in enumerate(rules_b, start=1):
        pos_b.setdefault(rule_id, pos)

    # Preserve Policy A sequence, then Policy B additions, then any extra metadata keys.
    ordered_rules: list[str] = []
    seen_rules: set[str] = set()
    for seq in (
        rules_a,
        rules_b,
        sorted(severity_a.keys()),
        sorted(severity_b.keys()),
        sorted(paths_a.keys()),
        sorted(paths_b.keys()),
    ):
        for rule_id in seq:
            if rule_id not in seen_rules:
                seen_rules.add(rule_id)
                ordered_rules.append(rule_id)

    rule_rows: list[dict[str, Any]] = []
    added_count = 0
    removed_count = 0
    moved_count = 0
    sev_changed_count = 0

    for rule_id in ordered_rules:
        idx_a = pos_a.get(rule_id)
        idx_b = pos_b.get(rule_id)
        sev_a = severity_a.get(rule_id, "")
        sev_b = severity_b.get(rule_id, "")
        path_a = paths_a.get(rule_id, "")
        path_b = paths_b.get(rule_id, "")

        statuses: list[tuple[str, str]] = []
        if idx_a is not None and idx_b is None:
            statuses.append(("Removed", "status-removed"))
            removed_count += 1
        elif idx_a is None and idx_b is not None:
            statuses.append(("Added", "status-added"))
            added_count += 1
        elif idx_a is not None and idx_b is not None:
            if idx_a != idx_b:
                statuses.append(("Moved", "status-moved"))
                moved_count += 1
            if sev_a and sev_b and sev_a != sev_b:
                statuses.append(("Severity", "status-severity"))
                sev_changed_count += 1
        if not statuses:
            if sev_a != sev_b and (sev_a or sev_b):
                statuses.append(("Severity", "status-severity"))
                sev_changed_count += 1
            elif path_a != path_b and (path_a or path_b):
                statuses.append(("Path", "status-moved"))
            else:
                statuses.append(("Retained", "status-same"))

        rule_rows.append(
            {
                "rule_id": rule_id,
                "idx_a": idx_a,
                "idx_b": idx_b,
                "sev_a": sev_a,
                "sev_b": sev_b,
                "path_a": path_a,
                "path_b": path_b,
                "statuses": statuses,
            }
        )

    search_parts = [
        scenario_id,
        category,
        kind_bucket,
        kind_label,
        decision_a,
        decision_b,
        shift_label,
        " ".join(rules_a),
        " ".join(rules_b),
        " ".join(severity_a.values()),
        " ".join(severity_b.values()),
        " ".join(paths_a.values()),
        " ".join(paths_b.values()),
    ]
    search_blob = " ".join(part for part in search_parts if part).lower()

    return {
        "index": index,
        "id": scenario_id,
        "category": category,
        "decision_a": decision_a,
        "decision_b": decision_b,
        "rules_a": rules_a,
        "rules_b": rules_b,
        "kind_bucket": kind_bucket,
        "kind_label": kind_label,
        "shift_bucket": shift_bucket,
        "shift_label": shift_label,
        "severity_jump": severity_jump,
        "rule_rows": rule_rows,
        "added_count": added_count,
        "removed_count": removed_count,
        "moved_count": moved_count,
        "sev_changed_count": sev_changed_count,
        "evidence": evidence,
        "has_evidence": has_evidence,
        "search_blob": search_blob,
    }


def _render_verdict_badge(verdict: str, *, empty_label: str = "—") -> str:
    if not verdict:
        return f'<span class="verdict-empty">{_esc(empty_label)}</span>'
    token = _verdict_token(verdict)
    label = _format_verdict_label(verdict)
    return f'<span class="verdict-badge verdict-{token}">{_esc(label)}</span>'


def _render_kpi_strip(
    *,
    total: int,
    changed_count: int,
    decision_changed_count: int,
    rules_only_count: int,
    order_only_count: int,
    severity_only_count: int,
    unchanged_count: int,
) -> str:
    denom = max(total, decision_changed_count + rules_only_count + order_only_count + severity_only_count + unchanged_count, 1)
    changed_pct = (changed_count / total * 100.0) if total > 0 else 0.0

    segments = [
        ("seg-decision", decision_changed_count, "Decision changed"),
        ("seg-rules", rules_only_count, "Rules changed without decision"),
        ("seg-order", order_only_count, "Order only"),
        ("seg-severity", severity_only_count, "Severity only"),
        ("seg-unchanged", unchanged_count, "Unchanged"),
    ]
    seg_html = "".join(
        f'<span class="comp-seg {cls}" style="width: {count / denom * 100.0:.2f}%" '
        f'title="{_esc(label)}: {count}"></span>'
        for cls, count, label in segments
        if count > 0
    )
    if not seg_html:
        seg_html = '<span class="comp-seg seg-empty" style="width: 100%" title="No scenarios"></span>'

    return f"""
    <section class="kpi-grid" aria-label="Comparison summary metrics">
      <article class="kpi-card kpi-hero">
        <div class="kpi-label">Changed Scenarios</div>
        <div class="kpi-hero-row">
          <span class="kpi-value-hero">{changed_count}</span>
          <span class="kpi-denom">/ {total} total ({changed_pct:.1f}%)</span>
        </div>
        <div class="comp-bar" role="img" aria-label="Breakdown: {decision_changed_count} decision changes, {rules_only_count} rules-only changes, {order_only_count} order-only changes, {severity_only_count} severity-only changes, {unchanged_count} unchanged">
          {seg_html}
        </div>
        <div class="comp-legend">
          <span><i class="dot dot-decision" aria-hidden="true"></i>Decision {decision_changed_count}</span>
          <span><i class="dot dot-rules" aria-hidden="true"></i>Rules {rules_only_count}</span>
          <span><i class="dot dot-order" aria-hidden="true"></i>Order {order_only_count}</span>
          <span><i class="dot dot-severity" aria-hidden="true"></i>Severity {severity_only_count}</span>
          <span><i class="dot dot-unchanged" aria-hidden="true"></i>Unchanged {unchanged_count}</span>
        </div>
      </article>
      <article class="kpi-card kpi-accent-decision">
        <div class="kpi-label">Decision Changed</div>
        <div class="kpi-value">{decision_changed_count}</div>
        <div class="kpi-sub">Final verdict differs</div>
      </article>
      <article class="kpi-card kpi-accent-rules">
        <div class="kpi-label">Rules Only</div>
        <div class="kpi-value">{rules_only_count}</div>
        <div class="kpi-sub">Same verdict, rule set differs</div>
      </article>
      <article class="kpi-card kpi-accent-order">
        <div class="kpi-label">Order Only</div>
        <div class="kpi-value">{order_only_count}</div>
        <div class="kpi-sub">Same rule set, sequence differs</div>
      </article>
      <article class="kpi-card kpi-accent-unchanged">
        <div class="kpi-label">Unchanged</div>
        <div class="kpi-value">{unchanged_count}</div>
        <div class="kpi-sub">All compared dimensions match</div>
      </article>
    </section>"""


def _render_distribution_panel(
    *,
    policy_a: str,
    policy_b: str,
    total: int,
    counts_a: dict[str, int],
    counts_b: dict[str, int],
) -> str:
    keys = _ordered_verdict_keys(counts_a, counts_b)
    max_val = max(
        [counts_a.get(k, 0) for k in keys] + [counts_b.get(k, 0) for k in keys] + [1]
    )
    rows_html: list[str] = []
    for key in keys:
        ca = counts_a.get(key, 0)
        cb = counts_b.get(key, 0)
        delta = cb - ca
        delta_cls = "delta-pos" if delta > 0 else ("delta-neg" if delta < 0 else "delta-zero")
        pct_a = (ca / total * 100.0) if total > 0 else 0.0
        pct_b = (cb / total * 100.0) if total > 0 else 0.0
        width_a = (ca / max_val * 100.0) if ca > 0 else 0.0
        width_b = (cb / max_val * 100.0) if cb > 0 else 0.0
        token = _verdict_token(key)
        label = _format_verdict_label(key)

        rows_html.append(
            f"""
        <div class="dist-row">
          <div class="dist-head">
            <span class="verdict-badge verdict-{token}">{_esc(label)}</span>
            <span class="delta-pill {delta_cls}" aria-label="Change from policy A to B: {_signed_delta(delta)}">{_signed_delta(delta)}</span>
          </div>
          <div class="pair-bars">
            <div class="bar-line">
              <span class="bar-tag" title="Policy A: {_esc(policy_a)}">A</span>
              <span class="bar-track">
                <span class="bar-fill bar-a bar-{token}" style="width: {width_a:.2f}%"></span>
              </span>
              <span class="bar-num">{ca} <span class="bar-pct">({pct_a:.0f}%)</span></span>
            </div>
            <div class="bar-line">
              <span class="bar-tag" title="Policy B: {_esc(policy_b)}">B</span>
              <span class="bar-track">
                <span class="bar-fill bar-b bar-{token}" style="width: {width_b:.2f}%"></span>
              </span>
              <span class="bar-num">{cb} <span class="bar-pct">({pct_b:.0f}%)</span></span>
            </div>
          </div>
        </div>"""
        )

    return f"""
      <section class="panel" aria-labelledby="dist-heading">
        <div class="panel-header">
          <div>
            <p class="eyebrow">Suite-Wide Scope</p>
            <h2 id="dist-heading">Decision Distribution</h2>
          </div>
          <div class="pair-legend" aria-label="Bar series legend">
            <span><i class="swatch swatch-a" aria-hidden="true"></i>A: {_esc(policy_a)}</span>
            <span><i class="swatch swatch-b" aria-hidden="true"></i>B: {_esc(policy_b)}</span>
          </div>
        </div>
        <div class="dist-list">
          {"".join(rows_html)}
        </div>
      </section>"""


def _render_rule_frequency_panel(
    *,
    policy_a: str,
    policy_b: str,
    rows: list[dict[str, Any]],
) -> str:
    diff_total = len(rows)
    if diff_total == 0:
        return """
      <section class="panel" aria-labelledby="freq-heading">
        <div class="panel-header">
          <div>
            <p class="eyebrow">Difference Rows Only</p>
            <h2 id="freq-heading">Rule Hit Frequency</h2>
          </div>
          <span class="scope-chip">0 changed rows</span>
        </div>
        <div class="empty-inline">
          <p class="empty-title">No rule hit divergence to plot</p>
          <p class="empty-copy">Because this comparison produced zero difference rows, no per-rule frequency breakdown is computed.</p>
        </div>
      </section>"""

    hits_a: Counter[str] = Counter()
    hits_b: Counter[str] = Counter()
    added_in: Counter[str] = Counter()
    removed_in: Counter[str] = Counter()
    for row in rows:
        set_a = set(row["rules_a"])
        set_b = set(row["rules_b"])
        for rule_id in set_a:
            hits_a[rule_id] += 1
        for rule_id in set_b:
            hits_b[rule_id] += 1
        for rule_id in set_b - set_a:
            added_in[rule_id] += 1
        for rule_id in set_a - set_b:
            removed_in[rule_id] += 1

    all_rules = sorted(
        set(hits_a) | set(hits_b),
        key=lambda rid: (-max(hits_a[rid], hits_b[rid]), -abs(hits_b[rid] - hits_a[rid]), rid),
    )

    if not all_rules:
        return f"""
      <section class="panel" aria-labelledby="freq-heading">
        <div class="panel-header">
          <div>
            <p class="eyebrow">Difference Rows Only</p>
            <h2 id="freq-heading">Rule Hit Frequency</h2>
          </div>
          <span class="scope-chip">{diff_total} changed row{"s" if diff_total != 1 else ""}</span>
        </div>
        <div class="empty-inline">
          <p class="empty-title">No rule IDs recorded in difference rows</p>
          <p class="empty-copy">The {diff_total} changed row{"s" if diff_total != 1 else ""} listed no triggered rules under either policy.</p>
        </div>
      </section>"""

    max_hit = max(max(hits_a[r], hits_b[r]) for r in all_rules)
    items_html: list[str] = []
    for rid in all_rules:
        ha = hits_a[rid]
        hb = hits_b[rid]
        delta = hb - ha
        delta_cls = "delta-pos" if delta > 0 else ("delta-neg" if delta < 0 else "delta-zero")
        width_a = (ha / max_hit * 100.0) if ha > 0 else 0.0
        width_b = (hb / max_hit * 100.0) if hb > 0 else 0.0
        churn_parts: list[str] = []
        if added_in[rid]:
            churn_parts.append(f"+{added_in[rid]} added")
        if removed_in[rid]:
            churn_parts.append(f"−{removed_in[rid]} removed")
        churn_text = " · ".join(churn_parts) if churn_parts else "order / severity only"

        items_html.append(
            f"""
        <div class="freq-row">
          <div class="freq-head">
            <span class="mono rule-code">{_esc(rid)}</span>
            <span class="freq-meta">
              <span class="churn-note">{_esc(churn_text)}</span>
              <span class="delta-pill {delta_cls}">{_signed_delta(delta)}</span>
            </span>
          </div>
          <div class="pair-bars">
            <div class="bar-line">
              <span class="bar-tag" title="Policy A: {_esc(policy_a)}">A</span>
              <span class="bar-track">
                <span class="bar-fill bar-a bar-rule" style="width: {width_a:.2f}%"></span>
              </span>
              <span class="bar-num">{ha}<span class="bar-pct">/{diff_total}</span></span>
            </div>
            <div class="bar-line">
              <span class="bar-tag" title="Policy B: {_esc(policy_b)}">B</span>
              <span class="bar-track">
                <span class="bar-fill bar-b bar-rule" style="width: {width_b:.2f}%"></span>
              </span>
              <span class="bar-num">{hb}<span class="bar-pct">/{diff_total}</span></span>
            </div>
          </div>
        </div>"""
        )

    return f"""
      <section class="panel" aria-labelledby="freq-heading">
        <div class="panel-header">
          <div>
            <p class="eyebrow">Difference Rows Only</p>
            <h2 id="freq-heading">Rule Hit Frequency</h2>
          </div>
          <span class="scope-chip">{diff_total} changed row{"s" if diff_total != 1 else ""}</span>
        </div>
        <p class="panel-note">Counts unique rows in the differences ledger where each rule triggered. Unchanged suite rows are excluded from the payload and not reflected here.</p>
        <div class="freq-list">
          {"".join(items_html)}
        </div>
      </section>"""


def _render_rule_table(row: dict[str, Any], policy_a: str, policy_b: str) -> str:
    rule_rows = row["rule_rows"]
    if not rule_rows:
        return '<p class="no-rules-note">No rules triggered under either policy for this scenario.</p>'

    evidence = row["evidence"]
    trs: list[str] = []
    for item in rule_rows:
        rule_id = item["rule_id"]
        idx_a = f"#{item['idx_a']}" if item["idx_a"] is not None else "—"
        idx_b = f"#{item['idx_b']}" if item["idx_b"] is not None else "—"
        order_html = (
            f'<span class="mono">{idx_a}</span>'
            f'<span class="arrow-inline" aria-hidden="true">→</span>'
            f'<span class="mono">{idx_b}</span>'
        )

        badges_html = " ".join(
            f'<span class="status-chip {cls}">{_esc(label)}</span>'
            for label, cls in item["statuses"]
        )

        sev_html = (
            f"{_render_verdict_badge(item['sev_a'])}"
            f'<span class="arrow-inline" aria-hidden="true">→</span>'
            f"{_render_verdict_badge(item['sev_b'])}"
        )

        path_a = item["path_a"]
        path_b = item["path_b"]
        if path_a and path_b and path_a == path_b:
            paths_html = f'<code class="path-code">{_esc(path_a)}</code>'
            value_paths = [("Shared", path_a)]
        elif path_a or path_b:
            parts: list[str] = []
            value_paths = []
            if path_a:
                parts.append(
                    f'<div class="path-line"><span class="path-tag">A</span>'
                    f'<code class="path-code">{_esc(path_a)}</code></div>'
                )
                value_paths.append(("A", path_a))
            else:
                parts.append('<div class="path-line"><span class="path-tag">A</span><span class="verdict-empty">—</span></div>')
            if path_b:
                parts.append(
                    f'<div class="path-line"><span class="path-tag">B</span>'
                    f'<code class="path-code">{_esc(path_b)}</code></div>'
                )
                value_paths.append(("B", path_b))
            else:
                parts.append('<div class="path-line"><span class="path-tag">B</span><span class="verdict-empty">—</span></div>')
            paths_html = "".join(parts)
        else:
            paths_html = '<span class="verdict-empty">Not provided</span>'
            value_paths = []

        val_parts: list[str] = []
        for label, p in value_paths:
            found, val = _lookup_evidence_path(evidence, p)
            if found:
                prefix = f'<span class="path-tag">{_esc(label)}</span>' if len(value_paths) > 1 else ""
                val_parts.append(
                    f'<div class="val-line">{prefix}<code class="val-code">{_esc(_format_inline_value(val))}</code></div>'
                )
        val_html = "".join(val_parts) if val_parts else '<span class="verdict-empty">—</span>'

        trs.append(
            f"""
            <tr>
              <td data-label="Rule"><span class="mono rule-code">{_esc(rule_id)}</span></td>
              <td data-label="Status"><div class="status-group">{badges_html}</div></td>
              <td data-label="Order (A → B)" class="nowrap">{order_html}</td>
              <td data-label="Verdict (A → B)"><div class="verdict-pair">{sev_html}</div></td>
              <td data-label="Evidence Path">{paths_html}</td>
              <td data-label="Synthetic Value">{val_html}</td>
            </tr>"""
        )

    return f"""
      <div class="table-wrap">
        <table class="rule-table">
          <caption class="sr-only">Rule comparison between {_esc(policy_a)} and {_esc(policy_b)} for scenario {_esc(row['id'])}</caption>
          <thead>
            <tr>
              <th scope="col">Rule</th>
              <th scope="col">Status</th>
              <th scope="col">Order (A → B)</th>
              <th scope="col">Verdict (A → B)</th>
              <th scope="col">Evidence Path</th>
              <th scope="col">Synthetic Value</th>
            </tr>
          </thead>
          <tbody>
            {"".join(trs)}
          </tbody>
        </table>
      </div>"""


def _render_evidence_panel(row: dict[str, Any]) -> str:
    if not row["has_evidence"]:
        return """
      <details class="evidence-panel">
        <summary class="evidence-summary">
          <span>Synthetic input evidence</span>
          <span class="mini-chip">Not attached</span>
        </summary>
        <div class="evidence-body">
          <p class="empty-copy">No synthetic evidence dictionary was included for this difference row.</p>
        </div>
      </details>"""

    evidence = row["evidence"]
    chips: list[str] = []
    if isinstance(evidence, dict):
        for key, label in (
            ("evidence_version", "v"),
            ("workflow_domain", "domain"),
            ("captured_at", "captured"),
            ("evaluated_at", "evaluated"),
        ):
            raw_val = evidence.get(key)
            if isinstance(raw_val, (str, int, float)) and not isinstance(raw_val, bool):
                chips.append(
                    f'<span class="meta-chip"><span class="meta-k">{_esc(label)}</span> '
                    f'<span class="mono">{_esc(raw_val)}</span></span>'
                )
    chip_bar = f'<div class="meta-chip-row">{"".join(chips)}</div>' if chips else ""
    pretty_json = _format_json_pretty(evidence)
    return f"""
      <details class="evidence-panel">
        <summary class="evidence-summary">
          <span>Synthetic input evidence</span>
          <span class="mini-chip mini-synthetic">Synthetic JSON</span>
        </summary>
        <div class="evidence-body">
          {chip_bar}
          <pre class="code-json"><code>{_esc(pretty_json)}</code></pre>
        </div>
      </details>"""


def _render_diff_card(row: dict[str, Any], policy_a: str, policy_b: str) -> str:
    kind_bucket = row["kind_bucket"]
    kind_cls = _KIND_META.get(kind_bucket, _KIND_META["other"])[1]
    shift_bucket = row["shift_bucket"]
    shift_cls = f"shift-{shift_bucket}"
    delay_ms = min(row["index"], _MAX_STAGGER_ROWS) * 28

    summary_stats: list[str] = []
    if row["added_count"]:
        summary_stats.append(f'<span class="mini-stat stat-add">+{row["added_count"]}</span>')
    if row["removed_count"]:
        summary_stats.append(f'<span class="mini-stat stat-rem">−{row["removed_count"]}</span>')
    if row["moved_count"]:
        summary_stats.append(f'<span class="mini-stat stat-mov">⇅{row["moved_count"]}</span>')
    if row["sev_changed_count"]:
        summary_stats.append(f'<span class="mini-stat stat-sev">!{row["sev_changed_count"]}</span>')
    stats_html = "".join(summary_stats) if summary_stats else '<span class="mini-stat stat-none">0 rule deltas</span>'

    shift_symbol = "▲" if shift_bucket == "stricter" else ("▼" if shift_bucket == "relaxed" else ("◆" if shift_bucket == "changed" else "="))

    return f"""
      <details class="diff-card {kind_cls}" style="animation-delay: {delay_ms}ms"
        data-index="{row['index']}"
        data-id="{_esc(row['id'].lower())}"
        data-category="{_esc(row['category'])}"
        data-kind="{_esc(kind_bucket)}"
        data-shift="{_esc(shift_bucket)}"
        data-jump="{row['severity_jump']}"
        data-search="{_esc(row['search_blob'])}">
        <summary class="diff-summary">
          <div class="diff-main">
            <div class="diff-id-row">
              <span class="mono diff-id">{_esc(row['id'])}</span>
              <span class="cat-chip">{_esc(row['category'])}</span>
              <span class="kind-pill {kind_cls}">{_esc(row['kind_label'])}</span>
            </div>
            <div class="diff-verdict-row">
              <span class="policy-tag" title="Policy A: {_esc(policy_a)}">A</span>
              {_render_verdict_badge(row['decision_a'], empty_label='none')}
              <span class="arrow-inline" aria-hidden="true">→</span>
              <span class="policy-tag" title="Policy B: {_esc(policy_b)}">B</span>
              {_render_verdict_badge(row['decision_b'], empty_label='none')}
              <span class="shift-pill {shift_cls}">{shift_symbol} {_esc(row['shift_label'])}</span>
            </div>
          </div>
          <div class="diff-side">
            <div class="stat-group" aria-label="Rule change counts">{stats_html}</div>
            <span class="rule-count-note">Rules {len(row['rules_a'])} → {len(row['rules_b'])}</span>
            <svg class="chevron" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" focusable="false">
              <path d="M4.2 6.1L8 9.9l3.8-3.8" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </div>
        </summary>
        <div class="diff-body">
          {_render_rule_table(row, policy_a, policy_b)}
          {_render_evidence_panel(row)}
        </div>
      </details>"""


def _render_differences_section(
    *,
    policy_a: str,
    policy_b: str,
    total: int,
    rows: list[dict[str, Any]],
) -> str:
    diff_count = len(rows)
    if diff_count == 0:
        return f"""
    <section id="differences" class="panel diff-section" aria-labelledby="diff-heading">
      <div class="panel-header">
        <div>
          <p class="eyebrow">Scenario Inspection</p>
          <h2 id="diff-heading">Differences Ledger</h2>
        </div>
        <span class="scope-chip">0 of {total} changed</span>
      </div>
      <div class="zero-diff-card" role="status">
        <div class="zero-diff-mark" aria-hidden="true">✓</div>
        <div>
          <h3>Zero differences detected</h3>
          <p>Policies <strong>{_esc(policy_a)}</strong> and <strong>{_esc(policy_b)}</strong> produced identical results on every compared dimension across all <strong>{total}</strong> synthetic scenario{"s" if total != 1 else ""}.</p>
        </div>
      </div>
    </section>"""

    kind_counts = Counter(row["kind_bucket"] for row in rows)
    categories = sorted({row["category"] for row in rows})
    has_other = kind_counts.get("other", 0) > 0
    pill_specs = [
        ("all", "All", diff_count),
        ("decision", "Decision", kind_counts.get("decision", 0)),
        ("rules", "Rules only", kind_counts.get("rules", 0)),
        ("order", "Order only", kind_counts.get("order", 0)),
        ("severity", "Severity only", kind_counts.get("severity", 0)),
    ]
    if has_other:
        pill_specs.append(("other", "Other", kind_counts["other"]))

    pills_html = "".join(
        f'<button type="button" class="filter-pill{" is-active" if key == "all" else ""}" '
        f'data-kind-filter="{key}" aria-pressed="{"true" if key == "all" else "false"}">'
        f'{_esc(label)} <span class="pill-count">{cnt}</span></button>'
        for key, label, cnt in pill_specs
    )

    cat_options = ['<option value="all">All categories</option>'] + [
        f'<option value="{_esc(cat)}">{_esc(cat)}</option>' for cat in categories
    ]

    cards_html = "".join(_render_diff_card(row, policy_a, policy_b) for row in rows)

    return f"""
    <section id="differences" class="panel diff-section" aria-labelledby="diff-heading">
      <div class="panel-header">
        <div>
          <p class="eyebrow">Scenario Inspection</p>
          <h2 id="diff-heading">Differences Ledger</h2>
        </div>
        <div id="result-status" class="scope-chip" aria-live="polite">Showing {diff_count} of {diff_count} differences</div>
      </div>

      <div class="toolbar" role="region" aria-label="Filter and sort differences">
        <div class="pill-row" role="group" aria-label="Filter by change kind">
          {pills_html}
        </div>
        <div class="control-row">
          <div class="field">
            <label for="filter-search">Search</label>
            <input id="filter-search" type="search" placeholder="Scenario, rule, or path…" autocomplete="off">
          </div>
          <div class="field">
            <label for="filter-category">Category</label>
            <select id="filter-category">{"".join(cat_options)}</select>
          </div>
          <div class="field">
            <label for="filter-shift">Verdict shift</label>
            <select id="filter-shift">
              <option value="all">All shifts</option>
              <option value="stricter">Stricter (A &lt; B)</option>
              <option value="relaxed">Relaxed (A &gt; B)</option>
              <option value="changed">Other verdict shift</option>
              <option value="same">Same verdict</option>
            </select>
          </div>
          <div class="field">
            <label for="filter-sort">Sort</label>
            <select id="filter-sort">
              <option value="default">Report order</option>
              <option value="jump">Largest verdict jump</option>
              <option value="id">Scenario ID (A–Z)</option>
              <option value="category">Category (A–Z)</option>
            </select>
          </div>
        </div>
        <div class="action-row">
          <button type="button" id="btn-expand-visible" class="action-btn">Expand visible</button>
          <button type="button" id="btn-collapse-visible" class="action-btn">Collapse visible</button>
          <button type="button" id="btn-reset-filters" class="action-btn action-reset">Reset filters</button>
        </div>
      </div>

      <div id="diff-list" class="diff-list">
        {cards_html}
      </div>

      <div id="empty-filter-state" class="empty-filter" hidden>
        <p class="empty-title">No differences match the current filters.</p>
        <p class="empty-copy">Try clearing the search query or widening the selected change kind, category, or shift.</p>
        <button type="button" id="btn-empty-reset" class="action-btn action-reset">Reset filters</button>
      </div>
    </section>"""


_STYLES = """
:root {
  --paper: #f6f3ec;
  --surface: #fffdf8;
  --surface-alt: #f0ebe0;
  --ink: #181b1f;
  --ink-soft: #4e555f;
  --ink-faint: #6f7680;
  --rule-line: #d6cfc2;
  --rule-soft: #e6dfd2;
  --brass: #a87b2d;
  --focus: #1a4f7a;

  --allow-ink: #1a563e;
  --allow-bg: #e5f1eb;
  --allow-bar: #287555;
  --allow-border: #b6d6c7;

  --approval-ink: #7d4a00;
  --approval-bg: #fbf0db;
  --approval-bar: #b97312;
  --approval-border: #e5ca96;

  --reconcile-ink: #174972;
  --reconcile-bg: #e5eff7;
  --reconcile-bar: #24689e;
  --reconcile-border: #b2cde2;

  --block-ink: #92221e;
  --block-bg: #fae8e6;
  --block-bar: #b5302a;
  --block-border: #e2b4af;

  --order-ink: #4a3760;
  --order-bg: #efeaf5;
  --order-bar: #6b5288;
  --order-border: #d0c3df;

  --custom-ink: #38414b;
  --custom-bg: #eceff2;
  --custom-bar: #55606e;
  --custom-border: #cbd1d8;

  --font-display: "Iowan Old Style", "Palatino Linotype", "Book Antiqua", Georgia, serif;
  --font-ui: "Avenir Next", "Candara", "Noto Sans", "Liberation Sans", "Segoe UI", sans-serif;
  --font-mono: "Cascadia Mono", "Consolas", "SFMono-Regular", "Liberation Mono", ui-monospace, monospace;
}

*, *::before, *::after { box-sizing: border-box; }

html {
  background: var(--paper);
  color: var(--ink);
  font-family: var(--font-ui);
  line-height: 1.5;
  -webkit-text-size-adjust: 100%;
}

body {
  margin: 0;
  background-color: var(--paper);
  background-image: radial-gradient(rgba(24, 27, 31, 0.045) 0.75px, transparent 0.75px);
  background-size: 18px 18px;
  min-height: 100vh;
}

.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
}

.skip-link {
  position: absolute;
  left: -9999px;
  top: 0;
  z-index: 100;
  background: var(--ink);
  color: var(--surface);
  padding: 0.65rem 1rem;
  font-weight: 600;
  text-decoration: none;
}
.skip-link:focus {
  left: 0.75rem;
  top: 0.75rem;
  outline: 2px solid var(--brass);
  outline-offset: 2px;
}

.top-rule {
  height: 5px;
  background: linear-gradient(90deg, var(--ink) 0%, var(--ink) 74%, var(--brass) 74%, var(--brass) 100%);
}

.shell {
  max-width: 1220px;
  margin: 0 auto;
  padding: 1.75rem 1.25rem 3rem;
}

/* Masthead */
.masthead {
  background:
    linear-gradient(135deg, rgba(255, 253, 248, 0.96), rgba(240, 235, 224, 0.88)),
    repeating-linear-gradient(-45deg, transparent, transparent 10px, rgba(24, 27, 31, 0.018) 10px, rgba(24, 27, 31, 0.018) 11px);
  border: 1px solid var(--rule-line);
  border-top: 2px solid var(--ink);
  padding: 1.65rem 1.75rem;
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 1.25rem 1.75rem;
  align-items: start;
  margin-bottom: 1.25rem;
}

.kicker {
  margin: 0 0 0.35rem;
  font-size: 0.74rem;
  font-weight: 700;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  color: var(--brass);
}

h1 {
  margin: 0;
  font-family: var(--font-display);
  font-size: clamp(1.85rem, 3.2vw, 2.55rem);
  line-height: 1.12;
  letter-spacing: -0.015em;
  color: var(--ink);
}

.comparison-strip {
  margin-top: 0.95rem;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem 0.65rem;
}

.policy-plaque {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  background: var(--surface);
  border: 1px solid var(--rule-line);
  padding: 0.32rem 0.65rem;
  max-width: 100%;
  overflow-wrap: anywhere;
}

.policy-plaque-b {
  border-color: var(--ink);
  box-shadow: inset 3px 0 0 var(--brass);
}

.policy-key {
  font-size: 0.68rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--ink-faint);
}

.policy-name {
  font-family: var(--font-mono);
  font-size: 0.88rem;
  font-weight: 600;
  color: var(--ink);
}

.vs-mark {
  font-family: var(--font-display);
  font-style: italic;
  color: var(--ink-faint);
  font-size: 0.95rem;
}

.suite-badge {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  font-size: 0.78rem;
  color: var(--ink-soft);
  padding: 0.25rem 0.6rem;
  border-left: 2px solid var(--rule-line);
  overflow-wrap: anywhere;
}

.masthead-side {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 0.55rem;
  text-align: right;
}

.synthetic-stamp {
  display: inline-block;
  border: 1.5px solid var(--approval-ink);
  color: var(--approval-ink);
  background: var(--approval-bg);
  font-size: 0.7rem;
  font-weight: 700;
  letter-spacing: 0.11em;
  text-transform: uppercase;
  padding: 0.32rem 0.65rem;
}

.masthead-meta {
  margin: 0;
  font-size: 0.78rem;
  color: var(--ink-soft);
  max-width: 24ch;
}

/* KPI Strip */
.kpi-grid {
  display: grid;
  grid-template-columns: minmax(250px, 1.85fr) repeat(4, minmax(120px, 1fr));
  gap: 0.85rem;
  margin-bottom: 1.25rem;
}

.kpi-card {
  background: var(--surface);
  border: 1px solid var(--rule-line);
  padding: 1rem 1.1rem;
  min-width: 0;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
}

.kpi-hero {
  border-top: 3px solid var(--ink);
  background: linear-gradient(180deg, #fffdf8 0%, #faf6ed 100%);
}
.kpi-accent-decision { border-top: 3px solid var(--block-bar); }
.kpi-accent-rules { border-top: 3px solid var(--reconcile-bar); }
.kpi-accent-order { border-top: 3px solid var(--order-bar); }
.kpi-accent-unchanged { border-top: 3px solid var(--allow-bar); }

.kpi-label {
  font-size: 0.73rem;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--ink-soft);
}

.kpi-hero-row {
  display: flex;
  align-items: baseline;
  gap: 0.55rem;
  flex-wrap: wrap;
  margin: 0.25rem 0 0.7rem;
}

.kpi-value-hero {
  font-family: var(--font-display);
  font-size: 2.65rem;
  line-height: 1;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
}

.kpi-denom {
  font-size: 0.86rem;
  color: var(--ink-soft);
  font-variant-numeric: tabular-nums;
}

.kpi-value {
  font-family: var(--font-display);
  font-size: 2rem;
  line-height: 1.1;
  font-weight: 700;
  margin: 0.35rem 0 0.2rem;
  font-variant-numeric: tabular-nums;
}

.kpi-sub {
  font-size: 0.77rem;
  color: var(--ink-faint);
}

.comp-bar {
  display: flex;
  height: 10px;
  width: 100%;
  background: var(--surface-alt);
  border: 1px solid var(--rule-soft);
  overflow: hidden;
}

.comp-seg { display: block; height: 100%; }
.seg-decision { background: var(--block-bar); }
.seg-rules { background: var(--reconcile-bar); }
.seg-order { background: var(--order-bar); }
.seg-severity, .dot-severity { background: #956019; }
.seg-unchanged { background: var(--allow-bar); }
.seg-empty { background: var(--rule-line); }

.comp-legend {
  margin-top: 0.55rem;
  display: flex;
  flex-wrap: wrap;
  gap: 0.35rem 0.85rem;
  font-size: 0.75rem;
  color: var(--ink-soft);
  font-variant-numeric: tabular-nums;
}

.comp-legend span {
  display: inline-flex;
  align-items: center;
  gap: 0.32rem;
}

.dot {
  width: 8px;
  height: 8px;
  display: inline-block;
  flex: 0 0 auto;
}
.dot-decision { background: var(--block-bar); }
.dot-rules { background: var(--reconcile-bar); }
.dot-order { background: var(--order-bar); }
.dot-unchanged { background: var(--allow-bar); }

/* Analytical Spread */
.analytics-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 1.1rem;
  margin-bottom: 1.25rem;
}

.panel {
  background: var(--surface);
  border: 1px solid var(--rule-line);
  padding: 1.25rem 1.35rem;
  min-width: 0;
}

.panel-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 0.75rem 1rem;
  flex-wrap: wrap;
  padding-bottom: 0.85rem;
  margin-bottom: 0.95rem;
  border-bottom: 1px solid var(--rule-soft);
}

.eyebrow {
  margin: 0 0 0.15rem;
  font-size: 0.68rem;
  font-weight: 700;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  color: var(--ink-faint);
}

h2 {
  margin: 0;
  font-family: var(--font-display);
  font-size: 1.38rem;
  line-height: 1.2;
  letter-spacing: -0.01em;
}

h3 {
  margin: 0 0 0.3rem;
  font-family: var(--font-display);
  font-size: 1.15rem;
}

.panel-note {
  margin: -0.35rem 0 0.9rem;
  font-size: 0.8rem;
  color: var(--ink-soft);
}

.panel-note code {
  font-family: var(--font-mono);
  font-size: 0.78rem;
  background: var(--surface-alt);
  padding: 0.08rem 0.28rem;
}

.pair-legend {
  display: flex;
  flex-wrap: wrap;
  gap: 0.45rem 0.9rem;
  font-size: 0.75rem;
  color: var(--ink-soft);
  max-width: 100%;
  overflow-wrap: anywhere;
}

.pair-legend span {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
}

.swatch {
  width: 14px;
  height: 10px;
  display: inline-block;
  border: 1px solid var(--ink-soft);
  flex: 0 0 auto;
}
.swatch-a {
  background: repeating-linear-gradient(-45deg, #c9c2b5, #c9c2b5 2px, #f6f3ec 2px, #f6f3ec 5px);
}
.swatch-b {
  background: var(--ink);
  border-color: var(--ink);
}

.scope-chip {
  display: inline-flex;
  align-items: center;
  font-size: 0.74rem;
  font-weight: 600;
  color: var(--ink-soft);
  background: var(--surface-alt);
  border: 1px solid var(--rule-line);
  padding: 0.22rem 0.55rem;
  font-variant-numeric: tabular-nums;
}

.dist-list, .freq-list {
  display: flex;
  flex-direction: column;
  gap: 0.85rem;
}

.freq-list {
  max-height: 410px;
  overflow-y: auto;
  padding-right: 0.3rem;
}

.dist-row, .freq-row {
  padding-bottom: 0.75rem;
  border-bottom: 1px dashed var(--rule-soft);
}
.dist-row:last-child, .freq-row:last-child {
  padding-bottom: 0;
  border-bottom: none;
}

.dist-head, .freq-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.5rem;
  margin-bottom: 0.42rem;
  flex-wrap: wrap;
}

.freq-meta {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  flex-wrap: wrap;
}

.churn-note {
  font-size: 0.73rem;
  color: var(--ink-faint);
}

.delta-pill {
  font-family: var(--font-mono);
  font-size: 0.73rem;
  font-weight: 700;
  padding: 0.08rem 0.4rem;
  border: 1px solid var(--rule-line);
  font-variant-numeric: tabular-nums;
}
.delta-pos { background: var(--block-bg); color: var(--block-ink); border-color: var(--block-border); }
.delta-neg { background: var(--allow-bg); color: var(--allow-ink); border-color: var(--allow-border); }
.delta-zero { background: var(--surface-alt); color: var(--ink-faint); }

.pair-bars {
  display: flex;
  flex-direction: column;
  gap: 0.28rem;
}

.bar-line {
  display: grid;
  grid-template-columns: 16px minmax(0, 1fr) 74px;
  align-items: center;
  gap: 0.5rem;
}

.bar-tag {
  font-family: var(--font-mono);
  font-size: 0.7rem;
  font-weight: 700;
  color: var(--ink-faint);
  text-align: center;
}

.bar-track {
  height: 11px;
  background: var(--surface-alt);
  border: 1px solid var(--rule-soft);
  position: relative;
  overflow: hidden;
}

.bar-fill {
  display: block;
  height: 100%;
  transition: width 280ms ease;
}

.bar-a.bar-allow { background: repeating-linear-gradient(-45deg, #287555, #287555 2px, #cfe4da 2px, #cfe4da 5px); }
.bar-b.bar-allow { background: var(--allow-bar); }
.bar-a.bar-require_approval { background: repeating-linear-gradient(-45deg, #b97312, #b97312 2px, #f2dfc0 2px, #f2dfc0 5px); }
.bar-b.bar-require_approval { background: var(--approval-bar); }
.bar-a.bar-require_reconciliation { background: repeating-linear-gradient(-45deg, #24689e, #24689e 2px, #c8dced 2px, #c8dced 5px); }
.bar-b.bar-require_reconciliation { background: var(--reconcile-bar); }
.bar-a.bar-block { background: repeating-linear-gradient(-45deg, #b5302a, #b5302a 2px, #edd0cd 2px, #edd0cd 5px); }
.bar-b.bar-block { background: var(--block-bar); }
.bar-a.bar-custom { background: repeating-linear-gradient(-45deg, #55606e, #55606e 2px, #d7dce2 2px, #d7dce2 5px); }
.bar-b.bar-custom { background: var(--custom-bar); }
.bar-a.bar-rule { background: repeating-linear-gradient(-45deg, #4b5563, #4b5563 2px, #d8d2c6 2px, #d8d2c6 5px); }
.bar-b.bar-rule { background: var(--ink); }

.bar-num {
  font-family: var(--font-mono);
  font-size: 0.76rem;
  font-weight: 600;
  color: var(--ink);
  text-align: right;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}

.bar-pct {
  color: var(--ink-faint);
  font-weight: 400;
}

/* Badges */
.verdict-badge {
  display: inline-flex;
  align-items: center;
  font-size: 0.73rem;
  font-weight: 700;
  letter-spacing: 0.02em;
  text-transform: capitalize;
  padding: 0.14rem 0.5rem;
  border: 1px solid transparent;
  overflow-wrap: anywhere;
}
.verdict-allow { background: var(--allow-bg); color: var(--allow-ink); border-color: var(--allow-border); }
.verdict-require_approval { background: var(--approval-bg); color: var(--approval-ink); border-color: var(--approval-border); }
.verdict-require_reconciliation { background: var(--reconcile-bg); color: var(--reconcile-ink); border-color: var(--reconcile-border); }
.verdict-block { background: var(--block-bg); color: var(--block-ink); border-color: var(--block-border); }
.verdict-custom { background: var(--custom-bg); color: var(--custom-ink); border-color: var(--custom-border); }
.verdict-empty { color: var(--ink-faint); font-size: 0.8rem; }

.mono {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
}

.rule-code {
  font-size: 0.82rem;
  font-weight: 700;
  color: var(--ink);
  overflow-wrap: anywhere;
}

/* Differences Explorer */
.diff-section { margin-bottom: 1.25rem; }

.toolbar {
  background: var(--paper);
  border: 1px solid var(--rule-line);
  padding: 0.9rem 1rem;
  margin-bottom: 1rem;
  display: flex;
  flex-direction: column;
  gap: 0.75rem;
}

.pill-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
}

.filter-pill {
  appearance: none;
  border: 1px solid var(--rule-line);
  background: var(--surface);
  color: var(--ink);
  font-family: var(--font-ui);
  font-size: 0.8rem;
  font-weight: 600;
  padding: 0.34rem 0.68rem;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 0.38rem;
  transition: background-color 140ms ease, border-color 140ms ease;
}
.filter-pill:hover {
  border-color: var(--ink);
}
.filter-pill.is-active {
  background: var(--ink);
  color: var(--surface);
  border-color: var(--ink);
}

.pill-count {
  font-family: var(--font-mono);
  font-size: 0.72rem;
  padding: 0.02rem 0.32rem;
  background: rgba(24, 27, 31, 0.08);
  font-variant-numeric: tabular-nums;
}
.filter-pill.is-active .pill-count {
  background: rgba(255, 253, 248, 0.2);
}

.control-row {
  display: grid;
  grid-template-columns: minmax(180px, 1.5fr) repeat(3, minmax(130px, 1fr));
  gap: 0.65rem;
}

.field {
  display: flex;
  flex-direction: column;
  gap: 0.22rem;
  min-width: 0;
}

.field label {
  font-size: 0.7rem;
  font-weight: 700;
  letter-spacing: 0.07em;
  text-transform: uppercase;
  color: var(--ink-soft);
}

.field input, .field select {
  width: 100%;
  min-width: 0;
  font-family: var(--font-ui);
  font-size: 0.84rem;
  color: var(--ink);
  background: var(--surface);
  border: 1px solid var(--rule-line);
  padding: 0.42rem 0.55rem;
}

.action-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.45rem;
}

.action-btn {
  appearance: none;
  background: var(--surface);
  border: 1px solid var(--rule-line);
  color: var(--ink);
  font-family: var(--font-ui);
  font-size: 0.78rem;
  font-weight: 600;
  padding: 0.32rem 0.68rem;
  cursor: pointer;
}
.action-btn:hover { border-color: var(--ink); background: var(--surface-alt); }
.action-reset { color: var(--reconcile-ink); border-color: var(--reconcile-border); }

:is(button, input, select, summary, a):focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 2px;
}

/* Diff Cards */
.diff-list {
  display: flex;
  flex-direction: column;
  gap: 0.75rem;
}

@keyframes riseIn {
  from { opacity: 0; transform: translateY(6px); }
  to { opacity: 1; transform: translateY(0); }
}

.diff-card {
  background: var(--surface);
  border: 1px solid var(--rule-line);
  border-left: 4px solid var(--custom-bar);
  animation: riseIn 240ms ease both;
}
.diff-card.kind-decision { border-left-color: var(--block-bar); }
.diff-card.kind-rules { border-left-color: var(--reconcile-bar); }
.diff-card.kind-order { border-left-color: var(--order-bar); }
.diff-card.kind-other { border-left-color: var(--custom-bar); }
.diff-card[open] {
  border-color: var(--ink-soft);
  box-shadow: 0 4px 16px rgba(24, 27, 31, 0.06);
}
.diff-card[hidden] { display: none; }

.diff-summary {
  list-style: none;
  padding: 0.85rem 1rem;
  cursor: pointer;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.75rem 1rem;
}
.diff-summary::-webkit-details-marker { display: none; }
.diff-summary:hover { background: #fbf8f1; }

.diff-main {
  min-width: 0;
  flex: 1 1 auto;
  display: flex;
  flex-direction: column;
  gap: 0.42rem;
}

.diff-id-row, .diff-verdict-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.38rem 0.5rem;
}

.diff-id {
  font-size: 0.92rem;
  font-weight: 700;
  color: var(--ink);
  overflow-wrap: anywhere;
}

.cat-chip {
  font-size: 0.71rem;
  font-weight: 600;
  color: var(--ink-soft);
  background: var(--surface-alt);
  border: 1px solid var(--rule-soft);
  padding: 0.08rem 0.45rem;
  overflow-wrap: anywhere;
}

.kind-pill {
  font-size: 0.69rem;
  font-weight: 700;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  padding: 0.1rem 0.45rem;
  border: 1px solid transparent;
  overflow-wrap: anywhere;
}
.kind-pill.kind-decision { background: var(--block-bg); color: var(--block-ink); border-color: var(--block-border); }
.kind-pill.kind-rules { background: var(--reconcile-bg); color: var(--reconcile-ink); border-color: var(--reconcile-border); }
.kind-pill.kind-order { background: var(--order-bg); color: var(--order-ink); border-color: var(--order-border); }
.kind-pill.kind-other { background: var(--custom-bg); color: var(--custom-ink); border-color: var(--custom-border); }

.policy-tag {
  font-family: var(--font-mono);
  font-size: 0.68rem;
  font-weight: 700;
  color: var(--ink-faint);
}

.arrow-inline {
  color: var(--ink-faint);
  font-size: 0.85rem;
  padding: 0 0.12rem;
}

.shift-pill {
  font-size: 0.72rem;
  font-weight: 600;
  padding: 0.08rem 0.45rem;
  border: 1px solid var(--rule-soft);
}
.shift-stricter { color: var(--block-ink); background: #fcf3f2; border-color: var(--block-border); }
.shift-relaxed { color: var(--allow-ink); background: #f2f8f5; border-color: var(--allow-border); }
.shift-changed { color: var(--approval-ink); background: var(--approval-bg); border-color: var(--approval-border); }
.shift-same { color: var(--ink-faint); background: var(--surface-alt); }

.diff-side {
  display: flex;
  align-items: center;
  gap: 0.65rem;
  flex: 0 0 auto;
}

.stat-group {
  display: inline-flex;
  gap: 0.3rem;
  flex-wrap: wrap;
}

.mini-stat {
  font-family: var(--font-mono);
  font-size: 0.72rem;
  font-weight: 700;
  padding: 0.1rem 0.36rem;
  font-variant-numeric: tabular-nums;
  border: 1px solid transparent;
}
.stat-add { background: var(--reconcile-bg); color: var(--reconcile-ink); border-color: var(--reconcile-border); }
.stat-rem { background: var(--approval-bg); color: var(--approval-ink); border-color: var(--approval-border); }
.stat-mov { background: var(--order-bg); color: var(--order-ink); border-color: var(--order-border); }
.stat-sev { background: var(--block-bg); color: var(--block-ink); border-color: var(--block-border); }
.stat-none { background: var(--surface-alt); color: var(--ink-faint); border-color: var(--rule-soft); }

.rule-count-note {
  font-size: 0.75rem;
  color: var(--ink-faint);
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

.chevron {
  color: var(--ink-soft);
  transition: transform 160ms ease;
  flex: 0 0 auto;
}
.diff-card[open] .chevron { transform: rotate(180deg); }

.diff-body {
  padding: 0.9rem 1rem 1rem;
  border-top: 1px solid var(--rule-soft);
  background: #fcfaf5;
  display: flex;
  flex-direction: column;
  gap: 0.85rem;
}

/* Rule Comparison Table */
.table-wrap {
  width: 100%;
  overflow-x: auto;
  border: 1px solid var(--rule-line);
  background: var(--surface);
}

.rule-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.82rem;
}

.rule-table th {
  text-align: left;
  font-size: 0.69rem;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--ink-soft);
  background: var(--surface-alt);
  padding: 0.52rem 0.65rem;
  border-bottom: 1px solid var(--rule-line);
  white-space: nowrap;
}

.rule-table td {
  padding: 0.58rem 0.65rem;
  border-bottom: 1px solid var(--rule-soft);
  vertical-align: top;
  overflow-wrap: anywhere;
}
.rule-table tbody tr:last-child td { border-bottom: none; }

.nowrap { white-space: nowrap; }

.status-group { display: flex; flex-wrap: wrap; gap: 0.25rem; }
.status-chip {
  font-size: 0.69rem;
  font-weight: 700;
  padding: 0.1rem 0.4rem;
  border: 1px solid transparent;
  white-space: nowrap;
}
.status-added { background: var(--reconcile-bg); color: var(--reconcile-ink); border-color: var(--reconcile-border); }
.status-removed { background: var(--approval-bg); color: var(--approval-ink); border-color: var(--approval-border); }
.status-moved { background: var(--order-bg); color: var(--order-ink); border-color: var(--order-border); }
.status-severity { background: var(--block-bg); color: var(--block-ink); border-color: var(--block-border); }
.status-same { background: var(--surface-alt); color: var(--ink-faint); border-color: var(--rule-soft); }

.verdict-pair {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.2rem;
}

.path-line, .val-line {
  display: flex;
  align-items: baseline;
  gap: 0.35rem;
  margin-bottom: 0.2rem;
  flex-wrap: wrap;
}
.path-line:last-child, .val-line:last-child { margin-bottom: 0; }

.path-tag {
  font-family: var(--font-mono);
  font-size: 0.66rem;
  font-weight: 700;
  color: var(--ink-faint);
  background: var(--surface-alt);
  padding: 0.02rem 0.26rem;
  flex: 0 0 auto;
}

.path-code, .val-code {
  font-family: var(--font-mono);
  font-size: 0.76rem;
  color: var(--ink);
  background: var(--paper);
  padding: 0.08rem 0.3rem;
  overflow-wrap: anywhere;
}

.no-rules-note {
  margin: 0;
  font-size: 0.84rem;
  color: var(--ink-soft);
  padding: 0.65rem 0.8rem;
  background: var(--surface);
  border: 1px dashed var(--rule-line);
}

/* Evidence Collapsible */
.evidence-panel {
  border: 1px solid var(--rule-line);
  background: var(--surface);
}

.evidence-summary {
  list-style: none;
  padding: 0.56rem 0.8rem;
  cursor: pointer;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.5rem;
  font-size: 0.8rem;
  font-weight: 700;
  color: var(--ink-soft);
  background: var(--surface-alt);
}
.evidence-summary::-webkit-details-marker { display: none; }
.evidence-summary:hover { color: var(--ink); }

.mini-chip {
  font-family: var(--font-mono);
  font-size: 0.68rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  padding: 0.08rem 0.42rem;
  border: 1px solid var(--rule-line);
  background: var(--surface);
  color: var(--ink-faint);
}
.mini-synthetic {
  color: var(--approval-ink);
  background: var(--approval-bg);
  border-color: var(--approval-border);
}

.evidence-body {
  padding: 0.75rem 0.85rem;
  border-top: 1px solid var(--rule-soft);
}

.meta-chip-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
  margin-bottom: 0.6rem;
}

.meta-chip {
  font-size: 0.74rem;
  color: var(--ink-soft);
  background: var(--paper);
  border: 1px solid var(--rule-soft);
  padding: 0.14rem 0.45rem;
  overflow-wrap: anywhere;
}
.meta-k {
  font-weight: 700;
  color: var(--ink-faint);
  text-transform: uppercase;
  font-size: 0.66rem;
  letter-spacing: 0.05em;
}

.code-json {
  margin: 0;
  padding: 0.75rem 0.85rem;
  background: #1b1f24;
  color: #edf1f5;
  font-family: var(--font-mono);
  font-size: 0.76rem;
  line-height: 1.5;
  overflow-x: auto;
  max-height: 360px;
  white-space: pre;
}

/* Empty & Zero-Diff States */
.empty-inline {
  padding: 1.15rem 1rem;
  border: 1px dashed var(--rule-line);
  background: var(--paper);
}
.empty-title {
  margin: 0 0 0.25rem;
  font-weight: 700;
  font-size: 0.92rem;
  color: var(--ink);
}
.empty-copy {
  margin: 0;
  font-size: 0.82rem;
  color: var(--ink-soft);
}

.zero-diff-card {
  display: flex;
  align-items: flex-start;
  gap: 1rem;
  background: var(--allow-bg);
  border: 1px solid var(--allow-border);
  padding: 1.15rem 1.25rem;
  color: var(--ink);
}
.zero-diff-card p { margin: 0; font-size: 0.9rem; color: var(--ink-soft); overflow-wrap: anywhere; }
.zero-diff-mark {
  width: 34px;
  height: 34px;
  flex: 0 0 auto;
  display: grid;
  place-items: center;
  background: var(--allow-bar);
  color: #fff;
  font-weight: 700;
  font-size: 1.1rem;
}

.empty-filter {
  margin-top: 0.75rem;
  text-align: center;
  padding: 1.5rem 1rem;
  border: 1px dashed var(--rule-line);
  background: var(--paper);
}
.empty-filter[hidden] { display: none; }
.empty-filter .action-btn { margin-top: 0.75rem; }

/* Methodology Footer */
.limitations {
  background: var(--surface);
  border: 1px solid var(--rule-line);
  border-top: 2px solid var(--ink);
  padding: 1.25rem 1.35rem;
}

.lim-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0.9rem 1.5rem;
  margin-top: 0.85rem;
}

.lim-item h3 {
  font-family: var(--font-ui);
  font-size: 0.82rem;
  font-weight: 700;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--ink);
  margin: 0 0 0.2rem;
}
.lim-item p {
  margin: 0;
  font-size: 0.81rem;
  color: var(--ink-soft);
}

.precedence-bar {
  margin-top: 1rem;
  padding-top: 0.8rem;
  border-top: 1px solid var(--rule-soft);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.4rem;
  font-size: 0.78rem;
  color: var(--ink-soft);
}

.footer-note {
  margin-top: 0.9rem;
  font-size: 0.74rem;
  color: var(--ink-faint);
  text-align: center;
}

/* Responsive Breakpoints */
@media (max-width: 1020px) {
  .kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .kpi-hero {
    grid-column: 1 / -1;
  }
}

@media (max-width: 900px) {
  .analytics-grid, .lim-grid {
    grid-template-columns: 1fr;
  }
  .control-row {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 680px) {
  .shell { padding: 1rem 0.75rem 2.25rem; }
  .masthead {
    grid-template-columns: 1fr;
    padding: 1.2rem 1.05rem;
  }
  .masthead-side {
    align-items: flex-start;
    text-align: left;
  }
  .masthead-meta { max-width: none; }
  .panel { padding: 1rem 0.9rem; }
  .control-row { grid-template-columns: 1fr; }
  .diff-summary {
    flex-direction: column;
    align-items: stretch;
  }
  .diff-side {
    justify-content: space-between;
    padding-top: 0.45rem;
    border-top: 1px dashed var(--rule-soft);
  }
  .bar-line {
    grid-template-columns: 16px minmax(0, 1fr) 68px;
  }
  /* Stack rule comparison table cleanly on narrow viewports */
  .table-wrap { border: none; background: transparent; overflow-x: visible; }
  .rule-table thead { display: none; }
  .rule-table, .rule-table tbody, .rule-table tr, .rule-table td {
    display: block;
    width: 100%;
  }
  .rule-table tr {
    border: 1px solid var(--rule-line);
    background: var(--surface);
    margin-bottom: 0.6rem;
    padding: 0.35rem 0.6rem;
  }
  .rule-table tr:last-child { margin-bottom: 0; }
  .rule-table td {
    border-bottom: 1px dashed var(--rule-soft);
    padding: 0.38rem 0;
  }
  .rule-table tbody tr td:last-child { border-bottom: none; }
  .rule-table td::before {
    content: attr(data-label);
    display: block;
    font-size: 0.66rem;
    font-weight: 700;
    letter-spacing: 0.07em;
    text-transform: uppercase;
    color: var(--ink-faint);
    margin-bottom: 0.14rem;
  }
  .code-json { white-space: pre-wrap; overflow-wrap: anywhere; }
}

@media (max-width: 460px) {
  .kpi-grid { grid-template-columns: 1fr; }
}

@media (prefers-reduced-motion: reduce) {
  .diff-card { animation: none; }
  .bar-fill, .chevron, .filter-pill { transition: none; }
}

@media print {
  body { background: #fff; }
  .shell { max-width: none; padding: 0; }
  .toolbar, .skip-link, .top-rule { display: none; }
  .panel, .kpi-card, .diff-card, .masthead, .limitations {
    break-inside: avoid;
    box-shadow: none;
  }
  .freq-list { max-height: none; overflow: visible; }
  .code-json { max-height: none; background: #f6f6f6; color: #111; border: 1px solid #ccc; }
}
"""

_SCRIPT = """
(() => {
  "use strict";
  const list = document.getElementById("diff-list");
  if (!list) return;

  const cards = Array.from(list.querySelectorAll(".diff-card"));
  const kindButtons = Array.from(document.querySelectorAll("[data-kind-filter]"));
  const searchInput = document.getElementById("filter-search");
  const categorySelect = document.getElementById("filter-category");
  const shiftSelect = document.getElementById("filter-shift");
  const sortSelect = document.getElementById("filter-sort");
  const statusEl = document.getElementById("result-status");
  const emptyState = document.getElementById("empty-filter-state");
  const expandBtn = document.getElementById("btn-expand-visible");
  const collapseBtn = document.getElementById("btn-collapse-visible");
  const resetBtn = document.getElementById("btn-reset-filters");
  const emptyResetBtn = document.getElementById("btn-empty-reset");

  let activeKind = "all";

  function applySort() {
    const mode = sortSelect ? sortSelect.value : "default";
    const sorted = cards.slice().sort((a, b) => {
      const idxA = Number(a.getAttribute("data-index") || "0");
      const idxB = Number(b.getAttribute("data-index") || "0");
      if (mode === "jump") {
        const jA = Number(a.getAttribute("data-jump") || "0");
        const jB = Number(b.getAttribute("data-jump") || "0");
        if (jB !== jA) return jB - jA;
        return idxA - idxB;
      }
      if (mode === "id") {
        const idA = a.getAttribute("data-id") || "";
        const idB = b.getAttribute("data-id") || "";
        return idA.localeCompare(idB) || (idxA - idxB);
      }
      if (mode === "category") {
        const cA = (a.getAttribute("data-category") || "").toLowerCase();
        const cB = (b.getAttribute("data-category") || "").toLowerCase();
        if (cA !== cB) return cA.localeCompare(cB);
        const idA = a.getAttribute("data-id") || "";
        const idB = b.getAttribute("data-id") || "";
        return idA.localeCompare(idB) || (idxA - idxB);
      }
      return idxA - idxB;
    });
    for (const card of sorted) {
      list.appendChild(card);
    }
  }

  function applyFilters() {
    const query = searchInput ? searchInput.value.trim().toLowerCase() : "";
    const category = categorySelect ? categorySelect.value : "all";
    const shift = shiftSelect ? shiftSelect.value : "all";

    let visible = 0;
    for (const card of cards) {
      const matchKind = activeKind === "all" || card.getAttribute("data-kind") === activeKind;
      const matchCategory = category === "all" || card.getAttribute("data-category") === category;
      const matchShift = shift === "all" || card.getAttribute("data-shift") === shift;
      const haystack = card.getAttribute("data-search") || "";
      const matchSearch = !query || haystack.indexOf(query) !== -1;

      const show = matchKind && matchCategory && matchShift && matchSearch;
      card.hidden = !show;
      if (show) visible += 1;
    }

    if (statusEl) {
      const noun = cards.length === 1 ? "difference" : "differences";
      statusEl.textContent = "Showing " + visible + " of " + cards.length + " " + noun;
    }
    if (emptyState) {
      emptyState.hidden = visible > 0;
    }
    if (expandBtn) expandBtn.disabled = visible === 0;
    if (collapseBtn) collapseBtn.disabled = visible === 0;
  }

  function setKind(kind) {
    activeKind = kind;
    for (const btn of kindButtons) {
      const isActive = btn.getAttribute("data-kind-filter") === kind;
      btn.classList.toggle("is-active", isActive);
      btn.setAttribute("aria-pressed", isActive ? "true" : "false");
    }
    applyFilters();
  }

  function resetAll() {
    if (searchInput) searchInput.value = "";
    if (categorySelect) categorySelect.value = "all";
    if (shiftSelect) shiftSelect.value = "all";
    if (sortSelect) sortSelect.value = "default";
    applySort();
    setKind("all");
  }

  for (const btn of kindButtons) {
    btn.addEventListener("click", () => {
      setKind(btn.getAttribute("data-kind-filter") || "all");
    });
  }
  if (searchInput) searchInput.addEventListener("input", applyFilters);
  if (categorySelect) categorySelect.addEventListener("change", applyFilters);
  if (shiftSelect) shiftSelect.addEventListener("change", applyFilters);
  if (sortSelect) {
    sortSelect.addEventListener("change", () => {
      applySort();
      applyFilters();
    });
  }
  if (expandBtn) {
    expandBtn.addEventListener("click", () => {
      for (const card of cards) {
        if (!card.hidden) card.open = true;
      }
    });
  }
  if (collapseBtn) {
    collapseBtn.addEventListener("click", () => {
      for (const card of cards) {
        if (!card.hidden) card.open = false;
      }
    });
  }
  if (resetBtn) resetBtn.addEventListener("click", resetAll);
  if (emptyResetBtn) emptyResetBtn.addEventListener("click", resetAll);

  applySort();
  applyFilters();
})();
"""


def render_html(payload: dict[str, Any]) -> str:
    """Render a standalone offline English policy-comparison HTML report.

    Compatible with ``format_compare`` JSON payloads and enriched comparison
    payloads containing change counts, ``change_kind``, ``severity_a``/``b``,
    ``paths_a``/``b``, and synthetic ``evidence`` dicts.
    """
    if not isinstance(payload, dict):
        raise TypeError("payload must be a dict")

    suite = str(payload.get("suite", "all"))
    policy_a = str(payload.get("policy_a", "policy_a"))
    policy_b = str(payload.get("policy_b", "policy_b"))
    counts_a = _int_dict(payload.get("counts_a"))
    counts_b = _int_dict(payload.get("counts_b"))

    full = "full_differences" in payload
    raw_diffs = payload.get("full_differences" if full else "differences")
    diff_list = raw_diffs if isinstance(raw_diffs, (list, tuple)) else []
    rows = [_normalize_row(idx, item) for idx, item in enumerate(diff_list)]

    kind_tally = Counter(row["kind_bucket"] for row in rows)
    changed_count = (
        max(0, _safe_int(payload.get("changed_count"), len(rows)))
        if "changed_count" in payload
        else len(rows)
    )
    total = (
        max(0, _safe_int(payload.get("total"), len(rows)))
        if "total" in payload
        else max(sum(counts_a.values()), sum(counts_b.values()), changed_count)
    )

    decision_changed_count = (
        max(0, _safe_int(payload.get("decision_changed_count"), kind_tally.get("decision", 0)))
        if "decision_changed_count" in payload
        else kind_tally.get("decision", 0)
    )
    rules_only_count = (
        max(
            0,
            _safe_int(
                payload.get("rules_changed_without_decision_count"),
                kind_tally.get("rules", 0),
            ),
        )
        if "rules_changed_without_decision_count" in payload
        else kind_tally.get("rules", 0)
    )
    order_only_count = (
        max(0, _safe_int(payload.get("order_only_count"), kind_tally.get("order", 0)))
        if "order_only_count" in payload
        else kind_tally.get("order", 0)
    )
    unchanged_count = (
        max(0, _safe_int(payload.get("unchanged_count"), max(0, total - changed_count)))
        if "unchanged_count" in payload
        else max(0, total - changed_count)
    )

    severity_only = kind_tally.get("severity", 0)
    summary = ""
    if full:
        legacy_count = changed_count
        changed_count = len(rows)
        unchanged_count = max(0, total - changed_count)
        severity_count = sum(bool(row["sev_changed_count"]) for row in rows)
        summary = (
            f'<p class="panel-note">Full changes: {changed_count} · Severity changes: {severity_count} · '
            f'Severity only: {severity_only} · Fully unchanged: {unchanged_count}. '
            f'Legacy decision or rule sequence changes: {legacy_count}. '
            'Severity changes can overlap with decisions, rule sets and order.</p>'
        )

    page_title = f"Policy Comparison: {policy_a} vs {policy_b} ({suite})"
    precedence_html = ' <span class="arrow-inline" aria-hidden="true">&lt;</span> '.join(
        _render_verdict_badge(level) for level in DECISION_ORDER
    )

    kpi_html = _render_kpi_strip(
        total=total,
        changed_count=changed_count,
        decision_changed_count=decision_changed_count,
        rules_only_count=rules_only_count,
        order_only_count=order_only_count,
        severity_only_count=severity_only,
        unchanged_count=unchanged_count,
    )
    dist_html = _render_distribution_panel(
        policy_a=policy_a,
        policy_b=policy_b,
        total=total,
        counts_a=counts_a,
        counts_b=counts_b,
    )
    freq_html = _render_rule_frequency_panel(
        policy_a=policy_a,
        policy_b=policy_b,
        rows=rows,
    )
    diff_html = _render_differences_section(
        policy_a=policy_a,
        policy_b=policy_b,
        total=total,
        rows=rows,
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';">
  <title>{_esc(page_title)}</title>
  <style>{_STYLES}</style>
</head>
<body>
  <a class="skip-link" href="#differences">Skip to differences</a>
  <div class="top-rule" aria-hidden="true"></div>
  <div class="shell">
    <header class="masthead">
      <div>
        <p class="kicker">Agent Workflow Governance · Audit Dossier</p>
        <h1>Policy Comparison Report</h1>
        <div class="comparison-strip">
          <span class="policy-plaque">
            <span class="policy-key">Policy A</span>
            <span class="policy-name">{_esc(policy_a)}</span>
          </span>
          <span class="vs-mark" aria-hidden="true">vs</span>
          <span class="policy-plaque policy-plaque-b">
            <span class="policy-key">Policy B</span>
            <span class="policy-name">{_esc(policy_b)}</span>
          </span>
          <span class="suite-badge">Suite: <strong class="mono">{_esc(suite)}</strong></span>
        </div>
      </div>
      <div class="masthead-side">
        <span class="synthetic-stamp">Synthetic Evidence · Offline</span>
        <p class="masthead-meta">Deterministic policy diff over structured synthetic workflow scenarios. Zero external assets or network calls.</p>
      </div>
    </header>

    <main>
      {kpi_html}
      {summary}

      <div class="analytics-grid">
        {dist_html}
        {freq_html}
      </div>

      {diff_html}

      <section class="limitations" aria-labelledby="limitations-heading">
        <p class="eyebrow">Provenance &amp; Scope</p>
        <h2 id="limitations-heading">Synthetic Data Disclosure &amp; Limitations</h2>
        <div class="lim-grid">
          <div class="lim-item">
            <h3>Synthetic evidence only</h3>
            <p>All scenarios model structured workflow assertions rather than live tool executions, host logs, or verified off-band events.</p>
          </div>
          <div class="lim-item">
            <h3>Rule hit scope boundary</h3>
            <p>Rule hit frequency reflects only rows inside the differences ledger. This includes severity-only changes when full details are available.</p>
          </div>
          <div class="lim-item">
            <h3>No model evaluation or ranking</h3>
            <p>This report makes zero LLM/API calls, collects no host data, and publishes no model benchmarks or leaderboards.</p>
          </div>
          <div class="lim-item">
            <h3>Static policy thresholds</h3>
            <p>Verdicts reflect configured JSON policy thresholds. Teams must calibrate thresholds and rules for their own operational risk tolerance.</p>
          </div>
        </div>
        <div class="precedence-bar">
          <strong>Verdict precedence:</strong>
          {precedence_html}
        </div>
      </section>
    </main>

    <footer class="footer-note">
      Self-contained offline HTML report generated with Python standard library modules only. All dynamic strings are HTML-escaped.
    </footer>
  </div>
  <script>{_SCRIPT}</script>
</body>
</html>
"""
