"""One-page summary — backlog item 7.

Generates a self-contained HTML summary showing:
  1. Changes since last run  (diff.json data)
  2. Scoring tiles           (six dimensions + overall)
  3. Inventory counts         (endpoints, AD objects, events, policies)

The score is labelled "Posture Indicator" — never SPRS.
"""

import json
import os
from datetime import datetime
from typing import Any, Dict, List, Optional


def _score_color(score: Optional[int]) -> str:
    """Return a CSS color for the score value."""
    if score is None:
        return "#888"
    if score >= 80:
        return "#2e7d32"  # green
    if score >= 60:
        return "#f9a825"  # amber
    return "#c62828"  # red


def _score_label(score: Optional[int]) -> str:
    if score is None:
        return "N/A"
    return str(score)


def _change_badge(added: int, removed: int, changed: int) -> str:
    """HTML badge summarising add/remove/change counts."""
    parts = []
    if added:
        parts.append('<span style="color:#2e7d32">+{} added</span>'.format(added))
    if removed:
        parts.append('<span style="color:#c62828">&minus;{} removed</span>'.format(removed))
    if changed:
        parts.append('<span style="color:#e65100">~{} changed</span>'.format(changed))
    return " &nbsp; ".join(parts) if parts else '<span style="color:#888">no changes</span>'


def _changes_section(diff_data: Optional[Dict[str, Any]]) -> str:
    """Build the HTML for the Changes Since Last Run section."""
    if diff_data is None:
        return (
            '<div class="section">'
            '<h2>Changes Since Last Run</h2>'
            '<p class="muted">First run &mdash; no previous data to compare.</p>'
            '</div>'
        )

    prev_run = diff_data.get("previous_run", "unknown")
    categories = diff_data.get("categories", {})

    total_adds = 0
    total_removes = 0
    total_changes = 0
    rows = []
    detail_blocks = []

    friendly_names = {
        "endpoints": "Endpoints / Devices",
        "ad_objects": "Identity &amp; AD Objects",
        "policies": "Policies &amp; Configuration",
    }

    for cat_key, cat_diff in categories.items():
        a = len(cat_diff.get("added", []))
        r = len(cat_diff.get("removed", []))
        c = len(cat_diff.get("changed", []))
        total_adds += a
        total_removes += r
        total_changes += c

        label = friendly_names.get(cat_key, cat_key.replace("_", " ").title())
        rows.append(
            '<tr><td>{}</td><td style="text-align:right">{}</td></tr>'.format(
                label, _change_badge(a, r, c))
        )

        # Detail: list first 10 of each type
        if a or r or c:
            detail_lines = []
            for item in cat_diff.get("added", [])[:10]:
                name = _item_name(item, cat_key)
                detail_lines.append(
                    '<li><span class="badge-add">ADDED</span> {}</li>'.format(_esc(name)))
            for item in cat_diff.get("removed", [])[:10]:
                name = _item_name(item, cat_key)
                detail_lines.append(
                    '<li><span class="badge-rm">REMOVED</span> {}</li>'.format(_esc(name)))
            for entry in cat_diff.get("changed", [])[:10]:
                key_val = entry.get("key", "")
                detail_lines.append(
                    '<li><span class="badge-chg">CHANGED</span> {}</li>'.format(_esc(key_val)))
            if detail_lines:
                detail_blocks.append(
                    '<h3>{}</h3><ul class="change-list">{}</ul>'.format(
                        label, "".join(detail_lines)))

    grand_total = total_adds + total_removes + total_changes

    html = ['<div class="section">']
    html.append('<h2>Changes Since Last Run</h2>')
    html.append('<p class="muted">Compared to: {}</p>'.format(_esc(prev_run)))

    if grand_total == 0:
        html.append('<p>No changes detected across all categories.</p>')
    else:
        html.append(
            '<table class="summary-table">'
            '<thead><tr><th>Category</th><th style="text-align:right">Changes</th></tr></thead>'
            '<tbody>{}</tbody></table>'.format("".join(rows))
        )
        for block in detail_blocks:
            html.append(block)

    html.append('</div>')
    return "".join(html)


def _item_name(item: Dict[str, Any], category: str) -> str:
    """Extract a human-readable name from a raw record."""
    if category == "endpoints":
        return item.get("hostname", item.get("device_name", "unknown"))
    if category == "ad_objects":
        dn = item.get("distinguished_name", "")
        # Extract CN= portion for readability
        if dn.startswith("CN="):
            return dn.split(",")[0][3:]
        return item.get("display_name", dn or "unknown")
    if category == "policies":
        name = item.get("policy_name", "unknown")
        ptype = item.get("policy_type", "")
        if ptype:
            return "{} ({})".format(name, ptype)
        return name
    return str(item.get("name", item.get("id", "unknown")))


def _esc(text: str) -> str:
    """Minimal HTML escaping."""
    return (text
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;"))


def _tiles_section(scores: Dict[str, Optional[int]], overall: Optional[int],
                   coverage: Optional[Dict[str, Any]]) -> str:
    """Build the scoring tiles HTML."""
    html = ['<div class="section">']
    html.append('<h2>Posture Indicator</h2>')
    html.append('<p class="muted">This is a posture indicator, not an SPRS score. '
                'It reflects the current configuration state collected by the toolkit.</p>')

    # Overall score — big tile
    html.append(
        '<div class="overall-tile" style="border-color:{color}">'
        '<div class="overall-score" style="color:{color}">{score}</div>'
        '<div class="overall-label">Overall Posture</div>'
        '</div>'.format(
            color=_score_color(overall),
            score=_score_label(overall),
        )
    )

    if coverage:
        pct = coverage.get("assessed_weight_pct", 0)
        assessed = coverage.get("assessed_count", 0)
        total = coverage.get("total_count", 0)
        if pct < 100:
            html.append(
                '<p class="coverage-warn">Coverage: {}/{} categories '
                '({}% of scoring weight)</p>'.format(assessed, total, pct))

    # Dimension tiles
    html.append('<div class="tile-grid">')
    friendly = {
        "firewall": "Firewall",
        "antivirus": "Antivirus",
        "updates": "Updates",
        "policies": "Policies",
        "event_logging": "Event Logging",
        "ad_security": "AD Security",
    }
    for dim in ("firewall", "antivirus", "updates", "policies",
                "event_logging", "ad_security"):
        val = scores.get(dim)
        html.append(
            '<div class="tile" style="border-top:4px solid {color}">'
            '<div class="tile-score" style="color:{color}">{score}</div>'
            '<div class="tile-label">{label}</div>'
            '</div>'.format(
                color=_score_color(val),
                score=_score_label(val),
                label=friendly.get(dim, dim),
            )
        )
    html.append('</div>')
    html.append('</div>')
    return "".join(html)


def _inventory_section(counts: Dict[str, int]) -> str:
    """Build the inventory counts HTML."""
    html = ['<div class="section">']
    html.append('<h2>Collection Inventory</h2>')
    html.append('<div class="tile-grid">')
    labels = {
        "endpoints": "Endpoints",
        "ad_objects": "Identity Objects",
        "security_events": "Security Events",
        "policies": "Policies",
    }
    for key in ("endpoints", "ad_objects", "security_events", "policies"):
        html.append(
            '<div class="tile">'
            '<div class="tile-score">{}</div>'
            '<div class="tile-label">{}</div>'
            '</div>'.format(counts.get(key, 0), labels.get(key, key))
        )
    html.append('</div>')
    html.append('</div>')
    return "".join(html)


_CSS = """
body { font-family: -apple-system, "Segoe UI", Roboto, sans-serif;
       margin: 0; padding: 24px; background: #fafafa; color: #222; }
h1 { margin: 0 0 4px; font-size: 22px; }
h2 { font-size: 17px; margin: 24px 0 12px; border-bottom: 1px solid #ddd;
     padding-bottom: 6px; }
h3 { font-size: 14px; margin: 16px 0 6px; }
.muted { color: #666; font-size: 13px; margin: 0 0 12px; }
.section { margin-bottom: 28px; }
.summary-table { width: 100%; border-collapse: collapse; font-size: 14px; }
.summary-table th, .summary-table td { padding: 6px 10px; border-bottom: 1px solid #eee; }
.summary-table th { text-align: left; font-weight: 600; background: #f5f5f5; }
.overall-tile { text-align: center; border: 3px solid; border-radius: 12px;
                padding: 20px; margin: 12px auto; max-width: 220px;
                background: #fff; }
.overall-score { font-size: 56px; font-weight: 700; }
.overall-label { font-size: 14px; color: #555; margin-top: 4px; }
.tile-grid { display: flex; flex-wrap: wrap; gap: 12px; margin-top: 12px; }
.tile { flex: 1 1 120px; max-width: 160px; background: #fff; border-radius: 8px;
        padding: 14px; text-align: center; box-shadow: 0 1px 3px rgba(0,0,0,.08); }
.tile-score { font-size: 28px; font-weight: 700; }
.tile-label { font-size: 12px; color: #555; margin-top: 4px; }
.coverage-warn { color: #e65100; font-size: 13px; text-align: center; }
.change-list { list-style: none; padding: 0; margin: 0; }
.change-list li { padding: 3px 0; font-size: 13px; }
.badge-add { background: #e8f5e9; color: #2e7d32; padding: 1px 6px;
             border-radius: 3px; font-size: 11px; font-weight: 600; }
.badge-rm  { background: #ffebee; color: #c62828; padding: 1px 6px;
             border-radius: 3px; font-size: 11px; font-weight: 600; }
.badge-chg { background: #fff3e0; color: #e65100; padding: 1px 6px;
             border-radius: 3px; font-size: 11px; font-weight: 600; }
.meta { font-size: 12px; color: #999; margin-top: 32px; border-top: 1px solid #eee;
        padding-top: 8px; }
@media (max-width: 600px) {
  body { padding: 12px; }
  .tile { flex: 1 1 calc(50% - 8px); max-width: none; }
}
"""


def generate_summary_html(
    tenant_key: str,
    display_name: str,
    run_folder: str,
    scores: Dict[str, Optional[int]],
    overall_score: Optional[int],
    coverage: Optional[Dict[str, Any]],
    counts: Dict[str, int],
    diff_data: Optional[Dict[str, Any]],
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
) -> str:
    """Return a complete HTML document for the one-page summary."""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    run_name = os.path.basename(run_folder)

    parts = []
    parts.append('<!DOCTYPE html>')
    parts.append('<html lang="en"><head>')
    parts.append('<meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    parts.append('<title>Assessment Summary &mdash; {}</title>'.format(_esc(display_name)))
    parts.append('<style>{}</style>'.format(_CSS))
    parts.append('</head><body>')

    parts.append('<h1>{} &mdash; Assessment Summary</h1>'.format(_esc(display_name)))
    parts.append('<p class="muted">Run: {} &nbsp;|&nbsp; Generated: {}</p>'.format(
        _esc(run_name), now_str))

    # 1. Changes first (per spec)
    parts.append(_changes_section(diff_data))

    # 2. Scoring tiles
    parts.append(_tiles_section(scores, overall_score, coverage))

    # 3. Inventory counts
    parts.append(_inventory_section(counts))

    # Footer
    duration = ""
    if start_time and end_time:
        secs = int((end_time - start_time).total_seconds())
        duration = " &nbsp;|&nbsp; Duration: {}s".format(secs)
    parts.append(
        '<div class="meta">CMMC Artifact Toolkit &nbsp;|&nbsp; '
        'Tenant: {} ({}){}</div>'.format(
            _esc(display_name), _esc(tenant_key), duration))

    parts.append('</body></html>')
    return "".join(parts)


def write_summary(
    run_folder: str,
    tenant_key: str,
    display_name: str,
    scores: Dict[str, Optional[int]],
    overall_score: Optional[int],
    coverage: Optional[Dict[str, Any]],
    counts: Dict[str, int],
    diff_data: Optional[Dict[str, Any]],
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
) -> str:
    """Write ``summary_<tenant>.html`` into *run_folder*.

    Returns the absolute path of the file written.
    """
    html = generate_summary_html(
        tenant_key=tenant_key,
        display_name=display_name,
        run_folder=run_folder,
        scores=scores,
        overall_score=overall_score,
        coverage=coverage,
        counts=counts,
        diff_data=diff_data,
        start_time=start_time,
        end_time=end_time,
    )
    path = os.path.join(run_folder, "summary_{}.html".format(tenant_key))
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    return path
