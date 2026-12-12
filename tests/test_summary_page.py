"""Tests for summary_page — backlog item 7."""

import json
import os
import tempfile

import pytest

from cmmc_gatherer.summary_page import (
    _change_badge,
    _changes_section,
    _esc,
    _item_name,
    _score_color,
    _score_label,
    generate_summary_html,
    write_summary,
)


# ---------------------------------------------------------------------------
# Helper function tests
# ---------------------------------------------------------------------------

class TestScoreColor:
    def test_green_above_80(self):
        assert "#2e7d32" in _score_color(85)

    def test_amber_between_60_80(self):
        assert "#f9a825" in _score_color(70)

    def test_red_below_60(self):
        assert "#c62828" in _score_color(40)

    def test_none_returns_grey(self):
        assert "#888" in _score_color(None)

    def test_boundary_80(self):
        assert "#2e7d32" in _score_color(80)

    def test_boundary_60(self):
        assert "#f9a825" in _score_color(60)


class TestScoreLabel:
    def test_integer(self):
        assert _score_label(85) == "85"

    def test_none(self):
        assert _score_label(None) == "N/A"

    def test_zero(self):
        assert _score_label(0) == "0"


class TestEsc:
    def test_ampersand(self):
        assert _esc("a & b") == "a &amp; b"

    def test_angle_brackets(self):
        assert _esc("<script>") == "&lt;script&gt;"

    def test_quotes(self):
        assert _esc('"hello"') == "&quot;hello&quot;"

    def test_clean_string(self):
        assert _esc("hello") == "hello"


class TestItemName:
    def test_endpoint_hostname(self):
        assert _item_name({"hostname": "WS-01"}, "endpoints") == "WS-01"

    def test_endpoint_fallback_device_name(self):
        assert _item_name({"device_name": "DEV-01"}, "endpoints") == "DEV-01"

    def test_ad_object_cn(self):
        rec = {"distinguished_name": "CN=jdoe,OU=Users,DC=corp"}
        assert _item_name(rec, "ad_objects") == "jdoe"

    def test_ad_object_no_cn(self):
        rec = {"distinguished_name": "OU=Users,DC=corp"}
        assert _item_name(rec, "ad_objects") == "OU=Users,DC=corp"

    def test_policy_with_type(self):
        rec = {"policy_name": "Baseline", "policy_type": "GPO"}
        assert _item_name(rec, "policies") == "Baseline (GPO)"

    def test_policy_no_type(self):
        rec = {"policy_name": "Baseline"}
        assert _item_name(rec, "policies") == "Baseline"


class TestChangeBadge:
    def test_all_zeros(self):
        badge = _change_badge(0, 0, 0)
        assert "no changes" in badge

    def test_added_only(self):
        badge = _change_badge(3, 0, 0)
        assert "+3 added" in badge
        assert "removed" not in badge

    def test_all_types(self):
        badge = _change_badge(1, 2, 3)
        assert "+1 added" in badge
        assert "2 removed" in badge
        assert "~3 changed" in badge


# ---------------------------------------------------------------------------
# Changes section
# ---------------------------------------------------------------------------

class TestChangesSection:
    def test_none_diff(self):
        html = _changes_section(None)
        assert "First run" in html

    def test_no_changes(self):
        diff = {
            "previous_run": "2024-06-14_120000",
            "categories": {
                "endpoints": {"added": [], "removed": [], "changed": [], "unchanged_count": 5},
            },
        }
        html = _changes_section(diff)
        assert "No changes detected" in html

    def test_with_changes(self):
        diff = {
            "previous_run": "2024-06-14_120000",
            "categories": {
                "endpoints": {
                    "added": [{"hostname": "WS-02"}],
                    "removed": [],
                    "changed": [],
                    "unchanged_count": 1,
                },
            },
        }
        html = _changes_section(diff)
        assert "ADDED" in html
        assert "WS-02" in html

    def test_escapes_html_in_names(self):
        diff = {
            "previous_run": "run<1>",
            "categories": {
                "endpoints": {
                    "added": [{"hostname": "WS<evil>"}],
                    "removed": [],
                    "changed": [],
                    "unchanged_count": 0,
                },
            },
        }
        html = _changes_section(diff)
        assert "&lt;evil&gt;" in html
        assert "run&lt;1&gt;" in html


# ---------------------------------------------------------------------------
# Full HTML generation
# ---------------------------------------------------------------------------

class TestGenerateSummaryHtml:
    def _make_args(self, **overrides):
        defaults = {
            "tenant_key": "acme",
            "display_name": "Acme Corp",
            "run_folder": "/tmp/runs/2024-06-15_120000",
            "scores": {
                "firewall": 90,
                "antivirus": 85,
                "updates": 70,
                "policies": 60,
                "event_logging": None,
                "ad_security": 80,
            },
            "overall_score": 77,
            "coverage": {"assessed_count": 5, "total_count": 6, "assessed_weight_pct": 85},
            "counts": {
                "endpoints": 12,
                "ad_objects": 45,
                "security_events": 200,
                "policies": 8,
            },
            "diff_data": None,
        }
        defaults.update(overrides)
        return defaults

    def test_valid_html(self):
        html = generate_summary_html(**self._make_args())
        assert html.startswith("<!DOCTYPE html>")
        assert "</html>" in html

    def test_contains_posture_indicator(self):
        html = generate_summary_html(**self._make_args())
        assert "Posture Indicator" in html

    def test_score_not_labelled_sprs(self):
        """Score must be called 'posture indicator', never labelled SPRS.
        The disclaimer 'not an SPRS score' is fine — it *denies* SPRS."""
        html = generate_summary_html(**self._make_args())
        # The word SPRS only appears in the "not an SPRS" disclaimer
        assert "not an SPRS" in html
        # Must not appear as a label for the score itself
        assert "SPRS Score" not in html.replace("not an SPRS score", "")

    def test_contains_tenant_name(self):
        html = generate_summary_html(**self._make_args())
        assert "Acme Corp" in html

    def test_contains_overall_score(self):
        html = generate_summary_html(**self._make_args())
        assert ">77<" in html

    def test_contains_dimension_scores(self):
        html = generate_summary_html(**self._make_args())
        assert ">90<" in html  # firewall
        assert "N/A" in html   # event_logging

    def test_contains_inventory_counts(self):
        html = generate_summary_html(**self._make_args())
        assert ">12<" in html   # endpoints
        assert ">45<" in html   # ad_objects
        assert ">200<" in html  # security_events

    def test_coverage_warning_shown(self):
        html = generate_summary_html(**self._make_args())
        assert "85%" in html

    def test_no_coverage_warning_at_100(self):
        html = generate_summary_html(**self._make_args(
            coverage={"assessed_count": 6, "total_count": 6, "assessed_weight_pct": 100}
        ))
        assert "Coverage:" not in html

    def test_first_run_message(self):
        html = generate_summary_html(**self._make_args(diff_data=None))
        assert "First run" in html

    def test_diff_data_shown(self):
        diff = {
            "previous_run": "2024-06-14_120000",
            "current_run": "2024-06-15_120000",
            "categories": {
                "endpoints": {
                    "added": [{"hostname": "NEW-PC"}],
                    "removed": [],
                    "changed": [],
                    "unchanged_count": 5,
                },
            },
        }
        html = generate_summary_html(**self._make_args(diff_data=diff))
        assert "NEW-PC" in html
        assert "ADDED" in html

    def test_changes_come_before_scores(self):
        """Item 7 spec: 'changes first, then tiles'."""
        diff = {
            "previous_run": "prev",
            "current_run": "curr",
            "categories": {
                "endpoints": {
                    "added": [{"hostname": "X"}],
                    "removed": [], "changed": [],
                    "unchanged_count": 0,
                },
            },
        }
        html = generate_summary_html(**self._make_args(diff_data=diff))
        changes_pos = html.index("Changes Since Last Run")
        scores_pos = html.index("Posture Indicator")
        assert changes_pos < scores_pos


# ---------------------------------------------------------------------------
# write_summary
# ---------------------------------------------------------------------------

class TestWriteSummary:
    def test_creates_file(self):
        with tempfile.TemporaryDirectory() as td:
            path = write_summary(
                run_folder=td,
                tenant_key="acme",
                display_name="Acme Corp",
                scores={"firewall": 80, "antivirus": 80, "updates": 80,
                        "policies": 80, "event_logging": 80, "ad_security": 80},
                overall_score=80,
                coverage=None,
                counts={"endpoints": 1, "ad_objects": 1,
                        "security_events": 1, "policies": 1},
                diff_data=None,
            )
            assert os.path.isfile(path)
            assert path.endswith("summary_acme.html")

    def test_file_is_valid_html(self):
        with tempfile.TemporaryDirectory() as td:
            path = write_summary(
                run_folder=td,
                tenant_key="test",
                display_name="Test",
                scores={"firewall": None, "antivirus": None, "updates": None,
                        "policies": None, "event_logging": None, "ad_security": None},
                overall_score=None,
                coverage=None,
                counts={"endpoints": 0, "ad_objects": 0,
                        "security_events": 0, "policies": 0},
                diff_data=None,
            )
            with open(path) as f:
                content = f.read()
            assert "<!DOCTYPE html>" in content
            assert "</html>" in content
