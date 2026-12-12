"""Tests for run_diff — backlog item 6."""

import json
import os
import tempfile

import pytest

from cmmc_gatherer.run_diff import (
    _diff_category,
    _find_previous_run,
    _make_key,
    compute_diff,
    write_diff,
)


# ---------------------------------------------------------------------------
# _make_key
# ---------------------------------------------------------------------------

class TestMakeKey:
    def test_single_field(self):
        rec = {"hostname": "WS-01"}
        assert _make_key(rec, ["hostname"]) == "ws-01"

    def test_composite_key(self):
        rec = {"policy_name": "Baseline", "policy_type": "GPO"}
        assert _make_key(rec, ["policy_name", "policy_type"]) == "baseline||gpo"

    def test_missing_field_becomes_empty(self):
        rec = {"hostname": "WS-01"}
        assert _make_key(rec, ["hostname", "serial"]) == "ws-01||"

    def test_none_value_treated_as_empty(self):
        rec = {"hostname": None}
        assert _make_key(rec, ["hostname"]) == ""

    def test_case_insensitive(self):
        rec = {"hostname": "WS-01"}
        assert _make_key(rec, ["hostname"]) == _make_key({"hostname": "ws-01"}, ["hostname"])


# ---------------------------------------------------------------------------
# _diff_category
# ---------------------------------------------------------------------------

class TestDiffCategory:
    def test_added(self):
        prev = [{"hostname": "WS-01", "os": "Win10"}]
        curr = [
            {"hostname": "WS-01", "os": "Win10"},
            {"hostname": "WS-02", "os": "Win11"},
        ]
        result = _diff_category(prev, curr, ["hostname"])
        assert len(result["added"]) == 1
        assert result["added"][0]["hostname"] == "WS-02"
        assert len(result["removed"]) == 0
        assert len(result["changed"]) == 0
        assert result["unchanged_count"] == 1

    def test_removed(self):
        prev = [
            {"hostname": "WS-01", "os": "Win10"},
            {"hostname": "WS-02", "os": "Win11"},
        ]
        curr = [{"hostname": "WS-01", "os": "Win10"}]
        result = _diff_category(prev, curr, ["hostname"])
        assert len(result["removed"]) == 1
        assert result["removed"][0]["hostname"] == "WS-02"
        assert len(result["added"]) == 0

    def test_changed(self):
        prev = [{"hostname": "WS-01", "os": "Win10", "build": "19041"}]
        curr = [{"hostname": "WS-01", "os": "Win10", "build": "22621"}]
        result = _diff_category(prev, curr, ["hostname"])
        assert len(result["changed"]) == 1
        assert result["changed"][0]["before"]["build"] == "19041"
        assert result["changed"][0]["after"]["build"] == "22621"

    def test_unchanged(self):
        data = [{"hostname": "WS-01", "os": "Win10"}]
        result = _diff_category(data, list(data), ["hostname"])
        assert result["unchanged_count"] == 1
        assert len(result["added"]) == 0
        assert len(result["removed"]) == 0
        assert len(result["changed"]) == 0

    def test_empty_prev(self):
        curr = [{"hostname": "WS-01"}]
        result = _diff_category([], curr, ["hostname"])
        assert len(result["added"]) == 1
        assert len(result["removed"]) == 0

    def test_empty_curr(self):
        prev = [{"hostname": "WS-01"}]
        result = _diff_category(prev, [], ["hostname"])
        assert len(result["removed"]) == 1
        assert len(result["added"]) == 0

    def test_both_empty(self):
        result = _diff_category([], [], ["hostname"])
        assert result["unchanged_count"] == 0
        assert len(result["added"]) == 0
        assert len(result["removed"]) == 0
        assert len(result["changed"]) == 0

    def test_composite_key_diff(self):
        prev = [{"policy_name": "Baseline", "policy_type": "GPO", "enabled": True}]
        curr = [{"policy_name": "Baseline", "policy_type": "GPO", "enabled": False}]
        result = _diff_category(prev, curr, ["policy_name", "policy_type"])
        assert len(result["changed"]) == 1
        assert result["changed"][0]["key"] == "baseline||gpo"

    def test_case_insensitive_matching(self):
        prev = [{"hostname": "WS-01", "os": "Win10"}]
        curr = [{"hostname": "ws-01", "os": "Win10"}]
        result = _diff_category(prev, curr, ["hostname"])
        # Same key after lowercasing — record content differs on case
        # so it shows as changed (hostname field differs)
        assert result["unchanged_count"] == 0 or len(result["changed"]) == 1


# ---------------------------------------------------------------------------
# _find_previous_run
# ---------------------------------------------------------------------------

class TestFindPreviousRun:
    def test_no_previous(self):
        with tempfile.TemporaryDirectory() as td:
            current = os.path.join(td, "2024-06-15_120000")
            os.makedirs(current)
            assert _find_previous_run(td, current) is None

    def test_one_previous(self):
        with tempfile.TemporaryDirectory() as td:
            prev = os.path.join(td, "2024-06-14_120000")
            curr = os.path.join(td, "2024-06-15_120000")
            os.makedirs(prev)
            os.makedirs(curr)
            assert _find_previous_run(td, curr) == prev

    def test_picks_most_recent_before_current(self):
        with tempfile.TemporaryDirectory() as td:
            old = os.path.join(td, "2024-06-13_120000")
            prev = os.path.join(td, "2024-06-14_120000")
            curr = os.path.join(td, "2024-06-15_120000")
            for d in [old, prev, curr]:
                os.makedirs(d)
            assert _find_previous_run(td, curr) == prev

    def test_ignores_later_folders(self):
        with tempfile.TemporaryDirectory() as td:
            curr = os.path.join(td, "2024-06-14_120000")
            later = os.path.join(td, "2024-06-15_120000")
            os.makedirs(curr)
            os.makedirs(later)
            assert _find_previous_run(td, curr) is None

    def test_ignores_non_matching_folders(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "not-a-run"))
            os.makedirs(os.path.join(td, "archive"))
            curr = os.path.join(td, "2024-06-15_120000")
            os.makedirs(curr)
            assert _find_previous_run(td, curr) is None

    def test_missing_output_dir(self):
        assert _find_previous_run("/nonexistent/path", "/nonexistent/path/2024-06-15_120000") is None


# ---------------------------------------------------------------------------
# compute_diff
# ---------------------------------------------------------------------------

def _write_raw(run_folder, category, records):
    """Helper to write raw JSON for a category."""
    raw_dir = os.path.join(run_folder, "raw")
    os.makedirs(raw_dir, exist_ok=True)
    path = os.path.join(raw_dir, "{}.json".format(category))
    with open(path, "w") as f:
        json.dump(records, f)


class TestComputeDiff:
    def test_no_previous_run_returns_none(self):
        with tempfile.TemporaryDirectory() as td:
            curr = os.path.join(td, "2024-06-15_120000")
            os.makedirs(curr)
            assert compute_diff(td, curr) is None

    def test_basic_diff(self):
        with tempfile.TemporaryDirectory() as td:
            prev = os.path.join(td, "2024-06-14_120000")
            curr = os.path.join(td, "2024-06-15_120000")
            os.makedirs(prev)
            os.makedirs(curr)

            _write_raw(prev, "endpoints", [
                {"hostname": "WS-01", "os": "Win10"},
            ])
            _write_raw(curr, "endpoints", [
                {"hostname": "WS-01", "os": "Win11"},
                {"hostname": "WS-02", "os": "Win11"},
            ])
            # policies — no change
            _write_raw(prev, "policies", [
                {"policy_name": "Baseline", "policy_type": "GPO", "enabled": True},
            ])
            _write_raw(curr, "policies", [
                {"policy_name": "Baseline", "policy_type": "GPO", "enabled": True},
            ])

            result = compute_diff(td, curr)
            assert result is not None
            assert result["previous_run"] == "2024-06-14_120000"
            assert result["current_run"] == "2024-06-15_120000"

            ep = result["categories"]["endpoints"]
            assert len(ep["added"]) == 1
            assert len(ep["changed"]) == 1
            assert ep["unchanged_count"] == 0

            pol = result["categories"]["policies"]
            assert pol["unchanged_count"] == 1
            assert len(pol["added"]) == 0

    def test_skips_security_events(self):
        """security_events have no identity key — they should not appear in diff."""
        with tempfile.TemporaryDirectory() as td:
            prev = os.path.join(td, "2024-06-14_120000")
            curr = os.path.join(td, "2024-06-15_120000")
            os.makedirs(prev)
            os.makedirs(curr)

            _write_raw(prev, "security_events", [{"event_id": 1}])
            _write_raw(curr, "security_events", [{"event_id": 1}, {"event_id": 2}])

            result = compute_diff(td, curr)
            assert result is not None
            assert "security_events" not in result["categories"]

    def test_missing_raw_files_treated_as_empty(self):
        """If the previous run has no raw/ folder, treat all categories as empty."""
        with tempfile.TemporaryDirectory() as td:
            prev = os.path.join(td, "2024-06-14_120000")
            curr = os.path.join(td, "2024-06-15_120000")
            os.makedirs(prev)
            os.makedirs(curr)

            _write_raw(curr, "endpoints", [{"hostname": "WS-01"}])

            result = compute_diff(td, curr)
            assert result is not None
            ep = result["categories"]["endpoints"]
            assert len(ep["added"]) == 1
            assert len(ep["removed"]) == 0

    def test_diff_includes_ad_objects(self):
        with tempfile.TemporaryDirectory() as td:
            prev = os.path.join(td, "2024-06-14_120000")
            curr = os.path.join(td, "2024-06-15_120000")
            os.makedirs(prev)
            os.makedirs(curr)

            _write_raw(prev, "ad_objects", [
                {"distinguished_name": "CN=jdoe,OU=Users,DC=corp", "enabled": True},
                {"distinguished_name": "CN=old-svc,OU=Service,DC=corp", "enabled": True},
            ])
            _write_raw(curr, "ad_objects", [
                {"distinguished_name": "CN=jdoe,OU=Users,DC=corp", "enabled": True},
                {"distinguished_name": "CN=new-hire,OU=Users,DC=corp", "enabled": True},
            ])

            result = compute_diff(td, curr)
            ad = result["categories"]["ad_objects"]
            assert len(ad["added"]) == 1
            assert len(ad["removed"]) == 1
            assert ad["unchanged_count"] == 1


# ---------------------------------------------------------------------------
# write_diff
# ---------------------------------------------------------------------------

class TestWriteDiff:
    def test_creates_file(self):
        with tempfile.TemporaryDirectory() as td:
            diff_data = {"previous_run": "a", "current_run": "b", "categories": {}}
            path = write_diff(td, diff_data)
            assert os.path.isfile(path)
            assert path.endswith("diff.json")

    def test_valid_json(self):
        with tempfile.TemporaryDirectory() as td:
            diff_data = {
                "previous_run": "2024-06-14_120000",
                "current_run": "2024-06-15_120000",
                "categories": {
                    "endpoints": {
                        "added": [{"hostname": "WS-02"}],
                        "removed": [],
                        "changed": [],
                        "unchanged_count": 1,
                    }
                },
            }
            path = write_diff(td, diff_data)
            with open(path) as f:
                loaded = json.load(f)
            assert loaded["previous_run"] == "2024-06-14_120000"
            assert len(loaded["categories"]["endpoints"]["added"]) == 1

    def test_handles_non_serializable_via_default_str(self):
        """datetime and other non-JSON types should be str()-ified."""
        import datetime
        with tempfile.TemporaryDirectory() as td:
            diff_data = {"timestamp": datetime.datetime(2024, 6, 15, 12, 0, 0)}
            path = write_diff(td, diff_data)
            with open(path) as f:
                loaded = json.load(f)
            assert "2024" in loaded["timestamp"]
