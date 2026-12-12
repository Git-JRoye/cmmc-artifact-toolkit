"""Tests for the raw export and run log module (backlog item 5).

Verifies:
- write_raw_json creates one JSON file per collector category
- Each JSON file contains the correct number of serialized artifacts
- write_run_log creates run_log.json with required metadata fields
- File hashes in run_log.json match actual file contents
- Commit hash and version are captured
"""

import datetime
import hashlib
import json
import os
import sys

import pytest

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)
if os.path.join(_REPO_ROOT, "src") not in sys.path:
    sys.path.insert(0, os.path.join(_REPO_ROOT, "src"))

from cmmc_gatherer.models.artifacts import (
    ArtifactCollection, Endpoint, ADObject, SecurityEvent, Policy,
)
from cmmc_gatherer.run_log import (
    write_raw_json, write_run_log, _sha256_file, _get_version,
)


def _sample_collection():
    """Build a small ArtifactCollection with known data."""
    return ArtifactCollection(
        endpoints=[
            Endpoint(hostname="WS-01", ip_address="10.0.0.1",
                     os_version="Windows 11 24H2"),
            Endpoint(hostname="WS-02", ip_address="10.0.0.2",
                     os_version="Windows 10 22H2"),
        ],
        ad_objects=[
            ADObject(distinguished_name="CN=jdoe,OU=Users,DC=acme,DC=com",
                     object_class="user", last_modified="2026-01-01"),
        ],
        security_events=[
            SecurityEvent(event_id=4624, source="Security",
                          timestamp="2026-12-01T08:00:00", message="Logon",
                          level="Information", computer="WS-01"),
            SecurityEvent(event_id=4625, source="Security",
                          timestamp="2026-12-01T08:01:00",
                          message="Failed logon", level="Error",
                          computer="WS-01"),
            SecurityEvent(event_id=4720, source="Security",
                          timestamp="2026-12-01T08:02:00",
                          message="Account created", level="Information",
                          computer="DC-01"),
        ],
        policies=[
            Policy(policy_name="Min Password Length", policy_type="Account",
                   status="Enabled", target="Domain", value="14"),
        ],
    )


class TestWriteRawJson:
    """Tests for write_raw_json."""

    def test_creates_four_files(self, tmp_path):
        """One JSON file per collector category."""
        collection = _sample_collection()
        paths = write_raw_json(str(tmp_path), collection)
        assert len(paths) == 4
        expected_names = {"endpoints.json", "ad_objects.json",
                          "security_events.json", "policies.json"}
        actual_names = {os.path.basename(p) for p in paths}
        assert actual_names == expected_names

    def test_files_in_raw_subdir(self, tmp_path):
        """All files are created under a 'raw' subdirectory."""
        collection = _sample_collection()
        paths = write_raw_json(str(tmp_path), collection)
        for p in paths:
            assert os.path.dirname(p) == os.path.join(str(tmp_path), "raw")

    def test_endpoint_count_matches(self, tmp_path):
        """endpoints.json contains the right number of records."""
        collection = _sample_collection()
        write_raw_json(str(tmp_path), collection)
        with open(os.path.join(str(tmp_path), "raw", "endpoints.json")) as f:
            data = json.load(f)
        assert len(data) == 2

    def test_ad_objects_count_matches(self, tmp_path):
        collection = _sample_collection()
        write_raw_json(str(tmp_path), collection)
        with open(os.path.join(str(tmp_path), "raw", "ad_objects.json")) as f:
            data = json.load(f)
        assert len(data) == 1

    def test_events_count_matches(self, tmp_path):
        collection = _sample_collection()
        write_raw_json(str(tmp_path), collection)
        with open(os.path.join(str(tmp_path), "raw", "security_events.json")) as f:
            data = json.load(f)
        assert len(data) == 3

    def test_policies_count_matches(self, tmp_path):
        collection = _sample_collection()
        write_raw_json(str(tmp_path), collection)
        with open(os.path.join(str(tmp_path), "raw", "policies.json")) as f:
            data = json.load(f)
        assert len(data) == 1

    def test_valid_json(self, tmp_path):
        """Every file is valid, parseable JSON."""
        collection = _sample_collection()
        paths = write_raw_json(str(tmp_path), collection)
        for p in paths:
            with open(p) as f:
                data = json.load(f)  # would raise on bad JSON
            assert isinstance(data, list)

    def test_empty_collection(self, tmp_path):
        """An empty collection still writes four JSON files (empty arrays)."""
        collection = ArtifactCollection()
        paths = write_raw_json(str(tmp_path), collection)
        assert len(paths) == 4
        for p in paths:
            with open(p) as f:
                data = json.load(f)
            assert data == []

    def test_endpoint_fields_present(self, tmp_path):
        """Endpoint JSON records contain the expected fields."""
        collection = _sample_collection()
        write_raw_json(str(tmp_path), collection)
        with open(os.path.join(str(tmp_path), "raw", "endpoints.json")) as f:
            data = json.load(f)
        ep = data[0]
        assert ep["hostname"] == "WS-01"
        assert ep["os_version"] == "Windows 11 24H2"


class TestWriteRunLog:
    """Tests for write_run_log."""

    def _write_sample_log(self, tmp_path):
        """Helper: write raw JSON + a dummy report, then write the run log."""
        collection = _sample_collection()
        write_raw_json(str(tmp_path), collection)

        # Simulate a report file
        report_path = os.path.join(str(tmp_path), "report_acme.html")
        with open(report_path, "w") as f:
            f.write("<html><body>Assessment Report</body></html>")

        start = datetime.datetime(2026, 12, 9, 7, 0, 0)
        end = datetime.datetime(2026, 12, 9, 7, 1, 30)
        log_path = write_run_log(
            run_folder=str(tmp_path),
            tenant_key="acme",
            display_name="ACME Corp",
            start_time=start,
            end_time=end,
            errors=["mde_auth: test error"],
        )
        return log_path

    def test_creates_run_log(self, tmp_path):
        log_path = self._write_sample_log(tmp_path)
        assert os.path.isfile(log_path)
        assert os.path.basename(log_path) == "run_log.json"

    def test_valid_json(self, tmp_path):
        log_path = self._write_sample_log(tmp_path)
        with open(log_path) as f:
            data = json.load(f)
        assert isinstance(data, dict)

    def test_required_fields_present(self, tmp_path):
        log_path = self._write_sample_log(tmp_path)
        with open(log_path) as f:
            data = json.load(f)
        required = [
            "toolkit_version", "commit_hash", "run_started",
            "run_finished", "run_duration_seconds", "tenant_key",
            "display_name", "errors", "files",
        ]
        for field in required:
            assert field in data, "Missing field: {}".format(field)

    def test_tenant_info(self, tmp_path):
        log_path = self._write_sample_log(tmp_path)
        with open(log_path) as f:
            data = json.load(f)
        assert data["tenant_key"] == "acme"
        assert data["display_name"] == "ACME Corp"

    def test_timing_captured(self, tmp_path):
        log_path = self._write_sample_log(tmp_path)
        with open(log_path) as f:
            data = json.load(f)
        assert data["run_started"] == "2026-12-09T07:00:00"
        assert data["run_finished"] == "2026-12-09T07:01:30"
        assert data["run_duration_seconds"] == 90.0

    def test_errors_captured(self, tmp_path):
        log_path = self._write_sample_log(tmp_path)
        with open(log_path) as f:
            data = json.load(f)
        assert "mde_auth: test error" in data["errors"]

    def test_file_hashes_present(self, tmp_path):
        log_path = self._write_sample_log(tmp_path)
        with open(log_path) as f:
            data = json.load(f)
        files = data["files"]
        # Should contain the report and 4 raw JSON files
        assert "report_acme.html" in files
        assert "raw/endpoints.json" in files
        assert "raw/ad_objects.json" in files
        assert "raw/security_events.json" in files
        assert "raw/policies.json" in files

    def test_file_hashes_valid(self, tmp_path):
        """Every hash in the log matches the actual file on disk."""
        log_path = self._write_sample_log(tmp_path)
        with open(log_path) as f:
            data = json.load(f)
        for rel_path, expected_hash in data["files"].items():
            abs_path = os.path.join(str(tmp_path), rel_path)
            actual_hash = _sha256_file(abs_path)
            assert actual_hash == expected_hash, (
                "Hash mismatch for {}: expected {}, got {}".format(
                    rel_path, expected_hash, actual_hash))

    def test_version_is_string(self, tmp_path):
        log_path = self._write_sample_log(tmp_path)
        with open(log_path) as f:
            data = json.load(f)
        assert isinstance(data["toolkit_version"], str)
        assert data["toolkit_version"] != ""

    def test_self_hash_present(self, tmp_path):
        """The run log includes its own pre-hash SHA-256 for integrity verification."""
        log_path = self._write_sample_log(tmp_path)
        with open(log_path) as f:
            data = json.load(f)
        assert "run_log_sha256" in data
        assert len(data["run_log_sha256"]) == 64  # hex SHA-256


class TestSha256File:
    """Tests for _sha256_file helper."""

    def test_known_hash(self, tmp_path):
        """Hash of known content matches Python's hashlib directly."""
        p = os.path.join(str(tmp_path), "test.txt")
        content = b"hello world\n"
        with open(p, "wb") as f:
            f.write(content)
        expected = hashlib.sha256(content).hexdigest()
        assert _sha256_file(p) == expected

    def test_empty_file(self, tmp_path):
        p = os.path.join(str(tmp_path), "empty.txt")
        with open(p, "wb") as f:
            pass
        expected = hashlib.sha256(b"").hexdigest()
        assert _sha256_file(p) == expected


class TestGetVersion:
    def test_returns_string(self):
        v = _get_version()
        assert isinstance(v, str)
        assert v != "unknown"
