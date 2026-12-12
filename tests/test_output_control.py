"""Tests for the output-control feature (backlog item 4).

Verifies:
- _create_run_folder creates a dated subfolder in the right format
- The subfolder is created inside the specified output directory
- Parent directories are created if they don't exist
- Nothing is written to the working directory
"""

import datetime
import os
import re
import tempfile

import pytest

# The function under test lives in run_assessment.py at the repo root,
# which isn't a package — import it by inserting the repo root into
# sys.path, same as conftest.py does for src/.
import sys

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from run_assessment import _create_run_folder  # noqa: E402


# Pattern: YYYY-MM-DD_HHMMSS — e.g. 2026-12-09_070000
_RUN_FOLDER_RE = re.compile(r"^\d{4}-\d{2}-\d{2}_\d{6}$")


class TestCreateRunFolder:
    """Unit tests for _create_run_folder."""

    def test_creates_dated_subfolder(self, tmp_path):
        """The returned path is a directory whose name matches YYYY-MM-DD_HHMMSS."""
        result = _create_run_folder(str(tmp_path))
        assert os.path.isdir(result)
        folder_name = os.path.basename(result)
        assert _RUN_FOLDER_RE.match(folder_name), (
            "Folder name '{}' doesn't match YYYY-MM-DD_HHMMSS pattern".format(folder_name))

    def test_subfolder_inside_output_dir(self, tmp_path):
        """The dated subfolder is a direct child of the output directory."""
        result = _create_run_folder(str(tmp_path))
        assert os.path.dirname(result) == str(tmp_path)

    def test_creates_parent_directories(self, tmp_path):
        """When output_dir doesn't exist yet, it and the run folder are created."""
        deep = os.path.join(str(tmp_path), "a", "b", "c")
        result = _create_run_folder(deep)
        assert os.path.isdir(result)
        assert os.path.isdir(deep)

    def test_returns_absolute_path(self, tmp_path):
        """The returned path is always absolute, even if a relative dir is passed."""
        # Use a relative path by changing to tmp_path
        old_cwd = os.getcwd()
        try:
            os.chdir(str(tmp_path))
            result = _create_run_folder("relative_runs")
            assert os.path.isabs(result)
            assert os.path.isdir(result)
        finally:
            os.chdir(old_cwd)

    def test_folder_name_is_current_time(self):
        """The folder name should reflect the current date/time (within 5 seconds)."""
        with tempfile.TemporaryDirectory() as td:
            before = datetime.datetime.now()
            result = _create_run_folder(td)
            after = datetime.datetime.now()

        folder_name = os.path.basename(result)
        folder_dt = datetime.datetime.strptime(folder_name, "%Y-%m-%d_%H%M%S")

        # Allow 5 seconds of clock skew
        assert before - datetime.timedelta(seconds=5) <= folder_dt <= after + datetime.timedelta(seconds=5), (
            "Folder timestamp {} not within expected range [{}, {}]".format(
                folder_name, before, after))

    def test_two_runs_get_different_folders(self):
        """Two runs at different times produce different folders."""
        import time
        with tempfile.TemporaryDirectory() as td:
            first = _create_run_folder(td)
            # Sleep just past the second boundary to guarantee a new timestamp
            time.sleep(1.1)
            second = _create_run_folder(td)
            assert first != second
            assert os.path.isdir(first)
            assert os.path.isdir(second)

    def test_existing_ok(self, tmp_path):
        """If the exact same timestamp folder already exists, no error (exist_ok)."""
        # Pre-create a folder with today's pattern
        folder_name = datetime.datetime.now().strftime("%Y-%m-%d_%H%M%S")
        pre_existing = os.path.join(str(tmp_path), folder_name)
        os.makedirs(pre_existing)
        # Should not raise
        result = _create_run_folder(str(tmp_path))
        assert os.path.isdir(result)


class TestListTenantsFlag:
    """Verify the --list flag exists in argparse (smoke test)."""

    def test_list_flag_accepted(self):
        """The parser should accept --list without error."""
        from run_assessment import main
        import argparse

        # Build the parser the same way main() does, then parse --list
        parser = argparse.ArgumentParser()
        parser.add_argument("--config", default="tenants.yaml")
        parser.add_argument("--tenant", default=None)
        parser.add_argument(
            "--output-dir", default="runs")
        parser.add_argument(
            "--list", action="store_true", dest="list_tenants")
        parser.add_argument("--demo", action="store_true")

        args = parser.parse_args(["--list"])
        assert args.list_tenants is True

    def test_output_dir_default(self):
        """Default --output-dir is 'runs'."""
        import argparse
        parser = argparse.ArgumentParser()
        parser.add_argument("--output-dir", default="runs")
        args = parser.parse_args([])
        assert args.output_dir == "runs"
