"""Raw JSON export and run log for each assessment run.

Writes per-collector JSON files and a run_log.json with metadata:
version, commit hash, start/end times, tenant info, collector list,
errors, and SHA-256 for every file produced.

This is backlog item 5 — required for GCC High so the evidence library
has machine-verifiable provenance for every assessment artifact.
"""

import datetime
import hashlib
import json
import logging
import os
import subprocess
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Collector category names — matches ArtifactCollection field names
_CATEGORIES = ("endpoints", "ad_objects", "security_events", "policies")


def _sha256_file(path: str) -> str:
    """Return the hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _git_commit_hash() -> Optional[str]:
    """Return the short commit hash of HEAD, or None if not in a git repo."""
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=5,
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    return None


def _get_version() -> str:
    """Return the toolkit version string."""
    try:
        from cmmc_gatherer import __version__
        return __version__
    except ImportError:
        return "unknown"


def write_raw_json(run_folder: str, collection) -> List[str]:
    """Write per-collector JSON files into ``<run_folder>/raw/``.

    Each file contains the full ``to_dict()`` output for that collector
    category — the unprocessed evidence, suitable for downstream
    tooling, diff-since-last-run, or independent re-scoring.

    Args:
        run_folder: The dated run folder (already created by _create_run_folder).
        collection: An ``ArtifactCollection`` instance.

    Returns:
        List of absolute paths of the files written.
    """
    raw_dir = os.path.join(run_folder, "raw")
    os.makedirs(raw_dir, exist_ok=True)

    written: List[str] = []
    for category in _CATEGORIES:
        items = getattr(collection, category, [])
        data = [item.to_dict() for item in items]
        path = os.path.join(raw_dir, "{}.json".format(category))
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str, ensure_ascii=False)
        written.append(path)
        logger.info("Wrote %d %s to %s", len(data), category, path)

    return written


def write_run_log(
    run_folder: str,
    tenant_key: str,
    display_name: str,
    start_time: datetime.datetime,
    end_time: datetime.datetime,
    errors: List[str],
    health_log: Optional[List] = None,
    extra_files: Optional[Dict[str, str]] = None,
) -> str:
    """Write ``run_log.json`` with provenance metadata and file hashes.

    The run log is the evidence chain: it ties every output file to a
    specific toolkit version, code commit, and wall-clock run window,
    and locks each file's contents with a SHA-256 digest so tampering
    is detectable.

    Args:
        run_folder: The dated run folder containing all outputs.
        tenant_key: The tenant identifier from config.
        display_name: Human-readable tenant name.
        start_time: When collection started.
        end_time: When collection finished (before the log is written).
        errors: List of error strings from the run.
        health_log: Optional list of HealthLogEntry objects.
        extra_files: Optional dict of {relative_path: absolute_path} for
            files already written (e.g. the HTML report) whose hashes
            should be included. Raw JSON files in ``raw/`` are discovered
            automatically.

    Returns:
        Absolute path of the run_log.json file.
    """
    # Discover all files in the run folder (except the run log itself)
    file_hashes: Dict[str, str] = {}
    for dirpath, _dirnames, filenames in os.walk(run_folder):
        for fname in filenames:
            if fname == "run_log.json":
                continue
            abs_path = os.path.join(dirpath, fname)
            rel_path = os.path.relpath(abs_path, run_folder)
            # Normalize to forward slashes for cross-platform consistency
            rel_path = rel_path.replace("\\", "/")
            file_hashes[rel_path] = _sha256_file(abs_path)

    # Health log entries (warnings/errors from collectors)
    health_entries = []
    if health_log:
        for entry in health_log:
            if hasattr(entry, "to_dict"):
                health_entries.append(entry.to_dict())
            elif hasattr(entry, "__dict__"):
                health_entries.append(entry.__dict__)
            else:
                health_entries.append(str(entry))

    log_data: Dict[str, Any] = {
        "toolkit_version": _get_version(),
        "commit_hash": _git_commit_hash(),
        "run_started": start_time.isoformat(),
        "run_finished": end_time.isoformat(),
        "run_duration_seconds": round(
            (end_time - start_time).total_seconds(), 1),
        "tenant_key": tenant_key,
        "display_name": display_name,
        "errors": errors,
        "health_log": health_entries,
        "files": file_hashes,
    }

    log_path = os.path.join(run_folder, "run_log.json")
    with open(log_path, "w", encoding="utf-8") as f:
        json.dump(log_data, f, indent=2, default=str, ensure_ascii=False)

    # Now hash the run log itself and append it as a self-reference
    # (the hash covers everything except the self-reference line,
    # so the file is self-consistent). Read it back, add the hash,
    # and rewrite.
    log_hash = _sha256_file(log_path)
    log_data["run_log_sha256"] = log_hash
    with open(log_path, "w", encoding="utf-8") as f:
        json.dump(log_data, f, indent=2, default=str, ensure_ascii=False)

    logger.info("Run log written: %s", log_path)
    return log_path
