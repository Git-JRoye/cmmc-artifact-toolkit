"""Diff since last run — compare current collection against the previous run.

Detects added, removed and changed settings, roles, apps, devices, and
users by comparing this run's raw JSON files against the most recent
prior run in the same output directory.

This is backlog item 6. The diff is written as ``diff.json`` inside the
current run folder and is consumed by the one-page summary (item 7) and
the PowerShell wrapper's upload (item 8).
"""

import json
import logging
import os
import re
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# Maps each raw-JSON filename to the field(s) used as a stable identity key
# for diff matching. Items without a match in the other run are
# added/removed; items whose key matches but whose full dict differs are
# changed.
_IDENTITY_KEYS: Dict[str, List[str]] = {
    "endpoints.json": ["hostname"],
    "ad_objects.json": ["distinguished_name"],
    "security_events.json": [],  # events are not diffed (append-only stream)
    "policies.json": ["policy_name", "policy_type"],
}

# Folder name pattern produced by _create_run_folder: YYYY-MM-DD_HHMMSS
_RUN_FOLDER_RE = re.compile(r"^\d{4}-\d{2}-\d{2}_\d{6}$")


def _find_previous_run(output_dir: str, current_folder: str) -> Optional[str]:
    """Return the most recent run folder BEFORE *current_folder*, or None.

    Both *output_dir* and *current_folder* are absolute paths. The function
    lists dated subfolders of *output_dir* that sort before *current_folder*
    and returns the latest one.
    """
    current_name = os.path.basename(current_folder)
    candidates = []
    try:
        for entry in os.listdir(output_dir):
            full = os.path.join(output_dir, entry)
            if (os.path.isdir(full)
                    and _RUN_FOLDER_RE.match(entry)
                    and entry < current_name):
                candidates.append(full)
    except OSError:
        return None
    if not candidates:
        return None
    candidates.sort()
    return candidates[-1]


def _load_raw(run_folder: str, filename: str) -> List[Dict[str, Any]]:
    """Load a raw JSON file from ``<run_folder>/raw/<filename>``."""
    path = os.path.join(run_folder, "raw", filename)
    if not os.path.isfile(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _make_key(record: Dict[str, Any], key_fields: List[str]) -> str:
    """Build a composite identity key from the named fields, lowercased."""
    parts = []
    for k in key_fields:
        val = record.get(k, "")
        parts.append(str(val).strip().lower() if val else "")
    return "||".join(parts)


def _diff_category(
    prev_records: List[Dict[str, Any]],
    curr_records: List[Dict[str, Any]],
    key_fields: List[str],
) -> Dict[str, Any]:
    """Compare two lists of records on a composite key.

    Returns::

        {
            "added": [<records in curr but not prev>],
            "removed": [<records in prev but not curr>],
            "changed": [{"key": "...", "before": {...}, "after": {...}}],
            "unchanged_count": int,
        }
    """
    prev_by_key = {}
    for r in prev_records:
        k = _make_key(r, key_fields)
        prev_by_key[k] = r

    curr_by_key = {}
    for r in curr_records:
        k = _make_key(r, key_fields)
        curr_by_key[k] = r

    added = []
    changed = []
    unchanged = 0

    for k, curr_rec in curr_by_key.items():
        prev_rec = prev_by_key.get(k)
        if prev_rec is None:
            added.append(curr_rec)
        elif curr_rec != prev_rec:
            changed.append({
                "key": k,
                "before": prev_rec,
                "after": curr_rec,
            })
        else:
            unchanged += 1

    removed = []
    for k, prev_rec in prev_by_key.items():
        if k not in curr_by_key:
            removed.append(prev_rec)

    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged_count": unchanged,
    }


def compute_diff(
    output_dir: str,
    current_folder: str,
) -> Optional[Dict[str, Any]]:
    """Compare the current run against the previous one.

    Args:
        output_dir: The base output directory (parent of dated run folders).
        current_folder: Absolute path of the current run's folder.

    Returns:
        A dict with one key per diffable category, plus metadata, or
        None if there is no previous run to compare against.
    """
    prev_folder = _find_previous_run(output_dir, current_folder)
    if prev_folder is None:
        logger.info("No previous run found — diff skipped (first run?)")
        return None

    logger.info("Diffing against previous run: %s", prev_folder)

    result: Dict[str, Any] = {
        "previous_run": os.path.basename(prev_folder),
        "current_run": os.path.basename(current_folder),
        "categories": {},
    }

    for filename, key_fields in _IDENTITY_KEYS.items():
        if not key_fields:
            # Skip categories that aren't diffable (e.g. events)
            continue
        category = filename.replace(".json", "")
        prev_data = _load_raw(prev_folder, filename)
        curr_data = _load_raw(current_folder, filename)
        diff = _diff_category(prev_data, curr_data, key_fields)
        result["categories"][category] = diff
        total_changes = len(diff["added"]) + len(diff["removed"]) + len(diff["changed"])
        if total_changes:
            logger.info(
                "  %s: +%d added, -%d removed, ~%d changed",
                category, len(diff["added"]), len(diff["removed"]),
                len(diff["changed"]),
            )

    return result


def write_diff(run_folder: str, diff_data: Dict[str, Any]) -> str:
    """Write ``diff.json`` into the run folder.

    Returns the absolute path of the file written.
    """
    path = os.path.join(run_folder, "diff.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(diff_data, f, indent=2, default=str, ensure_ascii=False)
    logger.info("Diff written: %s", path)
    return path
