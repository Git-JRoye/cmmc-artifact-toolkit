"""Run CMMC assessments for all clients defined in tenants.yaml.

This is the production-oriented replacement for pilot_test.py — instead of
hardcoding profiles in Python, it reads them from tenants.yaml so you can
add a new client with 3 lines of YAML and zero code changes.

Usage:
    # Set your app secret (once per session):
    $env:TENGUARD_GRAPH_CLIENT_SECRET = "your-secret-value"

    # Run all clients (output to dated subfolder under ./runs):
    python run_assessment.py

    # Specify an output directory (GCC High: outside the repo):
    python run_assessment.py --output-dir C:\\ProgramData\\TG-Collector\\Runs

    # Run a specific client:
    python run_assessment.py --tenant acme

    # Use a different config file:
    python run_assessment.py --config my_clients.yaml

    # List configured tenants without running:
    python run_assessment.py --list

    # Demo mode (no real environment needed):
    $env:CMMC_DEMO = "1"
    python run_assessment.py
"""

import argparse
import datetime
import logging
import os
import sys

# Auto-load .env file if present (no extra dependency needed).
# This lets you store MSP_SHARED_APP_SECRET in a .env file in the
# project root instead of setting it manually each PowerShell session.
# .env is already in .gitignore so it won't be committed.
_env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
if os.path.isfile(_env_path):
    with open(_env_path) as _f:
        for _line in _f:
            _line = _line.strip()
            if not _line or _line.startswith("#"):
                continue
            key, _, val = _line.partition("=")
            key, val = key.strip(), val.strip()
            # Strip surrounding quotes if present
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                val = val[1:-1]
            if key and val:
                os.environ.setdefault(key, val)

sys.path.insert(0, "src")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

from cmmc_gatherer.tenant_config_loader import load_tenants  # noqa: E402
from cmmc_gatherer.orchestrator import TenantOrchestrator  # noqa: E402
from cmmc_gatherer.utils.compliance import ComplianceScorer  # noqa: E402
from cmmc_gatherer.exporters.msp_report_exporter import MSPReportExporter  # noqa: E402
from cmmc_gatherer.run_log import write_raw_json, write_run_log  # noqa: E402
from cmmc_gatherer.run_diff import compute_diff, write_diff  # noqa: E402
from cmmc_gatherer.summary_page import write_summary  # noqa: E402


def secret_resolver(secret_ref: str) -> str:
    """Read secrets from environment variables.

    For production, swap this with a vault/secret-store lookup.
    """
    value = os.environ.get(secret_ref)
    if value is None:
        raise ValueError(
            f"No environment variable set for '{secret_ref}'. "
            f"Set it before running, e.g.: $env:{secret_ref}='...'"
        )
    return value


def summarize(result):
    print(f"\n{'=' * 60}")
    print(f"Tenant: {result.display_name} ({result.tenant_key})")
    print(f"{'=' * 60}")
    c = result.collection
    print(f"  Endpoints:       {len(c.endpoints)}")
    print(f"  AD/identity obj: {len(c.ad_objects)}")
    print(f"  Security events: {len(c.security_events)}")
    print(f"  Policies:        {len(c.policies)}")
    print()
    overall = ComplianceScorer.calculate_overall_score(c)
    coverage = ComplianceScorer.calculate_coverage(c)
    print(f"  Overall compliance score: {overall}/100")
    print(f"  Scoring coverage: {coverage['assessed_count']}/{coverage['total_count']} categories "
          f"({coverage['assessed_weight_pct']}% of scoring weight)"
          + (" — COVERAGE INCOMPLETE" if coverage['assessed_weight_pct'] < 100 else ""))
    for dim in ('firewall', 'antivirus', 'updates', 'policies', 'event_logging', 'ad_security'):
        method = getattr(ComplianceScorer, f'_score_{dim}')
        val = method(c)
        shown = f"{val}/100" if val is not None else "N/A (no applicable data)"
        print(f"    {dim:15s}: {shown}")
    if result.errors:
        print(f"  ERRORS ({len(result.errors)}):")
        for e in result.errors:
            print(f"    - {e}")
    else:
        print("  No errors reported.")


def _create_run_folder(output_dir: str) -> str:
    """Create a dated subfolder inside *output_dir* for this run.

    Folder name is ``YYYY-MM-DD_HHMMSS`` in local time — unique per run,
    sorts chronologically in Explorer / ls, and human-readable at a
    glance. The parent ``output_dir`` is created if it doesn't exist.

    Returns the absolute path of the new run folder.
    """
    now = datetime.datetime.now()
    folder_name = now.strftime("%Y-%m-%d_%H%M%S")
    run_path = os.path.join(os.path.abspath(output_dir), folder_name)
    os.makedirs(run_path, exist_ok=True)
    return run_path


def main():
    parser = argparse.ArgumentParser(
        description="Run CMMC assessments from tenants.yaml"
    )
    parser.add_argument(
        "--config", default="tenants.yaml",
        help="Path to YAML config file (default: tenants.yaml)"
    )
    parser.add_argument(
        "--tenant", default=None,
        help="Run only this tenant_key (default: all)"
    )
    parser.add_argument(
        "--output-dir", default="runs",
        help=(
            "Base directory for assessment output. Each run creates a "
            "dated subfolder (YYYY-MM-DD_HHMMSS) inside this directory. "
            "Default: ./runs (relative to CWD). For GCC High, point this "
            "outside the repo, e.g. C:\\ProgramData\\TG-Collector\\Runs"
        ),
    )
    parser.add_argument(
        "--list", action="store_true", dest="list_tenants",
        help="List configured tenants and exit (validates config)"
    )
    parser.add_argument(
        "--demo", action="store_true",
        help="Enable demo mode (same as CMMC_DEMO=1)"
    )
    args = parser.parse_args()

    demo = args.demo or bool(int(os.environ.get("CMMC_DEMO", "0")))

    profiles = load_tenants(args.config)

    # --list: validate and print tenant list, then exit
    if args.list_tenants:
        print("Configured tenants in {}:".format(args.config))
        for p in profiles:
            mode = p.deployment_mode()
            cloud = p.national_cloud.value if p.national_cloud else "n/a"
            auth = "cert" if p.uses_cert_auth() else "secret"
            print("  {} — {} [{}] cloud={} auth={}".format(
                p.tenant_key, p.display_name, mode, cloud, auth))
        print("{} tenant(s) found.".format(len(profiles)))
        sys.exit(0)

    if args.tenant:
        profiles = [p for p in profiles if p.tenant_key == args.tenant]
        if not profiles:
            print("No tenant with key '{}' found in {}".format(
                args.tenant, args.config))
            sys.exit(1)

    # Create the dated run folder BEFORE collection starts, so there's
    # a known output target from the very beginning of the run. Nothing
    # is written to the working directory (critical for GCC High where
    # the repo sits inside commercial OneDrive).
    run_folder = _create_run_folder(args.output_dir)
    print("Output folder: {}".format(run_folder))
    print("Running assessments for {} client(s)...".format(len(profiles)))

    start_time = datetime.datetime.now()
    orchestrator = TenantOrchestrator(secret_resolver=secret_resolver, demo=demo)
    results = orchestrator.run_all(profiles)
    end_time = datetime.datetime.now()

    for result in results.values():
        summarize(result)

    for result in results.values():
        # -- HTML report --
        out_path = os.path.join(
            run_folder, "report_{}.html".format(result.tenant_key))
        MSPReportExporter().export(
            result.collection, out_path,
            customer_name=result.display_name,
            assessment_id="ASSESS-{}".format(result.tenant_key.upper()),
            scope_result=result.scope_result,
            health_log=result.health_log,
        )
        print("\nReport written: {}".format(out_path))

        # -- Raw JSON per collector (item 5) --
        write_raw_json(run_folder, result.collection)

        # -- Run log with version, commit hash, times, SHA-256 per file --
        write_run_log(
            run_folder=run_folder,
            tenant_key=result.tenant_key,
            display_name=result.display_name,
            start_time=start_time,
            end_time=end_time,
            errors=result.errors,
            health_log=result.health_log,
        )

    # -- Diff since last run (item 6) --
    output_dir_abs = os.path.abspath(args.output_dir)
    diff_data = compute_diff(output_dir_abs, run_folder)
    if diff_data is not None:
        write_diff(run_folder, diff_data)
        total_changes = 0
        for cat_name, cat_diff in diff_data.get("categories", {}).items():
            n = len(cat_diff["added"]) + len(cat_diff["removed"]) + len(cat_diff["changed"])
            total_changes += n
        if total_changes:
            print("\nDiff vs previous run ({}):".format(diff_data["previous_run"]))
            for cat_name, cat_diff in diff_data["categories"].items():
                a, r, c = len(cat_diff["added"]), len(cat_diff["removed"]), len(cat_diff["changed"])
                if a or r or c:
                    print("  {}: +{} added, -{} removed, ~{} changed".format(cat_name, a, r, c))
        else:
            print("\nNo changes since previous run ({}).".format(diff_data["previous_run"]))
    else:
        print("\nFirst run — no previous data to diff against.")

    # -- One-page summary per tenant (item 7) --
    for result in results.values():
        c = result.collection
        dim_scores = {}
        for dim in ('firewall', 'antivirus', 'updates', 'policies',
                    'event_logging', 'ad_security'):
            method = getattr(ComplianceScorer, '_score_{}'.format(dim))
            dim_scores[dim] = method(c)
        overall = ComplianceScorer.calculate_overall_score(c)
        coverage = ComplianceScorer.calculate_coverage(c)
        counts = {
            "endpoints": len(c.endpoints),
            "ad_objects": len(c.ad_objects),
            "security_events": len(c.security_events),
            "policies": len(c.policies),
        }
        summary_path = write_summary(
            run_folder=run_folder,
            tenant_key=result.tenant_key,
            display_name=result.display_name,
            scores=dim_scores,
            overall_score=overall,
            coverage=coverage,
            counts=counts,
            diff_data=diff_data,
            start_time=start_time,
            end_time=end_time,
        )
        print("Summary written: {}".format(summary_path))

    print("\nDone — {} assessment(s) complete.".format(len(results)))
    print("All output in: {}".format(run_folder))


if __name__ == "__main__":
    main()
