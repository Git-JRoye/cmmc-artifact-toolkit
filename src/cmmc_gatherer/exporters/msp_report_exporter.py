"""MSP-specific compliance report exporter.

Fixes applied after reviewing the original implementation against real
collected data:

  - Findings no longer flag cloud (Intune) endpoints as "firewall disabled" /
    "antivirus inactive" — those fields are deliberately None for cloud
    endpoints (not applicable, not a failure). Only on-prem-sourced endpoints
    (identified the same way ComplianceScorer does: firewall_status is not
    None) are evaluated for those two findings.
  - Policy findings now reuse ComplianceScorer._policy_passes() instead of a
    naive status == "Disabled" check, so security-inverted settings (e.g.
    ClearTextPassword should be Disabled) are judged correctly instead of
    being flagged backwards.
  - Cloud endpoints get their own table showing the real Intune signals
    (compliance state, encryption, management state) instead of being
    invisible or rendered with blank on-prem-shaped columns.
  - Policy table coloring uses the same pass/fail logic instead of only
    recognizing the literal string "Enabled" as good — so real records like
    "Configured" or "Success and Failure" render correctly instead of as an
    ambiguous warning color.
  - Assessment Scope section describes only the plane(s) actually present in
    the data, instead of always describing an on-prem/AD engagement.

Further fixes after reviewing real generated reports:
  - Device encryption is now checked directly against metadata['is_encrypted']
    for cloud endpoints, independent of Intune's own 'compliant' verdict —
    that verdict reflects whatever compliance policy the tenant configured,
    which may not require encryption at all, so relying on it alone silently
    missed real unencrypted devices.
  - A "Coverage Notes" section now discloses when an entire category
    (policies or security events) has zero data for a plane that's actually
    present, so a clean score can't read as "everything was checked" when
    large categories were never assessed.
  - Failing policies are now grouped into separate findings by policy_type
    instead of one undifferentiated comma-separated list mixing e.g.
    password-policy failures with two dozen individual audit subcategories.

Further fixes after a real pilot run (device double-counting and misleading
full-coverage scores):
  - Endpoints merged across on-prem and Intune by the orchestrator (matched
    by hostname) now show their Intune compliance/encryption signal inline
    in the on-prem table (a new "Also Cloud-Managed" column) instead of that
    signal disappearing just because the device is counted once, not twice.
  - Non-compliance and encryption findings now check every endpoint with an
    Intune signal, standalone or merged (_intune_signal helper), so a hybrid
    device's failing status can't silently vanish because it moved out of
    the pure-cloud_eps list.
  - The overall score is now paired everywhere with a coverage figure
    (ComplianceScorer.calculate_coverage): a red "Coverage incomplete" banner
    under the score, plus a Scoring Coverage row in the Executive Summary,
    so a score based on only one or two of six categories can never read as
    a fully-assessed tenant.

Further fixes after reviewing the firewall finding and the missing AD data:
  - "Firewall Not Fully Enabled" now names which specific profile(s)
    (Domain/Private/Public) are disabled per host, from data the collector
    already gathers (metadata['firewall_profiles']) but the report wasn't
    surfacing. Includes a caveat that a third-party firewall/EDR product may
    be intentionally handling blocking instead.
  - AD/Entra user and group data was being collected but only used to
    compute the ad_security score number — never actually shown. Added two
    new tables (Users, Groups) covering both on-prem AD and Entra shapes,
    plus two new findings: "Privileged Account Without MFA" and "Stale
    Privileged Account".

Further fixes after adding real cloud policy/event collectors:
  - Coverage notes and Assessment Scope previously checked artifacts.policies
    / artifacts.security_events for emptiness in aggregate, and previously
    unconditionally claimed cloud policy/event review "is not yet
    implemented" — both are now real. Coverage notes check by SOURCE
    (_CLOUD_POLICY_TYPES / _CLOUD_EVENT_SOURCES) instead, so a tenant with
    real on-prem policy data but a failed/empty cloud policy collection is
    still correctly flagged (the old aggregate-emptiness check would have
    missed that), and the messaging no longer falsely claims something
    unimplemented when it simply returned no data this run.
  - New findings for the two new cloud policy types (Conditional Access,
    Intune Configuration Profile) so a failing policy of either type gets
    real, type-specific guidance instead of the generic "via Group Policy"
    fallback recommendation, which doesn't apply to cloud policies at all.

Further additions for CM.L2-3.4.1 (system baselining/inventory) and
AU.L2-3.3.7 (time synchronization):
  - Both endpoint tables (on-prem and Intune) now show an "Installed
    Software" column — a collapsed, expandable <details> list per device
    rather than always-visible rows, so a device with 100+ packages doesn't
    bloat the report by default while the full inventory is still genuinely
    present as evidence. _software_list() prefers the on-prem registry-based
    inventory over Intune's detectedApps for a merged hybrid device, since
    the two would otherwise mostly duplicate each other.
  - New finding type "Time Synchronization" (from the on-prem policy
    collector's new w32tm check) gets real, specific guidance instead of
    the generic policy-type fallback.
"""

import logging
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

from .base import ExporterBase
from ..utils.compliance import ComplianceScorer
from .. import control_mapping as cm
from ..collection_health import CollectionHealthRecorder

logger = logging.getLogger(__name__)

# Shared between coverage-note detection and Assessment Scope generation, so
# a cloud-sourced policy/event record is never mistaken for an on-prem one
# (or vice versa) in either place.
_CLOUD_POLICY_TYPES = ('Conditional Access', 'Intune Configuration Profile',
                       'DLP Policy', 'Sensitivity Label', 'Retention Label',
                       'Audit Configuration', 'Email Security Configuration')
_CLOUD_EVENT_SOURCES = ('Entra Sign-In Logs', 'Entra Directory Audit Logs', 'Microsoft Graph Security Alerts',
                        'Intune Device Sanitization Events', 'Microsoft Defender for Endpoint Alerts',
                        'MDE Incidents', 'MDE Threat & Vulnerability Management')

# MDE sources that get their own dedicated report section — excluded from
# the generic Security Events section to avoid double-display.
_MDE_EVENT_SOURCES = ('Microsoft Defender for Endpoint Alerts', 'MDE Incidents',
                      'MDE Threat & Vulnerability Management')

# Shared stylesheet for both the main report and the standalone software
# inventory page, so a visual change (or the "make it look more
# professional" redesign) only has to happen in one place, not be kept in
# sync by hand across two f-strings.
_BASE_CSS = """
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Calibri, 'Segoe UI', Arial, sans-serif;
                line-height: 1.6; color: #1f2937; background: #ffffff; }
        .header { background: #1e293b; color: #f1f5f9; padding: 36px 40px;
                   border-bottom: 4px solid #0f172a; }
        .header h1 { font-family: Georgia, 'Times New Roman', serif;
                      font-size: 2em; font-weight: normal; letter-spacing: 0.3px; }
        .header .subtitle { font-size: 1em; color: #94a3b8; margin-top: 6px;
                             text-transform: uppercase; letter-spacing: 1.5px; }
        .content { max-width: 98%; margin: 0 auto; padding: 40px 30px; }
        .section { margin: 34px 0; page-break-inside: avoid; }
        .section h2 { font-family: Georgia, 'Times New Roman', serif; font-weight: normal;
                       font-size: 1.3em; color: #1e293b; border-bottom: 1px solid #cbd5e1;
                       padding-bottom: 8px; margin-bottom: 14px; letter-spacing: 0.2px; }
        .domain-nav h3 { font-family: Georgia, 'Times New Roman', serif; font-weight: normal;
                          font-size: 1.15em; color: #1e293b; margin-bottom: 10px; }
        .score-card { display: flex; margin: 16px 0; }
        .score { background: #f8fafc; border: 1px solid #e2e8f0; padding: 24px;
                 text-align: center; flex: 1; }
        .score .number { font-size: 2.6em; font-weight: 600; color: #1e293b; }
        .score .label { color: #64748b; margin-top: 6px; font-size: 0.9em;
                        text-transform: uppercase; letter-spacing: 0.8px; }
        .score.good { border-left: 4px solid #2f7d4f; }
        .score.good .number { color: #2f7d4f; }
        .score.warning { border-left: 4px solid #b7791f; }
        .score.warning .number { color: #b7791f; }
        .score.critical { border-left: 4px solid #b3261e; }
        .score.critical .number { color: #b3261e; }
        .finding { margin: 12px 0; padding: 14px 16px; border-left: 3px solid #b7791f;
                   background: #fafaf9; }
        .finding.critical { border-left-color: #b3261e; background: #fdf7f6; }
        .finding.resolved { border-left-color: #2f7d4f; background: #f6faf7; }
        .finding h4 { margin-bottom: 4px; font-size: 1em; color: #1e293b; }
        .finding p { font-size: 0.92em; line-height: 1.5; color: #334155; }
        table { width: 100%; border-collapse: collapse; margin: 14px 0; font-size: 0.92em; }
        th { background: #f1f5f9; color: #334155; padding: 10px 12px; text-align: left;
              border-bottom: 2px solid #cbd5e1; font-weight: 600; font-size: 0.85em;
              text-transform: uppercase; letter-spacing: 0.4px; }
        td { padding: 9px 12px; border-bottom: 1px solid #e2e8f0; }
        tr:nth-child(even) td { background: #fafbfc; }
        .recommendation { background: #f8fafc; padding: 12px 16px;
                          border-left: 3px solid #3b5b7a; margin: 8px 0 20px 0; font-size: 0.92em; }
        .alert-critical { border-left: 3px solid #b3261e; background: #fdf7f6;
                           padding: 12px 16px; margin-top: 14px; font-size: 0.92em; }
        .footer { background: #f8fafc; padding: 20px; text-align: center;
                  margin-top: 40px; border-top: 1px solid #e2e8f0; color: #64748b; font-size: 0.88em; }
        .summary-table td { padding: 7px 10px; }
        .summary-table td:first-child { font-weight: 600; width: 32%; color: #475569; }
        .na { color: #94a3b8; font-style: italic; }
        .status-good { color: #2f7d4f; font-weight: 600; }
        .status-bad { color: #b3261e; font-weight: 600; }
        .status-warn { color: #b7791f; font-weight: 600; }
        .status-neutral { color: #94a3b8; }
        .control-badges { margin: 4px 0 14px 0; font-size: 0.82em; }
        .badge { display: inline-block; padding: 1px 8px; border-radius: 3px;
                 margin-right: 6px; margin-bottom: 4px; font-weight: 600; font-size: 0.95em;
                 border: 1px solid; }
        .badge.direct { background: #f0f4f8; color: #2c4a6b; border-color: #c3d4e3; }
        .badge.supporting { background: #faf6ef; color: #8a5a1f; border-color: #e5d2b0; }
        .confidence-key { font-size: 0.85em; color: #64748b; margin: 8px 0 14px 0; }
        .domain-nav { background: #f8fafc; border: 1px solid #e2e8f0; padding: 18px 22px;
                       margin: 18px 0; }
        .domain-nav ul { margin: 0 0 10px 20px; }
        .domain-nav li { margin-bottom: 4px; }
        .domain-nav a { color: #2c4a6b; text-decoration: none; border-bottom: 1px dotted #2c4a6b; }
        .domain-nav a:hover { border-bottom-style: solid; }
        details summary { cursor: pointer; color: #2c4a6b; font-size: 0.92em; }
        .back-link { display: inline-block; margin-bottom: 20px; font-size: 0.92em; }

        /* Print / "Save as PDF" support. The widest tables in this report
           (Cloud-Managed Devices has 12 columns; AD Users has 7, several
           with long free-text values) simply don't fit an 8.5in portrait
           page at the on-screen 920px layout — the browser doesn't shrink
           content to fit, it clips whatever runs past the page edge, which
           is why columns went missing when printed. Fixed here, once, for
           every page that shares this stylesheet, rather than relying on
           someone remembering to pick "Landscape" + a custom scale in the
           print dialog each time:
             - @page forces landscape, which on Letter/A4 roughly doubles
               the usable width (11in vs 8.5in) — the single biggest factor
               in whether a wide table fits.
             - The 920px on-screen width cap is lifted so content uses the
               full printable page width instead of a fixed pixel value
               that has no relationship to the physical page.
             - Table font-size/padding shrink (screen values are sized for
               comfortable on-screen reading, not for fitting 12 columns on
               paper) and long unbroken values (hostnames, GUIDs, the
               comma-joined auth-method lists) are allowed to wrap instead
               of forcing the table wider than the page.
             - tr avoids splitting across a page break — a row cut in half
               between two pages is hard to read even when nothing is
               technically missing. */
        @page { size: landscape; margin: 0.4in; }
        @media print {
            .content { max-width: 100%; padding: 6px 10px; }
            table { font-size: 0.68em; table-layout: auto; }
            th, td { padding: 4px 5px; }
            /* Only data cells get word-break — header labels are short,
               controlled text (e.g. "OWNERSHIP") that looks worse broken
               mid-word than left to size its own column slightly wider;
               td values (emails, GUIDs, comma-joined lists) are the ones
               genuinely long enough to need forced wrapping. */
            td { word-break: break-word; }
            tr { page-break-inside: avoid; }
            .back-link { display: none; }
        }
"""


class MSPReportExporter(ExporterBase):
    """Exports a professional HTML compliance report suitable for MSP client presentation."""

    def export(
        self,
        artifacts: Any,
        output_path: str,
        customer_name: Optional[str] = None,
        assessment_id: Optional[str] = None,
        scope_result: Optional[Any] = None,
        health_log: Optional[List[Any]] = None,
        **_,
    ) -> bool:
        try:
            # The software inventory and collection-health log each live in
            # their own file, sitting next to the main report, so either
            # can be regenerated/updated independently without touching the
            # main compliance report. Filenames are derived from the main
            # report's own path so all three always stay associated without
            # the caller needing to coordinate multiple separate paths.
            base, ext = os.path.splitext(output_path)
            ext = ext or '.html'
            software_path = f"{base}_software{ext}"
            health_path = f"{base}_health{ext}"
            apps_path = f"{base}_apps{ext}"
            policies_path = f"{base}_policies{ext}"
            findings_path = f"{base}_findings{ext}"
            main_filename = os.path.basename(output_path)
            software_filename = os.path.basename(software_path)
            health_filename = os.path.basename(health_path)
            apps_filename = os.path.basename(apps_path)
            policies_filename = os.path.basename(policies_path)

            onprem_eps = self._onprem_endpoints(artifacts)
            cloud_eps = self._cloud_endpoints(artifacts)
            ad_users = self._ad_users(artifacts)
            present_evidence = self._present_evidence_keys(artifacts, onprem_eps, cloud_eps, ad_users)
            has_software = 'installed_software' in present_evidence
            has_apps = bool(self._service_principals(artifacts))
            health_log = health_log or []

            has_policies = bool(artifacts.policies)
            html_content = self._generate_msp_report(
                artifacts, customer_name, assessment_id,
                software_href=software_filename if has_software else None,
                scope_result=scope_result,
                health_log=health_log,
                health_href=health_filename,
                apps_href=apps_filename if has_apps else None,
                policies_href=policies_filename if has_policies else None,
            )
            # Explicit UTF-8 write: without it, Python falls back to the
            # platform's default encoding (often cp1252 on Windows), which
            # mis-encodes the em-dashes used throughout this template. The
            # browser then renders those bytes as UTF-8 (its own default for
            # a local file with no declared charset) and produces garbled
            # "�" characters — confirmed against a real generated report.
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(html_content)
            logger.info(f"Exported MSP report: {output_path}")

            if has_software:
                software_html = self._generate_software_inventory_page(
                    artifacts, customer_name, assessment_id, back_href=main_filename,
                )
                with open(software_path, 'w', encoding='utf-8') as f:
                    f.write(software_html)
                logger.info(f"Exported software inventory: {software_path}")

            if has_apps:
                apps_html = self._generate_enterprise_apps_page(
                    artifacts, customer_name, assessment_id, back_href=main_filename,
                )
                with open(apps_path, 'w', encoding='utf-8') as f:
                    f.write(apps_html)
                logger.info(f"Exported enterprise applications: {apps_path}")

            if has_policies:
                policies_html = self._generate_policy_compliance_page(
                    artifacts, customer_name, assessment_id, back_href=main_filename,
                )
                with open(policies_path, 'w', encoding='utf-8') as f:
                    f.write(policies_html)
                logger.info(f"Exported policy compliance: {policies_path}")

            # Always written, even with zero entries — a "no issues this
            # run" page is itself a meaningful, reassuring result, not
            # nothing to show. This is the one page in the whole report
            # that should never be silently absent, since its entire job
            # is answering "did anything go wrong" — omitting it when clean
            # would make it impossible to tell "nothing broke" apart from
            # "this feature isn't even running."
            health_html = self._generate_collection_health_page(
                health_log, customer_name, assessment_id, back_href=main_filename,
            )
            with open(health_path, 'w', encoding='utf-8') as f:
                f.write(health_html)
            logger.info(f"Exported collection health log: {health_path}")

            # Always written, same "never silently absent" reasoning as the
            # collection health page above — a clean "no findings this run"
            # page is itself meaningful. Deliberately NOT linked from the
            # main report (no findings_href passed to _generate_msp_report
            # above) and NOT referenced by filename anywhere in it: this is
            # MSP-internal remediation guidance, not evidence to hand to a
            # client's assessor, so the main report — the document that
            # actually goes to the assessor — carries no trace of this
            # file's existence.
            findings_html = self._generate_findings_recommendations_page(
                artifacts, customer_name, assessment_id, back_href=main_filename,
            )
            with open(findings_path, 'w', encoding='utf-8') as f:
                f.write(findings_html)
            logger.info(f"Exported findings and recommendations: {findings_path}")

            return True
        except Exception as e:
            logger.error(f"MSP report export failed: {e}")
            return False

    # -- plane helpers, matching ComplianceScorer's own split -----------------

    @staticmethod
    def _onprem_endpoints(artifacts: Any) -> List:
        return [ep for ep in artifacts.endpoints if ep.firewall_status is not None]

    @staticmethod
    def _cloud_endpoints(artifacts: Any) -> List:
        return [ep for ep in artifacts.endpoints
                if ep.firewall_status is None and (ep.metadata or {}).get('source') == 'intune']

    @staticmethod
    def _ad_users(artifacts: Any) -> List:
        return [o for o in artifacts.ad_objects if o.object_class == 'user']

    @staticmethod
    def _ad_groups(artifacts: Any) -> List:
        return [o for o in artifacts.ad_objects if o.object_class == 'group']

    @staticmethod
    def _service_principals(artifacts: Any) -> List:
        return [o for o in artifacts.ad_objects if o.object_class == 'service_principal']

    def _generate_msp_report(
        self,
        artifacts: Any,
        customer_name: Optional[str],
        assessment_id: Optional[str],
        software_href: Optional[str] = None,
        scope_result: Optional[Any] = None,
        health_log: Optional[List[Any]] = None,
        health_href: Optional[str] = None,
        apps_href: Optional[str] = None,
        policies_href: Optional[str] = None,
    ) -> str:
        compliance_score = ComplianceScorer.calculate_overall_score(artifacts)
        coverage = ComplianceScorer.calculate_coverage(artifacts)
        onprem_eps = self._onprem_endpoints(artifacts)
        cloud_eps = self._cloud_endpoints(artifacts)

        coverage_notes = self._generate_coverage_notes(artifacts, onprem_eps, cloud_eps)
        coverage_notes_html = ""
        if coverage_notes:
            notes_items = "\n".join(f"                <li>{note}</li>" for note in coverage_notes)
            coverage_notes_html = f"""
        <div class="section">
            <h2>Coverage Notes</h2>
            <div class="recommendation">
                <strong>The following was NOT evaluated in this assessment:</strong>
                <ul>
{notes_items}
                </ul>
            </div>
        </div>"""

        customer_name = customer_name or "Unnamed Customer"
        assessment_id = assessment_id or "CMMC-" + datetime.now().strftime("%Y%m%d%H%M%S")
        score_class = 'good' if compliance_score >= 80 else ('warning' if compliance_score >= 60 else 'critical')

        # A score renormalized across only the dimensions with data can look
        # like a full assessment when it isn't — this banner makes the actual
        # coverage impossible to miss, right next to the number it qualifies.
        coverage_banner_html = ""
        if coverage['assessed_weight_pct'] < 100:
            missing_labels = ', '.join(d.replace('_', ' ') for d in coverage['missing_dimensions'])
            coverage_banner_html = f"""
                <div class="alert-critical">
                    <strong>Coverage incomplete:</strong> this score is based on
                    {coverage['assessed_count']} of {coverage['total_count']} scoring categories
                    ({coverage['assessed_weight_pct']}% of total scoring weight).
                    Not assessed: {missing_labels}.
                </div>"""

        # Which evidence keys (from control_mapping.EVIDENCE_MAP) actually
        # have real data in THIS report — drives both the domain coverage
        # nav below and the per-section "Satisfies:" badges further down.
        # Adding a new evidence type later means adding its detection here
        # and one EvidenceMapping entry in control_mapping.py — nothing else
        # in this method needs to change for it to show up correctly.
        ad_users_for_evidence = self._ad_users(artifacts)
        present_evidence = self._present_evidence_keys(artifacts, onprem_eps, cloud_eps, ad_users_for_evidence)
        domain_coverage_html = self._build_domain_coverage_html(present_evidence)
        scoring_breakdown_html = self._build_scoring_breakdown_html(artifacts)
        asset_scope_html = self._build_asset_scope_html(scope_result)
        health_summary_html = self._build_collection_health_summary_html(health_log or [], health_href)

        # Purely data-derived — no TenantProfile reaches this exporter, so
        # this reflects what was actually collected, not what was
        # configured. The two can differ (e.g. a hybrid-configured tenant
        # where the on-prem plane happened to fail this run) — showing the
        # real collected shape is more honest than echoing the config.
        if onprem_eps and cloud_eps:
            collection_mode_label = "Hybrid (On-Prem + Cloud)"
        elif onprem_eps:
            collection_mode_label = "On-Prem Only"
        elif cloud_eps:
            collection_mode_label = "Cloud Only"
        else:
            collection_mode_label = "No Endpoint Data Collected"

        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>CMMC Compliance Assessment Report</title>
    <style>{_BASE_CSS}</style>
</head>
<body>
    <div class="header">
        <h1>CMMC Compliance Assessment Report</h1>
        <div class="subtitle">Evidence Collection Report</div>
    </div>

    <div class="content">
        <div class="section">
            <h2>Executive Summary</h2>
            <table class="summary-table">
                <tr><td>Customer:</td><td>{customer_name}</td></tr>
                <tr><td>Assessment ID:</td><td>{assessment_id}</td></tr>
                <tr><td>Assessment Date:</td><td>{datetime.now().strftime("%Y-%m-%d")}</td></tr>
                <tr><td>Collection Mode:</td><td>{collection_mode_label}</td></tr>
                <tr><td>Overall Compliance Score:</td><td>{compliance_score}%</td></tr>
                <tr><td>Scoring Coverage:</td><td>{coverage['assessed_count']} of {coverage['total_count']} categories
                    ({coverage['assessed_weight_pct']}% of scoring weight)</td></tr>
            </table>
        </div>
{health_summary_html}
        <div class="section">
            <h2>Compliance Score</h2>
            <div class="score-card">
                <div class="score {score_class}">
                    <div class="number">{compliance_score}%</div>
                    <div class="label">Overall Compliance</div>
                </div>
            </div>{coverage_banner_html}
        </div>
{asset_scope_html}
{scoring_breakdown_html}
{domain_coverage_html}
        <div class="section">
            <h2>Infrastructure Overview</h2>
            <table>
                <tr><th>Metric</th><th>Count</th></tr>
                <tr><td>On-Prem Endpoints</td><td>{len(onprem_eps)}</td></tr>
                <tr><td>Cloud-Managed Devices (Intune)</td><td>{len(cloud_eps)}</td></tr>
                <tr><td>Active Directory / Identity Objects</td><td>{len(artifacts.ad_objects)}</td></tr>
                <tr><td>Security Policies</td><td>{len(artifacts.policies)}</td></tr>
                <tr><td>Security Events Analyzed</td><td>{len(artifacts.security_events)}</td></tr>
            </table>
        </div>
{coverage_notes_html}
"""

        if onprem_eps:
            html += f"""        <div class="section" id="sec-onprem-endpoints">
            <h2>On-Prem Endpoint Status</h2>
            {self._satisfies_badge_html(['firewall_status', 'antivirus_status', 'patch_level'], present_evidence)}
            <table>
                <tr>
                    <th>Hostname</th><th>IP Address</th><th>OS Version</th>
                    <th>Firewall</th><th>Antivirus</th><th>MDE Onboarded</th><th>Sensor Health</th>
                    <th>Also Cloud-Managed (Intune)</th>
                    <th>Installed Software</th>
                </tr>
"""
            for ep in onprem_eps:
                fw_color = 'status-good' if ep.firewall_status == 'Enabled' else ('status-warn' if ep.firewall_status == 'Partial' else 'status-bad')
                av_color = 'status-good' if ep.antivirus_status == 'Active' else 'status-bad'
                disabled_profiles = self._disabled_firewall_profiles(ep)
                fw_note = f" ({', '.join(disabled_profiles)} disabled)" if disabled_profiles else ""
                # A device merged from both planes (matched by hostname — see
                # orchestrator._merge_endpoints) carries its Intune record
                # under metadata['intune']. Surface that here so the signal
                # isn't lost just because it's reported once, not twice.
                intune = (ep.metadata or {}).get('intune')
                if intune:
                    compliant = intune.get('is_compliant')
                    enc = intune.get('is_encrypted')
                    cm_color = 'status-good' if compliant else 'status-bad'
                    enc_note = 'encrypted' if enc else ('not encrypted' if enc is False else 'encryption unknown')
                    cloud_cell = (f"<span class=\"{cm_color}\">"
                                  f"{intune.get('compliance_state', 'Unknown')} ({enc_note})</span>")
                else:
                    cloud_cell = '<span class="na">No</span>'
                html += (
                    f"                <tr><td>{ep.hostname}{self._asset_category_note(ep)}</td><td>{ep.ip_address}</td>"
                    f"<td>{self._friendly_os_version(ep.os_version)}</td>"
                    f"<td><span class=\"{fw_color}\">{ep.firewall_status or 'Unknown'}{fw_note}</span></td>"
                    f"<td><span class=\"{av_color}\">{ep.antivirus_status or 'Unknown'}</span></td>"
                    f"<td>{self._mde_onboarding_cell(ep)}</td>"
                    f"<td>{self._mde_sensor_health_cell(ep)}</td>"
                    f"<td>{cloud_cell}</td>"
                    f"<td>{self._software_cell(ep, software_href)}</td>"
                    f"</tr>\n"
                )
            html += "            </table>\n        </div>\n"

        if cloud_eps:
            html += f"""        <div class="section" id="sec-cloud-devices">
            <h2>Cloud-Managed Devices (Intune)</h2>
            {self._satisfies_badge_html(['bitlocker_key_escrow', 'cloud_realtime_malware_protection', 'cloud_firewall_status'], present_evidence)}
            <table>
                <tr>
                    <th>Hostname</th><th>OS Version</th><th>Compliance State</th>
                    <th>Encrypted</th><th>Recovery Key Escrowed</th><th>Firewall</th><th>Real-Time Protection</th>
                    <th>MDE Onboarded</th><th>Sensor Health</th>
                    <th>Management State</th><th>Ownership</th><th>Owner</th>
                    <th>Installed Software</th>
                </tr>
"""
            for ep in cloud_eps:
                meta = ep.metadata or {}
                compliant = meta.get('is_compliant')
                comp_color = 'status-good' if compliant else 'status-bad'
                enc = meta.get('is_encrypted')
                enc_color = 'status-good' if enc else 'status-warn'
                escrowed = meta.get('bitlocker_key_escrowed')
                if escrowed is True:
                    escrow_cell = f'<span class="status-good">Yes ({meta.get("bitlocker_key_count", 1)})</span>'
                elif escrowed is False:
                    escrow_cell = '<span class="status-bad">No</span>'
                elif meta.get('bitlocker_lookup_failed'):
                    escrow_cell = '<span class="status-warn">Lookup failed</span>'
                else:
                    escrow_cell = '<span class="na">Not checked</span>'

                cloud_fw = meta.get('cloud_firewall_status')
                if cloud_fw == 'Enabled':
                    fw_cell = '<span class="status-good">Enabled</span>'
                elif cloud_fw == 'Disabled':
                    fw_cell = '<span class="status-bad">Disabled</span>'
                elif cloud_fw:
                    fw_cell = f'<span class="status-warn">{cloud_fw}</span>'
                elif meta.get('cloud_firewall_lookup_failed'):
                    fw_cell = '<span class="status-warn">Lookup failed</span>'
                else:
                    fw_cell = '<span class="na">Not checked</span>'

                rtp = meta.get('defender_realtime_protection_enabled')
                sig_overdue = meta.get('defender_signature_overdue')
                if rtp is True and sig_overdue is False:
                    rtp_cell = '<span class="status-good">Active, signatures current</span>'
                elif rtp is True and sig_overdue is True:
                    rtp_cell = '<span class="status-warn">Active, signatures overdue</span>'
                elif rtp is False:
                    rtp_cell = '<span class="status-bad">Not active</span>'
                elif meta.get('defender_protection_lookup_failed'):
                    rtp_cell = '<span class="status-warn">Lookup failed</span>'
                else:
                    rtp_cell = '<span class="na">Not checked</span>'

                owner_type = (meta.get('owner_type') or '').lower()
                if owner_type == 'personal':
                    ownership_cell = '<span class="status-neutral">Personal (BYOD)</span>'
                elif owner_type == 'company':
                    ownership_cell = 'Corporate'
                else:
                    ownership_cell = '<span class="na">Unknown</span>'

                html += (
                    f"                <tr><td>{ep.hostname}{self._asset_category_note(ep)}</td><td>{self._friendly_os_version(ep.os_version)}</td>"
                    f"<td><span class=\"{comp_color}\">{meta.get('compliance_state', 'Unknown')}</span></td>"
                    f"<td><span class=\"{enc_color}\">{enc}</span></td>"
                    f"<td>{escrow_cell}</td>"
                    f"<td>{fw_cell}</td>"
                    f"<td>{rtp_cell}</td>"
                    f"<td>{self._mde_onboarding_cell(ep)}</td>"
                    f"<td>{self._mde_sensor_health_cell(ep)}</td>"
                    f"<td>{meta.get('management_state', 'Unknown')}</td>"
                    f"<td>{ownership_cell}</td>"
                    f"<td>{meta.get('owner_upn', 'Unknown')}</td>"
                    f"<td>{self._software_cell(ep, software_href)}</td></tr>\n"
                )
            html += "            </table>\n        </div>\n"

        ad_users = self._ad_users(artifacts)
        if ad_users:
            html += f"""        <div class="section" id="sec-ad-users">
            <h2>Active Directory / Identity Objects — Users</h2>
            {self._satisfies_badge_html(['mfa_registration', 'account_identification', 'privileged_role_tracking', 'auth_method_detail'], present_evidence)}
            <p style="font-size:0.88em;color:#64748b;">
                Auth Method Type reflects methods registered directly with Entra. For a user
                authenticated via a federated external identity provider, this may show as empty
                even when real MFA is enforced at that provider — it is supplementary detail, not
                a replacement for the MFA Registered column.
            </p>
            <table>
                <tr>
                    <th>Name</th><th>Source</th><th>Status</th><th>Guest</th>
                    <th>Stale</th><th>Privileged</th><th>MFA Registered</th><th>Auth Method Type</th><th>Group Memberships</th>
                </tr>
"""
            for u in ad_users:
                attrs = u.attributes or {}
                source = attrs.get('source', 'unknown')
                is_cloud = source == 'entra'
                name = attrs.get('displayName') or attrs.get('sAMAccountName') or u.distinguished_name

                if is_cloud:
                    enabled = attrs.get('accountEnabled')
                else:
                    disabled = attrs.get('disabled')
                    enabled = (not disabled) if disabled is not None else None
                status_color = 'status-good' if enabled else ('status-bad' if enabled is False else 'status-neutral')
                status_label = 'Enabled' if enabled else ('Disabled' if enabled is False else 'Unknown')

                is_guest = attrs.get('isGuest')
                guest_cell = ('Yes' if is_guest else 'No') if is_guest is not None else '<span class="na">N/A</span>'

                stale = attrs.get('isStale')
                stale_color = 'status-bad' if stale else ('status-good' if stale is False else 'status-neutral')
                stale_label = 'Yes' if stale else ('No' if stale is False else 'Unknown')

                # Privileged: True/False is a real answer either plane produced;
                # None means the lookup itself failed/wasn't attempted — shown
                # as Unknown, never silently rendered as "No".
                privileged = attrs.get('isPrivileged')
                roles = attrs.get('privilegedRoles') or []
                if privileged is True:
                    priv_color = 'status-bad'
                    priv_label = 'YES' + (f" ({', '.join(roles)})" if roles else " (privileged AD group)")
                elif privileged is False:
                    priv_color, priv_label = 'status-good', 'No'
                else:
                    priv_color, priv_label = 'status-neutral', 'Unknown'

                # MFA is a cloud-only concept today — on-prem AD has no MFA
                # signal, so it's N/A, not a false "No".
                mfa = attrs.get('isMfaRegistered')
                methods = attrs.get('mfaMethods') or []
                if not is_cloud:
                    mfa_cell = '<span class="na">N/A (on-prem)</span>'
                elif mfa is True:
                    method_note = f" ({', '.join(methods)})" if methods else ""
                    mfa_cell = f'<span class="status-good">Yes{method_note}</span>'
                elif mfa is False:
                    mfa_cell = '<span class="status-bad">No</span>'
                else:
                    mfa_cell = '<span class="status-neutral">Unknown</span>'

                # Granular auth method type/strength — supplementary to MFA
                # Registered above, never a substitute for it (see the
                # federated-identity caveat in the paragraph above this
                # table, and in entra_identity_collector.py's own docstring).
                auth_details = attrs.get('authMethodDetails') or []
                auth_lookup_failed = attrs.get('authMethodLookupFailed')
                if not is_cloud:
                    auth_cell = '<span class="na">N/A (on-prem)</span>'
                elif auth_lookup_failed:
                    auth_cell = '<span class="status-warn">Lookup failed</span>'
                elif auth_details:
                    auth_cell = ', '.join(dict.fromkeys(auth_details))
                else:
                    auth_cell = '<span class="na">None registered</span>'

                html += (
                    f"                <tr><td>{name}{self._asset_category_note(u, 'attributes')}</td><td>{'Entra ID' if is_cloud else 'On-Prem AD'}</td>"
                    f"<td><span class=\"{status_color}\">{status_label}</span></td>"
                    f"<td>{guest_cell}</td>"
                    f"<td><span class=\"{stale_color}\">{stale_label}</span></td>"
                    f"<td><span class=\"{priv_color}\">{priv_label}</span></td>"
                    f"<td>{mfa_cell}</td><td>{auth_cell}</td><td>{self._group_memberships_cell(u)}</td></tr>\n"
                )
            html += "            </table>\n        </div>\n"

        ad_groups = self._ad_groups(artifacts)
        if ad_groups:
            html += f"""        <div class="section" id="sec-ad-groups">
            <h2>Active Directory / Identity Objects — Groups</h2>
            {self._satisfies_badge_html(['guest_group_membership'], present_evidence)}
            <table>
                <tr><th>Name</th><th>Source</th><th>Description</th><th>Detail</th></tr>
"""
            for g in ad_groups:
                attrs = g.attributes or {}
                source = attrs.get('source', 'unknown')
                is_cloud = source == 'entra'
                name = attrs.get('displayName') or attrs.get('sAMAccountName') or g.distinguished_name
                desc = attrs.get('description') or '<span class="na">None</span>'
                if is_cloud:
                    role_assignable = attrs.get('roleAssignable')
                    sec_enabled = attrs.get('securityEnabled')
                    detail = (f"Security-enabled: {'Yes' if sec_enabled else 'No'}; "
                              f"Role-assignable: {'Yes' if role_assignable else 'No'}")
                else:
                    member_count = attrs.get('memberCount')
                    detail = f"{member_count} member(s)" if member_count is not None else '<span class="na">Unknown</span>'
                html += (
                    f"                <tr><td>{name}</td><td>{'Entra ID' if is_cloud else 'On-Prem AD'}</td>"
                    f"<td>{desc}</td><td>{detail}</td></tr>\n"
                )
            html += "            </table>\n        </div>\n"

        service_principals = self._service_principals(artifacts)
        if service_principals:
            high_priv_sps = [sp for sp in service_principals if (sp.attributes or {}).get('high_privilege_permissions')]
            apps_link_href = apps_href or "enterprise_apps.html"
            high_priv_rows_html = "".join(self._service_principal_row_html(sp) for sp in high_priv_sps)
            html += f"""        <div class="section" id="sec-enterprise-apps">
            <h2>Enterprise Applications</h2>
            {self._satisfies_badge_html(['enterprise_app_inventory', 'high_privilege_app_permission'], present_evidence)}
            <p style="font-size:0.92em;color:#475569;">
                {len(service_principals)} application(s)/service principal(s) registered in this
                tenant — processes acting with their own identity, not human users. The full
                inventory (including apps with no high-privilege permission) is in
                <a href="{apps_link_href}">{apps_link_href}</a>. Applications holding a
                high-privilege permission are shown directly below, since those are the ones
                most worth reviewing first.
            </p>
"""
            if high_priv_rows_html:
                html += f"""            <table>
                <tr><th>Name</th><th>App ID</th><th>Enabled</th><th>Type</th><th>Permissions</th></tr>
{high_priv_rows_html}            </table>
"""
            else:
                html += '            <p class="na">No application currently holds a high-privilege permission.</p>\n'
            html += "        </div>\n"

        intune_role_assignments = [o for o in artifacts.ad_objects if o.object_class == 'intune_role_assignment']
        if intune_role_assignments:
            html += f"""        <div class="section" id="sec-intune-rbac">
            <h2>Intune Administrative Roles</h2>
            {self._satisfies_badge_html(['intune_rbac_assignment'], present_evidence)}
            <p style="font-size:0.92em;color:#475569;">
                Who holds administrative access to Intune device management itself — distinct
                from the Entra directory roles (Global Admin, etc.) shown elsewhere in this
                report. Someone can hold no Entra admin role at all and still have full control
                over every managed device via an Intune-specific role assignment. Assigned
                principal count only; individual member names are not yet resolved.
            </p>
            <table>
                <tr><th>Assignment Name</th><th>Role</th><th>Assigned Principal Count</th></tr>
"""
            for ra in intune_role_assignments:
                attrs = ra.attributes or {}
                count = attrs.get('assigned_principal_count', 0)
                count_color = 'status-warn' if count > 0 else 'na'
                html += (
                    f"                <tr><td>{ra.distinguished_name}</td>"
                    f"<td>{attrs.get('role_name', 'Unknown')}</td>"
                    f"<td><span class=\"{count_color}\">{count}</span></td></tr>\n"
                )
            html += "            </table>\n        </div>\n"

        if artifacts.policies:
            mapped_policies = [p for p in artifacts.policies if cm.controls_for_policy(p.policy_name, p.policy_type)]
            unmapped_count = len(artifacts.policies) - len(mapped_policies)
            passing = sum(1 for p in mapped_policies if ComplianceScorer._policy_passes(p) is True)
            failing = sum(1 for p in mapped_policies if ComplianceScorer._policy_passes(p) is False)
            href = policies_href or "policies.html"
            html += f"""        <div class="section" id="sec-policy-compliance">
            <h2>Policy Compliance</h2>
            {self._satisfies_badge_html(['config_enforcement', 'time_sync', 'password_complexity_enforcement', 'password_reuse_enforcement', 'account_lockout_enforcement', 'storage_encryption_requirement', 'firewall_policy_requirement', 'malware_protection_requirement', 'patch_management_policy', 'app_protection_policy'], present_evidence)}
            <p>{len(mapped_policies)} CMMC-relevant polic{'y' if len(mapped_policies) == 1 else 'ies'} evaluated:
            <span class="status-good">{passing} passing</span>,
            <span class="{'status-bad' if failing else 'status-good'}">{failing} failing</span>.
            {f'{unmapped_count} additional polic{"y" if unmapped_count == 1 else "ies"} with no direct CMMC mapping omitted.' if unmapped_count else ''}
            See the full breakdown with CMMC control mappings in
            <a href="{href}">{href}</a>.</p>
        </div>
"""

        html += self._generate_software_summary_link_html(artifacts, present_evidence, software_href)
        html += self._generate_mde_alerts_html(artifacts, present_evidence)
        html += self._generate_mde_vulnerabilities_html(artifacts, present_evidence)
        html += self._generate_purview_compliance_html(artifacts, present_evidence)
        html += self._generate_security_events_html(artifacts, present_evidence)

        scope_items = []
        if onprem_eps:
            scope_items.append("Windows endpoint security configurations")
        if any(e.source not in _CLOUD_EVENT_SOURCES for e in artifacts.security_events):
            scope_items.append("Windows security event logging and monitoring")
        if any(e.source in _CLOUD_EVENT_SOURCES and e.source not in _MDE_EVENT_SOURCES for e in artifacts.security_events):
            scope_items.append("Entra sign-in and directory audit log review")
        if any(e.source in _MDE_EVENT_SOURCES and e.source != 'MDE Threat & Vulnerability Management' for e in artifacts.security_events):
            scope_items.append("Microsoft Defender for Endpoint alert and incident lifecycle review")
        if any(e.source == 'MDE Threat & Vulnerability Management' for e in artifacts.security_events):
            scope_items.append("Microsoft Defender for Endpoint Threat & Vulnerability Management program review")
        if any(p.policy_type == 'Local Security Policy' for p in artifacts.policies):
            scope_items.append("Local security and account lockout policy")
        if any(p.policy_type == 'Group Policy' for p in artifacts.policies):
            scope_items.append("Group Policy compliance")
        if any(p.policy_type == 'Audit Policy' for p in artifacts.policies):
            scope_items.append("Audit policy configuration")
        if any(p.policy_type == 'Conditional Access' for p in artifacts.policies):
            scope_items.append("Entra Conditional Access policy configuration")
        if any(p.policy_type == 'Intune Configuration Profile' for p in artifacts.policies):
            scope_items.append("Intune device configuration profile deployment status")
        if any(p.policy_type == 'DLP Policy' for p in artifacts.policies):
            scope_items.append("Microsoft Purview Data Loss Prevention policy configuration")
        if any(p.policy_type == 'Sensitivity Label' for p in artifacts.policies):
            scope_items.append("Microsoft Information Protection sensitivity label configuration")
        if any(p.policy_type == 'Retention Label' for p in artifacts.policies):
            scope_items.append("Microsoft Records Management retention label configuration")
        if any(p.policy_type == 'Audit Configuration' for p in artifacts.policies):
            scope_items.append("Microsoft 365 unified audit logging configuration")
        if any(p.policy_type == 'Email Security Configuration' for p in artifacts.policies):
            scope_items.append("Microsoft Defender for Office 365 email security configuration")
        if any((o.attributes or {}).get('source') == 'entra' for o in artifacts.ad_objects):
            scope_items.append("Entra ID identity and access configuration")
        if any((o.attributes or {}).get('source') != 'entra' for o in artifacts.ad_objects):
            scope_items.append("Active Directory policy implementations")
        if cloud_eps:
            scope_items.append("Intune device compliance and management status")
        if onprem_eps:
            scope_items.append("Firewall and antivirus deployment status (on-prem)")
        if not scope_items:
            scope_items.append("No collection data was available for this assessment")

        scope_html = "\n".join(f"                <li>{item}</li>" for item in scope_items)

        html += f"""
        <div class="section">
            <h2>Assessment Scope</h2>
            <p>This assessment evaluated:</p>
            <ul>
{scope_html}
            </ul>
        </div>

        <div class="footer">
            <p><strong>Assessment Disclaimer:</strong> This report is generated for compliance
            assessment purposes. Recommendations should be reviewed by qualified security
            professionals before implementation.</p>
            <p>Generated by: CMMC Artifact Toolkit | Assessment ID: {assessment_id}</p>
        </div>
    </div>
</body>
</html>"""
        return html

    # Maps each evidence_key to the anchor id of the actual report section
    # that displays it — kept here, not in control_mapping.py, since this is
    # about THIS report's layout, not CMMC semantics. Update this whenever a
    # new section is added or an evidence type moves to a different one.
    _EVIDENCE_SECTION_ANCHORS: Dict[str, str] = {
        'firewall_status': 'sec-onprem-endpoints',
        'antivirus_status': 'sec-onprem-endpoints',
        'patch_level': 'sec-onprem-endpoints',
        'installed_software': 'sec-software-inventory',
        'config_enforcement': 'sec-policy-compliance',
        'password_complexity_enforcement': 'sec-policy-compliance',
        'password_reuse_enforcement': 'sec-policy-compliance',
        'account_lockout_enforcement': 'sec-policy-compliance',
        'storage_encryption_requirement': 'sec-policy-compliance',
        'firewall_policy_requirement': 'sec-policy-compliance',
        'malware_protection_requirement': 'sec-policy-compliance',
        'patch_management_policy': 'sec-policy-compliance',
        'bitlocker_key_escrow': 'sec-cloud-devices',
        'cloud_realtime_malware_protection': 'sec-cloud-devices',
        'cloud_firewall_status': 'sec-cloud-devices',
        'time_sync': 'sec-policy-compliance',
        'audit_log_collection': 'sec-security-events',
        'audit_user_traceability': 'sec-security-events',
        'mfa_registration': 'sec-ad-users',
        'account_identification': 'sec-ad-users',
        'privileged_role_tracking': 'sec-ad-users',
        'guest_group_membership': 'sec-ad-groups',
        'enterprise_app_inventory': 'sec-enterprise-apps',
        'high_privilege_app_permission': 'sec-enterprise-apps',
        'security_alerts': 'sec-security-events',
        'device_sanitization_events': 'sec-security-events',
        'mde_alerts_lifecycle': 'sec-mde-alerts',
        'mde_attack_detection': 'sec-mde-alerts',
        'mde_unauthorized_use_detection': 'sec-mde-alerts',
        'mde_incident_handling': 'sec-mde-alerts',
        'mde_incident_reporting': 'sec-mde-alerts',
        'mde_vulnerability_findings': 'sec-mde-vulnerabilities',
        'auth_method_detail': 'sec-ad-users',
        'intune_rbac_assignment': 'sec-intune-rbac',
        'app_protection_policy': 'sec-policy-compliance',
    }

    def _present_evidence_keys(self, artifacts: Any, onprem_eps: List, cloud_eps: List, ad_users: List) -> List[str]:
        """Determine which control_mapping.EVIDENCE_MAP keys have real data
        in THIS specific report — not which evidence types the tool
        theoretically supports, but which ones actually fired this run. A
        cloud-only tenant shouldn't claim firewall-status evidence just
        because the on-prem collector exists in the codebase somewhere.

        To add a new evidence type later: add its detection line here, and
        one EvidenceMapping entry in control_mapping.py. Nothing else needs
        to change for it to appear in the domain coverage nav and section
        badges.
        """
        present = []

        if any(getattr(u, 'attributes', {}).get('isMfaRegistered') is not None for u in ad_users):
            present.append('mfa_registration')
        elif any(p.policy_type == 'Conditional Access' for p in artifacts.policies):
            present.append('mfa_registration')

        if any(p.policy_type == 'Time Synchronization' for p in artifacts.policies):
            present.append('time_sync')

        if any(self._software_list(ep) for ep in artifacts.endpoints):
            present.append('installed_software')

        if any(p.policy_type in ('UAC (Local Policy)', 'Local Security Policy', 'Intune Configuration Profile',
                                  'Intune Compliance Policy')
               for p in artifacts.policies):
            present.append('config_enforcement')

        # More specific than the generic config_enforcement bucket above —
        # these particular settings map to their own named CMMC practices
        # (IA.L2-3.5.7/3.5.8, AC.L2-3.1.8) rather than the generic
        # CM.L2-3.4.2 "configuration enforcement" catch-all. A policy can
        # legitimately support both the specific and the generic practice
        # at once — this isn't either/or.
        if any(p.policy_name in ('MinimumPasswordLength', 'PasswordComplexity') for p in artifacts.policies):
            present.append('password_complexity_enforcement')
        if any(p.policy_name == 'PasswordHistorySize' for p in artifacts.policies):
            present.append('password_reuse_enforcement')
        if any(p.policy_name == 'LockoutBadCount' for p in artifacts.policies):
            present.append('account_lockout_enforcement')

        # Intune compliance-policy-specific requirements (cloud-only
        # concepts with no on-prem equivalent policy_name to reuse).
        if any(p.policy_name == 'StorageRequireEncryption' for p in artifacts.policies):
            present.append('storage_encryption_requirement')
        if any(p.policy_name == 'ActiveFirewallRequired' for p in artifacts.policies):
            present.append('firewall_policy_requirement')
        if any(p.policy_name in ('DefenderEnabled', 'RealTimeProtectionRequired') for p in artifacts.policies):
            present.append('malware_protection_requirement')
        if any(p.policy_type == 'Intune Update Ring' for p in artifacts.policies):
            present.append('patch_management_policy')
        if any((ep.metadata or {}).get('bitlocker_key_escrowed') is not None for ep in artifacts.endpoints):
            present.append('bitlocker_key_escrow')
        if any((ep.metadata or {}).get('defender_realtime_protection_enabled') is not None for ep in artifacts.endpoints):
            present.append('cloud_realtime_malware_protection')
        if any((ep.metadata or {}).get('cloud_firewall_status') is not None for ep in artifacts.endpoints):
            present.append('cloud_firewall_status')

        if artifacts.security_events:
            present.append('audit_log_collection')

        if any(e.user for e in artifacts.security_events):
            present.append('audit_user_traceability')

        if any(ep.antivirus_status is not None for ep in onprem_eps):
            present.append('antivirus_status')

        if any(ep.installed_updates for ep in onprem_eps):
            present.append('patch_level')

        if ad_users:
            present.append('account_identification')

        if onprem_eps:
            present.append('firewall_status')

        if any(getattr(u, 'attributes', {}).get('isPrivileged') is not None for u in ad_users):
            present.append('privileged_role_tracking')

        if any(getattr(u, 'attributes', {}).get('isGuest') is not None for u in ad_users):
            present.append('guest_group_membership')

        if any(o.object_class == 'service_principal' for o in artifacts.ad_objects):
            present.append('enterprise_app_inventory')

        if any((o.attributes or {}).get('high_privilege_permissions') for o in artifacts.ad_objects
               if o.object_class == 'service_principal'):
            present.append('high_privilege_app_permission')

        if any(e.source == 'Microsoft Graph Security Alerts' for e in artifacts.security_events):
            present.append('security_alerts')

        if any(e.source == 'Intune Device Sanitization Events' for e in artifacts.security_events):
            present.append('device_sanitization_events')

        if any(getattr(u, 'attributes', {}).get('weakestAuthMethodTier') is not None for u in ad_users):
            present.append('auth_method_detail')

        if any(o.object_class == 'intune_role_assignment' for o in artifacts.ad_objects):
            present.append('intune_rbac_assignment')

        if any(p.policy_type == 'Intune App Protection Policy' for p in artifacts.policies):
            present.append('app_protection_policy')

        # MDE Alerts & Incidents — dedicated evidence keys for the alert
        # lifecycle and incident handling sections. Distinguished by source
        # name so they don't false-trigger from Graph Security Alerts.
        has_mde_alerts = any(e.source == 'Microsoft Defender for Endpoint Alerts' for e in artifacts.security_events)
        has_mde_incidents = any(e.source == 'MDE Incidents' for e in artifacts.security_events)
        if has_mde_alerts or has_mde_incidents:
            present.append('mde_alerts_lifecycle')
            present.append('mde_attack_detection')
            present.append('mde_unauthorized_use_detection')
            present.append('mde_incident_handling')
        if has_mde_incidents:
            present.append('mde_incident_reporting')

        # MDE TVM — vulnerability management program evidence
        if any(e.source == 'MDE Threat & Vulnerability Management' for e in artifacts.security_events):
            present.append('mde_vulnerability_findings')

        # ── Purview / Defender for Office 365 ───────────────────────────
        if any(p.policy_type == 'DLP Policy' for p in artifacts.policies):
            present.append('dlp_policies')
        if any(p.policy_type == 'Sensitivity Label' for p in artifacts.policies):
            present.append('sensitivity_labels')
            # Encryption-bearing labels are a separate evidence key (they
            # support data-in-transit and data-at-rest practices)
            if any(p.policy_type == 'Sensitivity Label' and
                   p.description and 'protection enabled' in (p.description or '').lower()
                   for p in artifacts.policies):
                present.append('sensitivity_label_encryption')
        if any(p.policy_type == 'Retention Label' for p in artifacts.policies):
            present.append('retention_labels')
        if any(p.policy_type == 'Audit Configuration' and p.status == 'Enabled'
               for p in artifacts.policies):
            present.append('unified_audit_logging')
        if any(p.policy_type == 'Email Security Configuration' for p in artifacts.policies):
            present.append('defender_office_365')

        return present

    def _build_asset_scope_html(self, scope_result: Optional[Any]) -> str:
        """CMMC Assessment Scope disclosure — placed right after the score,
        before the scoring breakdown, mirroring the real CMMC methodology:
        scope determination comes first, and everything else (which assets
        get assessed, how) follows from it. Renders nothing at all if no
        asset_scope was configured for this tenant (e.g. a GCC High client
        whose entire environment is genuinely in scope) — nothing to
        disclose in that case, not an empty/padded section.
        """
        if scope_result is None:
            return ""

        total_seen = scope_result.total_endpoints_seen + scope_result.total_users_seen
        total_excluded = len(scope_result.excluded_endpoints) + len(scope_result.excluded_users)
        total_documented = len(scope_result.documented_endpoints) + len(scope_result.documented_users)
        total_assessed = total_seen - total_excluded  # documented items are kept, just not scored

        rows = []
        for hostname, exc in sorted(scope_result.documented_endpoints.items()):
            rows.append(
                f"                <tr><td>{hostname}</td><td>Device</td>"
                f"<td>{exc.category.value.upper()}</td><td>{exc.reason}</td></tr>\n"
            )
        for identifier, exc in sorted(scope_result.documented_users.items()):
            rows.append(
                f"                <tr><td>{identifier}</td><td>User</td>"
                f"<td>{exc.category.value.upper()}</td><td>{exc.reason}</td></tr>\n"
            )
        for hostname in sorted(scope_result.excluded_endpoints):
            rows.append(
                f"                <tr><td>{hostname}</td><td>Device</td>"
                f"<td>OUT OF SCOPE</td><td class=\"na\">Excluded from this report entirely</td></tr>\n"
            )
        for identifier in sorted(scope_result.excluded_users):
            rows.append(
                f"                <tr><td>{identifier}</td><td>User</td>"
                f"<td>OUT OF SCOPE</td><td class=\"na\">Excluded from this report entirely</td></tr>\n"
            )

        table_html = ""
        if rows:
            table_html = f"""            <table>
                <tr><th>Identifier</th><th>Type</th><th>Category</th><th>Reason</th></tr>
{"".join(rows)}
            </table>
"""

        drift_html = ""
        if scope_result.unmatched_exceptions:
            items = "".join(
                f"<li>{exc.identifier_type}: {exc.identifier} (declared as {exc.category.value}) — "
                f"never matched a collected device/user this run</li>"
                for exc in scope_result.unmatched_exceptions
            )
            drift_html = (
                '<div class="alert-critical"><strong>Possible config drift:</strong> the following '
                'asset_scope exceptions were declared but never matched anything actually collected '
                'this run — check for typos, renamed devices, or accounts that no longer exist.'
                f'<ul>{items}</ul></div>'
            )

        return f"""        <div class="section" id="sec-asset-scope">
            <h2>CMMC Assessment Scope</h2>
            <p style="font-size:0.92em;color:#475569;">
                Per the CMMC Level 2 Assessment Guide's asset categorization: CUI Assets and
                Security Protection Assets are fully assessed against all applicable practices;
                Contractor Risk Managed Assets and Specialized Assets are documented here but
                excluded from scoring; Out-of-Scope Assets are excluded entirely and do not
                appear anywhere else in this report.
            </p>
            <table class="summary-table">
                <tr><td>Total devices/users found:</td><td>{total_seen}</td></tr>
                <tr><td>Fully assessed (CUI Asset / SPA):</td><td>{total_assessed}</td></tr>
                <tr><td>Documented, not assessed (CRMA / Specialized):</td><td>{total_documented}</td></tr>
                <tr><td>Excluded (Out-of-Scope):</td><td>{total_excluded}</td></tr>
            </table>
{table_html}{drift_html}
        </div>
"""

    @staticmethod
    def _asset_category_note(obj: Any, attr_source: str = "metadata") -> str:
        """Small inline note appended next to a hostname/name in the
        existing device/user tables, so a CRMA/Specialized item is visibly
        flagged right where it's shown, not only in the separate CMMC
        Assessment Scope section. Empty string for anything not tagged
        (the default CUI Asset/SPA case — no visual noise for the common
        case)."""
        source = getattr(obj, attr_source, None) or {}
        category = source.get('asset_category')
        if not category:
            return ""
        return f' <span class="badge supporting">{category.upper()}</span>'

    def _build_collection_health_summary_html(self, health_log: List[Any], health_href: Optional[str]) -> str:
        """Short, ALWAYS-rendered summary near the top of the main report —
        unlike every other optional section in this report, this one must
        never be silently absent, because its entire job is answering "did
        anything go wrong during collection." A missing section would be
        ambiguous: does that mean nothing broke, or that this feature isn't
        running at all? Always showing at least "no issues" removes that
        ambiguity.

        Deliberately a short pointer to the standalone health page, not the
        full log inline — the same reasoning as the software inventory:
        this can grow long, and updating it shouldn't require touching the
        main compliance report.
        """
        href = health_href or "collection_health.html"
        if not health_log:
            return f"""
        <div class="section">
            <p style="font-size:0.9em;color:#475569;">
                <span class="status-good">No collection issues this run.</span>
                See the <a href="{href}">collection health log</a> for details on what was checked.
            </p>
        </div>"""

        errors = sum(1 for e in health_log if e.level == 'ERROR')
        warnings = sum(1 for e in health_log if e.level == 'WARNING')
        parts = []
        if errors:
            parts.append(f"{errors} error(s)")
        if warnings:
            parts.append(f"{warnings} warning(s)")
        summary = ", ".join(parts)
        alert_class = "alert-critical" if errors else "recommendation"
        return f"""
        <div class="section">
            <div class="{alert_class}">
                <strong>Collection Health:</strong> {summary} logged during this run —
                see the <a href="{href}">full collection health log</a> for exactly what and why.
                A warning or error here means some evidence in this report may be incomplete;
                it does not necessarily mean the underlying environment has a security gap.
            </div>
        </div>"""

    @staticmethod
    def _collapse_repeated_health_entries(health_log: List[Any]) -> List[tuple]:
        """Group near-identical health log entries — the same per-user or
        per-device warning repeated across many items, differing only in an
        embedded GUID (a user id, a device id) — so a large tenant's health
        page doesn't balloon into hundreds of nearly-identical rows. A real
        example from this project's own pilot: 5 separate rows, one per
        user, all reading "Could not fetch authentication method detail
        for user <guid>: 403 ...". At Tenguard's scale (5 users) that's
        already 5 rows; at a real MSP client's scale (hundreds of users)
        the exact same one real problem would otherwise render as hundreds
        of rows.

        GUID-shaped tokens are replaced with a placeholder before grouping,
        since that's the actual variable part in every real per-item
        warning this project logs today. Returns (representative_entry,
        total_count) tuples — the representative is the earliest
        occurrence, consistent with showing when a recurring problem
        first appeared.
        """
        import re
        guid_pattern = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', re.IGNORECASE)

        groups: Dict[tuple, List] = {}
        order: List[tuple] = []
        for e in health_log:
            normalized_msg = guid_pattern.sub('<id>', e.message)
            key = (e.source, e.level, normalized_msg)
            if key not in groups:
                groups[key] = []
                order.append(key)
            groups[key].append(e)

        return [(groups[key][0], len(groups[key])) for key in order]

    def _generate_collection_health_page(self, health_log: List[Any], customer_name: Optional[str],
                                          assessment_id: Optional[str], back_href: str) -> str:
        """Standalone page listing every WARNING/ERROR logged during this
        tenant's collection run — the actual fix for "these things were
        only ever visible in the PowerShell console." Always generated,
        even with zero entries (see _build_collection_health_summary_html
        for why an always-present page matters here specifically)."""
        customer_name = customer_name or "Unnamed Customer"
        assessment_id = assessment_id or "CMMC-" + datetime.now().strftime("%Y%m%d%H%M%S")

        if not health_log:
            body = ('<p><span class="status-good">No warnings or errors were logged during this '
                    'collection run.</span></p>')
        else:
            by_source: Dict[str, int] = {}
            for e in health_log:
                src = CollectionHealthRecorder.readable_source(e.source)
                by_source[src] = by_source.get(src, 0) + 1
            source_rows = "".join(
                f"                <tr><td>{src}</td><td>{count}</td></tr>\n"
                for src, count in sorted(by_source.items(), key=lambda kv: -kv[1])
            )
            collapsed = self._collapse_repeated_health_entries(health_log)
            entry_rows = []
            # Errors first, then warnings, each newest-first — the thing
            # most likely to need attention should be easiest to find.
            for e, count in sorted(collapsed, key=lambda item: (item[0].level != 'ERROR', item[0].timestamp), reverse=False):
                level_color = 'status-bad' if e.level == 'ERROR' else 'status-warn'
                src = CollectionHealthRecorder.readable_source(e.source)
                repeat_note = f' <span class="na">(×{count - 1} more similar)</span>' if count > 1 else ""
                entry_rows.append(
                    f"                <tr><td>{e.timestamp}</td>"
                    f"<td><span class=\"{level_color}\">{e.level}</span></td>"
                    f"<td>{src}</td><td>{e.message}{repeat_note}</td></tr>\n"
                )
            body = f"""            <p>{len(health_log)} entr{'y' if len(health_log) == 1 else 'ies'} logged during this run.</p>
            <table>
                <tr><th>Source</th><th>Count</th></tr>
{source_rows}
            </table>
            <table>
                <tr><th>Timestamp</th><th>Level</th><th>Source</th><th>Message</th></tr>
{"".join(entry_rows)}
            </table>"""

        return f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Collection Health — {customer_name}</title>
    <style>{_BASE_CSS}</style>
</head>
<body>
    <div class="header">
        <h1>Collection Health Log</h1>
        <div class="subtitle">{customer_name} — {assessment_id}</div>
    </div>
    <div class="content">
        <p class="back-link"><a href="{back_href}">&larr; Back to main compliance report</a></p>
        <div class="section" id="sec-collection-health">
            <h2>Warnings &amp; Errors During Collection</h2>
            <p style="font-size:0.9em;color:#475569;">
                Every warning or error any collector logged during this run — the same
                information previously visible only in the PowerShell console. A warning or
                error here means some piece of evidence may be missing or incomplete; it does
                not by itself mean the environment has a security problem.
            </p>
{body}
        </div>
        <p class="back-link"><a href="{back_href}">&larr; Back to main compliance report</a></p>
    </div>
</body>
</html>"""

    def _build_scoring_breakdown_html(self, artifacts: Any) -> str:
        """Show the actual math behind the overall score — every category,
        its weight, its individual score (or N/A), and its weighted
        contribution. Previously this data was computed every run (visible
        in the console output) but never shown in the report at all — a
        client or assessor seeing only the final percentage has no way to
        verify or even understand how it was derived, which is a real
        problem the moment anyone asks "how did you get this number?"
        """
        scores = ComplianceScorer._all_dimension_scores(artifacts)
        weights = ComplianceScorer.SCORE_WEIGHTS
        descriptions = ComplianceScorer.DIMENSION_DESCRIPTIONS
        total_weight = sum(weights.values())
        applicable_weight = sum(weights[d] for d, s in scores.items() if s is not None)

        rows = []
        for dim, weight in weights.items():
            score = scores.get(dim)
            label = dim.replace('_', ' ').title()
            desc = descriptions.get(dim, '')
            if score is None:
                score_cell = '<span class="na">N/A — no applicable data</span>'
                contribution_cell = '<span class="na">excluded from calculation</span>'
            else:
                score_color = 'status-good' if score >= 80 else ('status-warn' if score >= 60 else 'status-bad')
                # Contribution shown as % of the FINAL score this category is
                # responsible for, i.e. its share of the applicable weight —
                # matches how calculate_overall_score actually renormalizes,
                # rather than showing a share of the full 100-point scale
                # that would be wrong whenever coverage is incomplete.
                share_of_applicable = (weight / applicable_weight * 100) if applicable_weight else 0
                score_cell = f'<span class="{score_color}">{score}/100</span>'
                contribution_cell = f'{share_of_applicable:.0f}% of final score'
            rows.append(
                f"                <tr><td>{label}</td><td>{weight}</td>"
                f"<td>{score_cell}</td><td>{contribution_cell}</td>"
                f"<td style=\"font-size:0.88em;color:#475569;\">{desc}</td></tr>\n"
            )

        note = ""
        if applicable_weight < total_weight:
            note = (
                f'<p style="font-size:0.88em;color:#64748b;margin-top:10px;">'
                f'Only categories with applicable data count toward the score — the weights '
                f'above are renormalized across those {applicable_weight} of {total_weight} '
                f'total weight points, not the full scale. This is why a tenant assessed on '
                f'fewer categories can still show a high score: see the Scoring Coverage figure '
                f'above for how much of the framework that represents.</p>'
            )

        return f"""        <div class="section">
            <h2>Scoring Breakdown</h2>
            <p style="font-size:0.92em;color:#475569;">
                The overall score is a weighted average across the six categories below.
                Each category is scored 0-100 independently; categories with no applicable
                data are excluded from the average entirely rather than counted as a failure.
            </p>
            <table>
                <tr><th>Category</th><th>Weight</th><th>Score</th><th>Share of Final Score</th><th>What It Measures</th></tr>
{"".join(rows)}
            </table>
            {note}
        </div>
"""

    def _build_domain_coverage_html(self, present_evidence_keys: List[str]) -> str:
        """Render the domain-family navigation section — the "sheets" view.
        Only domains with at least one practice actually evidenced in this
        report appear; a domain this toolkit collects nothing for (e.g. MP,
        PE, PS) is correctly absent rather than shown empty or padded out.

        Each evidence line links to the actual section that displays it
        (via _EVIDENCE_SECTION_ANCHORS), not a generic per-domain anchor —
        several existing sections span more than one domain's worth of
        evidence at once (the endpoint table alone covers SC, SI, and CM),
        so a single "domain anchor" wouldn't correctly point anywhere.
        """
        coverage = cm.domain_coverage(present_evidence_keys)
        if not coverage:
            return ""

        # Reverse-lookup: for a given practice+evidence label, find which
        # evidence_key produced it, so we can look up its section anchor.
        label_to_key = {ev.label: ev.evidence_key for ev in cm.EVIDENCE_MAP}

        sections = []
        for domain, entries in coverage.items():
            items = []
            for entry in entries:
                practice = entry["practice"]
                has_supporting = any(conf == cm.Confidence.SUPPORTING for _, conf in entry["evidence"])
                badge_class = "supporting" if has_supporting else "direct"
                evidence_links = []
                for label, _ in entry["evidence"]:
                    key = label_to_key.get(label)
                    anchor = self._EVIDENCE_SECTION_ANCHORS.get(key, "")
                    if anchor:
                        evidence_links.append(f'<a href="#{anchor}">{label}</a>')
                    else:
                        evidence_links.append(label)
                items.append(
                    f'<li><span class="badge {badge_class}">{practice.practice_id}</span> '
                    f'{practice.short_name} — {"; ".join(evidence_links)}</li>'
                )
            sections.append(
                f'<li><strong>{domain} — {cm.DOMAIN_NAMES[domain]}</strong>'
                f'<ul>{"".join(items)}</ul></li>'
            )

        return f"""
        <div class="section domain-nav">
            <h3>Practices Evidenced in This Assessment</h3>
            <p class="confidence-key">
                <span class="badge direct">Direct</span> = evidence maps one-to-one to the practice's
                assessment objective &nbsp;&nbsp;
                <span class="badge supporting">Supporting</span> = real, relevant evidence that
                partially — not fully — satisfies the practice
            </p>
            <ul>
{"".join(sections)}
            </ul>
        </div>"""

    @staticmethod
    def _satisfies_badge_html(evidence_keys: List[str], present_evidence_keys: List[str]) -> str:
        """Render the "Satisfies:" badge line shown under a section heading.
        Filters to only the keys actually present in this report, so a
        badge never claims coverage the data doesn't back up.

        A practice's badge is DIRECT if any active evidence mapped to it is
        DIRECT, otherwise SUPPORTING — i.e. shown at the best confidence
        level the evidence actually present in this report can support.
        """
        active_keys = [k for k in evidence_keys if k in present_evidence_keys]
        if not active_keys:
            return ""

        practice_confidence: Dict[str, cm.Confidence] = {}
        for key in active_keys:
            ev = cm.get_evidence(key)
            for pid in ev.practice_ids:
                if practice_confidence.get(pid) != cm.Confidence.DIRECT:
                    practice_confidence[pid] = ev.confidence

        if not practice_confidence:
            return ""
        badges = "".join(
            f'<span class="badge {conf.value}">{pid}</span>'
            for pid, conf in sorted(practice_confidence.items())
        )
        return f'<div class="control-badges">Satisfies: {badges}</div>'

    def _software_inventory_data(self, artifacts: Any) -> tuple:
        """Shared computation for both the main report's short summary and
        the standalone software-inventory page, so the two can never
        disagree about counts or which devices are missing and why.

        Returns (grouped, by_status, owner_type_by_hostname):
          grouped   — {(name, version, publisher): [hostnames]}, deduplicated
          by_status — {status: [hostnames]} for every non-'ok' endpoint,
                      grouped by _software_status
          owner_type_by_hostname — {hostname: 'company'/'personal'/None},
                      used to give a specific, real explanation (rather
                      than a generic one) when a device's software
                      inventory is confirmed empty because it's a
                      personally-owned (BYOD) device — Intune deliberately
                      restricts app-inventory collection there for user
                      privacy, confirmed against a real tenant where the
                      one Corporate-owned device had real data and three
                      Personal-owned devices all showed a genuine (not
                      failed) empty inventory.
        """
        grouped: Dict[tuple, List[str]] = {}
        owner_type_by_hostname: Dict[str, str] = {}
        for ep in artifacts.endpoints:
            for s in self._software_list(ep):
                key = (s.get('name', 'Unknown'), s.get('version') or '', s.get('publisher') or '')
                grouped.setdefault(key, []).append(ep.hostname)
            owner_type = (ep.metadata or {}).get('owner_type')
            if owner_type:
                owner_type_by_hostname[ep.hostname] = owner_type.lower()

        by_status: Dict[str, List[str]] = {}
        for ep in artifacts.endpoints:
            status = self._software_status(ep)
            if status != 'ok':
                by_status.setdefault(status, []).append(ep.hostname)

        return grouped, by_status, owner_type_by_hostname

    @staticmethod
    def _software_status_notes_html(by_status: Dict[str, List[str]],
                                     owner_type_by_hostname: Optional[Dict[str, str]] = None) -> str:
        """Explain any device NOT contributing to the software inventory,
        grouped by why — so a client/assessor (or you, six months from now)
        doesn't have to guess whether "only one device shows software" is a
        bug or a real device state.

        The 'empty_confirmed' bucket is split by device ownership: a
        personally-owned (BYOD) device showing a confirmed-empty inventory
        has a specific, real, structural explanation (Intune's own privacy
        restriction on app-inventory collection for personal devices) —
        distinct from a company-owned device that simply hasn't completed
        its inventory sync yet. Giving the real reason instead of a generic
        one for BYOD devices avoids implying there's a fix to chase.
        """
        owner_type_by_hostname = owner_type_by_hostname or {}
        status_notes = []
        if by_status.get('failed'):
            status_notes.append(
                f"<li><strong>Collection failed</strong> for: {', '.join(sorted(by_status['failed']))}. "
                f"The collector's Graph/PowerShell call errored for these devices — check the "
                f"collection console log for the specific error.</li>"
            )
        if by_status.get('empty_confirmed'):
            empty_hosts = by_status['empty_confirmed']
            personal_hosts = sorted(h for h in empty_hosts if owner_type_by_hostname.get(h) == 'personal')
            other_hosts = sorted(h for h in empty_hosts if owner_type_by_hostname.get(h) != 'personal')
            if personal_hosts:
                status_notes.append(
                    f"<li><strong>Confirmed empty (personally-owned/BYOD)</strong> for: "
                    f"{', '.join(personal_hosts)}. Intune deliberately restricts app-inventory "
                    f"collection on personally-owned devices to protect user privacy, generally "
                    f"limiting it to company-deployed apps only — this is expected BYOD behavior, "
                    f"not a collection gap or something to fix.</li>"
                )
            if other_hosts:
                # PILOT FINDING (real, confirmed via external review): this
                # wording used to assert "a real device state, not a
                # collection error" as settled fact. But a real device
                # (ROYEPC, now Corporate-owned) demonstrably had ~100
                # packages installed via an on-prem scan the SAME evening,
                # while its separate Intune cloud record showed empty —
                # meaning "the API call succeeded" does NOT actually prove
                # "the device genuinely has no software." Softened to be
                # honest about what's actually known (the call didn't
                # error) versus what's genuinely uncertain (why the result
                # was empty).
                status_notes.append(
                    f"<li><strong>No software reported</strong> for: {', '.join(other_hosts)}. "
                    f"The Graph call itself succeeded (this is not a collector error), but "
                    f"Intune returned no inventoried software for these device(s). This does "
                    f"NOT necessarily mean the device has no software installed — it may "
                    f"reflect a pending or incomplete app-inventory sync, a device that hasn't "
                    f"checked in recently enough for that specific data, or another gap this "
                    f"tool cannot distinguish from Graph's response alone. Treat this as "
                    f"\"no data currently available,\" not as confirmed proof the device has "
                    f"no installed software.</li>"
                )
        if by_status.get('not_attempted'):
            status_notes.append(
                f"<li><strong>Not attempted</strong> for: {', '.join(sorted(by_status['not_attempted']))}.</li>"
            )
        if not status_notes:
            return ""
        return (
            '<div class="recommendation"><strong>Devices not contributing to the inventory above, and why:</strong>'
            f'<ul>{"".join(status_notes)}</ul></div>'
        )

    @staticmethod
    def _software_table_rows_html(grouped: Dict[tuple, List[str]]) -> str:
        na_span = '<span class="na">N/A</span>'
        unknown_span = '<span class="na">Unknown</span>'
        rows = []
        for (name, version, publisher), hosts in sorted(grouped.items(), key=lambda kv: kv[0][0].lower()):
            unique_hosts = sorted(set(hosts))
            ver_cell = version or na_span
            pub_cell = publisher or unknown_span
            host_list = ', '.join(unique_hosts)
            rows.append(
                f"                <tr><td>{name}</td><td>{ver_cell}</td>"
                f"<td>{pub_cell}</td>"
                f"<td>{host_list}</td></tr>\n"
            )
        return "".join(rows)

    def _generate_software_summary_link_html(self, artifacts: Any, present_evidence: List[str],
                                              software_href: Optional[str]) -> str:
        """Short in-main-report summary: counts, the "why is a device
        missing" disclosure (kept inline since it's short and directly
        answers a real question), and a link out to the standalone page
        that holds the full, potentially very long table. Previously the
        full table lived inline here too — moved out because it will only
        keep growing as more devices/software get collected, and updating
        the software list shouldn't require regenerating the whole
        compliance report.

        PILOT FINDING (real, confirmed via external review): the summary
        count line used to read "98 unique software package(s) across 4
        endpoint(s)" — technically true, but misleading when the
        disclosure directly below it says three of those four contributed
        nothing. A reader skimming just the count line would assume
        software was actually found across all 4 devices. Now states how
        many endpoints actually CONTRIBUTED software, not just the total
        endpoint count, so the two lines never contradict each other.
        """
        if 'installed_software' not in present_evidence:
            return ""

        grouped, by_status, owner_type_by_hostname = self._software_inventory_data(artifacts)
        if not grouped:
            return ""

        contributing_hosts = set()
        for hosts in grouped.values():
            contributing_hosts.update(hosts)

        badge = self._satisfies_badge_html(['installed_software'], present_evidence)
        notes_html = self._software_status_notes_html(by_status, owner_type_by_hostname)
        href = software_href or "software_inventory.html"
        return f"""        <div class="section" id="sec-software-inventory">
            <h2>Installed Software Inventory</h2>
            {badge}
            <p>{len(grouped)} unique software package(s) found on {len(contributing_hosts)} of
            {len(artifacts.endpoints)} endpoint(s) —
            see the full list in <a href="{href}">{href}</a>.</p>
            {notes_html}
        </div>
"""

    def _generate_software_inventory_page(self, artifacts: Any, customer_name: Optional[str],
                                           assessment_id: Optional[str], back_href: str) -> str:
        """The standalone software-inventory page itself — a complete,
        self-contained HTML document (same shared stylesheet as the main
        report) so it can be regenerated and updated independently without
        touching the main compliance report at all."""
        grouped, by_status, owner_type_by_hostname = self._software_inventory_data(artifacts)
        rows_html = self._software_table_rows_html(grouped)
        notes_html = self._software_status_notes_html(by_status, owner_type_by_hostname)
        customer_name = customer_name or "Unnamed Customer"
        assessment_id = assessment_id or "CMMC-" + datetime.now().strftime("%Y%m%d%H%M%S")

        contributing_hosts = set()
        for hosts in grouped.values():
            contributing_hosts.update(hosts)

        return f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Installed Software Inventory — {customer_name}</title>
    <style>{_BASE_CSS}</style>
</head>
<body>
    <div class="header">
        <h1>Installed Software Inventory</h1>
        <div class="subtitle">{customer_name} — {assessment_id}</div>
    </div>
    <div class="content">
        <p class="back-link"><a href="{back_href}">&larr; Back to main compliance report</a></p>
        <div class="section" id="sec-software-inventory-table">
            <h2>Software Packages</h2>
            <p>{len(grouped)} unique software package(s) found on {len(contributing_hosts)} of
            {len(artifacts.endpoints)} endpoint(s).</p>
            <table>
                <tr><th>Name</th><th>Version</th><th>Publisher</th><th>Found On</th></tr>
{rows_html}
            </table>
            {notes_html}
        </div>
        <p class="back-link"><a href="{back_href}">&larr; Back to main compliance report</a></p>
    </div>
</body>
</html>"""

    @staticmethod
    def _service_principal_row_html(sp: Any) -> str:
        """One Enterprise Applications table row — shared between the
        main report's high-privilege-only inline table and the standalone
        full-inventory page, so the two can never render a service
        principal differently."""
        attrs = sp.attributes or {}
        enabled = attrs.get('account_enabled')
        enabled_color = 'status-good' if enabled else 'status-warn'
        grant_failed = attrs.get('permission_lookup_failed')
        permission_names = attrs.get('permission_names') or []
        high_priv = attrs.get('high_privilege_permissions') or []
        if grant_failed:
            grant_cell = '<span class="status-warn">Lookup failed</span>'
        elif permission_names:
            hp_badge = ' <span class="badge supporting">HIGH PRIVILEGE</span>'
            items = "".join(
                f"<li>{p}{hp_badge if p in high_priv else ''}</li>"
                for p in sorted(permission_names)
            )
            grant_cell = (
                f'<details><summary>{len(permission_names)} permission(s)'
                f'{" — includes high-privilege" if high_priv else ""}</summary>'
                f'<ul style="margin:6px 0 0 18px;font-size:0.85em;max-height:150px;'
                f'overflow-y:auto;">{items}</ul></details>'
            )
        else:
            grant_cell = '<span class="na">None</span>'
        return (
            f"                <tr><td>{sp.distinguished_name}</td>"
            f"<td style=\"font-size:0.85em;color:#64748b;\">{attrs.get('app_id', 'Unknown')}</td>"
            f"<td><span class=\"{enabled_color}\">{enabled}</span></td>"
            f"<td>{attrs.get('service_principal_type', 'Unknown')}</td>"
            f"<td>{grant_cell}</td></tr>\n"
        )

    def _generate_enterprise_apps_page(self, artifacts: Any, customer_name: Optional[str],
                                        assessment_id: Optional[str], back_href: str) -> str:
        """The standalone Enterprise Applications page — same pattern as
        the software inventory page. Built specifically because a real
        pilot showed a 287-application tenant rendering ~30,000 of the
        main report's ~46,000 characters just for this one table — the
        main report now shows only the high-privilege subset inline, with
        the full inventory living here instead."""
        service_principals = self._service_principals(artifacts)
        rows_html = "".join(self._service_principal_row_html(sp) for sp in service_principals)
        customer_name = customer_name or "Unnamed Customer"
        assessment_id = assessment_id or "CMMC-" + datetime.now().strftime("%Y%m%d%H%M%S")

        return f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Enterprise Applications — {customer_name}</title>
    <style>{_BASE_CSS}</style>
</head>
<body>
    <div class="header">
        <h1>Enterprise Applications</h1>
        <div class="subtitle">{customer_name} — {assessment_id}</div>
    </div>
    <div class="content">
        <p class="back-link"><a href="{back_href}">&larr; Back to main compliance report</a></p>
        <div class="section" id="sec-enterprise-apps-table">
            <h2>Registered Applications / Service Principals</h2>
            <p>{len(service_principals)} application(s)/service principal(s) registered in this
            tenant — processes acting with their own identity, not human users.</p>
            <table>
                <tr><th>Name</th><th>App ID</th><th>Enabled</th><th>Type</th><th>Permissions</th></tr>
{rows_html}
            </table>
        </div>
        <p class="back-link"><a href="{back_href}">&larr; Back to main compliance report</a></p>
    </div>
</body>
</html>"""

    def _generate_policy_compliance_page(self, artifacts: Any, customer_name: Optional[str],
                                          assessment_id: Optional[str], back_href: str) -> str:
        """Standalone policy compliance page — shows every CMMC-mapped policy
        with its status, current value, and which CMMC controls it satisfies
        or supports. Policies with no CMMC mapping are omitted entirely.
        Moved out of the main report because the policy list can be very long
        (dozens to hundreds of entries for a well-configured tenant)."""
        customer_name = customer_name or "Unnamed Customer"
        assessment_id = assessment_id or "CMMC-" + datetime.now().strftime("%Y%m%d%H%M%S")

        mapped_policies = [p for p in artifacts.policies if cm.controls_for_policy(p.policy_name, p.policy_type)]
        unmapped_count = len(artifacts.policies) - len(mapped_policies)

        rows = []
        for policy in mapped_policies:
            passes = ComplianceScorer._policy_passes(policy)
            if passes is True:
                status_color = 'status-good'
            elif passes is False:
                status_color = 'status-bad'
            else:
                status_color = 'status-neutral'

            controls = cm.controls_for_policy(policy.policy_name, policy.policy_type)
            control_badges = " ".join(
                f'<span class="badge {"direct" if conf == cm.Confidence.DIRECT else "supporting"}">{pid}</span>'
                for pid, conf in controls
            )
            rows.append(
                f"                <tr><td>{policy.policy_name}</td><td>{policy.policy_type}</td>"
                f"<td><span class=\"{status_color}\">{policy.status}</span></td>"
                f"<td>{policy.value or 'N/A'}</td>"
                f"<td>{control_badges}</td></tr>\n"
            )

        return f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Policy Compliance — {customer_name}</title>
    <style>{_BASE_CSS}</style>
</head>
<body>
    <div class="header">
        <h1>Policy Compliance</h1>
        <div class="subtitle">{customer_name} — {assessment_id}</div>
    </div>
    <div class="content">
        <p class="back-link"><a href="{back_href}">&larr; Back to main compliance report</a></p>
        <div class="section" id="sec-policy-compliance-table">
            <h2>CMMC-Relevant Policies</h2>
            <p class="confidence-key">
                <span class="badge direct">Direct</span> = policy directly satisfies the practice's
                assessment objective &nbsp;&nbsp;
                <span class="badge supporting">Supporting</span> = policy supports but does not
                fully satisfy the practice on its own
            </p>
            <p>{len(mapped_policies)} polic{'y' if len(mapped_policies) == 1 else 'ies'} with a
            CMMC control mapping shown below.{f' {unmapped_count} additional polic{"y" if unmapped_count == 1 else "ies"} with no direct CMMC mapping omitted.' if unmapped_count else ''}</p>
            <table>
                <tr><th>Policy</th><th>Type</th><th>Status</th><th>Current Value</th><th>CMMC Controls</th></tr>
{"".join(rows)}
            </table>
        </div>
        <p class="back-link"><a href="{back_href}">&larr; Back to main compliance report</a></p>
    </div>
</body>
</html>"""

    def _generate_findings_recommendations_page(self, artifacts: Any, customer_name: Optional[str],
                                                  assessment_id: Optional[str], back_href: str) -> str:
        """Standalone findings & recommendations page — moved out of the main
        compliance report entirely (not linked from it either) since this
        content is MSP-internal remediation guidance, not evidence an
        auditor/assessor needs: an assessor evaluates the underlying data
        (endpoint status, policy compliance, AD security, etc.) directly,
        not an MSP's own prioritized to-do list for fixing what it found.
        The main report's own data sections (Infrastructure Overview,
        On-Prem/Cloud device tables, Policy Compliance, Security Events,
        etc.) already show every finding's underlying evidence; this page
        exists purely so the MSP has somewhere to keep the
        severity/description/recommendation writeup for their own internal
        use, without that advisory content leaking into what gets handed
        to a client's assessor.
        """
        customer_name = customer_name or "Unnamed Customer"
        assessment_id = assessment_id or "CMMC-" + datetime.now().strftime("%Y%m%d%H%M%S")
        findings = self._generate_findings(artifacts)

        rows = []
        for finding in findings:
            finding_class = "finding critical" if finding['severity'] == 'Critical' else "finding"
            if finding['severity'] == 'Resolved':
                finding_class = "finding resolved"
            rows.append(
                f"            <div class=\"{finding_class}\">\n"
                f"                <h4>{finding['title']}</h4>\n"
                f"                <p><strong>Severity:</strong> {finding['severity']}</p>\n"
                f"                <p><strong>Description:</strong> {finding['description']}</p>\n"
                f"            </div>\n"
                f"            <div class=\"recommendation\">"
                f"<strong>Recommendation:</strong> {finding['recommendation']}</div>\n"
            )

        return f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Supplemental Findings &amp; Recommendations — {customer_name}</title>
    <style>{_BASE_CSS}</style>
</head>
<body>
    <div class="header">
        <h1>Supplemental Findings &amp; Recommendations</h1>
        <div class="subtitle">{customer_name} — {assessment_id} — For OSA Internal Use Only</div>
    </div>
    <div class="content">
        <div style="margin-bottom:16px;padding:14px 18px;background:#fff8e1;border:1px solid #ffe082;border-left:4px solid #ffa000;font-size:0.92em;">
            <strong>NOT PART OF THE CMMC ASSESSMENT.</strong> This document is a supplementary
            resource provided separately from the assessment evidence report. It identifies
            potential gaps observed during evidence collection and is intended for the
            Organization Seeking Assessment (OSA) to use at their discretion for internal
            remediation planning. This document should not be submitted as assessment evidence
            or provided to the assessor/C3PAO.
        </div>
        <p class="back-link"><a href="{back_href}">&larr; Back to main compliance report</a></p>
        <div class="section" id="sec-findings-recommendations">
            <h2>Findings &amp; Recommendations</h2>
{"".join(rows)}
        </div>
        <p class="back-link"><a href="{back_href}">&larr; Back to main compliance report</a></p>
    </div>
</body>
</html>"""

    def _generate_mde_alerts_html(self, artifacts: Any, present_evidence: List[str]) -> str:
        """Dedicated MDE Alerts & Incidents section — separated from the
        generic Security Events section because MDE provides structured
        investigation lifecycle data (alert status, investigation state,
        classification, determination, detection source) that deserves
        its own display matching the Defender portal's Alerts and
        Incidents views.

        Shows:
          1. Alert summary by severity and category
          2. Alert detail table: name, severity, status, investigation
             state, category, detection source, device, timeline
          3. Incident summary by severity and status
          4. Incident detail table: name, severity, status, categories,
             alert count, detection sources, timeline
        """
        mde_alerts = [e for e in artifacts.security_events
                      if e.source == 'Microsoft Defender for Endpoint Alerts']
        mde_incidents = [e for e in artifacts.security_events
                         if e.source == 'MDE Incidents']

        if not mde_alerts and not mde_incidents:
            return ""

        badge = self._satisfies_badge_html(
            ['mde_alerts_lifecycle', 'mde_attack_detection', 'mde_unauthorized_use_detection',
             'mde_incident_handling', 'mde_incident_reporting'],
            present_evidence,
        )

        html = f"""        <div class="section" id="sec-mde-alerts">
            <h2>MDE Alerts &amp; Incidents</h2>
            {badge}
            <p>Microsoft Defender for Endpoint alert and incident data showing
            detection, investigation, and resolution lifecycle — evidence for
            SI.L2-3.14.3 (Security Alerts &amp; Advisories), IR.L2-3.6.1
            (Incident Handling), and IR.L2-3.6.2 (Incident Reporting).</p>
"""

        # ── Alerts Section ────────────────────────────────────────────────
        if mde_alerts:
            # Summary tables: by severity and by category
            by_severity: Dict[str, int] = {}
            by_category: Dict[str, int] = {}
            by_status: Dict[str, int] = {}
            by_detection: Dict[str, int] = {}
            for e in mde_alerts:
                sev = (e.event_data or {}).get('severity', 'Unknown')
                cat = (e.event_data or {}).get('category', 'Unknown')
                st = (e.event_data or {}).get('status', 'Unknown')
                det = (e.event_data or {}).get('detection_source', 'Unknown')
                by_severity[sev] = by_severity.get(sev, 0) + 1
                by_category[cat] = by_category.get(cat, 0) + 1
                by_status[st] = by_status.get(st, 0) + 1
                by_detection[det] = by_detection.get(det, 0) + 1

            sev_order = ['High', 'Medium', 'Low', 'Informational']
            sev_rows = ""
            for sev in sev_order:
                if sev in by_severity:
                    color = {'High': 'status-bad', 'Medium': 'status-warn', 'Low': 'status-neutral', 'Informational': 'status-neutral'}.get(sev, '')
                    sev_rows += f'                    <tr><td><span class="{color}">{sev}</span></td><td style="text-align:right">{by_severity[sev]}</td></tr>\n'
            for sev, count in sorted(by_severity.items(), key=lambda kv: -kv[1]):
                if sev not in sev_order:
                    sev_rows += f'                    <tr><td>{sev}</td><td style="text-align:right">{count}</td></tr>\n'

            cat_rows = "".join(
                f'                    <tr><td>{cat}</td><td style="text-align:right">{count}</td></tr>\n'
                for cat, count in sorted(by_category.items(), key=lambda kv: -kv[1])
            )
            status_rows = "".join(
                f'                    <tr><td>{st}</td><td style="text-align:right">{count}</td></tr>\n'
                for st, count in sorted(by_status.items(), key=lambda kv: -kv[1])
            )
            detection_rows = "".join(
                f'                    <tr><td>{det}</td><td style="text-align:right">{count}</td></tr>\n'
                for det, count in sorted(by_detection.items(), key=lambda kv: -kv[1])
            )

            html += f"""            <h3>Alerts ({len(mde_alerts)})</h3>
            <div style="display:flex;gap:24px;flex-wrap:wrap;">
                <table style="flex:1;min-width:180px;">
                    <tr><th style="width:70%">Severity</th><th style="width:30%;text-align:right">Count</th></tr>
{sev_rows}
                </table>
                <table style="flex:1;min-width:180px;">
                    <tr><th style="width:70%">Category</th><th style="width:30%;text-align:right">Count</th></tr>
{cat_rows}
                </table>
                <table style="flex:1;min-width:180px;">
                    <tr><th style="width:70%">Status</th><th style="width:30%;text-align:right">Count</th></tr>
{status_rows}
                </table>
                <table style="flex:1;min-width:180px;">
                    <tr><th style="width:70%">Detection Source</th><th style="width:30%;text-align:right">Count</th></tr>
{detection_rows}
                </table>
            </div>
"""

            # Alert detail table — show all (capped at 50 for report size)
            MAX_ALERT_ROWS = 50
            shown_alerts = mde_alerts[:MAX_ALERT_ROWS]
            overflow_note = f" (showing {MAX_ALERT_ROWS} of {len(mde_alerts)})" if len(mde_alerts) > MAX_ALERT_ROWS else ""

            html += f"""            <h4>Alert Detail{overflow_note}</h4>
            <table>
                <tr>
                    <th>Alert Name</th><th>Severity</th><th>Status</th>
                    <th>Investigation</th><th>Category</th><th>Detection Source</th>
                    <th>Device</th><th>First Activity</th><th>Last Activity</th>
                </tr>
"""
            for e in shown_alerts:
                d = e.event_data or {}
                sev = d.get('severity', 'Unknown')
                sev_color = {'High': 'status-bad', 'Medium': 'status-warn', 'Low': 'status-neutral', 'Informational': 'status-neutral'}.get(sev, '')
                st = d.get('status', '')
                st_color = 'status-good' if st == 'Resolved' else ('status-warn' if st in ('InProgress', 'New') else '')
                inv = d.get('investigation_state', '')
                inv_display = inv or '<span class="na">N/A</span>'
                title = d.get('title', 'Unknown')
                if len(title) > 80:
                    title = title[:80] + "…"
                first_time = (d.get('first_event_time') or '')[:19].replace('T', ' ')
                last_time = (d.get('last_event_time') or '')[:19].replace('T', ' ')

                # Show classification/determination inline if available
                class_info = ""
                if d.get('classification'):
                    class_info = f" ({d['classification']}"
                    if d.get('determination'):
                        class_info += f" — {d['determination']}"
                    class_info += ")"

                html += (
                    f'                <tr>'
                    f'<td>{title}{class_info}</td>'
                    f'<td><span class="{sev_color}">{sev}</span></td>'
                    f'<td><span class="{st_color}">{st}</span></td>'
                    f'<td>{inv_display}</td>'
                    f'<td>{d.get("category", "")}</td>'
                    f'<td>{d.get("detection_source", "")}</td>'
                    f'<td>{d.get("computer_dns_name", "N/A")}</td>'
                    f'<td>{first_time}</td>'
                    f'<td>{last_time}</td>'
                    f'</tr>\n'
                )

            html += "            </table>\n"

        # ── Incidents Section ─────────────────────────────────────────────
        if mde_incidents:
            inc_by_severity: Dict[str, int] = {}
            inc_by_status: Dict[str, int] = {}
            for e in mde_incidents:
                sev = (e.event_data or {}).get('severity', 'Unknown')
                st = (e.event_data or {}).get('status', 'Unknown')
                inc_by_severity[sev] = inc_by_severity.get(sev, 0) + 1
                inc_by_status[st] = inc_by_status.get(st, 0) + 1

            inc_sev_rows = ""
            for sev in ['High', 'Medium', 'Low', 'Informational']:
                if sev in inc_by_severity:
                    color = {'High': 'status-bad', 'Medium': 'status-warn', 'Low': 'status-neutral', 'Informational': 'status-neutral'}.get(sev, '')
                    inc_sev_rows += f'                    <tr><td><span class="{color}">{sev}</span></td><td style="text-align:right">{inc_by_severity[sev]}</td></tr>\n'

            inc_status_rows = "".join(
                f'                    <tr><td>{st}</td><td style="text-align:right">{count}</td></tr>\n'
                for st, count in sorted(inc_by_status.items(), key=lambda kv: -kv[1])
            )

            html += f"""            <h3>Incidents ({len(mde_incidents)})</h3>
            <div style="display:flex;gap:24px;flex-wrap:wrap;">
                <table style="flex:1;min-width:200px;">
                    <tr><th style="width:70%">Severity</th><th style="width:30%;text-align:right">Count</th></tr>
{inc_sev_rows}
                </table>
                <table style="flex:1;min-width:200px;">
                    <tr><th style="width:70%">Status</th><th style="width:30%;text-align:right">Count</th></tr>
{inc_status_rows}
                </table>
            </div>
"""

            MAX_INCIDENT_ROWS = 50
            shown_incidents = mde_incidents[:MAX_INCIDENT_ROWS]
            overflow_note = f" (showing {MAX_INCIDENT_ROWS} of {len(mde_incidents)})" if len(mde_incidents) > MAX_INCIDENT_ROWS else ""

            html += f"""            <h4>Incident Detail{overflow_note}</h4>
            <table>
                <tr>
                    <th>Incident Name</th><th>Severity</th><th>Status</th>
                    <th>Categories</th><th>Alerts</th><th>Detection Sources</th>
                    <th>Impacted Devices</th><th>Created</th><th>Last Updated</th>
                </tr>
"""
            for e in shown_incidents:
                d = e.event_data or {}
                sev = d.get('severity', 'Unknown')
                sev_color = {'High': 'status-bad', 'Medium': 'status-warn', 'Low': 'status-neutral', 'Informational': 'status-neutral'}.get(sev, '')
                st = d.get('status', '')
                st_color = 'status-good' if st == 'Resolved' else ('status-warn' if st == 'Active' else '')

                inc_name = d.get('incident_name', 'Unknown')
                if len(inc_name) > 80:
                    inc_name = inc_name[:80] + "…"

                categories = ", ".join(d.get('categories', [])) or '<span class="na">N/A</span>'
                det_sources = ", ".join(d.get('detection_sources', [])) or '<span class="na">N/A</span>'
                devices = ", ".join(d.get('impacted_devices', [])) or '<span class="na">N/A</span>'

                alert_count = d.get('alert_count', 0)
                active_count = d.get('active_alert_count', 0)
                alert_display = f"{active_count} active / {alert_count} total"

                # Show classification/determination if available
                class_info = ""
                if d.get('classification'):
                    class_info = f" ({d['classification']}"
                    if d.get('determination'):
                        class_info += f" — {d['determination']}"
                    class_info += ")"

                created = (d.get('created_time') or '')[:19].replace('T', ' ')
                updated = (d.get('last_update_time') or '')[:19].replace('T', ' ')

                html += (
                    f'                <tr>'
                    f'<td>{inc_name}{class_info}</td>'
                    f'<td><span class="{sev_color}">{sev}</span></td>'
                    f'<td><span class="{st_color}">{st}</span></td>'
                    f'<td>{categories}</td>'
                    f'<td>{alert_display}</td>'
                    f'<td>{det_sources}</td>'
                    f'<td>{devices}</td>'
                    f'<td>{created}</td>'
                    f'<td>{updated}</td>'
                    f'</tr>\n'
                )

            html += "            </table>\n"

        html += "        </div>\n"
        return html

    def _generate_mde_vulnerabilities_html(self, artifacts: Any, present_evidence: List[str]) -> str:
        """Dedicated MDE TVM vulnerability section — shows a representative
        sample of CVEs across all severity levels tracked by MDE's TVM module.

        This is EVIDENCE that the organization has an active vulnerability
        management program (RA.L2-3.11.2), not a remediation plan. The table
        shows what MDE is tracking — the assessor sees that continuous
        vulnerability scanning is operational and results are actionable.
        """
        tvm_events = [e for e in artifacts.security_events
                      if e.source == 'MDE Threat & Vulnerability Management']
        if not tvm_events:
            return ""

        # Count by severity for the header summary
        sev_counts: dict = {}
        for e in tvm_events:
            s = e.event_data.get('severity', 'Unknown')
            sev_counts[s] = sev_counts.get(s, 0) + 1
        total_exposed = max(
            (e.event_data.get('exposed_machines', 0) for e in tvm_events), default=0
        )
        has_exploits = any(e.event_data.get('public_exploit') for e in tvm_events)

        exploit_note = (' <span class="status-bad">Public exploits exist for some findings.</span>'
                        if has_exploits else '')

        # Build a severity breakdown string, e.g. "5 Critical, 5 High, 5 Medium, 3 Low"
        sev_order = ['Critical', 'High', 'Medium', 'Low']
        sev_parts = [f"{sev_counts[s]} {s}" for s in sev_order if sev_counts.get(s)]
        sev_summary = ", ".join(sev_parts) if sev_parts else "0 findings"

        html = f"""
        <div class="section" id="sec-mde-vulnerabilities">
            <h2>Vulnerability Management (MDE TVM)</h2>

            <p>Microsoft Defender for Endpoint Threat &amp; Vulnerability Management
            continuously scans onboarded devices for known software vulnerabilities.
            The {len(tvm_events)} finding(s) below are a representative sample across
            severity levels currently tracked in this environment
            ({sev_summary}).{exploit_note}</p>

            <p class="evidence-note"><strong>CMMC Evidence:</strong> This section demonstrates an
            active, continuous vulnerability scanning program (RA.L2-3.11.2) and supports
            flaw identification (SI.L1-3.14.1). Vulnerability remediation tracking
            is a separate process.</p>

            <table>
                <tr>
                    <th>CVE ID</th>
                    <th>Severity</th>
                    <th>CVSS v3</th>
                    <th>Affected Software</th>
                    <th>Affected Devices</th>
                    <th>Public Exploit</th>
                    <th>Status</th>
                    <th>First Detected</th>
                    <th>Updated On</th>
                </tr>
"""
        for e in tvm_events:
            d = e.event_data
            sev = d.get('severity', 'Unknown')
            sev_class = ('status-bad' if sev == 'Critical'
                         else 'status-warn' if sev == 'High'
                         else 'status-info' if sev == 'Medium'
                         else '')
            cvss = d.get('cvss_v3')
            cvss_str = f"{cvss:.1f}" if cvss else "—"
            exposed = d.get('exposed_machines', 0)
            pub_exploit = d.get('public_exploit', False)
            exploit_str = '<span class="status-bad">Yes</span>' if pub_exploit else 'No'
            status_raw = d.get('status', '')
            # Make the status human-readable
            status_map = {
                'RemediationRequired': 'Remediation Required',
                'NoActionRequired': 'No Action Required',
                'UnderException': 'Under Exception',
                'PartialException': 'Partial Exception',
            }
            status_display = status_map.get(status_raw, status_raw or '—')

            # Affected software — truncate long lists for readability
            affected_sw = d.get('affected_software', '') or '—'
            if len(affected_sw) > 60:
                # Show first product + count of others
                parts = [p.strip() for p in affected_sw.split(',')]
                if len(parts) > 1:
                    affected_sw = f"{parts[0]} (+{len(parts) - 1} more)"

            first_detected = d.get('first_detected', '') or d.get('published_on', '') or '—'
            if first_detected and first_detected != '—' and 'T' in first_detected:
                first_detected = first_detected.split('T')[0]

            updated_on = d.get('updated_on', '') or '—'
            if updated_on and updated_on != '—' and 'T' in updated_on:
                updated_on = updated_on.split('T')[0]

            html += (
                f'                <tr>'
                f'<td><strong>{d.get("cve_id", "—")}</strong></td>'
                f'<td><span class="{sev_class}">{sev}</span></td>'
                f'<td>{cvss_str}</td>'
                f'<td>{affected_sw}</td>'
                f'<td>{exposed}</td>'
                f'<td>{exploit_str}</td>'
                f'<td>{status_display}</td>'
                f'<td>{first_detected}</td>'
                f'<td>{updated_on}</td>'
                f'</tr>\n'
            )

        html += """            </table>
        </div>
"""
        return html

    def _generate_purview_compliance_html(self, artifacts: Any, present_evidence: List[str]) -> str:
        """Microsoft Purview & Defender for Office 365 compliance evidence.

        Renders DLP policies, sensitivity labels, retention labels, audit log
        configuration, and Defender for Office 365 policy availability as a
        dedicated report section — these are information-protection controls
        distinct from the endpoint/identity policies in the main policy table.
        """
        purview_types = ('DLP Policy', 'Sensitivity Label', 'Retention Label',
                         'Audit Configuration', 'Email Security Configuration')
        purview_policies = [p for p in artifacts.policies if p.policy_type in purview_types]

        if not purview_policies:
            return ""

        badge = self._satisfies_badge_html(
            ['dlp_policies', 'sensitivity_labels', 'sensitivity_label_encryption',
             'retention_labels', 'unified_audit_logging', 'defender_office_365'],
            present_evidence,
        )

        html = f"""        <div class="section" id="sec-purview-compliance">
            <h2>Information Protection &amp; Compliance (Purview / Defender for Office 365)</h2>
            {badge}
            <p>Microsoft Purview and Defender for Office 365 configuration evidence showing
            data loss prevention, sensitivity labeling, records management, audit logging,
            and email security controls.</p>
"""
        # ── DLP Policies ────────────────────────────────────────────
        dlp_policies = [p for p in purview_policies if p.policy_type == 'DLP Policy']
        if dlp_policies:
            html += f"""
            <h3>Data Loss Prevention Policies ({len(dlp_policies)})</h3>
            <table>
                <tr><th>Policy Name</th><th>Status</th><th>Details</th></tr>
"""
            for p in dlp_policies:
                status_class = 'pass' if p.status == 'Enabled' else 'fail'
                html += (
                    f"                <tr><td>{p.policy_name}</td>"
                    f"<td class=\"{status_class}\">{p.status}</td>"
                    f"<td>{p.description or ''}</td></tr>\n"
                )
            html += "            </table>\n"

        # ── Sensitivity Labels ──────────────────────────────────────
        sensitivity_labels = [p for p in purview_policies if p.policy_type == 'Sensitivity Label']
        if sensitivity_labels:
            html += f"""
            <h3>Sensitivity Labels ({len(sensitivity_labels)})</h3>
            <table>
                <tr><th>Label Name</th><th>Status</th><th>Details</th></tr>
"""
            for p in sensitivity_labels:
                status_class = 'pass' if p.status == 'Enabled' else 'fail'
                html += (
                    f"                <tr><td>{p.policy_name}</td>"
                    f"<td class=\"{status_class}\">{p.status}</td>"
                    f"<td>{p.description or ''}</td></tr>\n"
                )
            html += "            </table>\n"

        # ── Retention Labels ────────────────────────────────────────
        retention_labels = [p for p in purview_policies if p.policy_type == 'Retention Label']
        if retention_labels:
            html += f"""
            <h3>Retention Labels ({len(retention_labels)})</h3>
            <table>
                <tr><th>Label Name</th><th>Status</th><th>Details</th></tr>
"""
            for p in retention_labels:
                status_class = 'pass' if p.status == 'Enabled' else ('neutral' if p.status == 'Not Applied' else 'fail')
                html += (
                    f"                <tr><td>{p.policy_name}</td>"
                    f"<td class=\"{status_class}\">{p.status}</td>"
                    f"<td>{p.description or ''}</td></tr>\n"
                )
            html += "            </table>\n"

        # ── Audit Log Configuration ─────────────────────────────────
        audit_config = [p for p in purview_policies if p.policy_type == 'Audit Configuration']
        if audit_config:
            html += "\n            <h3>Audit Log Configuration</h3>\n"
            for p in audit_config:
                status_class = 'pass' if p.status == 'Enabled' else ('fail' if p.status == 'Disabled' else 'neutral')
                html += (
                    f"            <p><strong>{p.policy_name}:</strong> "
                    f"<span class=\"{status_class}\">{p.status}</span>"
                    f" &mdash; {p.description or ''}</p>\n"
                )

        # ── Defender for Office 365 ─────────────────────────────────
        email_config = [p for p in purview_policies if p.policy_type == 'Email Security Configuration']
        if email_config:
            html += f"""
            <h3>Defender for Office 365 / Email Security</h3>
            <table>
                <tr><th>Policy</th><th>Status</th><th>Details</th></tr>
"""
            for p in email_config:
                if p.status == 'Licensed':
                    status_class = 'pass'
                elif p.status == 'Requires PowerShell':
                    status_class = 'neutral'
                else:
                    status_class = 'fail'
                html += (
                    f"                <tr><td>{p.policy_name}</td>"
                    f"<td class=\"{status_class}\">{p.status}</td>"
                    f"<td>{p.description or ''}</td></tr>\n"
                )
            html += "            </table>\n"

        html += "        </div>\n"
        return html

    def _generate_security_events_html(self, artifacts: Any, present_evidence: List[str]) -> str:
        """Security events section showing a summary by level/source plus
        a small evidence sample from each severity group (Critical/Error,
        Warning, Alert, Information) — capped at 5 per group so the report
        stays concise while still proving that every tier was collected.
        """
        if 'audit_log_collection' not in present_evidence:
            return ""

        # Exclude MDE alerts/incidents — they have their own dedicated
        # section (sec-mde-alerts) with richer, structured display.
        events = [e for e in artifacts.security_events if e.source not in _MDE_EVENT_SOURCES]
        if not events:
            return ""

        SAMPLE_PER_GROUP = 5

        # Bucket events by severity group
        severity_groups = {
            'Critical / Error': [],
            'Warning': [],
            'Alert': [],
            'Information': [],
        }
        for e in events:
            if e.level in ('Critical', 'Error'):
                severity_groups['Critical / Error'].append(e)
            elif e.level == 'Warning':
                severity_groups['Warning'].append(e)
            elif e.level == 'Alert':
                severity_groups['Alert'].append(e)
            else:
                severity_groups['Information'].append(e)

        by_level: Dict[str, int] = {}
        by_source: Dict[str, int] = {}
        for e in events:
            by_level[e.level] = by_level.get(e.level, 0) + 1
            by_source[e.source] = by_source.get(e.source, 0) + 1

        summary_rows = "".join(
            f"                    <tr><td>{level}</td><td style=\"text-align:right\">{count}</td></tr>\n"
            for level, count in sorted(by_level.items(), key=lambda kv: -kv[1])
        )
        source_rows = "".join(
            f"                    <tr><td>{source}</td><td style=\"text-align:right\">{count}</td></tr>\n"
            for source, count in sorted(by_source.items(), key=lambda kv: -kv[1])
        )

        def event_row(e) -> str:
            level_color = {'Critical': 'status-bad', 'Error': 'status-bad', 'Warning': 'status-warn', 'Alert': 'status-warn'}.get(e.level, 'status-neutral')
            msg = (e.message or '').replace('\r\n', ' ').replace('\n', ' ')
            if len(msg) > 150:
                msg = msg[:150] + "…"
            na_span = '<span class="na">N/A</span>'
            user_cell = e.user or na_span
            level_span = f'<span class="{level_color}">{e.level}</span>'
            return (
                f"                <tr><td>{e.timestamp}</td><td>{e.source}</td>"
                f"<td>{level_span}</td>"
                f"<td>{user_cell}</td><td>{msg}</td></tr>\n"
            )

        # Build disclosure text
        disclosure_parts = []
        for group_name, group_events in severity_groups.items():
            if not group_events:
                continue
            shown = min(len(group_events), SAMPLE_PER_GROUP)
            disclosure_parts.append(f"{shown} of {len(group_events)} {group_name}")
        disclosure = "; ".join(disclosure_parts) + " event(s) shown as evidence samples"

        badge = self._satisfies_badge_html(['audit_log_collection', 'audit_user_traceability', 'security_alerts', 'device_sanitization_events'], present_evidence)
        html = f"""        <div class="section" id="sec-security-events">
            <h2>Security Events</h2>
            {badge}
            <p>{len(events)} total event(s) collected. {disclosure}.</p>
            <div style="display:flex;gap:24px;flex-wrap:wrap;">
                <table style="flex:1;min-width:200px;">
                    <tr><th style="width:70%">Level</th><th style="width:30%;text-align:right">Count</th></tr>
{summary_rows}
                </table>
                <table style="flex:1;min-width:200px;">
                    <tr><th style="width:70%">Source</th><th style="width:30%;text-align:right">Count</th></tr>
{source_rows}
                </table>
            </div>
"""
        # Render a sample table for each severity group that has events.
        # Samples are distributed across sources (round-robin) so every
        # log source gets representation — e.g. if Information events come
        # from both Entra Sign-In Logs and Entra Directory Audit Logs, the
        # sample table shows both, not just the 5 most recent from one.
        for group_name, group_events in severity_groups.items():
            if not group_events:
                continue
            shown = self._diverse_sample(group_events, SAMPLE_PER_GROUP)
            count_note = f" ({len(shown)} of {len(group_events)})" if len(group_events) > SAMPLE_PER_GROUP else f" ({len(group_events)})"
            html += f"""            <h3>{group_name} Events{count_note}</h3>
            <table>
                <tr><th>Timestamp</th><th>Source</th><th>Level</th><th>User</th><th>Message</th></tr>
"""
            html += "".join(event_row(e) for e in shown)
            html += "            </table>\n"

        html += "        </div>\n"
        return html

    @staticmethod
    def _diverse_sample(events: list, n: int) -> list:
        """Pick up to *n* events distributed across sources (round-robin).

        Guarantees every distinct ``source`` value present in *events* gets
        at least one representative (when n >= number of sources), so the
        evidence table proves collection breadth — not just depth from the
        single most-active source. Within each source, the most recent
        events are chosen (events are assumed sorted newest-first).
        """
        if len(events) <= n:
            return events

        by_source: dict[str, list] = {}
        for e in events:
            by_source.setdefault(e.source, []).append(e)

        selected: list = []
        # Round-robin: one event per source per pass until we hit n
        iterators = {src: iter(evts) for src, evts in by_source.items()}
        while len(selected) < n and iterators:
            exhausted: list[str] = []
            for src in list(iterators):
                if len(selected) >= n:
                    break
                try:
                    selected.append(next(iterators[src]))
                except StopIteration:
                    exhausted.append(src)
            for src in exhausted:
                del iterators[src]

        # Sort the final sample by timestamp descending for display
        selected.sort(key=lambda e: e.timestamp or '', reverse=True)
        return selected

    @staticmethod
    def _intune_signal(ep: Any) -> Dict[str, Any]:
        """Return this endpoint's Intune metadata regardless of whether it's a
        pure cloud device or a hybrid device merged with its on-prem record
        (orchestrator._merge_endpoints nests the Intune data under
        metadata['intune'] for merges). Returns {} when there's no Intune
        signal at all, so callers can treat a merged and a standalone Intune
        device identically without duplicating a check for each shape."""
        meta = ep.metadata or {}
        return meta.get('intune') or (meta if meta.get('source') == 'intune' else {})

    @staticmethod
    def _disabled_firewall_profiles(ep: Any) -> List[str]:
        """Return which specific Windows Firewall profile(s) (Domain/Private/
        Public) are disabled on this endpoint, from the per-profile detail
        the collector already gathers (metadata['firewall_profiles']) but the
        report wasn't previously surfacing — 'Partial' alone doesn't tell an
        MSP or client which profile needs attention, or whether it's the
        Public profile (internet-facing, higher risk) or Domain (usually
        lower risk on a managed network).

        NOTE: this reflects only the built-in Windows Firewall profile
        toggle. A profile showing disabled does NOT necessarily mean the
        machine is unprotected — a third-party firewall/EDR product may be
        enforcing blocking instead, intentionally with Windows Firewall
        turned off to avoid rule conflicts. This method can't tell the two
        apart; that judgment call belongs to whoever reviews the finding.
        """
        profiles = (ep.metadata or {}).get('firewall_profiles') or []
        return [p.get('Name', 'Unknown') for p in profiles if not p.get('Enabled')]

    @staticmethod
    def _mde_onboarding_cell(ep: Any) -> str:
        """Render this endpoint's Microsoft Defender for Endpoint (MDE)
        onboarding status — sourced from DefenderDeviceCollector's real
        Machine.onboardingStatus field (orchestrator._apply_mde_atp_data),
        joined by Azure AD device id, not the unconfirmed export-report
        columns intune_device_collector.py's own mde_agent_* fields come
        from.

        Checked in two places, same reasoning as the firewall/software
        cells elsewhere in this file: a standalone Intune device carries
        mde_atp_onboarding_status directly in its own metadata, but a
        hybrid device (on-prem + Intune, matched by hostname in
        orchestrator._merge_endpoints) has its Intune-sourced fields
        folded into metadata['intune'] instead, since the on-prem record
        is what survives the merge. Checking only the top level would
        silently show "N/A" for every hybrid device even when MDE data
        was actually collected for it.

        A genuinely on-prem-only device with no matching cloud/Intune
        record at all (never appears in DefenderDeviceCollector's results,
        since that's an Intune-device-id join) correctly shows "N/A" here
        — not a bug, there's no MDE relationship to report for a machine
        Intune has never heard of.
        """
        meta = ep.metadata or {}
        status = meta.get('mde_atp_onboarding_status')
        if status is None:
            intune_meta = meta.get('intune')
            if isinstance(intune_meta, dict):
                status = intune_meta.get('mde_atp_onboarding_status')

        if status and status.lower() in ('onboarded', 'sufficient'):
            return '<span class="status-good">Onboarded</span>'
        if status:
            return f'<span class="status-bad">{status}</span>'
        return '<span class="na">N/A</span>'

    @staticmethod
    def _mde_sensor_health_cell(ep: Any) -> str:
        """Render the MDE sensor health status (Active, Inactive, etc.)
        from the mde_atp_health_status metadata field populated by
        DefenderDeviceCollector → orchestrator._apply_mde_atp_data.
        Same hybrid-device check pattern as _mde_onboarding_cell."""
        meta = ep.metadata or {}
        status = meta.get('mde_atp_health_status')
        if status is None:
            intune_meta = meta.get('intune')
            if isinstance(intune_meta, dict):
                status = intune_meta.get('mde_atp_health_status')

        if not status:
            return '<span class="na">N/A</span>'
        if status.lower() == 'active':
            return '<span class="status-good">Active</span>'
        if status.lower() == 'inactive':
            return '<span class="status-bad">Inactive</span>'
        return f'<span class="status-warn">{status}</span>'

    @staticmethod
    def _friendly_os_version(raw_version: str) -> str:
        """Convert a raw OS version string like 'Windows 10.0.26100.8737'
        into a friendlier display like 'Windows 11 24H2 (26100.8737)'.

        Windows build-number-to-feature-update mapping (from Microsoft's
        official release information pages). The major build number (the
        third segment of the version) determines the feature update, and
        whether it's Windows 10 or 11.
        """
        # Windows 11 builds
        _WIN11_BUILDS = {
            '22000': '21H2', '22621': '22H2', '22631': '23H2',
            '26100': '24H2', '26200': '25H2',
        }
        # Windows 10 builds
        _WIN10_BUILDS = {
            '19041': '2004', '19042': '20H2', '19043': '21H1',
            '19044': '21H2', '19045': '22H2',
        }

        if not raw_version:
            return raw_version or "Unknown"

        # Try to extract build segments from patterns like:
        #   "Windows 10.0.26100.8737"  or  "10.0.26100.8737"
        import re
        m = re.search(r'(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?', raw_version)
        if not m:
            return raw_version

        major, minor, build, patch = m.group(1), m.group(2), m.group(3), m.group(4) or ''
        build_patch = f"{build}.{patch}" if patch else build

        feature = _WIN11_BUILDS.get(build)
        if feature:
            return f"Windows 11 {feature} ({build_patch})"

        feature = _WIN10_BUILDS.get(build)
        if feature:
            return f"Windows 10 {feature} ({build_patch})"

        # Unknown build — return original but try to clean up "Windows 10.0.x"
        # into at least "Windows (10.0.x)"
        return raw_version

    @staticmethod
    def _software_list(ep: Any) -> List[Dict[str, Any]]:
        """Return this endpoint's installed-software inventory (CM.L2-3.4.1
        evidence) regardless of whether it came from the on-prem registry
        scan or Intune's detectedApps, and regardless of whether this is a
        standalone or merged (orchestrator._merge_endpoints) record.

        For a merged hybrid device, the on-prem list (top-level metadata) is
        preferred over the nested Intune one — the registry-based on-prem
        scan is generally more complete than Intune's detected-apps list, so
        showing both would mostly just duplicate the same entries twice
        rather than add real information.
        """
        meta = ep.metadata or {}
        direct = meta.get('installed_software')
        if direct:
            return direct
        intune = meta.get('intune') or {}
        return intune.get('installed_software') or []

    @staticmethod
    def _software_status(ep: Any) -> str:
        """Distinguish WHY an endpoint's software list might be empty —
        previously "collection failed" and "genuinely no software
        inventoried yet" both collapsed into the same "Not collected" cell,
        which is exactly what made it impossible to tell, from the report
        alone, whether only one device out of several showing software was
        a real bug or a real gap in that device's own Intune inventory sync.

        Returns one of:
          'ok'               — real software data present
          'empty_confirmed'  — collection succeeded; device genuinely has
                                no inventoried software (e.g. hasn't
                                completed an Intune app-inventory sync yet —
                                a real device state, not an error)
          'failed'           — the collection attempt itself errored
          'not_attempted'    — no software collection ran for this endpoint
                                at all (e.g. a plane/collector that doesn't
                                gather this)
        """
        meta = ep.metadata or {}
        intune = meta.get('intune') or {}

        for source in (meta, intune):
            if 'installed_software' in source:
                if source.get('software_collection_failed'):
                    return 'failed'
                return 'ok' if source['installed_software'] else 'empty_confirmed'

        # On-prem: a software-section failure shows up in collection_errors
        # (Try-Section prefixes it "software: ..."), which is already
        # collected but wasn't being checked here.
        errors = meta.get('collection_errors') or []
        if any('software' in e.lower() for e in errors):
            return 'failed'
        return 'not_attempted'

    @staticmethod
    def _software_cell(ep: Any, software_href: Optional[str] = None) -> str:
        """A count + jump-link to the consolidated Installed Software
        Inventory — now the standalone page, linked via software_href, not
        an in-page anchor (the full table no longer lives in the main
        report at all). Falls back to a same-page anchor only if no href
        was supplied (e.g. a direct call bypassing export())."""
        status = MSPReportExporter._software_status(ep)
        if status == 'ok':
            count = len(MSPReportExporter._software_list(ep))
            href = f"{software_href}#sec-software-inventory-table" if software_href else "#sec-software-inventory"
            return f'<a href="{href}">{count} package(s)</a>'
        if status == 'empty_confirmed':
            return '<span class="na">None detected</span>'
        if status == 'failed':
            return '<span class="status-bad">Collection failed</span>'
        return '<span class="na">Not collected</span>'

    @staticmethod
    def _group_names_from_memberships(memberships: List[str]) -> List[str]:
        """Extract a readable group name from each raw group_memberships
        entry. On-prem AD gives full distinguished names (e.g.
        "CN=Domain Admins,OU=Groups,DC=corp,DC=local") — only the CN=
        component is shown. Entra's group_memberships already contain plain
        display names (no DN to parse), so anything without a leading "CN="
        passes through unchanged."""
        names = []
        for m in memberships or []:
            if m.upper().startswith("CN="):
                names.append(m.split(",", 1)[0][3:])
            else:
                names.append(m)
        return names

    @staticmethod
    def _group_memberships_cell(u: Any) -> str:
        """Render a collapsed, expandable group-membership list for one user
        row — same <details>/<summary> pattern as _software_cell, since a
        user can belong to many groups and an always-visible list would
        make the table unreadable. On-prem: this data was already being
        collected (LDAP returns memberOf directly, essentially free) but
        never displayed. Entra: collected via a per-user memberOf call
        added alongside this display change."""
        names = MSPReportExporter._group_names_from_memberships(getattr(u, 'group_memberships', None))
        if not names:
            return '<span class="na">None recorded</span>'
        unique_names = sorted(set(names))
        items = "".join(f"<li>{n}</li>" for n in unique_names)
        return (
            f'<details><summary>{len(unique_names)} group(s)</summary>'
            f'<ul style="margin:6px 0 0 18px;font-size:0.85em;max-height:150px;'
            f'overflow-y:auto;">{items}</ul></details>'
        )

    def _generate_findings(self, artifacts: Any) -> List[Dict[str, str]]:
        findings = []
        onprem_eps = self._onprem_endpoints(artifacts)
        cloud_eps = self._cloud_endpoints(artifacts)
        # Every device with an Intune signal, whether reported standalone
        # (cloud_eps) or merged into an on-prem record — so a hybrid device's
        # non-compliance/encryption status is never silently dropped just
        # because it's now counted once instead of twice.
        intune_eps = [ep for ep in artifacts.endpoints if self._intune_signal(ep)]

        # On-prem-only checks: cloud endpoints deliberately have these fields
        # set to None (not applicable), so they must never be evaluated here.
        disabled_firewalls = [
            ep.hostname for ep in onprem_eps if ep.firewall_status != "Enabled"
        ]
        if disabled_firewalls:
            # Per-host detail on WHICH profile(s) are off, not just that the
            # status is "Partial" — a client/MSP can't act on "not fully
            # enabled" alone, but "Public profile disabled on ROYEPC" is
            # actionable (and Public vs. Domain carries very different risk).
            detail_lines = []
            for ep in onprem_eps:
                if ep.firewall_status == "Enabled":
                    continue
                disabled_profiles = self._disabled_firewall_profiles(ep)
                if disabled_profiles:
                    detail_lines.append(f"{ep.hostname}: {', '.join(disabled_profiles)} profile(s) disabled")
                else:
                    detail_lines.append(f"{ep.hostname}: status '{ep.firewall_status}' (profile detail unavailable)")
            findings.append({
                'title': 'Firewall Not Fully Enabled',
                'severity': 'Critical',
                'description': (f'Firewall is not fully enabled on: {", ".join(disabled_firewalls)}. '
                                 + ' | '.join(detail_lines)),
                'recommendation': 'Enable Windows Firewall on all profiles for all on-prem endpoints. '
                                   'NOTE: this reflects the built-in Windows Firewall profile toggle only — '
                                   'if a third-party firewall or EDR product is intentionally handling '
                                   'blocking on the affected profile(s), confirm that before remediating, '
                                   'rather than assuming the device is unprotected.',
            })

        inactive_av = [
            ep.hostname for ep in onprem_eps if ep.antivirus_status != "Active"
        ]
        if inactive_av:
            findings.append({
                'title': 'Antivirus Not Active',
                'severity': 'Critical',
                'description': f'Antivirus is inactive on: {", ".join(inactive_av)}',
                'recommendation': 'Deploy and activate antivirus protection on all on-prem endpoints',
            })

        # Identity findings: privileged-account and MFA data was collected
        # specifically to satisfy IA.L2-3.5.3's evidence requirement
        # ("privileged accounts are identified"), but until now it only fed
        # the ad_security score number — it was never surfaced as an actual
        # finding. A privileged account without MFA is a real, high-severity
        # gap on its own, independent of the overall AD/identity score.
        #
        # PILOT FINDING (real, confirmed via external review): this used to
        # raise the Critical finding purely off isMfaRegistered (from the
        # MFA registration report, Reports.Read.All — a source that can
        # lag). A real user showed isMfaRegistered=False here while
        # authMethodDetails (the newer, live UserAuthenticationMethod.Read.All
        # data) showed a genuinely registered Microsoft Authenticator method
        # — the two sources directly disagreed, and trusting only the
        # stale one produced a probably-false Critical finding. The live
        # signal is preferred when it's actually available (the lookup
        # didn't fail); when the two sources disagree, that disagreement
        # is surfaced as its own finding rather than silently trusting
        # either one.
        ad_users = self._ad_users(artifacts)
        privileged_no_mfa = []
        mfa_data_inconsistent = []
        for u in ad_users:
            attrs = u.attributes or {}
            if attrs.get('isPrivileged') is not True or attrs.get('isMfaRegistered') is not False:
                continue
            name = attrs.get('displayName') or attrs.get('sAMAccountName') or u.distinguished_name
            live_lookup_failed = attrs.get('authMethodLookupFailed')
            live_tier = attrs.get('weakestAuthMethodTier')
            live_details = attrs.get('authMethodDetails') or []
            # A live signal exists (the lookup itself didn't fail) and shows
            # a REAL registered method beyond just "Password" — this
            # directly contradicts the report saying "no MFA registered".
            live_shows_real_mfa = (not live_lookup_failed) and (
                live_tier is not None or any(d != 'Password' for d in live_details)
            )
            if live_shows_real_mfa:
                mfa_data_inconsistent.append((name, sorted(set(live_details))))
            else:
                privileged_no_mfa.append(name)

        if privileged_no_mfa:
            findings.append({
                'title': 'Privileged Account Without MFA',
                'severity': 'Critical',
                'description': f'The following privileged accounts do not have MFA registered: '
                                f'{", ".join(privileged_no_mfa)}',
                'recommendation': 'Enforce MFA registration for all privileged accounts immediately '
                                   '(Conditional Access policy for Entra, or a compensating on-prem '
                                   'control). A privileged account without MFA is one of the highest-'
                                   'value targets for compromise and directly implicates IA.L2-3.5.3.',
            })

        if mfa_data_inconsistent:
            detail = "; ".join(f"{name} (live data shows: {', '.join(methods)})" for name, methods in mfa_data_inconsistent)
            findings.append({
                'title': 'MFA Registration Data Inconsistent Between Sources',
                'severity': 'Medium',
                'description': f'The MFA registration report says these privileged accounts have no '
                                f'MFA registered, but the more current per-user authentication method '
                                f'data shows real methods actually registered: {detail}.',
                'recommendation': 'These two sources disagree — the MFA registration report '
                                   '(Reports.Read.All) is known to lag real changes, while the '
                                   'per-user authentication method data (UserAuthenticationMethod.'
                                   'Read.All) reflects live state. The live data is more likely '
                                   'correct, but confirm directly in the Entra admin center before '
                                   'relying on either signal alone for an assessment.',
            })

        # Stale accounts still holding privileged roles — the isStale flag
        # alone is scored, but a privileged + stale combination is worth its
        # own finding: it means someone with elevated access hasn't signed
        # in recently, which is exactly the kind of orphaned-access risk
        # CMMC account-management controls are meant to catch.
        stale_privileged = [
            (u.attributes or {}).get('displayName') or (u.attributes or {}).get('sAMAccountName') or u.distinguished_name
            for u in ad_users
            if (u.attributes or {}).get('isPrivileged') is True
            and (u.attributes or {}).get('isStale') is True
        ]
        if stale_privileged:
            findings.append({
                'title': 'Stale Privileged Account',
                'severity': 'High',
                'description': f'The following privileged accounts have not signed in recently: '
                                f'{", ".join(stale_privileged)}',
                'recommendation': 'Review whether these privileged accounts are still needed. If not, '
                                   'disable or remove them. If needed but inactive, confirm the account '
                                   'is not orphaned from a departed employee or unused service account.',
            })

        # PILOT FINDING (real, confirmed via external review): this project
        # was already collecting privilegedRoles per user (specifically to
        # satisfy IA.L2-3.5.3's "privileged accounts are identified"
        # objective) but never checked whether the AGGREGATE number of
        # Global Administrators was itself a real finding — confirmed
        # directly against the CMMC Level 2 Assessment Guide's own text
        # for AC.L2-3.1.5 (Least Privilege): objective [b] "access to
        # privileged accounts is authorized in accordance with the
        # principle of least privilege." A large fraction of the user
        # population holding the tenant's single highest-privilege role is
        # a direct least-privilege concern, independent of whether each
        # individual account also has MFA (already checked separately
        # above). Threshold is Microsoft's own stated guidance (generally
        # fewer than 5, 2-4 for a tenant this size) — kept as a clear,
        # round, defensible number rather than a precise percentage that
        # would imply false precision.
        global_admins = [
            (u.attributes or {}).get('displayName') or (u.attributes or {}).get('sAMAccountName') or u.distinguished_name
            for u in ad_users
            if 'Global Administrator' in ((u.attributes or {}).get('privilegedRoles') or [])
        ]
        total_users = len(ad_users)
        if len(global_admins) >= 5 or (total_users > 0 and len(global_admins) / total_users > 0.5):
            findings.append({
                'title': 'Excessive Global Administrator Assignments',
                'severity': 'High',
                'description': f'{len(global_admins)} of {total_users} user(s) hold Global '
                                f'Administrator: {", ".join(global_admins)}.',
                'recommendation': 'Microsoft recommends fewer than 5 Global Administrators, '
                                   'generally 2-4 for a tenant this size. Review whether each of '
                                   'these accounts genuinely needs the highest privilege level in '
                                   'the tenant, or whether a narrower built-in role (e.g. User '
                                   'Administrator, Security Administrator) would satisfy their '
                                   'actual job function — this directly implicates AC.L2-3.1.5 '
                                   '(Least Privilege).',
            })

        # Role stacking: Global Administrator already subsumes every other
        # role, so holding it alongside additional NAMED roles is
        # individually redundant and worth flagging on its own — a real,
        # common finding independent of the aggregate count above.
        for u in ad_users:
            attrs = u.attributes or {}
            roles = attrs.get('privilegedRoles') or []
            if 'Global Administrator' in roles and len(roles) > 1:
                other_roles = [r for r in roles if r != 'Global Administrator']
                name = attrs.get('displayName') or attrs.get('sAMAccountName') or u.distinguished_name
                findings.append({
                    'title': 'Redundant Role Stacking on Global Administrator Account',
                    'severity': 'Medium',
                    'description': f'{name} holds Global Administrator alongside '
                                    f'{len(other_roles)} additional role(s) it already subsumes: '
                                    f'{", ".join(other_roles)}.',
                    'recommendation': 'Global Administrator already grants every privilege the '
                                       'additional listed role(s) would provide. Consider removing '
                                       'the redundant role assignments to simplify access review, '
                                       'or — better — reconsider whether this account needs Global '
                                       'Administrator at all given its narrower, named '
                                       'responsibilities (AC.L2-3.1.5).',
                })

        # PILOT FINDING (real, confirmed via external review): a real
        # tenant showed the SAME person appearing twice in Entra — once as
        # a normal Member account, once as a separate B2B Guest "shadow"
        # account (a known Entra behavior, e.g. a self-service B2B invite
        # or a personal Microsoft account linkage). This inflates identity
        # counts and can skew ad_security scoring, since the tool has no
        # way to know these are the same person rather than two genuinely
        # different individuals who happen to share a name. Flagged, never
        # silently merged — merging identity records is a real, separate
        # decision this tool should not make unilaterally.
        member_names = {
            ((u.attributes or {}).get('displayName') or '').strip().lower()
            for u in ad_users if not (u.attributes or {}).get('isGuest')
        }
        member_names.discard('')
        possible_guest_dupes = sorted({
            (u.attributes or {}).get('displayName')
            for u in ad_users
            if (u.attributes or {}).get('isGuest')
            and ((u.attributes or {}).get('displayName') or '').strip().lower() in member_names
        })
        if possible_guest_dupes:
            findings.append({
                'title': 'Possible Duplicate Identity (Member + Guest)',
                'severity': 'Medium',
                'description': f'The following name(s) appear as BOTH a Member account and a '
                                f'separate Guest account: {", ".join(possible_guest_dupes)}. This '
                                f'is a known Entra pattern (e.g. a B2B self-invite or personal '
                                f'Microsoft account linkage) and may represent the same person '
                                f'counted twice.',
                'recommendation': 'Review whether these are genuinely the same individual. If so, '
                                   'this inflates the identity count shown elsewhere in this report '
                                   'and may skew AD/identity scoring — consider removing the '
                                   'redundant Guest account if it serves no distinct purpose. If '
                                   'these are actually two different people who share a name, no '
                                   'action is needed.',
            })

        # Enterprise applications (service principals) holding a
        # high-privilege permission -- a process with broad directory
        # read/write or role-management access is exactly the kind of
        # "privileged function" AC.L2-3.1.7 is concerned with, distinct
        # from human privileged accounts already checked above.
        high_priv_apps = [
            (o.distinguished_name, (o.attributes or {}).get('high_privilege_permissions') or [])
            for o in artifacts.ad_objects
            if o.object_class == 'service_principal' and (o.attributes or {}).get('high_privilege_permissions')
        ]
        if high_priv_apps:
            detail = "; ".join(f"{name} ({', '.join(perms)})" for name, perms in high_priv_apps)
            findings.append({
                'title': 'Enterprise Application Holds High-Privilege Permission',
                'severity': 'Medium',
                'description': f'The following applications hold a high-privilege application '
                                f'permission: {detail}',
                'recommendation': 'Confirm each of these applications genuinely needs this level of '
                                   'access. Broad directory read/write or role-management permissions '
                                   'granted to an application are a real privileged-function risk '
                                   '(AC.L2-3.1.7) — review whether a narrower, least-privilege '
                                   'permission would work instead, especially for any app that is no '
                                   'longer actively used.',
            })

        # Cloud-native finding, using the real Intune compliance signal instead
        # of borrowing on-prem checks that don't apply to these devices.
        # Checked against every device with Intune data (intune_eps), not
        # just cloud_eps, so a hybrid on-prem+Intune device's non-compliance
        # still surfaces here even though it's no longer counted separately.
        noncompliant_cloud = [
            ep.hostname for ep in intune_eps if not self._intune_signal(ep).get('is_compliant')
        ]
        if noncompliant_cloud:
            findings.append({
                'title': 'Intune Device Non-Compliant',
                'severity': 'Critical',
                'description': f'The following managed devices are non-compliant per Intune: '
                                f'{", ".join(noncompliant_cloud)}',
                'recommendation': 'Review the failing compliance policy in Intune for each device '
                                   'and remediate (encryption, OS version, or configuration drift).',
            })

        # Encryption checked directly, independent of Intune's own 'compliant'
        # verdict — that verdict reflects whatever compliance policy the
        # tenant configured, which may not require encryption at all. Only
        # flag when we affirmatively know it's False (metadata is not None),
        # never when the value is unknown. Same intune_eps basis as above.
        unencrypted_cloud = [
            ep.hostname for ep in intune_eps
            if self._intune_signal(ep).get('is_encrypted') is False
        ]
        if unencrypted_cloud:
            findings.append({
                'title': 'Device Not Encrypted',
                'severity': 'Critical',
                'description': f'The following managed devices are not encrypted: '
                                f'{", ".join(unencrypted_cloud)}',
                'recommendation': 'Enable BitLocker (or platform-equivalent encryption) via an '
                                   'Intune disk encryption policy. Data at rest on unencrypted '
                                   'devices is a direct risk to CUI protection requirements, '
                                   'regardless of the device\'s overall Intune compliance state.',
            })

        # A device can report itself encrypted with genuinely no recoverable
        # key anywhere — if the drive fails, the PIN is forgotten, or the
        # TPM needs to be cleared, the data becomes permanently
        # inaccessible. Both encryption AND escrow must be affirmatively
        # confirmed here (never triggered on an unknown/failed lookup) —
        # this is checking for a real, known gap, not guessing at one.
        encrypted_no_escrow = [
            ep.hostname for ep in intune_eps
            if self._intune_signal(ep).get('is_encrypted') is True
            and self._intune_signal(ep).get('bitlocker_key_escrowed') is False
        ]
        if encrypted_no_escrow:
            findings.append({
                'title': 'Device Encrypted But No Recovery Key Escrowed',
                'severity': 'High',
                'description': f'The following managed devices report encryption enabled but have '
                                f'no BitLocker recovery key escrowed: {", ".join(encrypted_no_escrow)}',
                'recommendation': 'Confirm BitLocker is actually configured to back up its recovery '
                                   'key to Entra ID/Intune (not just enabled locally). Without an '
                                   'escrowed key, a forgotten PIN, TPM reset, or hardware fault makes '
                                   'the encrypted data permanently unrecoverable — this directly '
                                   'implicates SC.L2-3.13.10 (cryptographic key management includes '
                                   'the ability to recover keys, not just create them).',
            })

        # Real-time protection state and signature freshness, checked only
        # when affirmatively confirmed (never on an unknown/failed lookup).
        # This is a stronger, more current signal than the compliance-
        # policy REQUIREMENT check elsewhere — that shows what's demanded;
        # this shows what's actually true on the device right now.
        rtp_disabled = [
            ep.hostname for ep in intune_eps
            if self._intune_signal(ep).get('defender_realtime_protection_enabled') is False
        ]
        if rtp_disabled:
            findings.append({
                'title': 'Real-Time Malware Protection Not Active',
                'severity': 'Critical',
                'description': f'The following managed devices do not have real-time malware '
                                f'protection currently active: {", ".join(rtp_disabled)}',
                'recommendation': 'Investigate why real-time protection is disabled on these devices '
                                   'and re-enable it — this directly implicates SI.L1-3.14.2 '
                                   '(malicious code protection).',
            })

        sig_overdue = [
            ep.hostname for ep in intune_eps
            if self._intune_signal(ep).get('defender_signature_overdue') is True
        ]
        if sig_overdue:
            findings.append({
                'title': 'Antivirus Signatures Overdue',
                'severity': 'High',
                'description': f'The following managed devices have overdue antivirus signature '
                                f'updates: {", ".join(sig_overdue)}',
                'recommendation': 'Confirm these devices can reach Microsoft Update or the '
                                   'Defender signature source and are checking in regularly. '
                                   'Outdated signatures weaken malicious code detection '
                                   '(SI.L1-3.14.2) regardless of real-time protection being active.',
            })

        # Policy findings reuse the same pass/fail rules as the scorer, so an
        # inverted setting (e.g. ClearTextPassword should be Disabled) is
        # judged correctly instead of a blind status == "Disabled" check.
        # Grouped by policy_type instead of one flat list, so a report
        # doesn't mix e.g. password-policy failures with two dozen individual
        # audit subcategories in a single unreadable blob.
        #
        # PILOT FINDING (real, confirmed via external review): Conditional
        # Access policies need special handling that the generic loop below
        # can't provide. Microsoft ships several CA policy TEMPLATES
        # disabled by default (their own baseline suggestions) — a tenant
        # that built its own, differently-named custom policies covering
        # the same intent (MFA, blocking legacy auth) correctly leaves
        # those templates disabled, but the generic "any disabled CA
        # policy is a High-severity gap" logic flagged them anyway. That's
        # confidently wrong on a control an assessor cares about, in a way
        # the client can immediately disprove by pointing at their own
        # working, enabled policies — the worst class of finding to ship.
        # True semantic intent-matching across differently-named policies
        # is genuinely hard and NOT attempted here. Instead: if a disabled
        # policy's name matches one of Microsoft's known, commonly-shipped
        # template names, AND the tenant has at least one OTHER enabled CA
        # policy (real evidence a working custom program exists), this is
        # downgraded to an informational note rather than counted as a
        # genuine gap. Any other disabled CA policy (custom-named, or a
        # known template with NO enabled policies at all) is still flagged
        # as a real finding — this only suppresses the specific, confirmed
        # false-positive pattern, not disabled CA policies generally.
        _KNOWN_DISABLED_BY_DEFAULT_CA_TEMPLATES = {
            "Require multifactor authentication for admins",
            "Require multifactor authentication for all users",
            "Block legacy authentication",
            "Require multifactor authentication for Azure management",
        }
        ca_policies = [p for p in artifacts.policies if p.policy_type == 'Conditional Access']
        has_enabled_ca_policy = any(ComplianceScorer._policy_passes(p) is True for p in ca_policies)
        ca_template_notes: List[str] = []

        failing_by_type: Dict[str, List[str]] = {}
        for p in artifacts.policies:
            if ComplianceScorer._policy_passes(p) is not False:
                continue
            if (p.policy_type == 'Conditional Access'
                    and p.policy_name in _KNOWN_DISABLED_BY_DEFAULT_CA_TEMPLATES
                    and has_enabled_ca_policy):
                ca_template_notes.append(p.policy_name)
                continue
            failing_by_type.setdefault(p.policy_type, []).append(p.policy_name)

        if ca_template_notes:
            findings.append({
                'title': 'Microsoft Default Conditional Access Template(s) Disabled',
                'severity': 'Informational',
                'description': (f'The following Microsoft-shipped, disabled-by-default '
                                 f'Conditional Access templates are disabled: '
                                 f'{", ".join(ca_template_notes)}. This tenant has at least '
                                 f'one other Conditional Access policy actually enabled, '
                                 f'which may already cover the same intent under a '
                                 f'different name.'),
                'recommendation': ('Confirm your enabled Conditional Access polic(ies) genuinely '
                                    'cover the same intent as each disabled template listed here '
                                    '(MFA for admins/all users, blocking legacy authentication, or '
                                    'MFA for Azure management, respectively). If so, no action is '
                                    'needed — leaving Microsoft\'s own template disabled in favor of '
                                    'a working custom policy is correct configuration, not a gap.'),
            })

        type_config = {
            'Local Security Policy': (
                'Password & Account Lockout Policy Below Baseline', 'High',
                'Review and strengthen password and account lockout settings via Local '
                'Security Policy or Group Policy.',
            ),
            'UAC (Local Policy)': (
                'UAC Settings Below Baseline', 'High',
                'Review User Account Control settings via Local Security Policy or Group Policy.',
            ),
            'Audit Policy': (
                None, 'High',  # title built dynamically below with the real count
                'Enable auditing for these subcategories via auditpol or Group Policy '
                '(Advanced Audit Policy Configuration). Comprehensive audit logging is '
                'directly relevant to the Audit and Accountability (AU) CMMC practice family.',
            ),
            'Conditional Access': (
                'Conditional Access Policy Not Enforced', 'High',
                'Review the affected Conditional Access polic(ies) in the Entra admin '
                'center. A policy in "report-only" or "disabled" state provides no real '
                'enforcement — move it to enabled once validated, or confirm the disabled '
                'state is intentional (e.g. a deprecated policy pending removal).',
            ),
            'Intune Configuration Profile': (
                'Intune Configuration Profile Deployment Failing', 'High',
                'Review the failing device(s) for the affected configuration profile(s) '
                'in the Intune admin center. Common causes include a device being '
                'offline, failing a prerequisite, or an OS version incompatible with the '
                'profile\'s settings.',
            ),
            'Intune Compliance Policy': (
                'Intune Compliance Policy Requirement Not Enforced', 'High',
                'Review the compliance policy in the Intune admin center and enable this '
                'requirement if it should be enforced. A compliance policy that does not '
                'require a setting means Intune will never flag a device non-compliant '
                'for lacking it, regardless of the device\'s actual configuration.',
            ),
            'Intune Update Ring': (
                'Windows Update Ring Deferral or Auto-Install Setting Below Baseline', 'Medium',
                'Review the Windows Update Ring profile in the Intune admin center. Quality '
                '(security) update deferral longer than about a week meaningfully extends '
                'real vulnerability exposure — consider shortening it. If automatic '
                'installation isn\'t enabled, updates depend on a user noticing and acting, '
                'which is a weaker control for timely flaw remediation (SI.L1-3.14.1).',
            ),
            'Time Synchronization': (
                'Time Synchronization Not Configured', 'Medium',
                'Configure the Windows Time service (w32tm) to synchronize with a '
                'reliable time source — an NTP server, or the domain hierarchy if '
                'domain-joined. Accurate, synchronized time stamps are required for '
                'meaningful audit log correlation across systems (AU.L2-3.3.7).',
            ),
            'Intune App Protection Policy': (
                'App Protection Policy Setting Below Baseline', 'Medium',
                'Review the App Protection Policy in the Intune admin center. These settings '
                'are the primary control for corporate data on personally-owned (BYOD) devices '
                '— a device that isn\'t fully Intune-managed relies on app-level protections '
                '(PIN requirement, backup/save-as blocking) rather than device compliance '
                'policies to keep organizational data separated from personal use.',
            ),
        }
        for policy_type, names in failing_by_type.items():
            title, severity, recommendation = type_config.get(
                policy_type,
                (f'{policy_type} Settings Below Baseline', 'High',
                 'Review and remediate these settings via Group Policy or local security policy.'),
            )
            if policy_type == 'Audit Policy':
                title = f'Audit Policy: {len(names)} Categor{"y" if len(names) == 1 else "ies"} Not Logging'
            findings.append({
                'title': title,
                'severity': severity,
                'description': f'The following settings do not meet the recommended baseline: '
                                f'{", ".join(names)}',
                'recommendation': recommendation,
            })

        if not findings:
            findings.append({
                'title': 'Security Baseline Met',
                'severity': 'Resolved',
                'description': 'All monitored security controls are properly configured',
                'recommendation': 'Continue regular compliance monitoring and updates',
            })

        return findings

    @staticmethod
    def _generate_coverage_notes(artifacts: Any, onprem_eps: List, cloud_eps: List) -> List[str]:
        """Disclose categories with zero data for a plane that's actually
        present, so a clean score never reads as 'everything was checked'
        when large categories were never assessed. Returns an empty list
        when there's nothing to disclose.

        Checks by SOURCE (cloud vs. on-prem policy_type / event source), not
        by whether artifacts.policies/security_events is empty overall — a
        tenant running both planes could have real on-prem policy data while
        the cloud policy collector returned nothing, and the original
        aggregate-emptiness check would have missed that gap entirely.
        """
        notes = []

        has_cloud_policies = any(p.policy_type in _CLOUD_POLICY_TYPES for p in artifacts.policies)
        has_cloud_events = any(e.source in _CLOUD_EVENT_SOURCES for e in artifacts.security_events)
        has_onprem_policies = any(p.policy_type not in _CLOUD_POLICY_TYPES for p in artifacts.policies)
        has_onprem_events = any(e.source not in _CLOUD_EVENT_SOURCES for e in artifacts.security_events)

        if cloud_eps and not has_cloud_policies:
            notes.append(
                'Cloud-managed policy configuration (Entra Conditional Access, Intune '
                'configuration profiles) returned no data for this assessment. This may '
                'mean none are configured in this tenant, or that the collector could not '
                'reach them — check for a Policy.Read.All / '
                'DeviceManagementConfiguration.Read.All permission gap before assuming '
                'the tenant genuinely has no policies configured.'
            )
        if cloud_eps and not has_cloud_events:
            notes.append(
                'Cloud identity sign-in and audit log review returned no data for this '
                'assessment. This may reflect a genuine sign-in log retention limit on '
                'the tenant\'s Entra ID license tier, an empty lookback window, or an '
                'AuditLog.Read.All permission gap.'
            )
        if onprem_eps and not has_onprem_policies:
            notes.append(
                'On-prem security policy data was not available for this assessment '
                '(no records were returned by the collector).'
            )
        if onprem_eps and not has_onprem_events:
            notes.append(
                'On-prem security event log data was not available for this assessment '
                '(no records were returned by the collector).'
            )

        return notes
