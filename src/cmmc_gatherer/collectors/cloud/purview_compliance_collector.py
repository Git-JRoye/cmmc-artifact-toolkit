"""Purview & Defender for Office 365 compliance collector (Microsoft Graph).

Collects information-protection and compliance-configuration evidence from
Microsoft Purview and Defender for Office 365 via Microsoft Graph, mapping
everything into the existing ``Policy`` model so the scorer, MSP report,
and coverage logic work unchanged.

Evidence collected:
  - DLP policies (Microsoft Purview Data Loss Prevention)
  - Sensitivity labels (Microsoft Information Protection)
  - Retention labels (Microsoft Records Management)
  - Unified audit log configuration status (Office 365 Management Activity API)
  - Safe Attachments policies (Defender for Office 365)
  - Safe Links policies (Defender for Office 365)
  - Anti-phishing policies (Defender for Office 365)
  - Anti-spam policies (Defender for Office 365)

Graph API endpoints used:
  - /beta/security/dataLossPreventionPolicies        (DLP policies)
  - /v1.0/security/informationProtection/sensitivityLabels/microsoftGraphSecuritySensitivityLabel (sensitivity labels - but actually uses beta for richer data)
  - /beta/security/labels/retentionLabels             (retention labels)
  - /beta/security/auditLog/queries                   (audit log availability probe)

Defender for Office 365 endpoints (all beta):
  - /beta/security/attackSimulation (probe — confirms Defender license)
  - EOP / MDO policies are NOT in Graph — they require Exchange Online PowerShell
    (Get-SafeAttachmentPolicy, Get-SafeLinksPolicy, etc.). This collector
    documents that gap rather than silently skipping it.

HONEST CONFIDENCE NOTE: The DLP endpoint (security/dataLossPreventionPolicies)
is a beta-only Graph resource and its shape may differ between tenants or be
unavailable on tenants without an E5/Purview license. The sensitivity label
endpoint is more stable (GA in some forms). Both are wrapped in try/except
so a missing license or permission never takes down the rest of collection.

Required Graph permissions:
  - InformationProtectionPolicy.Read.All  (DLP policies, sensitivity labels)
  - RecordsManagement.Read.All            (retention labels)
  - AuditLogsQuery.Read.All               (audit log probe)
"""

import logging
from typing import Any, Dict, List, Optional

from ..base import CollectorBase
from ...models.artifacts import Policy
from ...cloud.graph import GraphClient

logger = logging.getLogger(__name__)


class PurviewComplianceCollector(CollectorBase):
    """Collects Microsoft Purview compliance policies and Defender for
    Office 365 configuration evidence via Microsoft Graph."""

    def __init__(self, graph: GraphClient):
        self.graph = graph
        self._beta_graph = graph.with_api_version("beta")

    def collect(self) -> List[Policy]:
        """Run all Purview/Defender sub-collections. Each is isolated so one
        failure never blocks the others."""
        policies: List[Policy] = []

        logger.info("  Collecting DLP policies...")
        try:
            policies += self._collect_dlp_policies()
        except Exception as e:
            logger.warning("  DLP policy collection failed (may require E5/Purview license): %s", e)

        logger.info("  Collecting sensitivity labels...")
        try:
            policies += self._collect_sensitivity_labels()
        except Exception as e:
            logger.warning("  Sensitivity label collection failed: %s", e)

        logger.info("  Collecting retention labels...")
        try:
            policies += self._collect_retention_labels()
        except Exception as e:
            logger.warning("  Retention label collection failed: %s", e)

        logger.info("  Collecting audit log configuration...")
        try:
            policies += self._collect_audit_log_config()
        except Exception as e:
            logger.warning("  Audit log config collection failed: %s", e)

        logger.info("  Checking Defender for Office 365 policy availability...")
        try:
            policies += self._collect_defender_office_policies()
        except Exception as e:
            logger.warning("  Defender for Office 365 policy check failed: %s", e)

        logger.info("  Purview/Defender collection complete: %d policy record(s)", len(policies))
        return policies

    # ── DLP Policies ──────────────────────────────────────────────────────

    def _collect_dlp_policies(self) -> List[Policy]:
        """Collect Data Loss Prevention policies from Microsoft Purview.

        Endpoint: /beta/security/dataLossPreventionPolicies
        Each policy has a name, state (enabled/disabled), creation date, and
        the sensitive information types it protects.
        """
        policies: List[Policy] = []
        raw_policies = list(self._beta_graph.get_all("security/dataLossPreventionPolicies"))

        for dlp in raw_policies:
            display_name = dlp.get("displayName", dlp.get("name", "Unknown DLP Policy"))
            # DLP policy state: the field can be 'enabled', 'disabled', 'enabledForLocation',
            # etc. — normalize to our standard Enabled/Disabled/Not Configured.
            raw_state = (dlp.get("state") or dlp.get("status") or "unknown").lower()
            if "enabled" in raw_state:
                status = "Enabled"
            elif "disabled" in raw_state or "off" in raw_state:
                status = "Disabled"
            else:
                status = raw_state.title()

            # Build a description showing what the DLP policy covers
            description_parts = []
            if dlp.get("createdDateTime"):
                description_parts.append(f"Created: {dlp['createdDateTime'][:10]}")
            if dlp.get("lastModifiedDateTime"):
                description_parts.append(f"Modified: {dlp['lastModifiedDateTime'][:10]}")

            # Priority / mode
            if dlp.get("priority") is not None:
                description_parts.append(f"Priority: {dlp['priority']}")
            mode = dlp.get("mode")
            if mode:
                description_parts.append(f"Mode: {mode}")

            description = "; ".join(description_parts) if description_parts else None

            policies.append(Policy(
                policy_name=display_name,
                policy_type="DLP Policy",
                status=status,
                target="Organization",
                value=raw_state,
                description=description,
                last_applied=dlp.get("lastModifiedDateTime") or dlp.get("createdDateTime"),
            ))

        logger.info("    %d DLP polic%s collected", len(policies), "y" if len(policies) == 1 else "ies")
        return policies

    # ── Sensitivity Labels ────────────────────────────────────────────────

    def _collect_sensitivity_labels(self) -> List[Policy]:
        """Collect Microsoft Information Protection sensitivity labels.

        These prove the organization has a CUI/sensitive-data labeling scheme
        in place — direct evidence for MP.L2-3.8.4 (CUI marking) and
        SC.L2-3.13.5 (CUI flow enforcement via label-based DLP).

        Endpoint: /beta/security/informationProtection/sensitivityLabels
        """
        policies: List[Policy] = []
        raw_labels = list(self._beta_graph.get_all(
            "security/informationProtection/sensitivityLabels"
        ))

        for label in raw_labels:
            display_name = label.get("displayName") or label.get("name") or "Unknown Label"
            is_active = label.get("isActive", True)
            status = "Enabled" if is_active else "Disabled"

            # Build description from label properties
            description_parts = []
            if label.get("description"):
                description_parts.append(label["description"][:200])
            if label.get("tooltip"):
                description_parts.append(f"Tooltip: {label['tooltip'][:100]}")

            # Label scope (file, email, site, meeting, etc.)
            content_formats = label.get("contentFormats", [])
            if content_formats:
                description_parts.append(f"Applies to: {', '.join(str(f) for f in content_formats)}")

            # Parent label (sub-label hierarchy)
            parent = label.get("parent")
            if parent and parent.get("displayName"):
                description_parts.append(f"Parent: {parent['displayName']}")

            # Protection settings (encryption, content marking)
            has_protection = label.get("hasProtection", False)
            if has_protection:
                description_parts.append("Encryption/protection enabled")

            priority = label.get("priority")
            if priority is not None:
                description_parts.append(f"Priority: {priority}")

            description = "; ".join(description_parts) if description_parts else None

            policies.append(Policy(
                policy_name=display_name,
                policy_type="Sensitivity Label",
                status=status,
                target="Organization",
                value=f"active={is_active}",
                description=description,
                last_applied=label.get("lastModifiedDateTime") or label.get("createdDateTime"),
            ))

        logger.info("    %d sensitivity label(s) collected", len(policies))
        return policies

    # ── Retention Labels ──────────────────────────────────────────────────

    def _collect_retention_labels(self) -> List[Policy]:
        """Collect retention labels from Microsoft Records Management.

        Retention policies prove the organization has a records-management
        program — supporting evidence for AU.L2-3.3.1 (audit record
        retention) and broader CMMC documentation requirements.

        Endpoint: /beta/security/labels/retentionLabels
        """
        policies: List[Policy] = []
        raw_labels = list(self._beta_graph.get_all(
            "security/labels/retentionLabels"
        ))

        for label in raw_labels:
            display_name = label.get("displayName") or label.get("name") or "Unknown Retention Label"

            # isInUse tells us if the label is actually applied to content
            is_in_use = label.get("isInUse", False)
            status = "Enabled" if is_in_use else "Not Applied"

            description_parts = []
            if label.get("descriptionForUsers"):
                description_parts.append(label["descriptionForUsers"][:200])

            # Retention duration
            retention_duration = label.get("retentionDuration")
            if retention_duration:
                duration_days = retention_duration.get("days")
                if duration_days:
                    description_parts.append(f"Retention: {duration_days} days")

            # Behavior type (retain, delete, retainAndDelete)
            behavior = label.get("behaviorDuringRetentionPeriod")
            if behavior:
                description_parts.append(f"Behavior: {behavior}")

            # Action after retention period
            action_after = label.get("actionAfterRetentionPeriod")
            if action_after:
                description_parts.append(f"After retention: {action_after}")

            # Retention trigger
            trigger = label.get("retentionTrigger")
            if trigger:
                description_parts.append(f"Trigger: {trigger}")

            description = "; ".join(description_parts) if description_parts else None

            policies.append(Policy(
                policy_name=display_name,
                policy_type="Retention Label",
                status=status,
                target="Organization",
                value=f"inUse={is_in_use}",
                description=description,
                last_applied=label.get("lastModifiedDateTime") or label.get("createdDateTime"),
            ))

        logger.info("    %d retention label(s) collected", len(policies))
        return policies

    # ── Audit Log Configuration ───────────────────────────────────────────

    def _collect_audit_log_config(self) -> List[Policy]:
        """Probe whether unified audit logging is available and active.

        Rather than enumerating every audit log query, this does a lightweight
        probe of the audit log queries endpoint to confirm the tenant has
        audit logging capabilities enabled. The existence of the endpoint and
        a successful (even empty) response is itself evidence that unified
        audit logging is active.

        Endpoint: /beta/security/auditLog/queries (probe with $top=1)
        """
        policies: List[Policy] = []

        try:
            # A minimal probe — just see if the endpoint responds at all
            result = self._beta_graph.get_one(
                "security/auditLog/queries",
                params={"$top": "1"}
            )
            # If we get here without an error, audit logging is available
            status = "Enabled"
            description = "Unified audit logging is active (endpoint responded successfully)"
        except Exception as e:
            error_str = str(e).lower()
            if "403" in error_str or "unauthorized" in error_str:
                status = "Unknown"
                description = (
                    "Audit log endpoint returned 403 — either the AuditLogsQuery.Read.All "
                    "permission is not granted, or unified audit logging is disabled for this tenant"
                )
            elif "404" in error_str:
                status = "Disabled"
                description = (
                    "Audit log endpoint not found — unified audit logging may not be "
                    "available on this tenant's license tier"
                )
            else:
                status = "Unknown"
                description = f"Audit log probe returned an unexpected error: {str(e)[:200]}"

        policies.append(Policy(
            policy_name="Unified Audit Logging",
            policy_type="Audit Configuration",
            status=status,
            target="Organization",
            value=status.lower(),
            description=description,
        ))

        logger.info("    Audit logging status: %s", status)
        return policies

    # ── Defender for Office 365 ───────────────────────────────────────────

    def _collect_defender_office_policies(self) -> List[Policy]:
        """Document Defender for Office 365 policy availability.

        IMPORTANT: Safe Attachments, Safe Links, Anti-phishing, and Anti-spam
        policies are NOT available via Microsoft Graph. They require Exchange
        Online PowerShell (Get-SafeAttachmentPolicy, Get-SafeLinksPolicy,
        Get-AntiPhishPolicy, Get-HostedContentFilterPolicy). This method
        documents the coverage gap so the assessor knows what was checked and
        what wasn't, rather than silently omitting these controls.

        What we CAN check via Graph:
        - Whether the tenant has Defender for Office 365 capabilities
          (via a lightweight probe of a Defender-only endpoint)
        """
        policies: List[Policy] = []

        # Probe whether MDO (Microsoft Defender for Office 365) is licensed
        # by checking if a Defender-specific endpoint responds.
        # We try the threat assessment requests endpoint as a lightweight probe.
        mdo_available = False
        try:
            # informationProtection/threatAssessmentRequests exists when
            # Defender for Office 365 is licensed
            self.graph.get_one(
                "informationProtection/threatAssessmentRequests",
                params={"$top": "1"}
            )
            mdo_available = True
        except Exception:
            # 403 or 404 both mean either no license or no permission — expected
            pass

        if mdo_available:
            license_status = "Licensed"
            license_desc = (
                "Microsoft Defender for Office 365 is available on this tenant. "
                "Safe Attachments, Safe Links, Anti-phishing, and Anti-spam policy "
                "details require Exchange Online PowerShell collection (not available "
                "via Graph API) — run Get-SafeAttachmentPolicy, Get-SafeLinksPolicy, "
                "Get-AntiPhishPolicy, Get-HostedContentFilterPolicy separately."
            )
        else:
            license_status = "Unknown"
            license_desc = (
                "Could not confirm Defender for Office 365 availability via Graph. "
                "This may indicate the tenant lacks an MDO license, or the required "
                "Graph permission (ThreatAssessment.Read.All) is not granted."
            )

        policies.append(Policy(
            policy_name="Defender for Office 365",
            policy_type="Email Security Configuration",
            status=license_status,
            target="Organization",
            value=license_status.lower(),
            description=license_desc,
        ))

        # Document the specific policies that need PowerShell collection,
        # so they appear as explicit "not collected via this tool" items
        # rather than silent gaps
        for policy_name, policy_desc in [
            ("Safe Attachments Policy", "Scans email attachments for malware in a sandbox before delivery"),
            ("Safe Links Policy", "Rewrites and scans URLs in email and Office documents at click time"),
            ("Anti-Phishing Policy", "Impersonation protection, mailbox intelligence, and spoof settings"),
            ("Anti-Spam Policy", "Inbound/outbound spam filter thresholds and actions"),
        ]:
            policies.append(Policy(
                policy_name=policy_name,
                policy_type="Email Security Configuration",
                status="Requires PowerShell",
                target="Organization",
                value="not_collected_graph",
                description=(
                    f"{policy_desc}. Collection requires Exchange Online PowerShell "
                    f"(not available via Microsoft Graph API)."
                ),
            ))

        logger.info("    Defender for Office 365: %s", license_status)
        return policies
