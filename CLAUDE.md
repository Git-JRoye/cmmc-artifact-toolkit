# CMMC Artifact Toolkit — Claude Code Project Context

## What This Is

A CMMC Level 2 / NIST SP 800-171 Rev 2 artifact-gathering toolkit built for MSPs, MSSPs, and OSAs. It collects compliance evidence from Windows endpoints, Active Directory, Entra ID, Intune, and Microsoft Defender for Endpoint, then scores the security posture and produces a client-ready HTML report suitable for handing to a C3PAO assessor.

## Critical Design Principle

**This tool is for PROVING controls exist (assessment artifacts for C3PAO/assessors), NOT for remediation.** The report presents evidence of what IS configured. The findings page is a supplementary resource for the OSA and is explicitly excluded from the assessment. Never add "fix this" or prescriptive remediation language to the main report output.

## Project Structure

```
src/cmmc_gatherer/
├── collectors/
│   ├── onprem/          # Windows/AD plane (PowerShell-backed)
│   └── cloud/           # Entra ID / Intune / MDE plane (Graph + MDE APIs)
├── cloud/
│   ├── cloud_config.py  # National cloud registry + TenantProfile
│   └── graph.py         # Graph auth + MDE client + paged requests
├── models/artifacts.py  # Shared artifact types (Endpoint, ADObject, etc.)
├── control_mapping.py   # Evidence → CMMC practice mapping (DIRECT/SUPPORTING)
├── utils/compliance.py  # Six-dimension weighted compliance scorer
├── exporters/
│   └── msp_report_exporter.py  # Main HTML report (173KB — large file)
├── orchestrator.py      # Per-tenant: picks plane(s), runs collectors
└── gatherer.py          # Top-level entry point
```

## Running

```bash
pip install -r requirements.txt
python run_assessment.py --config tenants.yaml --list   # validate config
python run_assessment.py --all                          # full collection
python run_assessment.py --tenant <name>                # single tenant
```

Requires Python 3.10+. On-prem needs PowerShell 5.1+ on the Windows host.

## Configuration

- `tenants.yaml` — per-tenant config (tenant_id, client_id, auth, planes). **Never commit this — it contains secrets.**
- `tenants.example.yaml` — safe reference template
- `.env` — optional environment variables

## Key Architecture Decisions

- **Two collection planes, one model set**: On-prem (PowerShell + LDAP) and cloud (Graph + MDE API) feed the same artifact models and scorer. Each tenant runs whichever planes apply.
- **National cloud support**: Commercial, GCC, GCC High, DoD — determined by TenantProfile config, not code branches.
- **MDE API is separate from Graph**: `api.securitycenter.microsoft.com` (or `api.security.microsoft.com`) uses its own OAuth resource/scope, not `https://graph.microsoft.com/.default`.
- **Microsoft-managed CA policies**: Show all CA policies including disabled Microsoft-managed ones — do NOT suppress or filter them. The assessor should see everything.
- **TVM events excluded from event_logging score**: Vulnerability findings are `SecurityEvent` objects but are excluded from the event_logging scorer's Critical/Error ratio via `_EVENT_LOGGING_EXCLUDED_SOURCES` in `compliance.py`.
- **Per-severity vulnerability bucketing**: The MDE vulnerability collector caps at 5 per severity level (Critical/High/Medium/Low) for a representative evidence sample, not a flat top-N dominated by one severity.

## Working With the Report Exporter

`msp_report_exporter.py` is very large (~173KB). When editing it, read only the specific section you need rather than the whole file. Key sections:
- Endpoint evidence table
- Identity/AD evidence
- Policy evidence (CA policies, Intune profiles, compliance policies)
- Security events (Entra sign-ins, audit logs, MDE alerts, TVM findings)
- Compliance scoring dashboard
- CMMC practice mapping navigation

## Testing

```bash
python -m pytest tests/
python pilot_test.py          # integration pilot against real tenant
```

## Graph API Permissions Required

See `docs/USER_GUIDE_SINGLE_ORG.md` §3.3 for the full permission list. Key ones:
- Microsoft Graph: `DeviceManagementConfiguration.Read.All`, `Directory.Read.All`, `AuditLog.Read.All`, `SecurityEvents.Read.All`, etc.
- MDE (WindowsDefenderATP): `Machine.Read.All`, `Vulnerability.Read.All`, `Alert.Read.All`, `SecurityRecommendation.Read.All`
