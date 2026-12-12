# CMMC Artifact Toolkit — Install Runbook

## Prerequisites

| Requirement | Detail |
|---|---|
| Python | 3.10+ (3.10 tested; 3.12 compatible) |
| PowerShell | 5.1+ (Windows built-in) |
| OS | Windows 10/11 or Server 2019+ for on-prem; any OS for cloud-only |
| Network | Outbound HTTPS to `graph.microsoft.us`, `login.microsoftonline.us`, `api-gov.securitycenter.microsoft.us` (GCC High) |

## 1. Clone or extract the release

```powershell
# From a tagged release:
git clone https://github.com/tenguard/cmmc-artifact-toolkit.git
cd cmmc-artifact-toolkit
git checkout v1.0.0
```

## 2. Install Python dependencies

```powershell
pip install -r requirements-lock.txt
```

## 3. Create the app registration

In the target tenant's Entra ID (Azure AD):

1. **App registrations → New registration**
   - Name: `TG-Evidence-Collector` (or your preferred name)
   - Supported account types: **Single tenant**
   - No redirect URI needed

2. **API permissions** (application, not delegated):

   **Microsoft Graph:**
   - `Device.Read.All`
   - `DeviceManagementConfiguration.Read.All`
   - `DeviceManagementManagedDevices.Read.All`
   - `Directory.Read.All`
   - `AuditLog.Read.All`
   - `SecurityEvents.Read.All`
   - `Policy.Read.All`
   - `IdentityRiskyUser.Read.All`
   - `BitLockerKey.ReadBasic.All`
   - `Sites.Selected` (for upload — grant per-site write separately)

   **WindowsDefenderATP (MDE):**
   - `Machine.Read.All`
   - `Vulnerability.Read.All`
   - `Alert.Read.All`
   - `SecurityRecommendation.Read.All`

3. **Grant admin consent** for all permissions.

4. **Certificates & secrets:**
   - For **production (GCC High):** Upload the public key of a TPM-backed certificate (see §5).
   - For **commercial testing:** Create a client secret and note the value.

5. **Properties:**
   - Assignment required: **Yes**
   - Visible to users: **No**

## 4. Configure tenants.yaml

```yaml
tenants:
  - tenant_key: acme
    display_name: "Acme Corp"
    tenant_id: "YOUR-TENANT-ID"
    client_id: "YOUR-CLIENT-ID"
    national_cloud: gcc_high          # or: commercial, gcc, dod
    planes: [cloud]                   # or: [onprem], [cloud, onprem]

    # Secret mode (commercial testing):
    secret_ref: "TENGUARD_GRAPH_CLIENT_SECRET"

    # Certificate mode (production):
    # cert_thumbprint: "ABCDEF1234567890..."
    # (remove secret_ref when using cert mode)
```

**Never commit tenants.yaml** — it references secrets.

## 5. Certificate setup (GCC High production)

On the enclave laptop (TG-LT-001):

```powershell
# Generate a TPM-backed certificate (non-exportable)
$cert = New-SelfSignedCertificate `
    -Subject "CN=TG-Evidence-Collector" `
    -CertStoreLocation "Cert:\LocalMachine\My" `
    -Provider "Microsoft Platform Crypto Provider" `
    -KeyExportPolicy NonExportable `
    -KeySpec Signature `
    -KeyLength 2048 `
    -KeyAlgorithm RSA `
    -HashAlgorithm SHA256 `
    -NotAfter (Get-Date).AddMonths(12)

# Export the public key for Entra ID upload
Export-Certificate -Cert $cert -FilePath "TG-Evidence-Collector.cer"

# Grant the tg-collector service account read access to the private key
# (Use certlm.msc → right-click cert → All Tasks → Manage Private Keys)
```

Upload `TG-Evidence-Collector.cer` to the app registration in Entra ID.

Add `cert_thumbprint` to tenants.yaml (and remove `secret_ref`).

## 6. Validate the configuration

```powershell
python run_assessment.py --config tenants.yaml --list
```

This prints each tenant's config without running any collection.

## 7. Test run (commercial)

```powershell
# Set the secret:
$env:TENGUARD_GRAPH_CLIENT_SECRET = "your-secret"

# Run:
python run_assessment.py --config tenants.yaml --output-dir runs
```

Check the output in `runs/YYYY-MM-DD_HHMMSS/`:
- `report_<tenant>.html` — full assessment report
- `summary_<tenant>.html` — one-page summary
- `raw/` — JSON per collector category
- `run_log.json` — run metadata with SHA-256 hashes
- `diff.json` — changes since last run (if applicable)

## 8. Install the scheduled task (GCC High)

```powershell
# Edit the task XML to fill in your values:
notepad wrapper\CMMC-Collection-Task.xml

# Import:
Register-ScheduledTask `
    -Xml (Get-Content wrapper\CMMC-Collection-Task.xml -Raw) `
    -TaskName "CMMC Evidence Collection" `
    -TaskPath "\TenGuard\" `
    -User ".\tg-collector" `
    -Password (Read-Host -AsSecureString "tg-collector password")
```

Or test the wrapper manually first:

```powershell
.\wrapper\Invoke-CMMCCollection.ps1 `
    -CertThumbprint "YOUR_THUMBPRINT" `
    -TenantId "YOUR_TENANT_ID" `
    -ClientId "YOUR_CLIENT_ID" `
    -OutputDir "C:\ProgramData\TG-Collector\Runs" `
    -SkipUpload `
    -Verbose
```

## 9. SharePoint evidence library (Sites.Selected)

Grant the app write access to a specific SharePoint site:

```powershell
# Using Microsoft Graph PowerShell:
Connect-MgGraph -Scopes "Sites.FullControl.All"
$siteId = (Get-MgSite -Search "TG Compliance Evidence").Id

New-MgSitePermission -SiteId $siteId -Body @{
    roles = @("write")
    grantedToIdentities = @(@{
        application = @{
            id = "YOUR-CLIENT-ID"
            displayName = "TG-Evidence-Collector"
        }
    })
}
```

## 10. Post-install verification

- [ ] `--list` shows correct tenant config
- [ ] Test run produces all expected output files
- [ ] `run_log.json` contains valid SHA-256 hashes
- [ ] Summary HTML opens correctly and shows "Posture Indicator" (not SPRS)
- [ ] Scheduled task fires and completes (check Event Viewer → Application → source "CMMC-Toolkit")
- [ ] SharePoint upload places files in the correct library
- [ ] After 9+ runs, only 8 run folders are retained

## Troubleshooting

| Symptom | Fix |
|---|---|
| `No environment variable set for 'X'` | Set the secret: `$env:X = "value"` |
| `Certificate not found` | Check thumbprint in `Cert:\LocalMachine\My`; ensure `tg-collector` has private key access |
| `401 from Graph` | Verify admin consent is granted; check `national_cloud` matches the tenant |
| `403 from MDE API` | MDE permissions are on the WindowsDefenderATP resource, not Graph |
| Event 9000 in Event Viewer | Check the error message; most common: network or auth failure |
