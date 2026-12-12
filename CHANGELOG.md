# Changelog

All notable changes to this project will be documented in this file.

## [1.0.0] - 2026-12-09

### Added
- **GCC High / national cloud support** — Commercial, GCC, GCC High and DoD
  tenants all work from one codebase. Defender API hosts are correct for each
  cloud (api-gov for GCC High/DoD, api-gcc for GCC).
- **Shared credential layer** — Graph and Defender share one MSAL token path.
  Supports client-secret mode (commercial testing) and client-assertion mode
  (TPM certificate signing for production).
- **Certificate authentication** — `cert_thumbprint` in tenants.yaml; the
  PowerShell wrapper signs the JWT client assertion via Windows CNG/TPM.
- **Output control** — `--output-dir` flag; each run creates a dated subfolder
  (`YYYY-MM-DD_HHMMSS`). Nothing is written to the working directory.
- **Raw JSON export** — `raw/endpoints.json`, `raw/ad_objects.json`,
  `raw/security_events.json`, `raw/policies.json` per run.
- **Run log** — `run_log.json` with toolkit version, commit hash, timing,
  collector health, errors, SHA-256 per output file and self-hash.
- **Diff since last run** — `diff.json` showing added, removed and changed
  endpoints, AD/identity objects and policies versus the previous run.
- **One-page summary** — `summary_<tenant>.html` with changes first, then
  posture-indicator tiles and inventory counts. Score is labelled "Posture
  Indicator", never SPRS.
- **PowerShell wrapper** — `Invoke-CMMCCollection.ps1` signs the client
  assertion with the TPM cert, runs the Python toolkit, uploads to SharePoint
  via Sites.Selected, prunes old runs (keeps 8), writes Windows events on
  failure.
- **Scheduled task XML** — `CMMC-Collection-Task.xml` for weekly Monday
  07:00 execution as the `tg-collector` service account with run-if-missed.
- **`--list` flag** — validates tenants.yaml and prints tenant config without
  running any collection.
- MIT license.

### Changed
- Version bumped from 0.9.0 to 1.0.0.
- `.claude/` directory added to .gitignore (was only the settings file).
- `runs/` directory added to .gitignore.

### Fixed
- Defender API hosts for GCC (`api-gcc.securitycenter.microsoft.us`) and
  GCC High/DoD (`api-gov.securitycenter.microsoft.us`).
- `secret_ref` is now optional in tenants.yaml when using certificate mode.

## [0.9.0] - 2026-11-xx

### Added
- Initial artifact collection: endpoints, AD objects, security events, policies.
- Compliance scoring across six dimensions (firewall, AV, updates, policies,
  event logging, AD security).
- MSP report exporter (HTML).
- Multi-tenant support via tenants.yaml.
- Entra ID, Intune, MDE cloud collectors.
- On-prem Windows/AD collectors (PowerShell + LDAP).
- Demo mode for testing without a real environment.
