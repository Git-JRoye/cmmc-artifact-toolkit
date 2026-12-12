<#
.SYNOPSIS
    CMMC Artifact Toolkit — PowerShell wrapper for scheduled execution.

.DESCRIPTION
    This wrapper is designed to run as a scheduled task on the GCC High
    enclave laptop (TG-LT-001). It:

      1. Signs a JWT client assertion using the TPM-backed certificate
         (non-exportable, Microsoft Platform Crypto Provider).
      2. Invokes the Python toolkit with the signed assertion.
      3. Uploads the run folder to SharePoint via Sites.Selected.
      4. Prunes old runs (keeps the most recent N).
      5. Writes a Windows event on failure.

    The certificate's private key never leaves the TPM. Python receives
    only the signed assertion string, not the key material.

.PARAMETER ConfigPath
    Path to tenants.yaml. Default: script directory's parent.

.PARAMETER OutputDir
    Base directory for run output. Default: C:\ProgramData\TG-Collector\Runs

.PARAMETER PythonExe
    Path to python.exe. Default: python (on PATH).

.PARAMETER CertThumbprint
    Thumbprint of the TPM-backed certificate in LocalMachine\My.

.PARAMETER TenantId
    Azure AD tenant ID for the token request.

.PARAMETER ClientId
    App registration client ID.

.PARAMETER SharePointSiteUrl
    SharePoint site URL for upload (e.g. https://tenant.sharepoint.us/sites/Evidence).
    Leave empty to skip upload.

.PARAMETER SharePointFolder
    Target folder path inside the SharePoint document library.
    Default: "Evidence Collector"

.PARAMETER KeepRuns
    Number of recent run folders to keep. Older runs are deleted.
    Default: 8

.PARAMETER SkipUpload
    Skip the SharePoint upload step.

.PARAMETER DryRun
    Show what would be done without executing the Python toolkit.

.NOTES
    Event Log: Application log, source "CMMC-Toolkit"
    Event IDs:
      1000 = Run started
      1001 = Run completed successfully
      9000 = Run failed
      9001 = Upload failed
#>

[CmdletBinding()]
param(
    [string]$ConfigPath,
    [string]$OutputDir = "C:\ProgramData\TG-Collector\Runs",
    [string]$PythonExe = "python",
    [string]$CertThumbprint,
    [string]$TenantId,
    [string]$ClientId,
    [string]$SharePointSiteUrl,
    [string]$SharePointFolder = "Evidence Collector",
    [int]$KeepRuns = 8,
    [switch]$SkipUpload,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
$EVENT_SOURCE  = "CMMC-Toolkit"
$EVENT_LOG     = "Application"
$SCRIPT_DIR    = Split-Path -Parent $MyInvocation.MyCommand.Definition
$TOOLKIT_ROOT  = Split-Path -Parent $SCRIPT_DIR  # one level up from wrapper/

if (-not $ConfigPath) {
    $ConfigPath = Join-Path $TOOLKIT_ROOT "tenants.yaml"
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

function Ensure-EventSource {
    <#
    .SYNOPSIS Register the event source if it doesn't exist.
    #>
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists($EVENT_SOURCE)) {
            [System.Diagnostics.EventLog]::CreateEventSource($EVENT_SOURCE, $EVENT_LOG)
            Write-Verbose "Created event source '$EVENT_SOURCE' in '$EVENT_LOG'."
        }
    }
    catch {
        Write-Warning "Could not register event source (requires elevation on first run): $_"
    }
}

function Write-ToolkitEvent {
    param(
        [int]$EventId,
        [string]$Message,
        [System.Diagnostics.EventLogEntryType]$EntryType = "Information"
    )
    try {
        Write-EventLog -LogName $EVENT_LOG -Source $EVENT_SOURCE `
            -EventId $EventId -EntryType $EntryType -Message $Message
    }
    catch {
        Write-Warning "Could not write event $EventId : $_"
    }
}

function New-ClientAssertion {
    <#
    .SYNOPSIS
        Build and sign a JWT client assertion using the TPM certificate.

    .DESCRIPTION
        Creates a JWT with:
          Header:  { alg: RS256, typ: JWT, x5t: <thumbprint-base64url> }
          Payload: { aud: <token endpoint>, iss: <client_id>, sub: <client_id>,
                     jti: <guid>, nbf: <now>, exp: <now+10min> }

        The JWT is signed using the certificate's private key through
        Windows CNG (the TPM provider). The private key never leaves
        the hardware.

    .OUTPUTS
        [string] The signed JWT assertion.
    #>
    param(
        [string]$Thumbprint,
        [string]$TenantIdParam,
        [string]$ClientIdParam
    )

    # Find the certificate
    $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object {
        $_.Thumbprint -eq $Thumbprint
    }
    if (-not $cert) {
        throw "Certificate with thumbprint '$Thumbprint' not found in LocalMachine\My."
    }
    if (-not $cert.HasPrivateKey) {
        throw "Certificate '$Thumbprint' has no private key accessible."
    }

    # Determine token endpoint based on tenant cloud
    # GCC High / DoD use login.microsoftonline.us
    $audience = "https://login.microsoftonline.us/$TenantIdParam/oauth2/v2.0/token"

    # Build JWT header
    $thumbBytes = [System.Convert]::FromHexString($Thumbprint)
    $x5t = [Convert]::ToBase64String($thumbBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')

    $header = @{ alg = "RS256"; typ = "JWT"; x5t = $x5t } | ConvertTo-Json -Compress
    $headerB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($header)).TrimEnd('=').Replace('+', '-').Replace('/', '_')

    # Build JWT payload
    $now = [DateTimeOffset]::UtcNow
    $payload = @{
        aud = $audience
        iss = $ClientIdParam
        sub = $ClientIdParam
        jti = [Guid]::NewGuid().ToString()
        nbf = $now.ToUnixTimeSeconds()
        exp = $now.AddMinutes(10).ToUnixTimeSeconds()
    } | ConvertTo-Json -Compress
    $payloadB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($payload)).TrimEnd('=').Replace('+', '-').Replace('/', '_')

    # Sign
    $dataToSign = [Text.Encoding]::UTF8.GetBytes("$headerB64.$payloadB64")
    $privateKey = $cert.PrivateKey
    if ($privateKey -is [System.Security.Cryptography.RSACng]) {
        $sig = $privateKey.SignData($dataToSign, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    }
    elseif ($privateKey -is [System.Security.Cryptography.RSA]) {
        $sig = $privateKey.SignData($dataToSign, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    }
    else {
        # Fallback for CSP-based keys
        $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
        $sig = $rsa.SignData($dataToSign, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    }

    $sigB64 = [Convert]::ToBase64String($sig).TrimEnd('=').Replace('+', '-').Replace('/', '_')

    return "$headerB64.$payloadB64.$sigB64"
}

function Invoke-PythonToolkit {
    <#
    .SYNOPSIS Run the Python assessment toolkit.
    #>
    param(
        [string]$Assertion,
        [string]$Config,
        [string]$Output,
        [string]$Python
    )

    $env:CMMC_CLIENT_ASSERTION = $Assertion
    $runAssessment = Join-Path $TOOLKIT_ROOT "run_assessment.py"

    $args = @($runAssessment, "--config", $Config, "--output-dir", $Output)

    Write-Verbose "Running: $Python $($args -join ' ')"
    $result = & $Python @args 2>&1

    # Capture output
    $stdout = ($result | Where-Object { $_ -is [string] }) -join "`n"
    $stderr = ($result | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] }) -join "`n"

    if ($LASTEXITCODE -ne 0) {
        throw "Python toolkit exited with code $LASTEXITCODE.`nStderr: $stderr`nStdout: $stdout"
    }

    # Parse the run folder from stdout (line: "Output folder: <path>")
    $folderLine = $stdout -split "`n" | Where-Object { $_ -match "^Output folder:" } | Select-Object -First 1
    if ($folderLine -match "Output folder:\s*(.+)$") {
        return $Matches[1].Trim()
    }

    throw "Could not determine run folder from toolkit output."
}

function Invoke-SharePointUpload {
    <#
    .SYNOPSIS Upload the run folder to SharePoint via Graph API (Sites.Selected).
    #>
    param(
        [string]$RunFolder,
        [string]$Assertion,
        [string]$SiteUrl,
        [string]$Folder,
        [string]$TenantIdParam,
        [string]$ClientIdParam
    )

    # Acquire a token for Graph using the same client assertion
    $tokenUrl = "https://graph.microsoft.us/$TenantIdParam/oauth2/v2.0/token"
    $body = @{
        client_id             = $ClientIdParam
        client_assertion      = $Assertion
        client_assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        scope                 = "https://graph.microsoft.us/.default"
        grant_type            = "client_credentials"
    }

    $tokenResp = Invoke-RestMethod -Uri $tokenUrl -Method POST -Body $body -ContentType "application/x-www-form-urlencoded"
    $accessToken = $tokenResp.access_token

    $headers = @{ Authorization = "Bearer $accessToken" }

    # Get the run folder name for the SharePoint subfolder
    $runName = Split-Path -Leaf $RunFolder

    # Upload each file in the run folder (recursive)
    $files = Get-ChildItem -Path $RunFolder -Recurse -File
    foreach ($file in $files) {
        $relativePath = $file.FullName.Substring($RunFolder.Length + 1).Replace('\', '/')
        $uploadPath = "$Folder/$runName/$relativePath"

        # For files < 4MB use simple upload; larger files need upload session
        if ($file.Length -lt 4MB) {
            $uploadUrl = "$SiteUrl/_api/web/GetFolderByServerRelativeUrl('$uploadPath')"
            # Use Graph drive item upload
            $driveItemUrl = "https://graph.microsoft.us/v1.0/sites/root:/sites/$($SiteUrl -replace '^https://[^/]+/sites/','')/drive/root:/$uploadPath`:/content"

            $fileBytes = [System.IO.File]::ReadAllBytes($file.FullName)
            try {
                Invoke-RestMethod -Uri $driveItemUrl -Method PUT -Headers $headers `
                    -Body $fileBytes -ContentType "application/octet-stream" | Out-Null
                Write-Verbose "Uploaded: $relativePath"
            }
            catch {
                Write-Warning "Failed to upload $relativePath : $_"
            }
        }
        else {
            Write-Warning "File too large for simple upload (>4MB), skipping: $relativePath"
        }
    }
}

function Remove-OldRuns {
    <#
    .SYNOPSIS Keep only the N most recent run folders.
    #>
    param(
        [string]$OutputDir,
        [int]$Keep
    )

    if (-not (Test-Path $OutputDir)) { return }

    $folders = Get-ChildItem -Path $OutputDir -Directory |
        Where-Object { $_.Name -match '^\d{4}-\d{2}-\d{2}_\d{6}$' } |
        Sort-Object Name -Descending

    if ($folders.Count -le $Keep) { return }

    $toRemove = $folders | Select-Object -Skip $Keep
    foreach ($old in $toRemove) {
        Write-Verbose "Pruning old run: $($old.Name)"
        Remove-Item -Path $old.FullName -Recurse -Force
    }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

try {
    Ensure-EventSource

    Write-ToolkitEvent -EventId 1000 -Message "CMMC collection run started.`nConfig: $ConfigPath`nOutput: $OutputDir"

    if ($DryRun) {
        Write-Host "[DRY RUN] Would run Python toolkit with:"
        Write-Host "  Config:    $ConfigPath"
        Write-Host "  OutputDir: $OutputDir"
        Write-Host "  Python:    $PythonExe"
        Write-Host "  Cert:      $CertThumbprint"
        Write-Host "  Tenant:    $TenantId"
        Write-Host "  Client:    $ClientId"
        Write-Host "  Upload:    $(if ($SkipUpload) { 'SKIP' } else { $SharePointSiteUrl })"
        Write-Host "  KeepRuns:  $KeepRuns"
        return
    }

    # Validate required params for cert mode
    if (-not $CertThumbprint) { throw "CertThumbprint is required." }
    if (-not $TenantId)       { throw "TenantId is required." }
    if (-not $ClientId)       { throw "ClientId is required." }

    # 1. Sign client assertion with TPM cert
    Write-Verbose "Signing client assertion with certificate $CertThumbprint..."
    $assertion = New-ClientAssertion -Thumbprint $CertThumbprint `
        -TenantIdParam $TenantId -ClientIdParam $ClientId

    # 2. Run the Python toolkit
    Write-Verbose "Running Python toolkit..."
    $runFolder = Invoke-PythonToolkit -Assertion $assertion `
        -Config $ConfigPath -Output $OutputDir -Python $PythonExe

    Write-Host "Run completed: $runFolder"

    # 3. Upload to SharePoint (unless skipped)
    if (-not $SkipUpload -and $SharePointSiteUrl) {
        Write-Verbose "Uploading to SharePoint..."
        try {
            # Re-sign assertion (previous one may be close to expiry)
            $uploadAssertion = New-ClientAssertion -Thumbprint $CertThumbprint `
                -TenantIdParam $TenantId -ClientIdParam $ClientId

            Invoke-SharePointUpload -RunFolder $runFolder `
                -Assertion $uploadAssertion `
                -SiteUrl $SharePointSiteUrl `
                -Folder $SharePointFolder `
                -TenantIdParam $TenantId `
                -ClientIdParam $ClientId

            Write-Host "Upload complete."
        }
        catch {
            $msg = "SharePoint upload failed: $_"
            Write-Warning $msg
            Write-ToolkitEvent -EventId 9001 -Message $msg -EntryType Error
            # Upload failure is non-fatal — the local run is intact
        }
    }

    # 4. Prune old runs
    Remove-OldRuns -OutputDir $OutputDir -Keep $KeepRuns

    Write-ToolkitEvent -EventId 1001 -Message "CMMC collection run completed successfully.`nRun folder: $runFolder"
    Write-Host "Done."
}
catch {
    $errorMsg = "CMMC collection run FAILED: $_`n$($_.ScriptStackTrace)"
    Write-Error $errorMsg
    Write-ToolkitEvent -EventId 9000 -Message $errorMsg -EntryType Error
    exit 1
}
