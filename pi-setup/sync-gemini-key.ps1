# sync-gemini-key.ps1 - Verify build_tooling\apikey.txt live and sync it safely to /etc/netsentinel/.env on a Pi.
# Usage: .\pi-setup\sync-gemini-key.ps1 -PiHost <pi-ip-or-host> -PiUser <ssh-user> [-VerifyOnly]
param(
    [string]$PiHost = "",
    [string]$PiUser = "",
    [string]$KeyFile = "",
    [switch]$VerifyOnly
)

$ErrorActionPreference = "Stop"
[System.Net.ServicePointManager]::Expect100Continue = $false
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not $KeyFile) {
    $KeyFile = Join-Path $RepoRoot "build_tooling\apikey.txt"
}
if (-not (Test-Path $KeyFile)) {
    throw "Key file not found: $KeyFile"
}

$Key = (Get-Content -Raw $KeyFile).Trim().Trim('"').Trim("'")
if (-not $Key) {
    throw "Key file is empty: $KeyFile"
}

$IsVertex = $Key.StartsWith("AQ.")
$ModeLabel = if ($IsVertex) { "vertexai-api-key (Vertex AI Express)" } else { "gemini-api-key (Google AI Studio)" }
Write-Host "Detected key format: $ModeLabel (length $($Key.Length))" -ForegroundColor Cyan

# 1. Verify key live via x-goog-api-key header (never put API keys in URL query strings)
$Model = "gemini-3.8-flash"
$Url = if ($IsVertex) {
    "https://aiplatform.googleapis.com/v1/publishers/google/models/${Model}:generateContent"
} else {
    "https://generativelanguage.googleapis.com/v1beta/models/${Model}:generateContent"
}
$Payload = '{"contents":[{"role":"user","parts":[{"text":"Reply with JSON: {\"ok\":true}"}]}]}'
$Headers = @{ "x-goog-api-key" = $Key }

Write-Host "Testing key live against $Model..." -ForegroundColor Cyan
try {
    $null = Invoke-RestMethod -Method Post -Uri $Url -Headers $Headers -ContentType "application/json" -Body $Payload -TimeoutSec 20
    Write-Host "KEY VERIFIED LIVE: $Model responded OK!" -ForegroundColor Green
} catch {
    Write-Host "KEY VERIFICATION FAILED: $($_.Exception.Message)" -ForegroundColor Red
    throw
}

if ($VerifyOnly) {
    exit 0
}
if (-not $PiHost -or -not $PiUser) {
    throw "Specify -PiHost and -PiUser to sync the key to your Raspberry Pi (or use -VerifyOnly)."
}

# 2. Upload key into a randomized user-owned temp file (0600) and remove immediately after applying
$TmpLocal = Join-Path $RepoRoot ("build_tooling\.tmp-gk-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
$RemoteKeyFile = "/tmp/.ns-gk-" + [guid]::NewGuid().ToString("N").Substring(0, 12)
try {
    [System.IO.File]::WriteAllText($TmpLocal, $Key, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "Uploading key securely to ${PiUser}@${PiHost}..." -ForegroundColor Cyan
    scp $TmpLocal "${PiUser}@${PiHost}:${RemoteKeyFile}"
    if ($LASTEXITCODE -ne 0) { throw "scp failed" }
} finally {
    if (Test-Path $TmpLocal) { Remove-Item -Force $TmpLocal -ErrorAction SilentlyContinue }
}

$PyScript = @"
import os
from pathlib import Path
key_path = Path("$RemoteKeyFile")
k = key_path.read_text(encoding="utf-8").strip()
p = Path("/etc/netsentinel/.env")
lines = [ln for ln in p.read_text(encoding="utf-8").splitlines() if not ln.startswith("GEMINI_API_KEY=")]
lines.append(f"GEMINI_API_KEY={k}")
p.write_text("\n".join(lines) + "\n", encoding="utf-8")
os.chmod(p, 0o600)
"@
$EncodedPy = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($PyScript))
$RemoteCmd = "chmod 600 `"$RemoteKeyFile`" && echo $EncodedPy | base64 -d | sudo python3 - && rm -f `"$RemoteKeyFile`" && sudo systemctl restart netsentinel && for i in 1 2 3 4 5 6 7 8 9 10; do curl -fsS http://127.0.0.1:8080/api/health && echo '' && exit 0; sleep 1; done; exit 1"

Write-Host "Updating /etc/netsentinel/.env on ${PiHost} (enter Pi sudo password if prompted)..." -ForegroundColor Cyan
ssh -t "${PiUser}@${PiHost}" $RemoteCmd
if ($LASTEXITCODE -ne 0) { throw "Remote update failed" }

Write-Host "Gemini API key synced and verified on ${PiHost}!" -ForegroundColor Green
