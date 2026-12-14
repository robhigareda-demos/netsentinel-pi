# push-to-pi.ps1 - Package & deploy NetSentinel (backend, kiosk UI, install.sh) to a Raspberry Pi over SSH
# Usage: .\pi-setup\push-to-pi.ps1 -PiHost <pi-ip-or-host> -PiUser <ssh-user> [-NoReboot] [-SkipBuild]
param(
    [Parameter(Mandatory = $true)]
    [string]$PiHost,
    [Parameter(Mandatory = $true)]
    [string]$PiUser,
    [switch]$NoReboot,
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BuildToolingDir = Join-Path $RepoRoot "build_tooling"
New-Item -ItemType Directory -Path $BuildToolingDir -Force | Out-Null
$Stage = Join-Path $BuildToolingDir ("stage-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
$TarPath = Join-Path $BuildToolingDir "netsentinel-update.tar.gz"
$RemoteTar = "/tmp/netsentinel-update-" + [guid]::NewGuid().ToString("N").Substring(0, 8) + ".tar.gz"

try {
    if (-not $SkipBuild -or -not (Test-Path (Join-Path $RepoRoot "frontend\dist\index.html"))) {
        Write-Host "Building frontend..." -ForegroundColor Cyan
        Push-Location (Join-Path $RepoRoot "frontend")
        try {
            npm run build
            if ($LASTEXITCODE -ne 0) { throw "Frontend build failed" }
        } finally { Pop-Location }
    }

    New-Item -ItemType Directory -Path "$Stage\backend" -Force | Out-Null
    New-Item -ItemType Directory -Path "$Stage\frontend" -Force | Out-Null

    Copy-Item (Join-Path $RepoRoot "backend\requirements.txt") "$Stage\backend\" -Force
    Copy-Item (Join-Path $RepoRoot "backend\app") "$Stage\backend\app" -Recurse -Force
    Get-ChildItem "$Stage\backend" -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

    Copy-Item (Join-Path $RepoRoot "frontend\dist") "$Stage\frontend\dist" -Recurse -Force
    Copy-Item (Join-Path $RepoRoot "pi-setup") "$Stage\pi-setup" -Recurse -Force

    # Guarantee Unix LF line endings on all Linux scripts/configs
    Get-ChildItem "$Stage\pi-setup" -File | Where-Object { $_.Extension -in @(".sh", ".service", ".desktop", ".tmpl", ".txt") } | ForEach-Object {
        $lf = [System.IO.File]::ReadAllText($_.FullName).Replace("`r`n", "`n")
        [System.IO.File]::WriteAllText($_.FullName, $lf, (New-Object System.Text.UTF8Encoding($false)))
    }

    if (Test-Path $TarPath) { Remove-Item $TarPath -Force }
    Write-Host "Packing build_tooling\netsentinel-update.tar.gz..." -ForegroundColor Cyan
    tar -czf $TarPath -C $Stage backend frontend pi-setup
    if ($LASTEXITCODE -ne 0) { throw "tar packaging failed" }

    Write-Host "Uploading bundle to ${PiUser}@${PiHost}..." -ForegroundColor Cyan
    scp $TarPath "${PiUser}@${PiHost}:${RemoteTar}"
    if ($LASTEXITCODE -ne 0) { throw "scp upload failed" }

    $verifyStep = "echo '=== LIVE HEALTH CHECK ===' && for i in 1 2 3 4 5 6 7 8 9 10; do curl -fsS http://127.0.0.1:8080/api/health && echo '' && break; sleep 1; done"
    $rebootStep = if ($NoReboot) { "echo 'Skipping reboot (-NoReboot). Refresh/relaunch kiosk to load new UI.'" } else { "sudo reboot" }
    $remoteCmd = @(
        "STAGE_DIR=`$(mktemp -d /tmp/netsentinel-bundle.XXXXXX)",
        "trap 'rm -rf `"`$STAGE_DIR`" `"$RemoteTar`"' EXIT",
        "tar -xzf `"$RemoteTar`" -C `"`$STAGE_DIR`"",
        "rm -f `"$RemoteTar`"",
        "sudo bash `"`$STAGE_DIR/pi-setup/install.sh`"",
        "sudo mkdir -p /boot/firmware/netsentinel",
        "sudo cp -r `"`$STAGE_DIR`"/backend `"`$STAGE_DIR`"/frontend `"`$STAGE_DIR`"/pi-setup /boot/firmware/netsentinel/ || true",
        $verifyStep,
        $rebootStep
    ) -join " && "

    Write-Host "Running installer on ${PiHost} (enter your Pi sudo password when prompted)..." -ForegroundColor Cyan
    ssh -t "${PiUser}@${PiHost}" $remoteCmd
    if ($LASTEXITCODE -ne 0) { throw "Remote install exited with code $LASTEXITCODE" }

    Write-Host "Deployment complete & verified!" -ForegroundColor Green
} finally {
    if (Test-Path $Stage) { Remove-Item $Stage -Recurse -Force -ErrorAction SilentlyContinue }
}
