# deploy-to-sdcard.ps1 - Copy pre-built NetSentinel bundle to a Raspberry Pi OS SD card (FAT32 bootfs)
# Usage: .\pi-setup\deploy-to-sdcard.ps1 [-DriveLetter F] [-EnableAutoFirstBoot]
param(
    [string]$DriveLetter = "",
    [switch]$EnableAutoFirstBoot
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

# Auto-detect Raspberry Pi OS bootfs partition if DriveLetter not specified
if (-not $DriveLetter) {
    $candidates = [System.IO.DriveInfo]::GetDrives() | Where-Object {
        $_.IsReady -and $_.DriveType -eq "Removable" -and
        (Test-Path (Join-Path $_.Name "config.txt")) -and
        (Test-Path (Join-Path $_.Name "cmdline.txt"))
    }
    if ($candidates.Count -eq 1) {
        $DriveLetter = $candidates[0].Name.Substring(0, 1)
    } elseif ($candidates.Count -gt 1) {
        $list = ($candidates | ForEach-Object { $_.Name }) -join ", "
        Write-Error "Multiple Raspberry Pi SD cards found ($list). Pass -DriveLetter explicitly."
        exit 1
    } else {
        Write-Error "No Raspberry Pi OS SD card (bootfs containing config.txt & cmdline.txt) detected. Plug in the SD card or pass -DriveLetter."
        exit 1
    }
}

$BootRoot = "${DriveLetter}:\"
if (-not (Test-Path (Join-Path $BootRoot "cmdline.txt"))) {
    Write-Error "Drive $BootRoot does not look like a Raspberry Pi OS boot partition (cmdline.txt not found)."
    exit 1
}

$FrontendDist = Join-Path $RepoRoot "frontend\dist\index.html"
if (-not (Test-Path $FrontendDist)) {
    Write-Host "Building React kiosk frontend..." -ForegroundColor Cyan
    Push-Location (Join-Path $RepoRoot "frontend")
    try {
        npm run build
        if ($LASTEXITCODE -ne 0) { throw "Frontend build failed" }
    } finally {
        Pop-Location
    }
}

$TargetDir = Join-Path $BootRoot "netsentinel"
Write-Host "Copying NetSentinel bundle to $TargetDir ..." -ForegroundColor Cyan
if (Test-Path $TargetDir) { Remove-Item $TargetDir -Recurse -Force }
New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null

# Copy backend (excluding caches/tests/venv)
$BackendDest = Join-Path $TargetDir "backend"
New-Item -ItemType Directory -Path $BackendDest -Force | Out-Null
Copy-Item (Join-Path $RepoRoot "backend\requirements.txt") $BackendDest -Force
Copy-Item (Join-Path $RepoRoot "backend\app") (Join-Path $BackendDest "app") -Recurse -Force
Get-ChildItem -Path $BackendDest -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

# Copy pre-built frontend/dist
$DistDest = Join-Path $TargetDir "frontend\dist"
New-Item -ItemType Directory -Path (Split-Path $DistDest) -Force | Out-Null
Copy-Item (Join-Path $RepoRoot "frontend\dist") $DistDest -Recurse -Force

# Copy pi-setup scripts and normalize LF line endings for Linux
$SetupDest = Join-Path $TargetDir "pi-setup"
Copy-Item (Join-Path $RepoRoot "pi-setup") $SetupDest -Recurse -Force
Get-ChildItem -Path $SetupDest -File | Where-Object { $_.Extension -in @(".sh", ".service", ".desktop", ".tmpl", ".txt") } | ForEach-Object {
    $raw = [System.IO.File]::ReadAllText($_.FullName)
    $lf = $raw.Replace("`r`n", "`n")
    [System.IO.File]::WriteAllText($_.FullName, $lf, (New-Object System.Text.UTF8Encoding($false)))
}

if ($EnableAutoFirstBoot) {
    $UserDataPath = Join-Path $BootRoot "user-data"
    if (Test-Path $UserDataPath) {
        # Modern Raspberry Pi OS (cloud-init nocloud): wire runcmd + clean post-install reboot
        $BackupPath = Join-Path $BootRoot "user-data.netsentinel.bak"
        if (-not (Test-Path $BackupPath)) {
            Copy-Item $UserDataPath $BackupPath -Force
        }
        $ud = [System.IO.File]::ReadAllText($UserDataPath)
        if ($ud -notlike "*netsentinel/pi-setup/install.sh*") {
            $ud = $ud.TrimEnd("`r", "`n")
            if ($ud -match "(?m)^runcmd:\s*$") {
                $ud = $ud + "`n  - [ bash, -c, `"bash /boot/firmware/netsentinel/pi-setup/install.sh 2>&1 | tee /boot/firmware/netsentinel/install.log`" ]"
            } else {
                $ud = $ud + "`nruncmd:`n  - [ bash, -c, `"bash /boot/firmware/netsentinel/pi-setup/install.sh 2>&1 | tee /boot/firmware/netsentinel/install.log`" ]"
            }
            if ($ud -notmatch "(?m)^power_state:") {
                $ud = $ud + "`npower_state:`n  mode: reboot`n  message: `"NetSentinel installed; rebooting into 1920x720 touch kiosk`"`n  timeout: 30`n  condition: true`n"
            } else {
                $ud = $ud + "`n"
            }
            [System.IO.File]::WriteAllText($UserDataPath, $ud.Replace("`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))
            Write-Host "Wired automatic first-boot install into cloud-init user-data (backup: user-data.netsentinel.bak)" -ForegroundColor Green
        } else {
            Write-Host "cloud-init user-data already contains NetSentinel install hook." -ForegroundColor Yellow
        }
    } else {
        # Legacy Raspberry Pi OS fallback: cmdline.txt systemd.run
        $CmdlinePath = Join-Path $BootRoot "cmdline.txt"
        $BackupPath = Join-Path $BootRoot "cmdline.txt.netsentinel.bak"
        if (-not (Test-Path $BackupPath)) {
            Copy-Item $CmdlinePath $BackupPath -Force
        }
        $cmdline = ([System.IO.File]::ReadAllText($CmdlinePath)).Trim()
        $hook = "systemd.run=/boot/firmware/netsentinel/pi-setup/firstrun-netsentinel.sh systemd.run_success_action=reboot systemd.unit=kernel-command-line.target"
        if ($cmdline -notlike "*firstrun-netsentinel.sh*") {
            $newCmdline = "$cmdline $hook`n"
            [System.IO.File]::WriteAllText($CmdlinePath, $newCmdline, (New-Object System.Text.UTF8Encoding($false)))
            Write-Host "Enabled automatic first-boot installation via cmdline.txt (backup: cmdline.txt.netsentinel.bak)" -ForegroundColor Green
        }
    }
}

Write-Host ""
Write-Host "NetSentinel successfully staged onto SD card ($TargetDir)!" -ForegroundColor Green
if ($EnableAutoFirstBoot) {
    Write-Host "Plug the SD card into your Raspberry Pi 4 (with Ethernet connected) and power on." -ForegroundColor Yellow
    Write-Host "First boot will auto-install AdGuard Home + NetSentinel (~2-3 min), reboot once, and open the 1920x720 kiosk!" -ForegroundColor Yellow
} else {
    Write-Host "Boot your Pi 4 and run once: sudo bash /boot/firmware/netsentinel/pi-setup/install.sh" -ForegroundColor Yellow
}
