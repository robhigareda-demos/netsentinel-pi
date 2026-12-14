#!/usr/bin/env bash
# First-boot wrapper triggered once via cmdline.txt systemd.run=..., logs to bootfs, cleans itself up, and reboots into kiosk.
set -euo pipefail

BOOT_DIR="/boot/firmware"
[ -d "$BOOT_DIR/netsentinel" ] || BOOT_DIR="/boot"
LOG_FILE="$BOOT_DIR/netsentinel/install.log"
CMDLINE_FILE="$BOOT_DIR/cmdline.txt"

exec > >(tee -a "$LOG_FILE") 2>&1
echo "[$(date -Is)] Starting NetSentinel first-boot provisioning..."

# Remove our systemd.run hook from cmdline.txt immediately so the Pi never loops on boot
if [ -f "$CMDLINE_FILE" ]; then
  sed -i -E 's| systemd\.run=[^ ]*firstrun-netsentinel\.sh systemd\.run_success_action=reboot systemd\.unit=kernel-command-line\.target||g' "$CMDLINE_FILE"
fi

bash "$BOOT_DIR/netsentinel/pi-setup/install.sh"
echo "[$(date -Is)] NetSentinel provisioning complete. Rebooting into 1920x720 kiosk..."
sync
exit 0
