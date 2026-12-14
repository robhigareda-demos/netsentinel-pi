#!/usr/bin/env bash
# Launch NetSentinel in full-screen 1920x720 touch kiosk mode on Raspberry Pi OS Desktop.
set -euo pipefail

URL="http://127.0.0.1:8080"

# Ensure only a single kiosk instance launches even if both XDG & compositor autostart fire
LOCK_FILE="/tmp/netsentinel-kiosk.lock"
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  exit 0
fi

# Wait up to 60 seconds for NetSentinel backend to become healthy
for _ in $(seq 1 60); do
  if curl -fsS "${URL}/api/health" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

# Disable screen blanking on X11 sessions (Wayland/labwc handles this via compositor config)
if command -v xset >/dev/null 2>&1 && [ -n "${DISPLAY:-}" ]; then
  xset s off || true
  xset -dpms || true
  xset s noblank || true
fi

# Hide idle mouse cursor for clean touch experience on X11
if command -v unclutter >/dev/null 2>&1 && [ -n "${DISPLAY:-}" ]; then
  unclutter -idle 1 -root >/dev/null 2>&1 &
fi

BROWSER=""
for candidate in chromium chromium-browser; do
  if command -v "$candidate" >/dev/null 2>&1; then
    BROWSER="$candidate"
    break
  fi
done

if [ -z "$BROWSER" ]; then
  echo "Chromium not found. Install chromium and restart." >&2
  exit 1
fi

exec "$BROWSER" \
  --kiosk \
  --window-size=1920,720 \
  --window-position=0,0 \
  --noerrdialogs \
  --disable-infobars \
  --disable-session-crashed-bubble \
  --no-first-run \
  --fast \
  --fast-start \
  --disable-features=TranslateUI \
  --check-for-update-interval=31536000 \
  --overscroll-history-navigation=0 \
  --touch-events=enabled \
  --password-store=basic \
  "$URL"
