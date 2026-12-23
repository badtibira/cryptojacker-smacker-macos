#!/bin/bash
#
# install-watch.sh — run Cryptojacker Smacker's watch mode in the background via
# a LaunchDaemon. By default it checks every 10 minutes for 48 hours, then the
# tool self-expires (the daemon stays installed but does nothing until removed).
#
# READ-ONLY by default: it notifies and logs new threats but changes nothing.
# Pass --isolate to let it automatically block mining-pool domains on detection.
#
# Usage (run with sudo — a LaunchDaemon is system-level):
#   sudo ./install-watch.sh /path/to/cjsmack          # install, read-only
#   sudo ./install-watch.sh /path/to/cjsmack --isolate # install, auto-isolate
#   sudo ./install-watch.sh --uninstall                # remove it
#
# Logs: /var/log/cryptojacker-smacker-watch.log
#
set -euo pipefail

LABEL="com.cryptojackersmacker.watch"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
LOG="/var/log/cryptojacker-smacker-watch.log"
INTERVAL=600          # 10 minutes
WINDOW_HOURS=48

if [ "${1:-}" = "--uninstall" ]; then
    launchctl bootout system "$PLIST" 2>/dev/null || true
    rm -f "$PLIST"
    echo "Uninstalled $LABEL."
    exit 0
fi

BIN="${1:?usage: sudo ./install-watch.sh /path/to/cjsmack [--isolate]  |  --uninstall}"
[ -x "$BIN" ] || { echo "! $BIN is not an executable cjsmack binary"; exit 1; }
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"   # absolute path

ISOLATE_ARG=""
[ "${2:-}" = "--isolate" ] && ISOLATE_ARG="<string>--isolate</string>"

UNTIL=$(( $(date +%s) + WINDOW_HOURS * 3600 ))

cat > "$PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>              <string>$LABEL</string>
    <key>ProgramArguments</key>
    <array>
        <string>$BIN</string>
        <string>watch</string>
        <string>--once</string>
        <string>--until</string>
        <string>$UNTIL</string>
        $ISOLATE_ARG
    </array>
    <key>StartInterval</key>      <integer>$INTERVAL</integer>
    <key>RunAtLoad</key>          <true/>
    <key>StandardOutPath</key>    <string>$LOG</string>
    <key>StandardErrorPath</key>  <string>$LOG</string>
</dict>
</plist>
PLISTEOF

chown root:wheel "$PLIST"
chmod 644 "$PLIST"
launchctl bootout system "$PLIST" 2>/dev/null || true
launchctl bootstrap system "$PLIST"

echo "Installed $LABEL:"
echo "  binary:   $BIN"
echo "  interval: every $INTERVAL s"
echo "  window:   $WINDOW_HOURS h (self-expires at epoch $UNTIL)"
echo "  mode:     $([ -n "$ISOLATE_ARG" ] && echo 'auto-isolate' || echo 'read-only (notify + log)')"
echo "  log:      $LOG"
echo "Uninstall with: sudo ./install-watch.sh --uninstall"
