#!/bin/bash
# Fleet helper for Cryptojacker Smacker.
# Pushes the built `cjsmack` binary to each host, runs a scan, and pulls the
# findings back so you can build one combined evidence report locally.
#
# SAFETY: run this from a CLEAN control machine. Do NOT type admin/shared
# credentials while logged into a suspected-infected host. Prefer SSH keys.
#
# Usage:
#   1. Build the binary:   swift build -c release   (produces .build/release/cjsmack)
#   2. List your hosts, one "user@host" per line, in hosts.txt
#   3. ./deploy-fleet.sh hosts.txt .build/release/cjsmack
#
# Then aggregate:
#   ./.build/release/cjsmack report collected/*.json --out report --format json,txt,csv

set -euo pipefail

HOSTS_FILE="${1:?usage: deploy-fleet.sh hosts.txt path/to/cjsmack}"
BINARY="${2:?usage: deploy-fleet.sh hosts.txt path/to/cjsmack}"
OUTDIR="collected"
mkdir -p "$OUTDIR"

while IFS= read -r target; do
    [ -z "$target" ] && continue
    case "$target" in \#*) continue ;; esac
    echo ">>> $target"
    # cjsmack is built for macOS 10.13+ but needs the Swift 5 runtime: built in
    # on 10.14.4+, otherwise Apple's "Swift 5 Runtime Support for Command Line
    # Tools" package. On 11+ the library is only in the dyld cache, so go by
    # version there rather than looking for the file.
    # (ssh -n: don't let ssh swallow the rest of hosts.txt from stdin.)
    osver=$(ssh -n "$target" 'v=$(sw_vers -productVersion); echo "$v"
        IFS=. read -r a b c <<EOV
$v
EOV
        if [ "$a" -ge 11 ] || { [ "$a" -eq 10 ] && [ "${b:-0}" -ge 15 ]; } \
           || { [ "$a" -eq 10 ] && [ "${b:-0}" -eq 14 ] && [ "${c:-0}" -ge 4 ]; } \
           || [ -e /usr/lib/swift/libswiftCore.dylib ] || [ -e /usr/local/lib/swift/libswiftCore.dylib ]; then
            echo rt-ok
        fi; true' 2>/dev/null) \
        || { echo "  ! ssh failed"; continue; }
    ver=$(echo "$osver" | head -1)
    if ! echo "$osver" | grep -q rt-ok; then
        echo "  ! macOS $ver has no Swift 5 runtime — install Apple's Swift 5 Runtime"
        echo "    Support for Command Line Tools on this host, then re-run. Skipped."
        continue
    fi
    echo "  macOS $ver"
    # copy the binary up
    scp -q "$BINARY" "$target:/tmp/cjsmack" || { echo "  ! scp failed"; continue; }
    # run a read-only scan and write findings on the remote host
    ssh -n "$target" 'chmod +x /tmp/cjsmack && /tmp/cjsmack scan --json /tmp/findings.json >/dev/null' \
        || { echo "  ! remote scan failed"; continue; }
    # pull findings back, named by host
    safe=$(echo "$target" | tr '@/:' '___')
    scp -q "$target:/tmp/findings.json" "$OUTDIR/$safe.json" \
        || { echo "  ! scp back failed"; continue; }
    echo "  collected $OUTDIR/$safe.json"
done < "$HOSTS_FILE"

echo
echo "Done. Build the combined report with:"
echo "  $BINARY report $OUTDIR/*.json --out report --format json,txt,csv"
