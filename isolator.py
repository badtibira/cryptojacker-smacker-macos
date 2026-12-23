#!/usr/bin/env python3
"""
Cryptojacker Smacker — Isolator (Step 3)

Blocks known / observed mining-pool domains on THIS machine by adding entries
to /etc/hosts that point them at 0.0.0.0, inside a clearly marked, reversible
block. DRY-RUN by default; needs --apply (and usually sudo) to write.

Usage:
    python3 isolator.py --list                         # show current blocks
    python3 isolator.py --from-findings findings.json  # dry-run block pool hosts seen
    python3 isolator.py --add pool.minexmr.com --apply # block one domain
    python3 isolator.py --remove-all --apply           # undo everything we added

It only ever edits the region between its own BEGIN/END markers, so the rest
of /etc/hosts is never touched. On macOS you may need to flush DNS afterwards:
    sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HOSTS = Path("/etc/hosts")
BEGIN = "# >>> cryptojacker-smacker blocklist >>>"
END = "# <<< cryptojacker-smacker blocklist <<<"

# A few well-known public pools to seed the list with --seed.
SEED_DOMAINS = [
    "pool.minexmr.com", "xmr.nanopool.org", "pool.supportxmr.com",
    "pool.hashvault.pro", "gulf.moneroocean.stream",
]


def read_hosts() -> str:
    try:
        return HOSTS.read_text()
    except (FileNotFoundError, PermissionError):
        return ""


def current_block(text: str) -> list[str]:
    """Return the domains currently in our managed block."""
    m = re.search(re.escape(BEGIN) + r"(.*?)" + re.escape(END), text, re.S)
    if not m:
        return []
    domains = []
    for line in m.group(1).splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            parts = line.split()
            if len(parts) >= 2:
                domains.append(parts[1])
    return domains


def render_block(domains: list[str]) -> str:
    lines = [BEGIN, "# Managed by cryptojacker-smacker. Edit via isolator.py, not by hand."]
    for d in sorted(set(domains)):
        lines.append(f"0.0.0.0 {d}")
    lines.append(END)
    return "\n".join(lines)


def write_block(domains: list[str], dry: bool) -> None:
    text = read_hosts()
    block = render_block(domains)
    if BEGIN in text and END in text:
        new = re.sub(re.escape(BEGIN) + r".*?" + re.escape(END), block, text, flags=re.S)
    else:
        sep = "" if text.endswith("\n") or not text else "\n"
        new = text + sep + "\n" + block + "\n"

    if dry:
        print("[dry-run] would write this managed block to /etc/hosts:\n")
        print(block)
        print("\n(Re-run with --apply, likely via sudo, to write it.)")
        return
    try:
        HOSTS.write_text(new)
    except PermissionError:
        print("! Permission denied writing /etc/hosts. Re-run with sudo.", file=sys.stderr)
        raise SystemExit(2)
    print(f"Wrote {len(set(domains))} blocked domain(s) to /etc/hosts.")
    print("Flush DNS: sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder")


def pool_hosts_from_findings(path: str) -> list[str]:
    data = json.loads(Path(path).read_text())
    hosts: list[str] = []
    for f in data.get("findings", []):
        if f.get("kind") == "network":
            remote = f.get("detail", {}).get("remote", "")
            host = remote.rpartition(":")[0]
            # keep hostnames, skip bare IPs (hosts file can't usefully block an IP here)
            if host and not re.match(r"^[\d.]+$", host):
                hosts.append(host)
    return hosts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Block mining-pool domains via /etc/hosts (reversible).")
    ap.add_argument("--list", action="store_true", help="show domains we currently block")
    ap.add_argument("--add", metavar="DOMAIN", action="append", default=[], help="add a domain to block")
    ap.add_argument("--from-findings", metavar="PATH", help="block pool hostnames seen in a findings.json")
    ap.add_argument("--seed", action="store_true", help="add a built-in list of well-known pools")
    ap.add_argument("--remove-all", action="store_true", help="remove everything we added")
    ap.add_argument("--apply", action="store_true", help="actually write /etc/hosts (default: dry-run)")
    args = ap.parse_args(argv)

    dry = not args.apply
    existing = current_block(read_hosts())

    if args.list:
        if existing:
            print("Currently blocked by cryptojacker-smacker:")
            for d in existing:
                print(f"  {d}")
        else:
            print("No domains currently blocked by cryptojacker-smacker.")
        return 0

    if args.remove_all:
        write_block([], dry)
        return 0

    to_block = list(existing)
    to_block += args.add
    if args.seed:
        to_block += SEED_DOMAINS
    if args.from_findings:
        found = pool_hosts_from_findings(args.from_findings)
        print(f"Found {len(found)} pool hostname(s) in findings.")
        to_block += found

    if set(to_block) == set(existing):
        print("Nothing new to block. Use --add, --seed, or --from-findings.")
        return 0

    write_block(to_block, dry)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
