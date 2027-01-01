#!/usr/bin/env python3
"""
Cryptojacker Smacker — Detector (Step 1)

Scans the LOCAL macOS machine for signs of cryptojacking:
  - processes pegging the CPU
  - process names / paths matching known miners
  - outbound network connections to common mining-pool ports

Read-only. Makes no changes. Prints a report and (optionally) writes JSON
that the responder step can act on.

Usage:
    python3 detector.py                 # human-readable report
    python3 detector.py --json out.json # also write machine-readable findings
    python3 detector.py --cpu 70        # flag processes above 70% CPU (default 80)

Designed for macOS (uses `ps` and `lsof`), degrades gracefully elsewhere.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field, asdict

# ---------------------------------------------------------------------------
# Signatures. These are *indicators*, not proof. A hit means "look closer".
# ---------------------------------------------------------------------------

# Known miner binary / process names (lowercased substrings).
MINER_NAMES = [
    "xmrig", "minerd", "cpuminer", "cgminer", "bfgminer", "ethminer",
    "nicehash", "nbminer", "phoenixminer", "lolminer", "t-rex", "trex",
    "xmr-stak", "cryptonight", "randomx", "kryptex", "teamredminer",
    "gminer", "srbminer",
]

# Substrings in the command line that suggest mining config.
MINER_CMDLINE_HINTS = [
    "stratum+tcp", "stratum+ssl", "--coin", "--algo", "randomx",
    "cryptonight", "-o pool", "--donate-level", "pool.minexmr",
    "xmrpool", "nanopool", "--rig-id", "--worker",
    # 2026 Screen Sharing attacks (sources: swift/Sources/CJSmackCore/KnownAttack.swift)
    "c3pool", "/var/root/.mds", "/var/root/.mdx", "mdx_stores", "/.config/sysmond",
    "/var/tmp/.navcmd", "/var/tmp/.xm5my", "update-helper/1.0", "185.182.9.153",
    "thomson-cartoons-researcher-nested",
    "46lerxknrvhb", "4auz9xnsffcp",      # start of the two published wallets
]

# Servers in those attacks. Addresses get reused, so this list will age.
ATTACK_SERVERS = {
    "185.182.9.153": "server that delivered the 2026 Screen Sharing malware",
    "57.129.119.218": "C3Pool mining server seen in the 2026 Screen Sharing attacks",
}

# Ports commonly used by mining pools (Stratum and friends).
MINING_PORTS = {
    3333, 4444, 5555, 7777, 8888, 9999, 14433, 14444, 3032, 3256,
    5730, 45560, 45700, 20535,
}

# Hostname fragments seen in well-known public pools.
POOL_HOST_HINTS = [
    "minexmr", "nanopool", "supportxmr", "hashvault", "moneroocean",
    "pool.", "xmrpool", "miningpool", "f2pool", "nicehash", "ethermine",
    "2miners", "herominers", "c3pool",
]


@dataclass
class Finding:
    kind: str                 # "process" | "network"
    severity: str             # "high" | "medium" | "low"
    pid: int | None
    summary: str
    detail: dict = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)


def _run(cmd: list[str]) -> str:
    """Run a command, return stdout, never raise on non-zero."""
    try:
        out = subprocess.run(
            cmd, capture_output=True, text=True, timeout=20, check=False
        )
        return out.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""


# ---------------------------------------------------------------------------
# Process scan
# ---------------------------------------------------------------------------

def scan_processes(cpu_threshold: float) -> list[Finding]:
    """Parse `ps` for CPU hogs and miner-like names."""
    findings: list[Finding] = []
    # pid, %cpu, then the full command (may contain spaces)
    raw = _run(["ps", "-axo", "pid=,pcpu=,command="])
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^(\d+)\s+([\d.]+)\s+(.*)$", line)
        if not m:
            continue
        pid = int(m.group(1))
        try:
            cpu = float(m.group(2))
        except ValueError:
            cpu = 0.0
        command = m.group(3)
        low = command.lower()

        reasons: list[str] = []
        severity = "low"

        name_hit = next((n for n in MINER_NAMES if n in low), None)
        if name_hit:
            reasons.append(f"process name/path matches known miner '{name_hit}'")
            severity = "high"

        cmd_hit = next((h for h in MINER_CMDLINE_HINTS if h in low), None)
        if cmd_hit:
            reasons.append(f"command line contains mining hint '{cmd_hit}'")
            severity = "high"

        # The real one runs as /usr/libexec/airportd, never under this bare name.
        if low.split()[0] == "com.apple.airportd":
            reasons.append("uses the fake name 'com.apple.airportd', as the 2026 "
                           "Screen Sharing miners do")
            severity = "high"

        if cpu >= cpu_threshold:
            reasons.append(f"using {cpu:.0f}% CPU (>= {cpu_threshold:.0f}% threshold)")
            # CPU alone is only suspicious, not proof.
            if severity != "high":
                severity = "medium"

        if reasons:
            findings.append(
                Finding(
                    kind="process",
                    severity=severity,
                    pid=pid,
                    summary=command[:120],
                    detail={"cpu_percent": cpu, "command": command},
                    reasons=reasons,
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Network scan
# ---------------------------------------------------------------------------

def scan_network() -> list[Finding]:
    """Parse `lsof` for outbound connections to mining-pool ports/hosts."""
    findings: list[Finding] = []
    if not shutil.which("lsof"):
        return findings
    # -i : internet connections, -n no DNS, -P numeric ports
    raw = _run(["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED"])
    for line in raw.splitlines()[1:]:  # skip header
        parts = line.split()
        if len(parts) < 9:
            continue
        pname, pid_s = parts[0], parts[1]
        name_field = parts[8]  # e.g. 192.168.1.5:52344->45.77.0.1:4444
        try:
            pid = int(pid_s)
        except ValueError:
            pid = None

        reasons: list[str] = []
        severity = "low"

        # Remote endpoint is after "->"
        if "->" in name_field:
            remote = name_field.split("->", 1)[1]
            host, _, port_s = remote.rpartition(":")
            try:
                port = int(port_s)
            except ValueError:
                port = None

            if port in MINING_PORTS:
                reasons.append(f"connected to mining-pool port {port}")
                severity = "high"

            if host in ATTACK_SERVERS:
                reasons.append(f"connected to a known {ATTACK_SERVERS[host]}")
                severity = "high"

            low_host = host.lower()
            host_hit = next((h for h in POOL_HOST_HINTS if h in low_host), None)
            if host_hit:
                reasons.append(f"remote host matches pool pattern '{host_hit}'")
                severity = "high"

            if reasons:
                findings.append(
                    Finding(
                        kind="network",
                        severity=severity,
                        pid=pid,
                        summary=f"{pname} -> {remote}",
                        detail={"process": pname, "remote": remote},
                        reasons=reasons,
                    )
                )
    return findings


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def build_report(cpu_threshold: float) -> dict:
    procs = scan_processes(cpu_threshold)
    net = scan_network()
    import socket
    return {
        "scanned_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "hostname": socket.gethostname(),
        "platform": sys.platform,
        "cpu_threshold": cpu_threshold,
        "findings": [asdict(f) for f in (procs + net)],
    }


def print_report(report: dict) -> None:
    findings = report["findings"]
    print(f"\n=== Cryptojacker Smacker — scan {report['scanned_at']} ===")
    if not findings:
        print("No cryptojacking indicators found. (Clean, or the miner is well hidden.)")
        return
    order = {"high": 0, "medium": 1, "low": 2}
    for f in sorted(findings, key=lambda x: order.get(x["severity"], 9)):
        tag = f["severity"].upper()
        pid = f"pid {f['pid']}" if f["pid"] is not None else "pid ?"
        print(f"\n[{tag}] {f['kind']} ({pid})")
        print(f"  {f['summary']}")
        for r in f["reasons"]:
            print(f"   - {r}")
    highs = sum(1 for f in findings if f["severity"] == "high")
    print(f"\n{len(findings)} indicator(s), {highs} high-severity.")
    print("Nothing was changed. Review, then use the responder to act on specific PIDs.")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Detect cryptojacking on this machine (read-only).")
    ap.add_argument("--cpu", type=float, default=80.0,
                    help="CPU%% threshold to flag a process (default 80)")
    ap.add_argument("--json", metavar="PATH",
                    help="also write findings as JSON to PATH")
    args = ap.parse_args(argv)

    report = build_report(args.cpu)
    print_report(report)
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(report, fh, indent=2)
        print(f"\nFindings written to {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
