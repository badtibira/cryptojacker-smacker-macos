#!/usr/bin/env python3
"""
Cryptojacker Smacker — Reporter (evidence export)

Turns one or more findings.json files (from detector.py, collected across your
own hosts) into an evidence / abuse report suitable to hand to a mining-pool
operator, hosting provider, or law enforcement.

It ONLY reads evidence already captured on your own machines. It extracts the
wallet identifier(s) and pool configuration from the miner's own command line —
it does not contact any pool, query any blockchain, or touch any system.

Usage:
    # single host
    python3 reporter.py findings.json

    # many hosts at once (e.g. collected from your fleet)
    python3 reporter.py hosts/*.json --out report

    # choose formats
    python3 reporter.py findings.json --out report --format json,txt,csv

Outputs (with --out report):
    report.json  machine-readable evidence
    report.txt   human-readable report for an abuse/LE submission
    report.csv   one row per (host, wallet, pool) for spreadsheets
"""
from __future__ import annotations

import argparse
import csv
import datetime as _dt
import json
import re
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path

# ---------------------------------------------------------------------------
# Extractors — pull wallet + pool out of a miner command line.
# ---------------------------------------------------------------------------

# Common wallet/user flags in miners (xmrig, cpuminer, etc.)
WALLET_FLAGS = ["-u", "--user", "--username", "--wallet", "-O", "--user-pass"]
POOL_FLAGS = ["-o", "--url", "--pool"]

# Address shapes (best-effort; a report lists candidates, a human confirms).
ADDR_PATTERNS = {
    # Monero: 95 chars, starts 4 or 8 (standard/integrated)
    "monero": re.compile(r"\b[48][0-9A-Za-z]{94}\b"),
    # Bitcoin legacy / P2SH
    "bitcoin": re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b"),
    # Bitcoin bech32
    "bitcoin_bech32": re.compile(r"\bbc1[0-9ac-hj-np-z]{11,71}\b"),
    # Ethereum
    "ethereum": re.compile(r"\b0x[0-9a-fA-F]{40}\b"),
}

POOL_PATTERN = re.compile(r"(?:stratum\+(?:tcp|ssl)://)?([\w.-]+):(\d{2,5})")


def _tokens(cmd: str) -> list[str]:
    return cmd.split()


def extract_wallets(cmd: str) -> list[dict]:
    """Return [{'address':..., 'type':..., 'via':...}] found in a command line."""
    found: list[dict] = []
    seen: set[str] = set()
    toks = _tokens(cmd)

    # 1. value immediately after a wallet/user flag
    for i, tok in enumerate(toks):
        if tok in WALLET_FLAGS and i + 1 < len(toks):
            val = toks[i + 1].split(":")[0]  # strip ":password" / ":worker"
            _classify_and_add(val, f"flag {tok}", found, seen)
        # --user=WALLET form
        for fl in WALLET_FLAGS:
            if tok.startswith(fl + "="):
                val = tok.split("=", 1)[1].split(":")[0]
                _classify_and_add(val, f"flag {fl}=", found, seen)

    # 2. any address-shaped token anywhere (catches odd formats)
    for kind, pat in ADDR_PATTERNS.items():
        for m in pat.findall(cmd):
            _classify_and_add(m, "pattern match", found, seen, forced_type=kind)

    return found


def _classify_and_add(val: str, via: str, found: list, seen: set, forced_type=None):
    if not val or val in seen:
        return
    def classify(a: str):
        for k, pat in ADDR_PATTERNS.items():
            if pat.fullmatch(a):
                return k
        return None

    kind = forced_type or classify(val)
    # xmrig-style usernames are WALLET.worker or WALLET+worker — try the base.
    if kind is None and via.startswith("flag"):
        base = re.split(r"[.+]", val, maxsplit=1)[0]
        if base != val and classify(base):
            val, kind = base, classify(base)
    if kind is None:
        if via.startswith("flag"):
            kind = "unknown"
        else:
            return
    if val in seen:
        return
    seen.add(val)
    found.append({"address": val, "type": kind, "via": via})


def extract_pools(cmd: str) -> list[str]:
    pools: list[str] = []
    seen: set[str] = set()
    toks = _tokens(cmd)
    for i, tok in enumerate(toks):
        cand = None
        if tok in POOL_FLAGS and i + 1 < len(toks):
            cand = toks[i + 1]
        for fl in POOL_FLAGS:
            if tok.startswith(fl + "="):
                cand = tok.split("=", 1)[1]
        if cand:
            m = POOL_PATTERN.search(cand)
            if m:
                label = f"{m.group(1)}:{m.group(2)}"
                if label not in seen:
                    seen.add(label)
                    pools.append(label)
    return pools


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------

@dataclass
class HostEvidence:
    hostname: str
    scanned_at: str
    platform: str
    wallets: list[dict] = field(default_factory=list)
    pools: list[str] = field(default_factory=list)
    processes: list[dict] = field(default_factory=list)
    network: list[dict] = field(default_factory=list)


def ingest(path: Path) -> HostEvidence:
    data = json.loads(path.read_text())
    ev = HostEvidence(
        hostname=data.get("hostname", path.stem),
        scanned_at=data.get("scanned_at", "?"),
        platform=data.get("platform", "?"),
    )
    wallet_seen: set[str] = set()
    pool_seen: set[str] = set()
    for f in data.get("findings", []):
        if f.get("kind") == "process":
            cmd = f.get("detail", {}).get("command", "") or f.get("summary", "")
            ev.processes.append({
                "pid": f.get("pid"),
                "command": cmd,
                "cpu_percent": f.get("detail", {}).get("cpu_percent"),
                "severity": f.get("severity"),
            })
            for w in extract_wallets(cmd):
                if w["address"] not in wallet_seen:
                    wallet_seen.add(w["address"])
                    ev.wallets.append(w)
            for p in extract_pools(cmd):
                if p not in pool_seen:
                    pool_seen.add(p)
                    ev.pools.append(p)
        elif f.get("kind") == "network":
            remote = f.get("detail", {}).get("remote", "")
            ev.network.append({"pid": f.get("pid"), "remote": remote,
                               "severity": f.get("severity")})
            if remote and remote not in pool_seen:
                pool_seen.add(remote)
                ev.pools.append(remote)
    return ev


# ---------------------------------------------------------------------------
# Renderers
# ---------------------------------------------------------------------------

def build_json(hosts: list[HostEvidence]) -> dict:
    all_wallets = sorted({w["address"] for h in hosts for w in h.wallets})
    all_pools = sorted({p for h in hosts for p in h.pools})
    return {
        "report_generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "tool": "cryptojacker-smacker/reporter",
        "summary": {
            "affected_hosts": len(hosts),
            "distinct_wallets": all_wallets,
            "distinct_pools": all_pools,
        },
        "hosts": [asdict(h) for h in hosts],
        "disclaimer": (
            "Evidence collected from the reporter's own systems. Wallet and pool "
            "values were extracted from the miner's own configuration/command line. "
            "No third-party system was accessed and no blockchain action was taken. "
            "Addresses are candidates; verify before submission."
        ),
    }


def build_txt(report: dict) -> str:
    s = report["summary"]
    lines = []
    lines.append("CRYPTOJACKING INCIDENT — EVIDENCE REPORT")
    lines.append("=" * 44)
    lines.append(f"Generated: {report['report_generated_at']}")
    lines.append(f"Affected hosts: {s['affected_hosts']}")
    lines.append("")
    lines.append("WALLET IDENTIFIER(S) (extracted from the miner's own config):")
    if s["distinct_wallets"]:
        for w in s["distinct_wallets"]:
            lines.append(f"  - {w}")
    else:
        lines.append("  (none found in captured command lines)")
    lines.append("")
    lines.append("MINING POOL(S):")
    for p in s["distinct_pools"] or ["(none)"]:
        lines.append(f"  - {p}")
    lines.append("")
    lines.append("PER-HOST DETAIL")
    lines.append("-" * 44)
    for h in report["hosts"]:
        lines.append(f"\nHost: {h['hostname']}  (scanned {h['scanned_at']}, {h['platform']})")
        for w in h["wallets"]:
            lines.append(f"   wallet [{w['type']}] {w['address']}  (via {w['via']})")
        for p in h["pools"]:
            lines.append(f"   pool   {p}")
        for pr in h["processes"]:
            cpu = pr.get("cpu_percent")
            cpu_s = f", {cpu:.0f}% CPU" if isinstance(cpu, (int, float)) else ""
            lines.append(f"   proc   pid {pr['pid']}{cpu_s}: {pr['command']}")
    lines.append("")
    lines.append(report["disclaimer"])
    return "\n".join(lines)


def build_csv(report: dict) -> str:
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["hostname", "scanned_at", "wallet_type", "wallet_address", "pool", "process"])
    for h in report["hosts"]:
        wallets = h["wallets"] or [{"type": "", "address": ""}]
        pools = h["pools"] or [""]
        procs = [p["command"] for p in h["processes"]] or [""]
        rows = max(len(wallets), len(pools), len(procs))
        for i in range(rows):
            wl = wallets[i] if i < len(wallets) else {"type": "", "address": ""}
            w.writerow([
                h["hostname"], h["scanned_at"],
                wl["type"], wl["address"],
                pools[i] if i < len(pools) else "",
                procs[i] if i < len(procs) else "",
            ])
    return buf.getvalue()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build an evidence report from findings.json files.")
    ap.add_argument("findings", nargs="+", help="one or more findings.json files")
    ap.add_argument("--out", metavar="PREFIX", help="write report.<ext> files with this prefix")
    ap.add_argument("--format", default="json,txt",
                    help="comma list of json,txt,csv (default json,txt)")
    args = ap.parse_args(argv)

    hosts = [ingest(Path(p)) for p in args.findings]
    report = build_json(hosts)
    formats = [f.strip() for f in args.format.split(",") if f.strip()]

    if not args.out:
        # print the text report to stdout
        print(build_txt(report))
        return 0

    written = []
    if "json" in formats:
        Path(f"{args.out}.json").write_text(json.dumps(report, indent=2))
        written.append(f"{args.out}.json")
    if "txt" in formats:
        Path(f"{args.out}.txt").write_text(build_txt(report))
        written.append(f"{args.out}.txt")
    if "csv" in formats:
        Path(f"{args.out}.csv").write_text(build_csv(report))
        written.append(f"{args.out}.csv")

    print("Wrote:", ", ".join(written))
    s = report["summary"]
    print(f"{s['affected_hosts']} host(s), {len(s['distinct_wallets'])} wallet(s), "
          f"{len(s['distinct_pools'])} pool(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
