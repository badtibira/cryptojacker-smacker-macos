# Cryptojacker Smacker (defensive edition)

A small macOS toolkit to **detect, respond to, and isolate cryptojacking** on
*your own* machine. It comes as Python 3 scripts and as a native Swift app and
command-line tool, with no dependencies.

> Scope: everything here acts only on the local machine. It does not attack,
> access, or touch anyone else's system or wallet. "Deleting funds" from a
> cryptojacker's wallet isn't possible and isn't legal — this is the legitimate
> defensive version: find the miner, stop it, clean it up, block its pool.

## Download

**[Download the latest source (.zip)](https://github.com/badtibira/cryptojacker-smacker-macos/archive/refs/heads/main.zip)**
It's free, and you don't need a GitHub account. Unzip it and you get a folder called
`cryptojacker-smacker-macos-main`. If you prefer git:

```bash
git clone https://github.com/badtibira/cryptojacker-smacker-macos.git
```

There is no ready-made app to download yet. You can scan straight away with
Python, or build the app or command-line tool on your own Mac.

### Quick scan (nothing to build)

In Terminal, assuming the folder is in Downloads:

```bash
cd ~/Downloads/cryptojacker-smacker-macos-main
sudo python3 detector.py --json findings.json
```

The scan is read-only. If macOS offers to install the Command Line Tools, accept,
then run it again. `sudo` lets it see other users' processes and connections.

The Python scan looks at running processes and connections. The app and
`cjsmack` also look for what restarts a miner after you kill it (launch daemons,
cron, startup files, SSH keys), so use one of those for a full check.

### Build the command-line tool

Needs Swift 5.9 or later, from Xcode 15 or its Command Line Tools
(`xcode-select --install`).

```bash
cd ~/Downloads/cryptojacker-smacker-macos-main/swift
swift build -c release
.build/release/cjsmack scan             # running miners (read-only)
sudo .build/release/cjsmack persist     # restart hooks, SSH keys, sudo rules (read-only)
```

### Build the app

Needs Xcode 15 or later (free from the App Store).

```bash
cd ~/Downloads/cryptojacker-smacker-macos-main/swift
bash make-app.sh
open dist
```

Drag **Cryptojacker Smacker.app** to Applications. It changes nothing until you
turn on **Apply**. See [swift/README.md](swift/README.md) for every command,
supported macOS versions and how to copy the app to another Mac.

### If it finds something

- **Update macOS.** Since August 2026, attackers have used a Screen Sharing flaw
  (CVE-2026-65400) to install Monero miners. It is fixed in macOS 26.6.1, 15.7.9 and
  14.8.9. Turn Screen Sharing off if you don't need it, and never expose port 5900
  to the internet.
- **Save the evidence** (`findings.json`) before you clean up.
- **Consider erasing the Mac.** An attacker who had root may have left something
  no scanner finds. Removing the miner alone doesn't prove the Mac is clean, and
  neither does a scan with no findings.

Found a bug, or a miner this misses?
[Open an issue](https://github.com/badtibira/cryptojacker-smacker-macos/issues).
Remove host names, IP addresses and account names from anything you paste.

## The Python tools

| Tool | What it does | Changes anything? |
|------|--------------|-------------------|
| `detector.py` | Scans processes, CPU, and network for cryptojacking signs | No — read-only |
| `responder.py` | Kills, quarantines, and (optionally) deletes a flagged miner | Only with `--apply` |
| `isolator.py` | Blocks mining-pool domains via `/etc/hosts` | Only with `--apply` |
| `reporter.py` | Builds an evidence report (wallet + pool + hosts) for the authorities | No — reads findings only |

Everything is **dry-run by default** and **reversible**.

## Typical workflow

```bash
# 1. Scan and save findings
python3 detector.py --json findings.json

# 2. See what the responder WOULD do (no changes)
python3 responder.py findings.json

# 3. Actually act: kill + quarantine the miner
python3 responder.py findings.json --apply

#    ...or also delete the binary, but only after it's quarantined:
python3 responder.py findings.json --apply --delete

#    changed your mind? restore it:
python3 responder.py --restore <quarantine_id> --apply

# 4. Block the mining pools it was talking to
sudo python3 isolator.py --from-findings findings.json --apply

# 5. Build an evidence report for a pool operator / host / law enforcement.
#    Collect each host's findings.json (e.g. into ./hosts/) and aggregate:
python3 reporter.py hosts/*.json --out report --format json,txt,csv
```

### Evidence report (reporter.py)

`reporter.py` reads the `findings.json` files you've gathered from your *own*
hosts and extracts the **wallet identifier(s)** and **pool configuration** from
the miner's own command line — the legitimate "expose and report" path. It never
contacts a pool, queries a blockchain, or touches any system.

It aggregates across any number of hosts and writes:
- `report.json` — machine-readable evidence
- `report.txt`  — a human-readable report (wallets, pools, affected hosts,
  process details, timestamps) ready to attach to an abuse/LE submission
- `report.csv`  — one row per (host, wallet, pool) for spreadsheets

Wallet addresses are extracted both from miner user/wallet flags (`-u`,
`--user`, `-o user:pass`, etc.) and by address-shape matching (Monero, Bitcoin,
Ethereum). They're labelled as **candidates** — verify before you submit.

## Safety guarantees

- **Dry-run first.** Nothing changes without `--apply`.
- **Reversible.** Quarantined files go to `~/.cryptojacker-smacker/quarantine/`
  with a manifest and can be restored to their exact original path.
- **Delete-if-safe.** `--delete` only removes files that were quarantined first;
  it never deletes an arbitrary path.
- **System paths protected.** Refuses to quarantine anything under `/System`,
  `/usr/bin`, `/bin`, `/sbin`, etc.
- **High-severity only** by default (name/cmdline/pool-port matches). High CPU
  alone is "medium" and is skipped by the responder unless you pass
  `--include-medium`.

## Notes & next ideas

- Detection is signature + heuristic based — it flags *indicators*, not proof.
  Always review before applying.
- Killing/quarantining often needs `sudo` depending on who owns the process.
