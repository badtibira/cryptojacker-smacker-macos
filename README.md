# Cryptojacker Smacker (defensive edition)

A small macOS toolkit to **detect, respond to, and isolate cryptojacking** on
*your own* machine. Pure Python 3 standard library — no dependencies.

> Scope: everything here acts only on the local machine. It does not attack,
> access, or touch anyone else's system or wallet. "Deleting funds" from a
> cryptojacker's wallet isn't possible and isn't legal — this is the legitimate
> defensive version: find the miner, stop it, clean it up, block its pool.

## The three tools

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
- Possible extensions: a `launchd`/persistence scanner (miners often install a
  LaunchAgent), hash lookups against VirusTotal, and a menu-bar app wrapper.
