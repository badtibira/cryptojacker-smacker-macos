# Cryptojacker Smacker — native macOS program (Swift)

A native, dependency-free Swift reimplementation of the toolkit. Same defensive
scope as the Python version: it acts **only on the local machine**, is
**dry-run by default**, and every action is **reversible**.

Two front-ends share one core library (`CJSmackCore`):

- **`cjsmack` — command-line tool.** One self-contained binary. This is what
  scales to many hosts (see *Fleet deployment* below).
- **SwiftUI app (`CJSmackApp`).** Scan / Respond / Isolate / Report plus
  Scan Hooks / Remove Hooks buttons for a workstation, with a dry-run/apply
  switch and an admin prompt only for steps that need root.

> ⚠️ The core and CLI are compiled and tested on Linux with Apple-only calls
> stubbed. The app window can only be built on a Mac; if you hit a build error,
> please open an issue.

## Layout

```
swift/
  Package.swift              CJSmackCore + cjsmack (CLI) + CJSmackApp (SwiftUI app)
  Sources/CJSmackCore/       Models, Scanner, Responder, Isolator, Reporter, Persistence, KnownAttack
  Sources/cjsmack/main.swift CLI dispatch
  Sources/CJSmackApp/        SwiftUI app (runs directly from Package.swift)
  deploy-fleet.sh            SSH push/scan/pull helper for many hosts
```

## Build & run the CLI

From Terminal:

```bash
cd swift
swift build -c release
.build/release/cjsmack scan
```

Or open it in Xcode: **File > Open…** and select `swift/Package.swift`. Pick the
`cjsmack` scheme and Run.

### CLI commands

```bash
cjsmack scan --json findings.json                 # read-only scan
cjsmack respond findings.json                      # dry-run plan
cjsmack respond findings.json --apply --delete     # kill + quarantine + delete-if-safe
cjsmack restore <quarantine_id> --apply            # undo a quarantine
sudo cjsmack isolate --from-findings findings.json --apply   # block pools in /etc/hosts
sudo cjsmack isolate --from-hooks --apply          # block pools found in restart hooks/scripts
sudo cjsmack isolate --from-hooks --pf --apply     # also block bare IPs via a pf anchor (opt-in)
sudo cjsmack isolate --remove-pf --apply           # undo the pf IP blocks
cjsmack report collected/*.json --out report --format json,txt,csv
sudo cjsmack remediate --apply --delete            # ordered cleanup: hooks -> kill -> quarantine
cjsmack persist                                    # list miner restart hooks (dry-run)
sudo cjsmack persist --remove --apply              # bootout + quarantine the hooks
sudo cjsmack persist --remove --apply --delete     # ...and delete after quarantine
sudo cjsmack persist --remove --apply --include-root-keys   # also remove EVERY root SSH key, yours too
# Root's SSH keys, sudo rules and /var/root are only visible to a root scan: use sudo.
```

## Run the app (no manual target assembly)

The SwiftUI app is a second target in this same package, so there's nothing to
wire up by hand:

1. In Xcode: **File > Open…** and select `swift/Package.swift`.
2. In the scheme selector (top bar), pick **CJSmackApp**.
3. **Run** (⌘R). Click **Scan**; toggle **Apply** only when ready to change things.

Buttons: **Scan / Respond / Isolate / Report** for the miner itself, and
**Scan Hooks / Remove Hooks** for persistence (launchd, cron incl. /etc/crontab,
login items, periodic scripts and /etc/*.local, hidden payloads and backup copies
in temp folders, SSH authorized keys, passwordless sudo rules, and shell startup
files). App Sandbox is off (it's a
package executable), which the tool needs
to inspect other users' processes and write `/etc/hosts`.

When you turn on **Apply** and click **Respond** or **Remove Hooks**, the app runs
the bundled `cjsmack` with one admin prompt (so removal works from the GUI even
against root-owned miners). Respond runs the ordered cleanup: **hooks → kill →
quarantine**, so cron/startup can't respawn the miner mid-removal.

**Scan Hooks** asks for an admin password, because root's SSH keys and sudo rules
can't be read without it. If you cancel, you get a partial scan and the Activity
log says so. The bundled `cjsmack` does this scan, so use the app built by
`make-app.sh`; running from Xcode without it also gives a partial scan.

The app keeps other privileged work minimal: **Scan** and reports need no admin;
blocking pools or removing a system-level launch hook triggers a standard macOS
admin authorization prompt. Killing/quarantining another user's process may also
need admin — run the app with sufficient rights for those.

## Make a USB installer

`make-app.sh` turns the package into a `.app` bundle + CLI you can carry on a USB
stick. Run it on a Mac with the Xcode command-line tools:

```bash
cd swift
./make-app.sh          # builds dist/
./make-app.sh --dmg    # also writes a .dmg
```

It produces a `dist/` folder with:
- **`Cryptojacker Smacker.app`** — universal (arm64 + x86_64), ad-hoc signed
  (`codesign -s -`), `LSMinimumSystemVersion` 10.15.
- **`cjsmack`** — the command-line tool, same universal binary.
- **`INSTALL.txt`** — the open/Gatekeeper notes below.

Copy the contents of `dist/` (or the `.dmg`) to your USB stick.

**Opening an ad-hoc-signed build on another Mac** (it isn't notarized, so
Gatekeeper warns once):
- **App:** right-click **Cryptojacker Smacker.app ▸ Open**, then confirm *Open*.
  If macOS still says it's damaged, clear the quarantine flag:
  `xattr -dr com.apple.quarantine "/Applications/Cryptojacker Smacker.app"`
- **CLI:** `chmod +x ./cjsmack` and, if flagged, `xattr -d com.apple.quarantine ./cjsmack`

## Which macOS versions

| | Runs on |
|---|---|
| **App** (`Cryptojacker Smacker.app`) | macOS 10.15 Catalina, 11 Big Sur, 12 Monterey, 13+ |
| **CLI** (`cjsmack`) | macOS 10.14.4 Mojave and later as-is; 10.13 High Sierra and 10.14.0–10.14.3 after installing Apple's *Swift 5 Runtime Support for Command Line Tools* |

- Build on any Mac with Xcode 15 or later (the build Mac can be new; the
  output still runs on the older versions above). `make-app.sh` builds
  universal, so older Intel Macs get an x86_64 slice.
- On 10.15/11 the app looks plainer: no button icons (SF Symbols need 11) and
  no tooltips on 10.15. On 10.15 and 11 you can't drag-select text in the
  Activity log or the details sheet (that needs 12); use the details sheet's
  **Copy** button or right-click ▸ **Copy details** instead. Everything else,
  including Scan, Respond, Isolate, Report, Hooks and Watch, behaves the same.
- Older than 10.13: not supported (the Xcode 15+ toolchain can't target it).
- `deploy-fleet.sh` checks each host's macOS and skips hosts with no Swift
  runtime, with a message saying what to install.

## Fleet deployment

The CLI is the right tool here. Workflow from a **clean** control machine:

```bash
swift build -c release
printf 'admin@host1\nadmin@host2\n' > hosts.txt   # one user@host per line
./deploy-fleet.sh hosts.txt .build/release/cjsmack
.build/release/cjsmack report collected/*.json --out report --format json,txt,csv
```

`deploy-fleet.sh` copies the binary to each host, runs a **read-only scan**, and
pulls each `findings.json` back into `collected/`. It changes nothing on the
hosts — review the findings first, then decide where to run `respond`/`isolate`.

**Safety for the incident:** work from a clean machine, use SSH keys (don't type
shared admin passwords on a suspected-infected host), and keep the scan/respond
steps separate so you review before anything is killed or deleted. For a managed
fleet, you can also ship `cjsmack` and run `scan` via your MDM/config-management
(Jamf, Munki, Ansible) instead of the SSH loop.

## Watch / recheck mode (for a cleaned host going back online)

After you clean a host and reconnect it, `watch` rechecks it on an interval and
alerts if anything comes back. It rescans processes, restart hooks, and outbound
connections (mining-pool ports/hosts + sustained high CPU), compares against a
saved baseline (`~/.cryptojacker-smacker/baseline.json`), and on any **new real
threat** posts a macOS notification and logs it.

**Read-only by default** — it only notifies and logs. Pass `--isolate` to let it
automatically block the pools it sees.

```bash
cjsmack watch                       # every 10 min for 48 h, read-only
cjsmack watch --interval 300 --for 24 --isolate
cjsmack watch --once                # a single check (what the LaunchDaemon runs)
cjsmack watch --reset-baseline      # re-establish the clean baseline
```

In the **app**, flip the **Watch** switch (checks every 10 min); tick
**Auto-isolate on detection** first if you want it to block pools automatically.

### Run it in the background (LaunchDaemon)

```bash
sudo ./install-watch.sh /path/to/cjsmack            # read-only, every 10 min, 48 h
sudo ./install-watch.sh /path/to/cjsmack --isolate  # auto-isolate on detection
sudo ./install-watch.sh --uninstall                 # remove it
```

It self-expires after 48 h (the daemon stays installed but idle until you
uninstall). Logs to `/var/log/cryptojacker-smacker-watch.log`.

## Signatures

Shared with the Python tools (known miners like `xmrig`, mining command-line
hints, common pool ports, and well-known pool hostnames). They flag
*indicators*, not proof — review before applying. Open an issue
to suggest new signatures.
