# Changelog

## 1.6.4 — 2027-01-01
Adds names published for the 2026 macOS Screen Sharing attacks (CVE-2026-65400).
Sources are listed in KnownAttack.swift.
- Launch jobs: 14 names the attackers used are HIGH, even when the job runs a genuine
  Apple program. com.apple.zzsshd runs Apple's own sshd as a second way in, and
  was only medium (and never removed) before.
- New check: login hooks, which run as root at login. HIGH if one starts a hidden file
  or miner, otherwise medium. Removal takes out that one setting and keeps the
  rest of the login window preferences.
- Files: /var/root/.mdx, /var/root/.config/sysmond, /var/root/xmrig and the implant names
  in /usr/local/libexec (a validly signed file there is only listed for review).
- Scan: both published wallets, C3Pool, the fake "update-helper" name, and two server
  addresses. Addresses get reused, so a match there can be out of date.
- detector.py also spots the fake "com.apple.airportd" process and this malware's hidden
  folders. Before, it could rate that miner only by its CPU use.
- Fixed: cleaning up /var/root/.config/sysmond would have quarantined all of
  /var/root/.config. Only the miner's files are taken now.
- Tested on Linux with planted samples and stand-ins for macOS commands. Not built
  or run on a Mac yet. The app window code is unchanged since 1.6.3.

## 1.6.3 — 2026-12-22
Build script only; the app and CLI are the same as 1.6.2.
- make-app.sh works from a folder with a space in its name, such as
  "cryptojacker-smacker 2". The build failed there with "error opening input file".
- make-app.sh stops with a clear message when run from a copy in the Trash.

## 1.6.2 — 2026-12-22
- Sudo: a rule for a numeric user id ("#501 ALL=(ALL) NOPASSWD: ALL") was read as
  a comment and missed. "Defaults !authenticate", which turns the password off
  for every rule, is now HIGH (was medium).
- Backup copies of the hooks are also looked for in /etc and root's home. There,
  only this incident's names or the launcher line count, so macOS's own and
  admins' backups aren't flagged.
- As root, the scan covers every account's ~/Library/LaunchAgents and crontab.
  The app showed the logged-in user's, then skipped them when removing.
- Launch agents are now unloaded for the account they run in, not for root.
- Watch: crontab rows are named differently, so a known one can alert once.
  Run `cjsmack watch --reset-baseline` on hosts that use it.
- Core and CLI tested on Linux with planted samples, except unloading agents
  (launchctl is Mac-only). App code unchanged since 1.6.1.

## 1.6.1 — 2026-12-22
Window layout only; detection and removal are the same as 1.6.0.
- The window's size no longer depends on its contents, so a long hooks list or
  Activity log can't grow it and hide the Apply switch.
- The two lists share the space left between the controls and the bottom line.
  If both don't fit they shrink in proportion (90 pt at least); in a very small
  window that area scrolls instead of cutting off the Activity log.
- The grip bars stop where the window runs out of room, and dragging starts from
  the height you see.
- Minimum window height is 600 (was 700), for small and remote screens.
- List sizing tested on Linux; the window code is type-checked against stand-ins
  for SwiftUI only. Not built or run on a Mac.

## 1.6.0 — 2026-12-22
Closes five gaps found by an independent clean-up script on a live host.
- /etc/daily.local, weekly.local, monthly.local (run as root by macOS): lines
  that start a hidden file, a miner or downloaded code are HIGH and removed;
  other lines are kept. A file with only other commands is medium.
- Shell startup: /etc/zshenv and /etc/zlogout are now checked, plus the same
  files (and .bash_login/.bash_logout) in home folders. Run as root, every
  account in /Users and root's home is checked, not only the current user's.
- Non-hidden backup copies in /var/tmp, /tmp and /Users/Shared (one folder deep):
  *navi-bak*, the dropper names, and copies of startup/cron/sudo/key files.
  HIGH with a miner sign, otherwise medium.
- SSH keys: every authorized_keys* file is read, including authorized_keys2 and
  "authorized_keys 2" to "6". The three attacker fingerprints are on a block list
  and removed from any account.
  CHANGED: with nothing selected, only block-listed keys are removed. Before,
  any HIGH key was, which could have included your own admin key. Other keys are
  listed for review; tick them, or use --include-root-keys to remove every key
  that can log in as root.
- Sudo: files in /etc/sudoers.d giving NOPASSWD: ALL are HIGH and quarantined.
  visudo -c runs before and after; if a removal causes a new problem the file is
  put straight back. Files named like Savant's are medium and only removed if
  ticked. /etc/sudoers itself is reported, never edited.
- App: Scan Hooks now asks for an admin password. Root's SSH keys and sudo rules
  can't be read without it, so the app could never show them. If you cancel, it
  says PARTIAL SCAN.
- App: a long hook list no longer stretches the window past the screen. The
  controls (including Apply) stay visible and the lists shrink to fit. A window
  saved too large by an older version is brought back on screen.
- Fixes found while testing:
  - A cron line ending in "> /dev/null" could have had /dev/null quarantined.
  - Two keys removed from one file in the same second overwrote each other's
    backup. Each edit now has its own, and no edit happens without a backup.
  - The same key in two files, or two bad lines in one crontab, showed as one row.
  - Windows line endings or one invalid byte could hide a line from the scan.
  - An edit that would leave a shell file with broken syntax is not written.
  - The scan could flag, and Respond could kill, the shell running cjsmack.
  - `restore` puts back the original file permissions.
- Watch: SSH key rows are named differently, so known keys can alert once after
  the update. Run `cjsmack watch --reset-baseline` on hosts that use it.
- Core and CLI compiled with Swift 5.10 on Linux (Apple-only calls stubbed) and
  tested on planted samples. The app window has not been built or run on a Mac.

## 1.5.1 — 2026-12-21
- Build fix for the macOS 10.13+ target: Persistence.isExecutablePayload used
  FileHandle.close(), which is macOS 10.15+. Now uses closeFile(), which works
  on every macOS. (Xcode showed it twice, once per target; it was one line.)
- Not compiled here (no Swift toolchain) — build with make-app.sh on the Mac.

## 1.5.0 — 2026-12-21
Runs on older Macs: macOS 10.13 through 12 as well as 13+.
- CLI (cjsmack) and the shared core now target macOS 10.13 High Sierra
  (was 13 Ventura). Works as-is on 10.14.4 and later; 10.13 and 10.14.0–10.14.3
  need Apple's "Swift 5 Runtime Support for Command Line Tools" installed.
- SHA-256 for SSH key fingerprints now uses CommonCrypto instead of CryptoKit
  (CryptoKit is 10.15+). Same fingerprints as before.
- App now runs on macOS 10.15 Catalina and later (was 13). Changes to get there:
  - Started with AppKit (NSApplication + NSWindow + NSHostingView) instead of
    SwiftUI's App/WindowGroup (macOS 11). Adds a small menu bar (About, Hide,
    Quit, Edit ▸ Cut/Copy/Paste/Select All, Window ▸ Minimize/Close). The
    window remembers its size and position.
  - Background work uses Grand Central Dispatch instead of Task/await, so no
    Swift concurrency runtime is needed on 10.15/11.
  - List heights are still remembered between launches (UserDefaults instead
    of @AppStorage).
  - Newer SwiftUI bits fall back on older macOS: button icons show from 11,
    tooltips from 11, Return-to-close from 11, drag-to-select text from 12.
- make-app.sh: Info.plist LSMinimumSystemVersion is 10.15; INSTALL.txt says
  which macOS each piece needs.
- deploy-fleet.sh: reports each host's macOS version and skips (with a clear
  message) any host without the Swift 5 runtime, instead of failing mid-scan.
- deploy-fleet.sh fix: ssh no longer reads hosts.txt from stdin, which could
  make the loop stop after the first host.
- No detection or removal logic changed.
- Not compiled here (no Swift toolchain) — build with make-app.sh on the Mac.

## 1.4.0 — 2026-12-21
Leftover reinstallers and the attacker's SSH key.
- Periodic scripts: /etc/periodic/{daily,weekly,monthly} (and
  /usr/local/etc/periodic) are now checked against Apple's own script names,
  not only for miner strings. A script Apple doesn't ship is HIGH when it also
  has a faked 1969/1970 timestamp, a dropper name (navrun, txmd5zrv, cfprefs,
  xm5…, Finder " 2" copies included), points at a hidden file in /var/tmp,
  /tmp, /var/root or /Users/Shared, is hidden, or is a binary. An unknown name
  with none of those is medium "check by hand". Catches 998.navrun.<id>,
  600.cfprefs, 600.txmd5zrv and their " 2" copies. Each row is labelled with
  its full path, so ticking daily/600.cfprefs doesn't tick weekly's too.
- /etc/periodic.conf(.local) lines that add a hidden/miner script to the root
  schedule are flagged and removed (file backed up first).
- New hidden-payload scan of /var/tmp, /tmp, /var/root, /Users/Shared and
  /etc/periodic: hidden files with a dropper name, a faked 1969 timestamp, or
  that are executable/Mach-O (e.g. ".txmd5zrv16 2", ".txmd5zrv17 2",
  ".xm5my_done", ".cfprefs_done", ".navout.<id>"). Quarantined like other
  stashes.
- SSH keys: new "sshKey" hook kind, one row per key in root's and each user's
  authorized_keys, with the same SHA256 fingerprint `ssh-keygen -l` shows.
  /var/root and /private/var/root are de-duplicated by real path (one key,
  one row). HIGH when the key file was written within 30 minutes of a flagged
  miner file, or it is a root key with no comment; otherwise medium (it may be
  your own admin key). Removal deletes only that key's line, after a backup,
  and keeps the file's owner and permissions so your other keys keep working.
- When a flagged key exists and Remote Login is on, `persist` and the app
  warn and give the command to turn SSH off. Nothing turns SSH off for you
  (deploy-fleet.sh needs it on the hosts you manage).
- Safety: with nothing selected, `persist --remove` and `remediate` act only
  on HIGH SSH keys and periodic scripts; medium ones need a tick / --select.
  Non-removable periodic/stash items are now skipped at removal time.
- Fix: two files with the same name quarantined in the same second (e.g.
  600.cfprefs from daily and weekly) no longer collide in quarantine.
- App: the hook scan runs as you, so it can't see root's SSH keys or
  /var/root; the Activity log now says so and gives the sudo CLI command.
- Not compiled here (no Swift toolchain) — build with make-app.sh on the Mac.

## 1.3.11 — 2026-12-17
Pick which threats to act on.
- App: every row in "Miner indicators" and "Restart hooks" has a checkbox, with
  "N of M selected · Select all · Select none" above each list. Nothing is
  ticked after a scan — you choose. Reviewed/benign rows have no checkbox.
- Respond and Remove Hooks act ONLY on ticked rows (buttons show the count and
  are disabled at 0), in dry-run and in Apply. Respond covers ticked indicators
  and ticked hooks; Remove Hooks covers ticked hooks. A ticked row that is
  hidden (e.g. medium with the medium box unticked) is not acted on.
- Clicking a hook's text still opens the detail sheet; the checkbox only ticks.
- CLI: `persist --remove` and `remediate` take `--select FILE` (JSON written by
  the app: {"findings":[…],"hooks":[…]}). Items are matched by a stable key —
  pid for processes, launchd label for jobs — so the root re-scan finds the
  same items. An unreadable selection file aborts with nothing changed (never
  falls back to "everything"). Selected items that vanished are reported and
  skipped; the post-run re-scan reports only on the selected items.
- With a selection, remediate's known-dropper sweep (.navcmd*/.xmr/.xd,
  /var/root/.mds) runs only if a miner process was ticked.
- Unchanged: Isolate still blocks every pool endpoint it finds.
- Not compiled here (no Swift toolchain) — build with make-app.sh on the Mac.

## 1.3.10 — 2026-12-17
- App: the resize divider now actually works. 1.3.9 used SwiftUI's VSplitView,
  whose divider didn't take the mouse in this layout (and disappeared entirely
  once the hooks list was empty). Replaced with a visible grip bar under each
  list — "Miner indicators" and "Restart hooks" — that shows the up/down resize
  cursor on hover and drags the list taller or shorter (90–1200 pt). Heights
  are remembered between launches. Activity takes the remaining space.
- Not compiled here (no Swift toolchain) — build with make-app.sh on the Mac.

## 1.3.9 — 2026-12-17
Savant false positives, XProtect backstop, and a bigger, readable hooks list.
- Savant (RacePointMedia) apps are a known vendor. Savant installs under a hidden
  "~/Library/Application Support/Savant/.SavantOS <ver>/RPMInstallLink/..."
  folder, which tripped the hidden-path rule (HIGH). Now, when that location is
  the ONLY evidence (no miner signature, no hidden config, no Apple-name
  masquerade):
  - signature valid, Apple-issued Developer ID ("anchor apple generic") and the
    leaf names Savant/RacePoint → low, reviewed/benign (hidden by default);
  - signature can't be verified → medium "check by hand", never auto-removed,
    with the codesign verdict in the reason.
  Not trusted by path alone: an unsigned file in a Savant folder stays visible
  (as medium).
- XProtect: added /Library/Apple/System/Library/ as a trusted path backstop
  (SIP-protected) on top of the 1.3.8 signature/SIP-flag check — only for a
  plain-ASCII path that stays inside that folder after symlinks resolve.
- Diagnostics: an Apple-named masquerade reason now ends with
  "[codesign: …; authority: …; SIP flag: yes/no]", and a launchd label (or an
  Apple-looking program path) containing non-ASCII lookalike characters is
  flagged HIGH with the code points (e.g. U+0410). If XProtect rows still show
  up, the bracket says exactly why.
- App: the hooks list and Activity log are in a split view — drag the divider
  to make the list as tall as you like (starts ~360 pt, was capped at 150).
  Rows wrap instead of truncating, use larger text, and clicking a row (or
  right-click → Show details) opens a full, selectable detail sheet with a Copy
  button. Window minimum is now 900×700, and the version shows next to the title.
- App: "Show & act on medium severity" now also governs the hooks list, like the
  miner list: HIGH always shows; medium (e.g. unverified Savant) shows when
  ticked. The Activity line reads "Hook scan: N high, M medium (check by hand)".
- Not compiled here (no Swift toolchain) — build with make-app.sh on the Mac.

## 1.3.8 — 2026-12-17
XProtect false positives, done properly (signature, not path).
- Why 1.3.7 still showed them: the reported rows show
  exactly the pre-1.3.7 behaviour — 1.3.7 source can't produce those three rows.
  The app on that Mac was an older build. To make this obvious next time, the
  app's Activity log now prefixes "Scan complete" and "Hook scan" with the
  version (e.g. "[v1.3.8] Hook scan: …"), and `cjsmack version` prints it.
- /Library/Apple is no longer trusted by path prefix. It lives on the writable
  data volume, so a binary there is Apple only if it VERIFIES: code signature
  satisfies "anchor apple" (or an Apple-issued leaf), or — when codesign can't
  read it as a normal user — the file carries the SIP "restricted" flag
  (SF_RESTRICTED via lstat on the symlink-resolved path), which only Apple's
  installer can set while SIP is on. Genuine XProtect / XProtectPluginService
  pass this and are skipped.
- The XProtect/MRT/trustd/syspolicy label allowlist is now conditional: those
  jobs are skipped only when their program is unresolved or verifies as Apple.
  An Apple-security-named job running an unsigned / third-party binary (e.g. in
  /tmp, a home folder or a hidden dir) is flagged HIGH as a masquerade instead
  of being silently allowlisted. remove()'s guard re-checks the binary at
  removal time, so the real XProtect still can never be booted out.
- Sealed-volume prefixes (/System, /usr/bin, …) are matched on a normalised
  path, so "/usr/bin/../../tmp/x" can't borrow a trusted prefix.
- Still flagged: any com.apple.* in-memory job whose on-disk program is
  unsigned, ad-hoc or third-party signed, and anything in /tmp, /var/tmp,
  /Users/Shared or a hidden path.
- Not compiled here (no Swift toolchain in this environment) — build with
  make-app.sh on the Mac.

## 1.3.7 — 2026-12-17
Safety + efficacy fixes from the first live Respond dry-run on an infected Mac.
- NEVER touch Apple's security jobs. Three in-memory jobs — XProtect
  (com.apple.XProtect.agent.scan / .scan.startup) and
  com.apple.XprotectFramework.PluginService — were being listed as real threats
  because XProtect's binary lives in /Library/Apple/System and a normal-user
  codesign read couldn't verify it, so it looked "non-Apple". Now: /Library/Apple
  is treated as Apple; the in-memory scan skips any job whose program is Apple-
  managed or Apple-signed; and XProtect/MRT/syspolicy/trustd labels are
  hard-allowlisted both in the scan and as a guard inside remove() — remediation
  can never bootout the Mac's own malware protection.
- Quarantine the REAL payload, not the decoy name. remediate was quarantining
  argv0 ("com.apple.airportd not found on disk; skipping"). It now kills the tree,
  then quarantines the resolved exe / config, escalates a hidden path to its whole
  stash directory (so /var/root/.mds goes as a unit), folds in every hook's
  referenced script, and sweeps known droppers (.navcmd*, .xmr, .xd under
  /var/tmp, and /var/root/.mds|.xmr|.xd) — covering com.apple.metadata.fetch's
  payload too. The app's dry-run now shows the real target instead of the decoy.

## 1.3.6 — 2026-12-17
- App: the "Miner indicators" list now honours the medium-severity checkbox. HIGH
  indicators always show; MEDIUM (and anything lower, e.g. a downgraded signed app
  like RealVNC) is hidden unless the box is ticked, with a small "N medium hidden"
  note — the same pattern the hooks list uses for reviewed/benign items. Previously
  the checkbox only governed what Respond acted on, so medium rows showed even when
  it was unticked, which was confusing.
- Renamed that checkbox "Include medium severity" → "Show & act on medium severity"
  so it's clear it controls both the list and what Respond will touch.

## 1.3.5 — 2026-12-17
Clears the last 3 false HIGHs on the clean Mac mini.
- The roleaccountd.staging XPC services (com.apple.MobileSoftwareUpdate.UpdateBrainService,
  com.apple.dt.instruments.dtarbiter) under /private/var/db/com.apple.xpc.roleaccountd.staging/
  were still "not an Apple-signed binary": that dir is SIP-protected and a normal-user
  process can't even codesign-read it, so the check wrongly concluded "unsigned."
  signingInfo now treats a com.apple.* path under /var/db (or /private/var/db) as Apple.
- RealVNC Connect (rvncserverui) stayed HIGH on "command references a hidden path":
  (1) the safety net's "in a hidden/temp path" test now keys off the BINARY's own
  location, not a path merely mentioned in its arguments, so a signed app that
  references its own dot-dir under /var/root is no longer treated as malware and is
  correctly capped to medium "review"; (2) the hidden-path regex now requires a real
  hidden path component — `(/private)?/(var/root|var/tmp|tmp)/\.[^\s/]+` — so a bare
  "/tmp/" or unrelated token can't match. A miner that passes a hidden config on the
  cmdline is still caught (configPath → miner signature), and a miner whose binary
  lives in /var/root/.mds still trips HIGH.

## 1.3.4 — 2026-12-17
- Fix a second false-positive flood in the HOOK scan (would surface when "Scan
  Hooks" is run on a clean Mac). The v1.3.1 in-memory launchd scan flagged any
  com.apple.* job whose plist couldn't be resolved as a HIGH masquerade, but
  `launchctl list` is full of legitimate com.apple.* jobs we can't map to a plist
  — a missing plist is NOT evidence.
- A com.apple.* job (in-memory, or an on-disk plist under /Library) is now rated
  HIGH only with positive corroboration: a hidden-payload reference in the plist,
  a miner signature, or a resolved NON-Apple program (via the v1.3.3 signingInfo).
  A bare Apple-named plist in /Library that runs a genuine Apple binary with no
  payload is surfaced as medium "review by hand", never HIGH or auto-removed.
- The real com.apple.mds.stores fake still trips HIGH (it references
  /var/root/.mds/mds_stores), and the respawned miner running directly from
  /var/root/.mds still trips (non-Apple program in a hidden path).
- Process-scan masquerade FP fix: the rule was `!inSystem || !isAppleSigned(exe)`,
  so any Apple binary living outside /System (Xcode, CoreSimulator, the
  roleaccountd.staging XPC services) was flagged HIGH even though v1.3.3 made
  isAppleSigned recognise it — the signing fix was being short-circuited. Now the
  masquerade fires only when the real executable is genuinely NOT Apple-signed, so
  those Apple XPC services are cleared while the com.apple.airportd fake (real exe
  in /var/root/.mds) still trips.
- Added a process-scan safety net: a validly code-signed binary (Apple or
  Developer-ID) that lives outside any hidden/temp path and shows no real miner
  signature (miner name, stratum/pool/--algo cmdline, or a mining config) is never
  rated HIGH on a name/heuristic alone — it drops to medium "review". This clears
  the Developer-ID-signed RealVNC Connect false positive without weakening miner
  detection (anything in /var/root, /var/tmp, /tmp or with a pool/config stays HIGH).

## 1.3.3 — 2026-12-16
- Fix remaining false HIGHs: Xcode/CoreSimulator/OS-update XPC services count as Apple (Apple-issued signing authorities); signature check no longer uses --strict

## 1.3.2 — 2026-12-16
- Fix false HIGHs on every system daemon: codesign requirement needed "=anchor apple"; binaries on the sealed system volume (/bin, /sbin, /usr/bin|sbin|libexec|lib) are treated as Apple

## 1.3.1 — 2026-12-16
Find and kill the daemon that respawns the miner (the
root miner kept coming back after a manual kill because a launchd KeepAlive job
re-dropped it). Confirmed launcher was `/Library/LaunchDaemons/com.apple.mds.stores.plist`
(Program `/bin/sh`, running `/private/var/root/.mds/mds_stores`, KeepAlive +
RunAtLoad), plus a re-dropper `com.apple.metadata.fetch2.<id>.plist` sharing
its id suffix with `/var/tmp/.navcmd.<id>`, and a hidden stash in a Group
Container.
- Scan resolves the launchd job behind every HIGH process (`launchctl procinfo` /
  `print`), so the thing that respawns the miner is shown ("launched by: …") and
  removed. Shown in the app next to the process and in the evidence report.
- Flags any `com.apple.*` launchd plist installed outside /System (Apple ships to
  /System/Library, never /Library) — a masquerade is dispositive even when the
  plist's Program is a signed `/bin/sh` decoy (we no longer let the decoy's Apple
  signature mark it benign).
- Inspects every string in a plist (Program, args, StandardOutPath/ErrorPath,
  WorkingDirectory, …) for hidden payload paths (/var/root/.*, /var/tmp/.*, …) and
  quarantines the real payload, not the /bin/sh decoy.
- Also scans /var/root/Library/LaunchAgents, legacy /Library/StartupItems, the
  in-memory `launchctl list` jobs that have no healthy on-disk plist, and hidden
  dot-file stashes in Group Containers (dropper caches). Real Apple files that are
  NOT hidden (e.g. com.apple.xpc.activity2.plist under Preferences) are untouched.
- `cjsmack remediate` (and the app's Respond, via the admin prompt) is now one
  ordered pass: (0) copy evidence — plists, config.json, scripts, stashes — to
  ~/.cryptojacker-smacker/evidence/<ts>/ and write report.json/txt; (1) bootout +
  remove the fake daemons / cron / zlogin / stashes; (2) kill the whole process
  TREE then quarantine the binary + its config; (3) re-scan and report CLEAN or
  what remains.
- Added c3pool / c3pool.org to known pool domains.

## 1.3.0 — 2026-12-16
Live-miner fixes (a root miner disguised as
`com.apple.airportd -c /var/root/.mds/config.json` at ~982% CPU rated only MEDIUM):
- Process detection now rates HIGH: a process presenting a system/Apple daemon
  name whose real executable (resolved via proc_pidpath, defeating argv[0]
  spoofing) isn't an Apple-signed binary under /System or /usr/libexec; a `-c`/
  `--config` pointing at a hidden/suspicious config.json; and anything running
  from or referencing /var/root/.*, /var/tmp/.* or /tmp/.*
- Parse XMRig-style config.json for pools[].url and user (wallet); feed them into
  the evidence report and into Isolate (`isolate --from-findings` now covers
  config pools and IPs, not just live connections)
- App: Respond and Remove Hooks now run the bundled cjsmack with an admin prompt
  (osascript), so removal works from the GUI against root-owned miners
- New ordered `cjsmack remediate` (and the app's Respond): restart hooks are
  removed FIRST, then the process is killed, then its real binary quarantined, so
  cron/startup can't respawn it mid-removal
- make-app.sh bundles cjsmack inside the .app (Contents/MacOS) for the admin path

## 1.2.2 — 2026-12-16
- Fix build: Isolator.pfAnchor made public (used by CLI)

## 1.2.1 — 2026-12-16
- Isolate now extracts pool hosts/IPs from real-threat hooks too: referenced
  scripts' contents (e.g. /var/tmp/.navcmd.*), injected startup lines, and plist
  ProgramArguments — looking for stratum+tcp/ssl URLs, -o/--url/--pool args,
  host:port on known pool ports, and known pool domains
- Each blocked host is shown with the source it came from
- CLI `isolate --from-hooks`; app Isolate folds hook endpoints in automatically
- Bare IPs can't go in /etc/hosts: opt-in `--pf` loads a reversible pf anchor
  (`isolate --from-hooks --pf`, undo with `isolate --remove-pf`); otherwise they
  are listed clearly as "block at firewall"

## 1.2.0 — 2026-12-16
- Add watch / recheck mode (`Watcher.swift`): rescans processes, restart hooks,
  and outbound connections (pool ports/hosts + sustained high CPU) on an
  interval, compares to a saved baseline (~/.cryptojacker-smacker/baseline.json),
  and alerts on any NEW real threat via macOS notification + log
- Read-only by default; `--isolate` (CLI) / "Auto-isolate on detection" (app)
  opts in to auto-blocking pools on detection
- CLI `cjsmack watch [--interval SEC] [--for HOURS] [--once] [--isolate]
  [--reset-baseline] [--until EPOCH]`; app adds a Watch switch (10-min interval)
- `swift/install-watch.sh`: LaunchDaemon installer (every 10 min, self-expires
  after 48 h) + `--uninstall`; logs to /var/log/cryptojacker-smacker-watch.log

## 1.1.2 — 2026-12-16
Urgent false-positive fix (clean Mac mini flagged stock shell files):
- Shell startup scan no longer treats `eval`, backticks or `source` as launcher
  signals, and no longer flags on any hidden path. Stock macOS lines
  (path_helper in /etc/zprofile & /etc/profile, default /etc/zshrc HISTFILE /
  .zkbd / source block) are allowlisted and never flagged or removed.
- An injected launcher now requires a real indicator: disown, nohup, setsid, a
  trailing `&`, curl/wget piped to a shell, base64 -d, /dev/tcp, or a hidden
  file reference in /tmp, /var/tmp or /Users/Shared.
- Show only real threats by default. Apple-signed and signed-vendor (e.g.
  Savant) items are marked reviewed/benign and hidden — app has an off-by-default
  "Show reviewed/benign" toggle; CLI `persist` hides them unless `--all`.
- Removal acts only on real threats (reviewed items are never removed).

## 1.1.1 — 2026-12-16
Field fixes from the first real run:
- Apple check now verifies the true Apple anchor (`codesign --test-requirement
  "anchor apple"`) instead of any valid signature, so vendor daemons
  (com.smartor.VH, com.savant.ssd/.sm) are no longer mislabelled "Apple-signed"
- Signed third-party (Developer ID) launch items are surfaced for review with
  their signing authority and are NOT auto-removed; only unsigned binaries are
  treated as removable malware
- Cron: handle /etc/crontab system lines — quarantine the referenced hidden
  script (e.g. /var/tmp/.navcmd...) and remove the line with a backup, instead
  of only pointing at `crontab -e` (which never shows /etc/crontab)
- Add shell startup files to the hook scan (/etc/zlogin, zshrc, zprofile,
  profile, bashrc; ~/.zlogin, .zshrc, .zprofile, .bash_profile, .bashrc,
  .profile); flags injected background launchers (disown/nohup/curl|sh/&)
- Evidence report now includes each hidden script's SHA-256 and contents; CLI
  `persist --json` export and `report --hooks` to fold persistence into a report

## 1.1.0 — 2026-12-16
- Add `swift/make-app.sh`: builds a universal (arm64+x86_64) release, wraps
  CJSmackApp in a "Cryptojacker Smacker.app" bundle (Info.plist,
  LSMinimumSystemVersion 13), ad-hoc signs it (`codesign -s -`), bundles the
  `cjsmack` CLI, and outputs a USB-ready dist/ folder (optional `--dmg`)
- Add INSTALL.txt with Gatekeeper right-click ▸ Open / xattr quarantine steps

## 1.0.1 — 2026-12-16
- Fix app build: severity colors used mixed ShapeStyle types in ContentView

## 1.0.0 — 2026-12-16
- Swift core (CJSmackCore), `cjsmack` CLI, and SwiftUI app (CJSmackApp scheme)
- Scan / Respond / Isolate / Report, plus restart-hook (persistence) scan & removal
- Fixes: Severity.order public; Scanner name clash; macOS 13 minimum
- Python tools (detector, responder, isolator, reporter) and deploy-fleet.sh
