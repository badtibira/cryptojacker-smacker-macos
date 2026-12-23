import Foundation
import CJSmackCore

// Dependency-free CLI. Subcommands: scan, respond, isolate, report, restore.

let args = Array(CommandLine.arguments.dropFirst())

func usage() {
    print("""
    cjsmack \(ToolVersion.string) — Cryptojacker Smacker (defensive, macOS)

    USAGE:
      cjsmack scan   [--cpu N] [--json PATH]
      cjsmack respond FINDINGS.json [--apply] [--delete] [--include-medium]
      cjsmack respond --pid N [--apply] [--delete]
      cjsmack restore QID [--apply]
      cjsmack isolate (--from-findings PATH | --from-hooks | --add DOMAIN ... | --seed | --list | --remove-all) [--pf] [--remove-pf] [--apply]
      cjsmack report FINDINGS.json ... [--hooks HOOKS.json] [--out PREFIX] [--format json,txt,csv]
      cjsmack persist [--all] [--json HOOKS.json] [--remove] [--apply] [--delete] [--select SEL.json] [--include-root-keys]
      cjsmack watch [--interval SEC] [--for HOURS] [--once] [--isolate] [--reset-baseline] [--until EPOCH]
      cjsmack remediate [--apply] [--delete] [--select SEL.json] [--include-root-keys]   # ordered: hooks -> kill -> quarantine (run as root)

    Everything is dry-run until you pass --apply. Acts only on this machine.
    `persist` finds and (with --remove) removes miner restart hooks: launchd
    daemons/agents, cron, login items, periodic scripts and /etc/*.local files,
    shell startup files, hidden payloads and backup copies in temp folders, SSH
    authorized keys, and passwordless sudo rules. Apple-signed and /System items
    are never touched. Medium items, and SSH keys that aren't on the attacker
    block list, are only removed when you select them. --include-root-keys also
    removes EVERY SSH key that can log in as root, including your own.
    Run persist with sudo: root's SSH keys and sudo rules can't be read otherwise.
    `persist --json -` prints only JSON.
    """)
}

func has(_ flag: String) -> Bool { args.contains(flag) }
func value(_ flag: String) -> String? {
    guard let i = args.firstIndex(of: flag), i + 1 < args.count else { return nil }
    return args[i + 1]
}
func positionals(after sub: String) -> [String] {
    // non-flag args that aren't flag values
    var result: [String] = []
    var i = 1
    let valueFlags: Set<String> = ["--cpu", "--json", "--pid", "--add", "--out",
                                   "--format", "--hooks", "--interval", "--for", "--until"]
    while i < args.count {
        let a = args[i]
        if a.hasPrefix("--") || a.hasPrefix("-") {
            if valueFlags.contains(a) { i += 2; continue }
            i += 1; continue
        }
        result.append(a); i += 1
    }
    return result
}

let jsonEncoder: JSONEncoder = {
    let e = JSONEncoder()
    e.outputFormatting = [.prettyPrinted, .sortedKeys]
    return e
}()

func loadReport(_ path: String) -> ScanReport? {
    guard let data = FileManager.default.contents(atPath: path) else {
        FileHandle.standardError.write("cannot read \(path)\n".data(using: .utf8)!)
        return nil
    }
    return try? JSONDecoder().decode(ScanReport.self, from: data)
}

func printScan(_ report: ScanReport) {
    print("\n=== Cryptojacker Smacker — scan \(report.scannedAt) (\(report.hostname)) ===")
    if report.findings.isEmpty {
        print("No cryptojacking indicators found.")
        return
    }
    for f in report.findings.sorted(by: { $0.severity.order < $1.severity.order }) {
        let pid = f.pid.map { "pid \($0)" } ?? "pid ?"
        print("\n[\(f.severity.rawValue.uppercased())] \(f.kind.rawValue) (\(pid))")
        print("  \(f.summary)")
        f.reasons.forEach { print("   - \($0)") }
    }
    let highs = report.findings.filter { $0.severity == .high }.count
    print("\n\(report.findings.count) indicator(s), \(highs) high-severity.")
    print("Nothing was changed.")
}

/// `--select FILE` (written by the app): act ONLY on the ticked items.
/// Exits if the file is given but unreadable, so a bad path can never widen
/// the action to "everything".
func loadSelection() -> Selection? {
    guard let path = value("--select") else { return nil }
    guard let sel = Selection.load(path) else {
        print("! --select \(path): could not read the selection file. Nothing was changed.")
        exit(2)
    }
    print("Acting only on the \(sel.findings.count + sel.hooks.count) item(s) selected in the app.\n")
    return sel
}

/// Items a default removal leaves alone, so "clean" never hides them.
func printLeftForReview(_ threats: [Persistence.Item], acted: [Persistence.Item]) {
    let actedKeys = Set(acted.map { $0.selectionKey })
    let left = threats.filter { !actedKeys.contains($0.selectionKey) }
    guard !left.isEmpty else { return }
    print("\n\(left.count) item(s) NOT removed — check by hand:")
    for it in left.sorted(by: { $0.severity.order < $1.severity.order }) {
        print("  [\(it.severity.rawValue.uppercased())] \(it.kind.rawValue)  \(it.label ?? it.detail)")
    }
    print("  To remove one, tick it in the app. If none of the root SSH keys are yours, add --include-root-keys.")
}

guard let sub = args.first else { usage(); exit(0) }

switch sub {

case "scan":
    let cpu = value("--cpu").flatMap(Double.init) ?? 80.0
    let report = Scanner.scan(cpuThreshold: cpu)
    printScan(report)
    if let out = value("--json"), let data = try? jsonEncoder.encode(report) {
        try? data.write(to: URL(fileURLWithPath: out))
        print("\nFindings written to \(out)")
    }

case "respond":
    let apply = has("--apply")
    let doDelete = has("--delete")
    let includeMedium = has("--include-medium")
    let log: (String) -> Void = { print("  \($0)") }

    struct Target { var pid: Int?; var path: String?; var summary: String }
    var targets: [Target] = []

    if let pidStr = value("--pid"), let pid = Int(pidStr) {
        targets.append(Target(pid: pid, path: nil, summary: "pid \(pid)"))
    } else if let fpath = positionals(after: "respond").first, let report = loadReport(fpath) {
        for f in report.findings {
            let include = f.severity == .high || (includeMedium && f.severity == .medium)
            guard include else { continue }
            var path: String? = nil
            if f.kind == .process, let cmd = f.command {
                path = cmd.split(separator: " ").first.map(String.init)
            }
            targets.append(Target(pid: f.pid, path: path, summary: f.summary))
        }
    } else {
        print("No targets. Pass FINDINGS.json (with high-severity hits) or --pid N.")
        exit(0)
    }

    if !apply { print("DRY-RUN: nothing will change. Re-run with --apply to act.\n") }
    for t in targets {
        print("Target: \(t.summary)")
        if let pid = t.pid { _ = Responder.kill(pid: pid, apply: apply, log: log) }
        var qid: String? = nil
        if let path = t.path { qid = Responder.quarantine(path: path, apply: apply, log: log) }
        else { print("  no binary path known; killed only.") }
        if doDelete, let qid = qid { _ = Responder.deleteQuarantined(qid: qid, apply: apply, log: log) }
        else if doDelete { print("  --delete skipped: nothing was quarantined.") }
        print("")
    }
    if !apply { print("End of dry-run. Add --apply to perform these actions.") }

case "restore":
    guard let qid = positionals(after: "restore").first else {
        print("usage: cjsmack restore QID [--apply]"); exit(2)
    }
    _ = Responder.restore(qid: qid, apply: has("--apply"), log: { print("  \($0)") })

case "isolate":
    let apply = has("--apply")
    if has("--list") {
        let blocked = Isolator.currentBlocked()
        if blocked.isEmpty { print("No domains currently blocked.") }
        else { print("Currently blocked:"); blocked.forEach { print("  \($0)") } }
        exit(0)
    }
    if has("--remove-all") {
        switch Isolator.write(domains: [], apply: apply) {
        case .dryRun(let b): print("[dry-run] would write:\n\(b)")
        case .wrote: print("Removed all blocked domains.")
        case .noChange: print("Nothing to remove.")
        case .permissionDenied: print("! Permission denied on /etc/hosts. Run with sudo.")
        }
        exit(0)
    }
    if has("--remove-pf") {
        switch Isolator.removePFBlocks(apply: apply) {
        case .dryRun(let r): print("[dry-run] would \(r.joined(separator: ", "))")
        default: print("Removed pf IP blocks (anchor \(Isolator.pfAnchor)).")
        }
        exit(0)
    }
    var domains = Isolator.currentBlocked()
    // collect every --add value
    var idx = 0
    while idx < args.count {
        if args[idx] == "--add", idx + 1 < args.count { domains.append(args[idx + 1]) }
        idx += 1
    }
    if has("--seed") { domains += Isolator.seedDomains }
    var ipEndpoints: [Isolator.PoolEndpoint] = []
    var allEndpoints: [Isolator.PoolEndpoint] = []
    if let fpath = value("--from-findings"), let report = loadReport(fpath) {
        allEndpoints += Isolator.poolEndpoints(from: report)   // network + config pools
    }
    // --from-hooks: extract pool endpoints from real-threat persistence items.
    if has("--from-hooks") {
        allEndpoints += Isolator.poolEndpoints(fromHooks: Persistence.realThreats(Persistence.scan()))
    }
    if !allEndpoints.isEmpty {
        print("Pool endpoints found:")
        for e in allEndpoints.sorted(by: { $0.host < $1.host }) {
            let p = e.port.map { ":\($0)" } ?? ""
            print("  \(e.host)\(p)  [\(e.isIP ? "IP" : "host")]  — \(e.source)")
        }
        domains += allEndpoints.filter { !$0.isIP }.map { $0.host }
        ipEndpoints = allEndpoints.filter { $0.isIP }
    } else if has("--from-findings") || has("--from-hooks") {
        print("No pool hosts/IPs found.")
    }

    switch Isolator.write(domains: domains, apply: apply) {
    case .dryRun(let block):
        print("[dry-run] would write this managed block to /etc/hosts:\n")
        print(block)
        print("\n(Re-run with --apply, likely via sudo, to write it.)")
    case .wrote(let n):
        print("Wrote \(n) blocked domain(s) to /etc/hosts.")
        print("Flush DNS: \(Isolator.flushDNSHint())")
    case .noChange:
        print("Nothing new to block. Use --add, --seed, --from-findings, or --from-hooks.")
    case .permissionDenied:
        print("! Permission denied on /etc/hosts. Run with sudo.")
    }

    // Bare IPs can't go in /etc/hosts. Block them with pf (opt-in) or list them.
    if !ipEndpoints.isEmpty {
        let ips = Array(Set(ipEndpoints.map { $0.host })).sorted()
        if has("--pf") {
            switch Isolator.blockIPsViaPF(ips, apply: apply) {
            case .dryRun(let rules):
                print("\n[dry-run] would load these pf rules (anchor \(Isolator.pfAnchor)):")
                rules.forEach { print("  \($0)") }
            case .loaded(let n): print("\npf: blocked \(n) IP(s). Remove with: isolate --remove-pf --apply")
            case .permissionDenied: print("\n! pf needs root. Re-run with sudo.")
            case .noPF, .noChange: break
            }
        } else {
            print("\n\u{26A0} These are bare IPs — block them at your firewall, or re-run with --pf (opt-in):")
            ips.forEach { print("  \($0)") }
        }
    }

case "report":
    let files = positionals(after: "report")
    guard !files.isEmpty else { print("usage: cjsmack report FINDINGS.json ... [--hooks HOOKS.json]"); exit(2) }
    let reports = files.compactMap(loadReport)
    var hooks: [Persistence.Item] = []
    if let hpath = value("--hooks"),
       let hdata = FileManager.default.contents(atPath: hpath),
       let decoded = try? JSONDecoder().decode([Persistence.Item].self, from: hdata) {
        hooks = decoded
    }
    let report = Reporter.build(from: reports, hooks: hooks)
    let formats = Set((value("--format") ?? "json,txt").split(separator: ",").map { String($0).trimmingCharacters(in: .whitespaces) })

    if let prefix = value("--out") {
        var written: [String] = []
        if formats.contains("json"), let d = try? jsonEncoder.encode(report) {
            try? d.write(to: URL(fileURLWithPath: "\(prefix).json")); written.append("\(prefix).json")
        }
        if formats.contains("txt") {
            try? Reporter.text(report).write(toFile: "\(prefix).txt", atomically: true, encoding: .utf8)
            written.append("\(prefix).txt")
        }
        if formats.contains("csv") {
            try? Reporter.csv(report).write(toFile: "\(prefix).csv", atomically: true, encoding: .utf8)
            written.append("\(prefix).csv")
        }
        print("Wrote: \(written.joined(separator: ", "))")
        print("\(report.affectedHosts) host(s), \(report.distinctWallets.count) wallet(s), \(report.distinctPools.count) pool(s).")
    } else {
        print(Reporter.text(report))
    }

case "persist":
    let apply = has("--apply")
    let doRemove = has("--remove")
    let doDelete = has("--delete")
    let showAll = has("--all")
    let allItems = Persistence.scan()
    let threats = Persistence.realThreats(allItems)
    let reviewedCount = allItems.count - threats.count
    let items = showAll ? allItems : threats
    // Machine-readable: JSON on stdout and nothing else (the app's admin scan).
    if value("--json") == "-" {
        if let d = try? JSONEncoder().encode(items) { print(String(decoding: d, as: UTF8.self)) }
        break
    }
    if geteuid() != 0 {
        print("NOTE: not running as root, so root's SSH keys, sudo rules, /var/root and other")
        print("      accounts were NOT checked. For a full check: sudo cjsmack persist\n")
    }
    if items.isEmpty {
        print("No real restart-hook threats found (launchd/cron/login items/periodic/shell startup/SSH keys/sudo).")
        if reviewedCount > 0 { print("(\(reviewedCount) reviewed/benign item(s) hidden — use --all to show.)") }
        break
    }
    print("Found \(threats.count) real threat(s)"
          + (reviewedCount > 0 ? " (+\(reviewedCount) reviewed/benign hidden; --all to show)" : "") + ":\n")
    for it in items.sorted(by: { $0.severity.order < $1.severity.order }) {
        let tag = it.appleSigned ? "APPLE" : it.severity.rawValue.uppercased()
        print("[\(tag)] \(it.kind.rawValue)  \(it.label ?? "")")
        print("   \(it.detail)")
        it.reasons.forEach { print("    - \($0)") }
        if let sp = it.scriptPath {
            print("   referenced script: \(sp)")
            if let sha = it.scriptSHA256 { print("   sha256: \(sha)") }
        }
    }
    if let out = value("--json"), let d = try? jsonEncoder.encode(items) {
        try? d.write(to: URL(fileURLWithPath: out))
        print("\nPersistence items (with script evidence) written to \(out)")
    }
    if items.contains(where: { $0.kind == .sshKey && $0.severity == .high }),
       Persistence.remoteLoginEnabled() == true {
        print("\n⚠ Remote Login (SSH) is ON, so a flagged key above is a working way back in.")
        print("  Remove the key (persist --remove), and turn SSH off on hosts you don't")
        print("  manage over SSH: sudo systemsetup -f -setremotelogin off")
    }
    if doRemove {
        print(apply ? "\n[APPLY] Removing real threats (quarantine-then-delete, bootout first).\n"
                    : "\nDRY-RUN: nothing will change. Add --apply to remove.\n")
        var toRemove = Persistence.defaultTargets(threats, includeRootKeys: has("--include-root-keys"))
        if let sel = loadSelection() {
            toRemove = threats.filter { sel.includes($0) }
            let missing = sel.hooks.count - toRemove.count
            if missing > 0 { print("  \(missing) selected hook(s) no longer present — skipped.") }
        }
        for it in toRemove {
            _ = Persistence.remove(it, apply: apply, deleteAfterQuarantine: doDelete,
                                   log: { print("  \($0)") })
        }
        if !has("--select") { printLeftForReview(threats, acted: toRemove) }
        if !apply { print("\nEnd of dry-run. Add --apply (likely with sudo) to remove.") }
    } else {
        print("\nReview above, then re-run with --remove (and --apply) to clean them.")
    }

case "watch":
    if has("--reset-baseline") {
        Watcher.resetBaseline()
        print("Baseline reset. The next check will establish a new baseline.")
    }
    let autoIsolate = has("--isolate")   // opt-in; otherwise read-only (notify + log)
    let stamp: () -> String = { ISO8601DateFormatter().string(from: Date()) }

    // Expiry: `--until EPOCH` lets a LaunchDaemon self-expire after the window.
    if let untilStr = value("--until"), let until = Double(untilStr),
       Date().timeIntervalSince1970 > until {
        print("Watch window expired; nothing to do. (Uninstall with ./install-watch.sh --uninstall)")
        break
    }

    if has("--once") {
        let r = Watcher.check(autoIsolate: autoIsolate, log: { print($0) })
        if r.isBaseline { print("[\(stamp())] baseline established") }
        else if r.newThreats.isEmpty { print("[\(stamp())] clean — no new threats") }
        else { print("[\(stamp())] \(r.newThreats.count) NEW threat(s)") }
        break
    }

    let interval = value("--interval").flatMap(Double.init) ?? 600      // 10 min
    let hours = value("--for").flatMap(Double.init) ?? 48               // 48 h (0 = forever)
    let deadline = hours > 0 ? Date().addingTimeInterval(hours * 3600) : Date.distantFuture
    print("Watching \(ProcessInfo.processInfo.hostName) every \(Int(interval))s"
          + (hours > 0 ? " for \(hours)h" : " (no end)")
          + "; auto-isolate=\(autoIsolate), read-only=\(!autoIsolate). Ctrl-C to stop.")
    while Date() < deadline {
        let r = Watcher.check(autoIsolate: autoIsolate, log: { print($0) })
        if r.isBaseline { print("[\(stamp())] baseline established") }
        else if r.newThreats.isEmpty { print("[\(stamp())] clean") }
        else { print("[\(stamp())] \(r.newThreats.count) NEW threat(s) — see above") }
        Thread.sleep(forTimeInterval: interval)
    }
    print("Watch window ended.")

case "remediate":
    // One-shot cleanup, ordered so nothing respawns mid-sweep:
    //   0) save evidence (plists, config.json, scripts, stashes) + write report
    //   1) bootout + remove the restart hooks / fake daemons / stashes
    //   2) kill the miner PROCESS TREE, then quarantine its real binary + config
    //   3) rescan and report clean / what's left
    let apply = has("--apply")
    let doDelete = has("--delete")
    let log: (String) -> Void = { print("  \($0)") }
    print(apply ? "[APPLY] Remediation (run as root for full effect).\n"
                : "DRY-RUN: remediation plan. Add --apply (run as root) to act.\n")

    let scan = Scanner.scan()
    var procThreats = scan.findings.filter { $0.kind == .process && $0.severity == .high }
    let allHookThreats = Persistence.realThreats(Persistence.scan())
    let includeRootKeys = has("--include-root-keys")
    var threats = Persistence.defaultTargets(allHookThreats, includeRootKeys: includeRootKeys)
    let selection = loadSelection()
    if let sel = selection {
        // Only what was ticked (any severity — the user chose it on purpose).
        procThreats = scan.findings.filter { $0.kind == .process && sel.includes($0) }
        threats = allHookThreats.filter { sel.includes($0) }
        let missingProcs = sel.findings.filter { $0.hasPrefix("process|") }.count - procThreats.count
        let missingHooks = sel.hooks.count - threats.count
        if missingProcs > 0 { print("  \(missingProcs) selected process(es) no longer running — skipped.") }
        if missingHooks > 0 { print("  \(missingHooks) selected hook(s) no longer present — skipped.") }
    }

    // 0) Evidence — copy everything we're about to touch, then write the report.
    print("0) Preserve evidence:")
    var evidencePaths: [String] = []
    for f in procThreats { evidencePaths += [f.exePath, f.configPath].compactMap { $0 } }
    for it in threats { evidencePaths += [it.path, it.scriptPath, it.sourceFile].compactMap { $0 } }
    let evidenceFolder = Responder.saveEvidence(paths: Array(Set(evidencePaths)),
                                                apply: apply, log: log)
    let report = Reporter.build(from: [scan], hooks: threats)
    if apply, let folder = evidenceFolder {
        if let j = try? JSONEncoder().encode(report) {
            try? j.write(to: folder.appendingPathComponent("report.json"))
        }
        try? Reporter.text(report).write(to: folder.appendingPathComponent("report.txt"),
                                         atomically: true, encoding: .utf8)
        print("  report written to \(folder.path)/report.json|.txt")
    }

    // 1) Restart hooks / fake daemons / stashes — remove first so nothing respawns.
    print("\n1) Restart hooks, fake daemons & stashes:")
    if threats.isEmpty { print("   none") }
    for it in threats { _ = Persistence.remove(it, apply: apply, deleteAfterQuarantine: doDelete, log: log) }

    // 2) Kill the miner process tree (as root, proc_pidpath resolves the real exe).
    print("\n2) Miner process tree (kill tree):")
    if procThreats.isEmpty { print("   none") }
    for f in procThreats {
        print("   target: \(f.summary)")
        if let pid = f.pid { _ = Responder.killTree(pid: pid, apply: apply, log: log) }
    }

    // 2b) Quarantine the real hidden payload(s). NEVER the argv0 decoy name (that
    //     "com.apple.airportd not found" was argv0): use the resolved exe and
    //     config, escalate a hidden path to its whole stash dir (/var/root/.mds),
    //     fold in every hook's referenced script, and sweep known droppers
    //     (.navcmd*/.xmr/.xd). Deduped so nothing is quarantined twice.
    print("\n2b) Hidden payload stashes (quarantine the real files, not the decoy name):")
    var stashes = Set<String>()
    for f in procThreats {
        if let e = f.exePath { stashes.insert(Responder.hiddenStashAncestor(of: e) ?? e) }
        if let cfg = f.configPath { stashes.insert(Responder.hiddenStashAncestor(of: cfg) ?? cfg) }
    }
    for it in threats {
        if let sp = it.scriptPath { stashes.insert(Responder.hiddenStashAncestor(of: sp) ?? sp) }
    }
    // The known-dropper sweep belongs to the miner: with a selection, run it
    // only when at least one miner process was ticked.
    if selection == nil || !procThreats.isEmpty {
        stashes.formUnion(Responder.knownMinerStashes())
    } else {
        print("   (known-dropper sweep skipped — no miner process was selected)")
    }
    if stashes.isEmpty { print("   none found on disk") }
    for s in stashes.sorted() {
        let qid = Responder.quarantine(path: s, apply: apply, log: log)
        if doDelete, let qid = qid { _ = Responder.deleteQuarantined(qid: qid, apply: apply, log: log) }
    }

    // 3) Rescan and report the result.
    if apply {
        print("\n3) Re-scan after remediation:")
        var rescanProc = Scanner.scan().findings.filter { $0.kind == .process && $0.severity == .high }
        let allLeft = Persistence.realThreats(Persistence.scan())
        var rescanHooks = Persistence.defaultTargets(allLeft, includeRootKeys: includeRootKeys)
        if let sel = selection {
            // Report on what was selected; unselected items were left alone on purpose.
            rescanProc = rescanProc.filter { sel.includes($0) }
            rescanHooks = rescanHooks.filter { sel.includes($0) }
        }
        if rescanProc.isEmpty && rescanHooks.isEmpty {
            print("   ✓ CLEAN — no miner process or known-bad restart hook remains.")
        } else {
            print("   ⚠ \(rescanProc.count) miner process(es) and \(rescanHooks.count) hook(s) still present:")
            for f in rescanProc { print("     proc  \(f.summary)") }
            for it in rescanHooks { print("     hook  \(it.kind.rawValue) \(it.label ?? it.detail)") }
            print("   If these persist, re-run with sudo, then reboot and run `cjsmack scan`.")
        }
        if selection == nil { printLeftForReview(allLeft, acted: rescanHooks) }
    } else {
        print("\nDRY-RUN complete. Add --apply (run as root) to remediate, e.g.")
        print("  sudo ./cjsmack remediate --apply --delete")
    }

case "version", "--version", "-V":
    print("cjsmack \(ToolVersion.string)")

case "-h", "--help", "help":
    usage()

default:
    print("Unknown command: \(sub)\n")
    usage()
    exit(2)
}
