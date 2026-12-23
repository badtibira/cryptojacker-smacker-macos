import SwiftUI
import AppKit
import CJSmackCore

// Back-compat note (v1.5.0): this file targets macOS 10.15+. No Swift
// concurrency (Task/await need the back-deploy runtime before macOS 12), no
// @StateObject/@AppStorage/Label/.help (macOS 11), no foregroundStyle/
// textSelection/.switch-style statics (macOS 12). Newer modifiers go through
// the compat helpers at the bottom, which fall back on older macOS.
// All model mutation happens on the main queue.

@available(macOS 10.15, *)
final class AppModel: ObservableObject {
    @Published var report: ScanReport?
    @Published var hooks: [Persistence.Item] = []
    @Published var log: String = ""
    @Published var applyMode = false          // dry-run by default
    @Published var deleteAfterQuarantine = false
    @Published var includeMedium = false
    @Published var showReviewed = false        // hide Apple/signed-vendor items by default
    @Published var busy = false
    @Published var watching = false
    @Published var watchAutoIsolate = false     // opt-in; off = read-only watch
    /// Ticked rows (selectionKey). Respond / Remove Hooks act ONLY on these.
    /// Nothing is ticked after a scan: the user picks what to act on.
    @Published var selectedFindings: Set<String> = []
    @Published var selectedHooks: Set<String> = []
    private var watchTimer: Timer?
    // Heights of the two lists, set by dragging the grip bar under each one.
    // Remembered between launches (UserDefaults; @AppStorage needs macOS 11).
    @Published var findingsHeight: Double =
        (UserDefaults.standard.object(forKey: "findingsListHeight") as? Double) ?? 180 {
        didSet { UserDefaults.standard.set(findingsHeight, forKey: "findingsListHeight") }
    }
    @Published var hooksHeight: Double =
        (UserDefaults.standard.object(forKey: "hooksListHeight") as? Double) ?? 320 {
        didSet { UserDefaults.standard.set(hooksHeight, forKey: "hooksListHeight") }
    }

    func append(_ s: String) { log += s + "\n" }

    /// Real threats only (unsigned malware, cron /var/tmp, injected startup lines).
    /// HIGH always; MEDIUM (e.g. a Savant app whose signature couldn't be
    /// verified) only when "Show & act on medium severity" is ticked — same rule
    /// as the miner-indicator list.
    var threatHooks: [Persistence.Item] {
        hooks.filter { !$0.reviewed && ($0.severity == .high || includeMedium) }
    }
    var reviewedHooks: [Persistence.Item] { hooks.filter { $0.reviewed } }
    var visibleHooks: [Persistence.Item] { showReviewed ? hooks : threatHooks }
    /// Unreviewed medium/low hooks hidden because medium is unticked.
    var hiddenMediumHooks: Int {
        includeMedium ? 0 : hooks.filter { !$0.reviewed && $0.severity != .high }.count
    }

    /// Miner indicators shown in the list: HIGH always; MEDIUM (and anything
    /// lower) only when "Show & act on medium severity" is ticked — mirrors the
    /// hooks list's reviewed/benign filter, and matches what Respond acts on.
    var visibleFindings: [Finding] {
        (report?.findings ?? []).filter { $0.severity == .high || includeMedium }
    }
    /// How many indicators are hidden because medium is unticked.
    var hiddenMediumCount: Int {
        (report?.findings.count ?? 0) - visibleFindings.count
    }

    // MARK: Scan

    func scan() {
        busy = true
        log = ""
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let r = CJSmackCore.Scanner.scan()
            DispatchQueue.main.async {
                self?.report = r
                // Keep ticks only for items that are still present.
                let keys = Set(r.findings.map { $0.selectionKey })
                self?.selectedFindings.formIntersection(keys)
                self?.busy = false
                let highs = r.findings.filter { $0.severity == .high }.count
                self?.append("[v\(ToolVersion.string)] Scan complete on \(r.hostname): \(r.findings.count) indicator(s), \(highs) high.")
            }
        }
    }

    // MARK: Selection

    /// Ticked findings that are currently visible (a hidden medium row is never acted on).
    var chosenFindings: [Finding] {
        visibleFindings.filter { selectedFindings.contains($0.selectionKey) }
    }
    /// Ticked hooks that are currently real threats (never a reviewed/benign row).
    var chosenHooks: [Persistence.Item] {
        threatHooks.filter { selectedHooks.contains($0.selectionKey) }
    }
    var selectedCount: Int { chosenFindings.count + chosenHooks.count }

    func setAllFindings(_ on: Bool) {
        selectedFindings = on ? Set(visibleFindings.map { $0.selectionKey }) : []
    }
    func setAllHooks(_ on: Bool) {
        selectedHooks = on ? Set(threatHooks.map { $0.selectionKey }) : []
    }

    private func selectionFile(findings: [Finding], hooks: [Persistence.Item]) -> String? {
        let sel = Selection(findings: findings.map { $0.selectionKey },
                            hooks: hooks.map { $0.selectionKey })
        guard let path = sel.writeTemp() else {
            append("! Couldn't write the selection file — nothing was changed.")
            return nil
        }
        return path
    }

    func respond() {
        let findings = chosenFindings
        let pickedHooks = chosenHooks
        guard !findings.isEmpty || !pickedHooks.isEmpty else {
            append("Nothing selected. Tick the threats you want Respond to act on.")
            return
        }
        if applyMode {
            // Full ordered cleanup needs root — run cjsmack remediate with an
            // admin prompt (hooks first, then kill, then quarantine), limited to
            // the ticked items via --select.
            guard let sel = selectionFile(findings: findings, hooks: pickedHooks) else { return }
            append("[APPLY] Remediating \(findings.count) selected indicator(s) and "
                   + "\(pickedHooks.count) selected hook(s) as admin…")
            var args = ["remediate", "--apply", "--select", sel]
            if deleteAfterQuarantine { args.append("--delete") }
            runAdminCJSmack(args, what: "remediation")
            return
        }
        append("DRY-RUN: nothing will change. Acting on \(findings.count) selected indicator(s) "
               + "and \(pickedHooks.count) selected hook(s). Toggle Apply to act (will prompt for admin).")
        for it in pickedHooks {
            append("Hook: \(it.label ?? it.detail)")
            _ = Persistence.remove(it, apply: false,
                                   deleteAfterQuarantine: deleteAfterQuarantine) {
                self.append("  \($0)")
            }
        }
        for f in findings {
            append("Target: \(f.summary)")
            if let pid = f.pid { _ = Responder.kill(pid: pid, apply: false) { self.append("  \($0)") } }
            if f.kind == .process {
                // Quarantine the REAL payload (resolved exe / its hidden stash dir /
                // config) — never the argv0 decoy name. As a normal user the exe may
                // not resolve here; the admin remediation run does the real work.
                let payload = (f.exePath.map { Responder.hiddenStashAncestor(of: $0) ?? $0 })
                    ?? f.configPath.map { Responder.hiddenStashAncestor(of: $0) ?? $0 }
                if let payload {
                    _ = Responder.quarantine(path: payload, apply: false) { self.append("  \($0)") }
                } else {
                    self.append("  real exe path not readable as this user — the admin "
                        + "remediation (Apply) resolves it as root and quarantines /var/root/.mds etc.")
                }
            }
        }
    }

    func isolate() {
        var pools: [String] = []

        // Endpoints from the process scan (live connections + miner config pools)
        // and from the real-threat hooks (scripts, injected lines, plist args).
        var endpoints: [Isolator.PoolEndpoint] = []
        if let report { endpoints += Isolator.poolEndpoints(from: report) }
        endpoints += Isolator.poolEndpoints(fromHooks: threatHooks)
        if !endpoints.isEmpty {
            append("Pool endpoints found:")
            for e in endpoints.sorted(by: { $0.host < $1.host }) {
                let p = e.port.map { ":\($0)" } ?? ""
                append("  \(e.host)\(p) [\(e.isIP ? "IP" : "host")] — \(e.source)")
            }
        }
        pools += endpoints.filter { !$0.isIP }.map { $0.host }
        let ips = Array(Set(endpoints.filter { $0.isIP }.map { $0.host })).sorted()

        if pools.isEmpty && ips.isEmpty { append("Nothing to isolate (no pool hosts/IPs found)."); return }
        append("Hostnames to block: \(pools.isEmpty ? "(none)" : Array(Set(pools)).joined(separator: ", "))")

        let domains = Isolator.currentBlocked() + pools
        if applyMode {
            runWithAdmin(writingHosts: Isolator.proposedHosts(domains: domains))
        } else {
            switch Isolator.write(domains: domains, apply: false) {
            case .dryRun(let b): append("[dry-run] would write to /etc/hosts:\n\(b)")
            case .noChange: append("No new hostnames to block.")
            default: break
            }
        }
        if !ips.isEmpty {
            append("\u{26A0} Bare IPs can't go in /etc/hosts — block these at your firewall, "
                   + "or use the CLI `isolate --from-hooks --pf`:")
            ips.forEach { append("  \($0)") }
        }
    }

    // MARK: Restart hooks (persistence)

    /// Root's SSH keys, /etc/sudoers.d and other accounts' files can't be read by
    /// a normal user, so the hook scan also runs the bundled cjsmack as admin (one
    /// password prompt). Cancelling still gives the normal scan, marked partial.
    func scanHooks() {
        busy = true
        append("Scanning hooks… macOS will ask for an admin password so root's SSH keys and sudo rules can be checked.")
        let bin = locateCJSmack()
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let admin = bin.map { AppModel.adminHookScan($0) }
            let own = Persistence.scan()
            let sshOn = Persistence.remoteLoginEnabled()
            // The admin result wins; the normal scan adds this user's own items.
            var items = admin?.items ?? []
            let known = Set(items.map { $0.selectionKey })
            items += own.filter { !known.contains($0.selectionKey) }
            items.sort { $0.severity.order < $1.severity.order }
            DispatchQueue.main.async {
                guard let self else { return }
                self.hooks = items
                self.selectedHooks.formIntersection(Set(items.map { $0.selectionKey }))
                self.busy = false
                let reviewed = items.filter { $0.reviewed }.count
                let high = items.filter { !$0.reviewed && $0.severity == .high }.count
                let medium = items.count - reviewed - high
                self.append("[v\(ToolVersion.string)] Hook scan: \(high) high, \(medium) medium (check by hand)"
                    + (reviewed > 0 ? ", \(reviewed) reviewed/benign hidden (toggle to show)." : "."))
                if items.contains(where: { $0.kind == .sshKey && $0.severity == .high && !$0.reviewed }),
                   sshOn == true {
                    self.append("⚠ Remote Login (SSH) is ON — a flagged SSH key is a working way back in. "
                        + "Tick it and Remove Hooks; turn SSH off if you don't manage this Mac over SSH.")
                }
                if admin?.items == nil {
                    self.append("⚠ PARTIAL SCAN: \(admin?.problem ?? "the cjsmack tool wasn't found next to the app"). "
                        + "Root's SSH keys, sudo rules and /var/root were NOT checked. "
                        + "Scan Hooks again and enter the password, or in Terminal: sudo cjsmack persist")
                }
            }
        }
    }

    /// Runs `cjsmack persist --all --json -` as root. The result comes back on
    /// stdout, so root never writes to a file this user could redirect.
    private static func adminHookScan(_ bin: String) -> (items: [Persistence.Item]?, problem: String) {
        let quoted = "'" + bin.replacingOccurrences(of: "'", with: "'\\''") + "'"
        let cmd = (quoted + " persist --all --json -")
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let out = runCommandCombined("/usr/bin/osascript",
            ["-e", "do shell script \"\(cmd)\" with administrator privileges"])
        if let start = out.firstIndex(of: "["), let end = out.lastIndex(of: "]"), start < end,
           let items = try? JSONDecoder().decode([Persistence.Item].self, from: Data(out[start...end].utf8)) {
            return (items, "")
        }
        if out.contains("-128") { return (nil, "the admin prompt was cancelled") }
        return (nil, "the admin scan failed (\(out.trimmingCharacters(in: .whitespacesAndNewlines).prefix(200)))")
    }

    func removeHooks() {
        let picked = chosenHooks
        guard !picked.isEmpty else {
            append("No hooks selected. Tick the hooks you want removed.")
            return
        }
        if applyMode {
            guard let sel = selectionFile(findings: [], hooks: picked) else { return }
            append("[APPLY] Removing \(picked.count) selected restart hook(s) as admin…")
            var args = ["persist", "--remove", "--apply", "--select", sel]
            if deleteAfterQuarantine { args.append("--delete") }
            runAdminCJSmack(args, what: "hook removal")
            return
        }
        append("DRY-RUN: nothing will change. Removing \(picked.count) selected hook(s). "
               + "Toggle Apply to remove (will prompt for admin).")
        for it in picked {
            _ = Persistence.remove(it, apply: false,
                                   deleteAfterQuarantine: deleteAfterQuarantine) {
                self.append("  \($0)")
            }
        }
    }

    // MARK: Admin-elevated cjsmack (runs removal as root via one auth prompt)

    /// Locate the bundled cjsmack CLI (next to the app binary in the .app bundle).
    private func locateCJSmack() -> String? {
        let fm = FileManager.default
        var candidates: [String] = []
        if let exe = Bundle.main.executableURL {
            candidates.append(exe.deletingLastPathComponent().appendingPathComponent("cjsmack").path)
        }
        candidates.append(Bundle.main.bundleURL
            .appendingPathComponent("Contents/MacOS/cjsmack").path)
        // dev fallback: alongside the built app in .build
        if let exe = Bundle.main.executableURL {
            candidates.append(exe.deletingLastPathComponent().appendingPathComponent("cjsmack").path)
        }
        return candidates.first { fm.isExecutableFile(atPath: $0) }
    }

    func runAdminCJSmack(_ args: [String], what: String) {
        guard let bin = locateCJSmack() else {
            append("! cjsmack CLI not found next to the app. Run removal from Terminal: "
                   + "sudo ./cjsmack \(args.joined(separator: " "))")
            return
        }
        // Build a single shell command; AppleScript prompts once for admin.
        let cmd = ([bin] + args).map { "'\($0.replacingOccurrences(of: "'", with: "'\\''"))'" }
            .joined(separator: " ")
        // Escape for AppleScript, then run osascript as a subprocess so the admin
        // prompt appears without blocking the main thread.
        let asEscaped = cmd.replacingOccurrences(of: "\\", with: "\\\\")
                           .replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(asEscaped) 2>&1\" with administrator privileges"
        busy = true
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let out = runCommandCombined("/usr/bin/osascript", ["-e", script])
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                let trimmed = out.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.lowercased().contains("user canceled") || trimmed.lowercased().contains("(-128)") {
                    self.append("\(what.capitalized) cancelled at the admin prompt.")
                } else {
                    trimmed.split(separator: "\n").forEach { self.append(String($0)) }
                    self.append("\(what.capitalized) finished (ran as admin). Re-scan to confirm.")
                }
            }
        }
    }

    // MARK: Watch / recheck

    func toggleWatch(_ on: Bool) {
        watching = on
        watchTimer?.invalidate()
        watchTimer = nil
        if on {
            append("Watch ON — checking every 10 min"
                   + (watchAutoIsolate ? " (auto-isolate enabled)." : " (read-only: notify + log only)."))
            runWatchCheck()                       // immediate first check
            let t = Timer.scheduledTimer(withTimeInterval: 600, repeats: true) { [weak self] _ in
                self?.runWatchCheck()          // scheduled on the main run loop
            }
            watchTimer = t
        } else {
            append("Watch OFF.")
        }
    }

    private func runWatchCheck() {
        let isolate = watchAutoIsolate
        DispatchQueue.global(qos: .utility).async { [weak self] in
            var lines: [String] = []
            let r = Watcher.check(autoIsolate: isolate, log: { lines.append($0) })
            DispatchQueue.main.async {
                guard let self else { return }
                lines.forEach { self.append($0) }
                if !r.isBaseline && r.newThreats.isEmpty { self.append("Watch check: clean.") }
            }
        }
    }

    /// Writes /etc/hosts with administrator privileges via an authorization prompt.
    func runWithAdmin(writingHosts contents: String) {
        let tmp = NSTemporaryDirectory() + "cjsmack-hosts-\(UUID().uuidString)"
        do {
            try contents.write(toFile: tmp, atomically: true, encoding: .utf8)
        } catch {
            append("! could not stage hosts file: \(error.localizedDescription)"); return
        }
        let cmd = "cp '\(tmp)' /etc/hosts; dscacheutil -flushcache; killall -HUP mDNSResponder"
        let script = "do shell script \"\(cmd)\" with administrator privileges"
        var err: NSDictionary?
        if let apple = NSAppleScript(source: script) {
            apple.executeAndReturnError(&err)
            if let err { append("! admin write failed: \(err)") }
            else { append("Wrote /etc/hosts with admin rights and flushed DNS.") }
        }
        try? FileManager.default.removeItem(atPath: tmp)
    }

    func saveReport() {
        guard let report else { append("Scan first."); return }
        let rpt = Reporter.build(from: [report], hooks: hooks)
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "cjsmack-report.txt"
        panel.begin { resp in
            guard resp == .OK, let url = panel.url else { return }
            try? Reporter.text(rpt).write(to: url, atomically: true, encoding: .utf8)
            let base = url.deletingPathExtension()
            if let d = try? JSONEncoder().encode(rpt) {
                try? d.write(to: base.appendingPathExtension("json"))
            }
            try? Reporter.csv(rpt).write(to: base.appendingPathExtension("csv"),
                                         atomically: true, encoding: .utf8)
            self.append("Saved report to \(url.path) (+ .json, .csv)")
        }
    }
}

@available(macOS 10.15, *)
struct ContentView: View {
    // Created once by the AppDelegate (@StateObject needs macOS 11).
    @ObservedObject var model: AppModel

    // The controls on top and the mode line at the bottom always keep their full
    // height. Everything between them gets whatever is left (GeometryReader), so
    // a long hooks list can't push the Apply switch out of the window.
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            controls
            GeometryReader { geo in
                results(available: Double(geo.size.height))
            }
            modeLine
        }
        .padding()
    }

    private var controls: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Cryptojacker Smacker").font(CompatFont.title2).bold()
                Text("v\(ToolVersion.string)").font(.caption).foregroundColor(.secondary)
                Spacer()
                Toggle("Apply (make changes)", isOn: $model.applyMode)
                    .toggleStyle(SwitchToggleStyle())
                    .compatHelp("Off = dry-run (default). On = actually kill/quarantine/block/remove.")
            }

            // Miner detection + response
            HStack(spacing: 10) {
                Button(action: model.scan) { IconLabel("Scan", systemImage: "magnifyingglass") }
                    .disabled(model.busy)
                Button(action: model.respond) {
                    IconLabel("Respond (\(model.selectedCount) selected)", systemImage: "bolt.shield")
                }
                .disabled(model.selectedCount == 0)
                .compatHelp("Acts only on the ticked indicators and hooks.")
                Button(action: model.isolate) { IconLabel("Isolate", systemImage: "network.slash") }
                    .disabled(model.report == nil && model.threatHooks.isEmpty)
                Button(action: model.saveReport) { IconLabel("Report", systemImage: "doc.text") }
                    .disabled(model.report == nil)
            }
            // Persistence (restart hooks)
            HStack(spacing: 10) {
                Button(action: model.scanHooks) { IconLabel("Scan Hooks", systemImage: "arrow.clockwise.circle") }
                    .disabled(model.busy)
                Button(action: model.removeHooks) {
                    IconLabel("Remove Hooks (\(model.chosenHooks.count) selected)", systemImage: "trash")
                }
                .disabled(model.chosenHooks.isEmpty)
                .compatHelp("Removes only the ticked hooks.")
            }
            HStack {
                Toggle("Delete after quarantine", isOn: $model.deleteAfterQuarantine)
                Toggle("Show & act on medium severity", isOn: $model.includeMedium)
                Toggle("Show reviewed/benign", isOn: $model.showReviewed)
            }
            .font(.caption)
            // Watch / recheck (for a cleaned host being reconnected)
            HStack(spacing: 14) {
                Toggle("Watch (recheck every 10 min)",
                       isOn: Binding(get: { model.watching }, set: { model.toggleWatch($0) }))
                    .toggleStyle(SwitchToggleStyle())
                Toggle("Auto-isolate on detection", isOn: $model.watchAutoIsolate)
                    .disabled(model.watching)
                    .compatHelp("Opt-in. Off = read-only: new threats only notify and log.")
                if model.watching {
                    IconLabel("watching", systemImage: "eye")
                        .foregroundColor(.green)
                }
            }
            .font(.caption)
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private var showFindings: Bool { !(model.report?.findings.isEmpty ?? true) }

    /// Height of everything in the results area except the two lists: headings,
    /// notes, grip bars and the smallest useful Activity log.
    private var fixedHeight: Double {
        var h = 100.0                                            // Activity heading + log
        if showFindings { h += model.visibleFindings.isEmpty ? 50 : 90 }
        if showFindings && model.hiddenMediumCount > 0 { h += 24 }
        if !model.visibleHooks.isEmpty { h += 90 }
        if !model.showReviewed && model.hiddenMediumHooks > 0 { h += 24 }
        if model.visibleHooks.isEmpty && !model.hooks.isEmpty { h += 24 }
        return h
    }

    private func results(available: Double) -> some View {
        let fit = ListLayout.fit(
            available: available, fixed: fixedHeight,
            wantFindings: model.visibleFindings.isEmpty ? nil : model.findingsHeight,
            wantHooks: model.visibleHooks.isEmpty ? nil : model.hooksHeight)
        // Scrolls only when the window is too small for even the shortest lists.
        return ScrollView(.vertical) {
            VStack(alignment: .leading, spacing: 8) {
                if showFindings { findingsSection(fit) }
                hooksSection(fit)
                activity
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .frame(height: CGFloat(fit.contentHeight), alignment: .top)
        }
    }

    /// Once a list is dragged, both keep the heights they had on screen.
    private func keepShownHeights(_ fit: ListLayout.Fit) {
        if !model.visibleFindings.isEmpty { model.findingsHeight = fit.findings }
        if !model.visibleHooks.isEmpty { model.hooksHeight = fit.hooks }
    }

    private func findingsSection(_ fit: ListLayout.Fit) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Miner indicators").font(.headline)
            if model.visibleFindings.isEmpty {
                Text("No high-severity indicators. \(model.hiddenMediumCount) medium hidden — "
                     + "turn on \u{201C}Show & act on medium severity\u{201D} to see them.")
                    .font(.caption).foregroundColor(.secondary)
            } else {
                SelectAllBar(
                    count: model.visibleFindings.filter { model.selectedFindings.contains($0.selectionKey) }.count,
                    total: model.visibleFindings.count,
                    setAll: model.setAllFindings)
                FindingsList(findings: model.visibleFindings, selection: $model.selectedFindings)
                    .frame(height: CGFloat(fit.findings))
                ResizeHandle(height: $model.findingsHeight, shown: fit.findings, maxHeight: fit.findingsMax,
                             onStart: { keepShownHeights(fit) })
                if model.hiddenMediumCount > 0 {
                    Text("\(model.hiddenMediumCount) medium hidden — turn on "
                         + "\u{201C}Show & act on medium severity\u{201D} to see them.")
                        .font(.caption).foregroundColor(.secondary)
                }
            }
        }
    }

    private func hooksSection(_ fit: ListLayout.Fit) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            if !model.visibleHooks.isEmpty {
                HStack {
                    Text(model.showReviewed ? "Restart hooks (all)" : "Restart hooks — real threats")
                        .font(.headline)
                    Spacer()
                    Text("drag the grip bar below to resize · click a row for full details")
                        .font(CompatFont.caption2).foregroundColor(.secondary)
                }
                SelectAllBar(count: model.chosenHooks.count, total: model.threatHooks.count,
                             setAll: model.setAllHooks)
                HooksList(hooks: model.visibleHooks, selection: $model.selectedHooks)
                    .frame(height: CGFloat(fit.hooks))
                ResizeHandle(height: $model.hooksHeight, shown: fit.hooks, maxHeight: fit.hooksMax,
                             onStart: { keepShownHeights(fit) })
            }
            if !model.showReviewed && model.hiddenMediumHooks > 0 {
                Text("\(model.hiddenMediumHooks) medium hook(s) hidden — turn on "
                     + "\u{201C}Show & act on medium severity\u{201D} to see them.")
                    .font(.caption).foregroundColor(.secondary)
            }
            if model.visibleHooks.isEmpty && !model.hooks.isEmpty {
                Text("No HIGH threats — \(model.reviewedHooks.count) reviewed/benign hidden. "
                     + "Use the checkboxes above to see them.")
                    .font(.caption).foregroundColor(.secondary)
            }
        }
    }

    private var activity: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Activity").font(.headline)
            ScrollView {
                Text(model.log.isEmpty ? "Ready. Click Scan to begin." : model.log)
                    .font(.system(.caption, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .compatTextSelection()
            }
            .frame(minHeight: 60, maxHeight: .infinity)
            .background(Color(NSColor.textBackgroundColor))
            .border(Color.secondary.opacity(0.3))
        }
    }

    private var modeLine: some View {
        Group {
            if model.applyMode {
                IconLabel("Apply mode is ON — actions will change this machine.",
                          systemImage: "exclamationmark.triangle.fill")
                    .foregroundColor(.orange).font(.caption)
            } else {
                Text("Dry-run mode — nothing is changed until you turn on Apply.")
                    .foregroundColor(.secondary).font(.caption)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }
}

/// "N of M selected · Select all · Select none" above a list.
@available(macOS 10.15, *)
struct SelectAllBar: View {
    let count: Int
    let total: Int
    let setAll: (Bool) -> Void
    var body: some View {
        HStack(spacing: 12) {
            Text("\(count) of \(total) selected").font(.caption).foregroundColor(.secondary)
            Button("Select all") { setAll(true) }.buttonStyle(LinkButtonStyle()).font(.caption)
            Button("Select none") { setAll(false) }.buttonStyle(LinkButtonStyle()).font(.caption)
            Spacer()
        }
    }
}

/// Checkbox bound to membership of `key` in `selection`.
@available(macOS 10.15, *)
struct SelectBox: View {
    let key: String
    @Binding var selection: Set<String>
    var body: some View {
        Toggle("", isOn: Binding(
            get: { selection.contains(key) },
            set: { on in if on { selection.insert(key) } else { selection.remove(key) } }))
            .toggleStyle(CheckboxToggleStyle())
            .labelsHidden()
            .compatHelp("Tick to include in Respond / Remove Hooks")
    }
}

@available(macOS 10.15, *)
struct FindingsList: View {
    let findings: [Finding]
    @Binding var selection: Set<String>
    var body: some View {
        List(Array(findings.enumerated()), id: \.offset) { _, f in
            HStack(alignment: .top) {
                SelectBox(key: f.selectionKey, selection: $selection)
                Text(f.severity.rawValue.uppercased())
                    .font(.caption).bold()
                    .foregroundColor(f.severity == .high ? Color.red : (f.severity == .medium ? Color.orange : Color.secondary))
                    .frame(width: 60, alignment: .leading)
                VStack(alignment: .leading, spacing: 2) {
                    Text(f.summary).font(.system(.caption, design: .monospaced)).lineLimit(2)
                    if let lbl = f.launchedByLabel {
                        Text("↻ launched by: \(lbl)" + (f.launchedByPlist.map { " (\($0))" } ?? " (in-memory)"))
                            .font(CompatFont.caption2).foregroundColor(.orange)
                    }
                    ForEach(f.reasons, id: \.self) {
                        Text("• \($0)").font(CompatFont.caption2).foregroundColor(.secondary)
                    }
                }
            }
        }
    }
}

@available(macOS 10.15, *)
struct HooksList: View {
    let hooks: [Persistence.Item]
    @Binding var selection: Set<String>
    @State private var selected: Int?
    var body: some View {
        List(Array(hooks.enumerated()), id: \.offset) { i, h in
            HStack(alignment: .top) {
                if h.reviewed {
                    // Reviewed/benign rows can't be acted on — keep the column aligned.
                    Color.clear.frame(width: 16, height: 16)
                } else {
                    SelectBox(key: h.selectionKey, selection: $selection)
                }
                Text(h.appleSigned ? "APPLE" : h.severity.rawValue.uppercased())
                    .font(.callout).bold()
                    .foregroundColor(h.appleSigned ? Color.secondary : (h.severity == .high ? Color.red : Color.orange))
                    .frame(width: 70, alignment: .leading)
                VStack(alignment: .leading, spacing: 4) {
                    Text("\(h.kind.rawValue)  \(h.label ?? "")")
                        .font(.callout).bold()
                    Text(h.detail).font(.system(.caption, design: .monospaced))
                        .fixedSize(horizontal: false, vertical: true)
                    ForEach(h.reasons, id: \.self) {
                        Text("• \($0)").font(.caption).foregroundColor(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
                .onTapGesture { selected = i }   // text opens details; the checkbox ticks
            }
            .padding(.vertical, 4)
            .contextMenu {
                Button("Show details") { selected = i }
                Button("Copy details") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(HookDetail.text(for: h), forType: .string)
                }
            }
        }
        .sheet(isPresented: Binding(get: { selected != nil }, set: { if !$0 { selected = nil } })) {
            if let i = selected, i < hooks.count {
                HookDetail(item: hooks[i]) { selected = nil }
            }
        }
    }
}

/// Full, selectable details of one hook — nothing truncated.
@available(macOS 10.15, *)
struct HookDetail: View {
    let item: Persistence.Item
    let close: () -> Void

    static func text(for h: Persistence.Item) -> String {
        var lines: [String] = []
        lines.append("Severity: \(h.appleSigned ? "APPLE" : h.severity.rawValue.uppercased())")
        lines.append("Kind: \(h.kind.rawValue)")
        if let l = h.label { lines.append("Label: \(l)") }
        if let p = h.path { lines.append("Plist: \(p)") }
        if let p = h.program { lines.append("Program: \(p)") }
        lines.append("Command: \(h.detail)")
        if let a = h.signingAuthority { lines.append("Signed by: \(a)") }
        lines.append("Removable: \(h.removable ? "yes" : "no")")
        lines.append("")
        lines.append("Reasons:")
        lines += h.reasons.map { "  • \($0)" }
        if let s = h.scriptPath {
            lines.append("")
            lines.append("Script: \(s)")
            if let sha = h.scriptSHA256 { lines.append("SHA-256: \(sha)") }
        }
        return lines.joined(separator: "\n")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(item.label ?? item.kind.rawValue).font(CompatFont.title3).bold()
            ScrollView {
                Text(HookDetail.text(for: item))
                    .font(.system(.body, design: .monospaced))
                    .compatTextSelection()
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            HStack {
                Button("Copy") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(HookDetail.text(for: item), forType: .string)
                }
                Spacer()
                Button("Close", action: close).compatDefaultAction()
            }
        }
        .padding()
        .frame(minWidth: 640, idealWidth: 820, minHeight: 360, idealHeight: 480)
    }
}

/// A grip bar you drag up/down to resize the list above it. Shows the
/// up/down resize cursor on hover. (Replaces VSplitView, whose divider didn't
/// take the mouse inside this layout and vanished when a list was empty.)
@available(macOS 10.15, *)
struct ResizeHandle: View {
    @Binding var height: Double
    let shown: Double               // height on screen (may be less than `height`)
    let maxHeight: Double           // stops where the window runs out of room
    let onStart: () -> Void
    @State private var dragStart: Double?
    @State private var hovering = false

    var body: some View {
        ZStack {
            Rectangle()
                .fill(hovering ? Color.secondary.opacity(0.15) : Color.clear)
            Capsule()
                .fill(Color.secondary.opacity(hovering ? 0.8 : 0.45))
                .frame(width: 60, height: 5)
        }
        .frame(maxWidth: .infinity)
        .frame(height: 14)
        .contentShape(Rectangle())
        .onHover { inside in
            guard inside != hovering else { return }
            hovering = inside
            if inside { NSCursor.resizeUpDown.push() } else { NSCursor.pop() }
        }
        .gesture(
            // Global space: the handle itself moves as the list grows, so local
            // coordinates would fight the drag.
            DragGesture(minimumDistance: 1, coordinateSpace: .global)
                .onChanged { value in
                    let start = dragStart ?? shown
                    if dragStart == nil { dragStart = start; onStart() }
                    height = min(max(start + Double(value.translation.height), ListLayout.minList), maxHeight)
                }
                .onEnded { _ in dragStart = nil }
        )
        .onDisappear { if hovering { NSCursor.pop(); hovering = false } }
        .compatHelp("Drag to make the list taller or shorter")
    }
}

// MARK: - Compatibility helpers (macOS 10.15 floor)

/// Icon + title. SF Symbols (and SwiftUI's Label) need macOS 11; on 10.15
/// this shows the title only.
@available(macOS 10.15, *)
struct IconLabel: View {
    let title: String
    let systemImage: String
    init(_ title: String, systemImage: String) {
        self.title = title
        self.systemImage = systemImage
    }
    var body: some View {
        if #available(macOS 11, *) {
            Label(title, systemImage: systemImage)
        } else {
            Text(title)
        }
    }
}

/// .title2 / .title3 / .caption2 are macOS 11+.
@available(macOS 10.15, *)
enum CompatFont {
    static var title2: Font {
        if #available(macOS 11, *) { return .title2 } else { return .title }
    }
    static var title3: Font {
        if #available(macOS 11, *) { return .title3 } else { return .headline }
    }
    static var caption2: Font {
        if #available(macOS 11, *) { return .caption2 } else { return .caption }
    }
}

@available(macOS 10.15, *)
extension View {
    /// Tooltip on macOS 11+; nothing on 10.15.
    @ViewBuilder func compatHelp(_ text: String) -> some View {
        if #available(macOS 11, *) { self.help(text) } else { self }
    }
    /// Selectable text on macOS 12+. On 10.15/11 use the context menu's
    /// "Copy details" or the Copy button instead.
    @ViewBuilder func compatTextSelection() -> some View {
        if #available(macOS 12, *) { self.textSelection(.enabled) } else { self }
    }
    /// Return key triggers the button on macOS 11+.
    @ViewBuilder func compatDefaultAction() -> some View {
        if #available(macOS 11, *) { self.keyboardShortcut(.defaultAction) } else { self }
    }
}
