import Foundation
#if canImport(Darwin)
import Darwin   // proc_pidpath
#endif

/// Read-only detection: scans processes, CPU, and network for cryptojacking signs.
public enum Scanner {

    // MARK: Masquerade / path helpers

    /// Real executable path of a pid (defeats argv[0] spoofing). nil if not permitted.
    static func executablePath(pid: Int32) -> String? {
        #if canImport(Darwin)
        var buf = [CChar](repeating: 0, count: 4096)
        let n = proc_pidpath(pid, &buf, UInt32(buf.count))
        return n > 0 ? String(cString: buf) : nil
        #else
        return nil
        #endif
    }

    /// argv[0] looks like a system/Apple daemon name (reverse-DNS com.apple.* or a
    /// bare daemon-style name), which malware uses to blend in.
    static func looksLikeSystemName(_ argv0: String) -> Bool {
        let low = argv0.lowercased()
        if low.contains("com.apple.") { return true }
        // a bare name ending in "d" that is NOT an absolute path (e.g. "airportd")
        let base = (argv0 as NSString).lastPathComponent
        let systemish = ["airportd", "mdworker", "mds", "syslogd", "launchd", "configd",
                         "coreaudiod", "bluetoothd", "powerd", "distnoted", "cfprefsd"]
        return systemish.contains(base)
    }

    static func runsFromHiddenPath(_ path: String) -> Bool {
        let p = path.lowercased()
        let prefixes = ["/var/root/.", "/var/tmp/.", "/tmp/.", "/private/tmp/.",
                        "/private/var/root/.", "/private/var/tmp/.", "/users/shared/."]
        return prefixes.contains { p.contains($0) }
    }

    static func commandReferencesHiddenPath(_ cmd: String) -> Bool {
        // Require an actual hidden path COMPONENT (a dot directly after the dir
        // slash, followed by a non-slash char) under one of these dirs — so a bare
        // "/tmp/" or an unrelated token can't match.
        let pattern = "(/private)?/(var/root|var/tmp|tmp)/\\.[^\\s/]+"
        return cmd.range(of: pattern, options: .regularExpression) != nil
    }

    /// Value of a `-c <path>` / `--config <path>` argument, if present.
    static func configArgument(_ cmd: String) -> String? {
        let toks = cmd.split(separator: " ").map(String.init)
        for (i, t) in toks.enumerated() where (t == "-c" || t == "--config") && i + 1 < toks.count {
            return toks[i + 1]
        }
        for t in toks where t.hasPrefix("--config=") { return String(t.dropFirst("--config=".count)) }
        // any explicit *.json path in the args
        for t in toks where t.hasSuffix(".json") && t.hasPrefix("/") { return t }
        return nil
    }

    /// Parse an XMRig-style config.json for pool URLs and the wallet (user).
    /// Readable only with permission to the file (usually root).
    static func parseXmrigConfig(_ path: String) -> (pools: [String], wallet: String?)? {
        guard let data = FileManager.default.contents(atPath: path),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let poolsArr = obj["pools"] as? [[String: Any]] else { return nil }
        var pools: [String] = []
        var wallet: String? = nil
        for p in poolsArr {
            if let url = p["url"] as? String { pools.append(url) }
            if wallet == nil, let user = p["user"] as? String, !user.isEmpty { wallet = user }
        }
        return (pools, wallet)
    }

    public static func scan(cpuThreshold: Double = 80.0) -> ScanReport {
        var findings = scanProcesses(cpuThreshold: cpuThreshold)
        findings.append(contentsOf: scanNetwork())

        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime]
        return ScanReport(
            scannedAt: fmt.string(from: Date()),
            hostname: ProcessInfo.processInfo.hostName,
            platform: "darwin",
            cpuThreshold: cpuThreshold,
            findings: findings
        )
    }

    // MARK: Processes

    /// This process and its parents (shell, sudo, Terminal or the app). Their
    /// command lines can mention hidden paths, but they are running this tool.
    static func ownProcessChain() -> Set<Int> {
        var parent: [Int: Int] = [:]
        for line in runCommand("/bin/ps", ["-axo", "pid=,ppid="]).split(separator: "\n") {
            let cols = line.split(separator: " ")
            if cols.count >= 2, let p = Int(cols[0]), let pp = Int(cols[1]) { parent[p] = pp }
        }
        var chain = Set<Int>()
        var pid = Int(getpid())
        while pid > 0, chain.insert(pid).inserted { pid = parent[pid] ?? 0 }
        return chain
    }

    static func scanProcesses(cpuThreshold: Double) -> [Finding] {
        var findings: [Finding] = []
        let own = ownProcessChain()
        let raw = runCommand("/bin/ps", ["-axo", "pid=,pcpu=,command="])
        for line in raw.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }
            // Split into pid, cpu, and the rest (command may contain spaces).
            let parts = trimmed.split(separator: " ", omittingEmptySubsequences: true)
            guard parts.count >= 3, let pid = Int(parts[0]), !own.contains(pid) else { continue }
            let cpu = Double(parts[1]) ?? 0.0
            let command = parts.dropFirst(2).joined(separator: " ")
            let low = command.lowercased()

            let argv0 = String(parts[2])
            let exe = executablePath(pid: Int32(pid))   // real path (may be nil if not permitted)

            var reasons: [String] = []
            var severity: Severity = .low

            if let hit = Signatures.minerNames.first(where: { low.contains($0) }) {
                reasons.append("process name/path matches known miner '\(hit)'")
                severity = .high
            }
            if let hit = Signatures.cmdlineHints.first(where: { low.contains($0) }) {
                reasons.append("command line contains mining hint '\(hit)'")
                severity = .high
            }

            // Masquerade: presents a system/Apple daemon name but the executable
            // isn't an Apple-signed system binary.
            var masqueradeFired = false
            if looksLikeSystemName(argv0) {
                if let exe = exe {
                    // We can read the real path — the only thing that matters is
                    // whether it's genuinely Apple-signed. isAppleSigned treats the
                    // sealed system volume AND Apple-issued authorities (Software
                    // Signing, Apple app-signing — used by Xcode, CoreSimulator, the
                    // roleaccountd.staging XPC services, etc.) as Apple, so those no
                    // longer trip just for living outside /System.
                    if !Persistence.isAppleSigned(exe) {
                        reasons.append("presents a system/Apple daemon name (\(argv0)) but its "
                            + "executable \(exe) is not an Apple-signed binary")
                        severity = .high
                        masqueradeFired = true
                    }
                } else {
                    // Can't read the real path (another user's process, not root).
                    // Flag only if argv[0] itself isn't an absolute system path —
                    // a real daemon is launched as /System/... or /usr/libexec/...,
                    // a masquerading one as a bare "com.apple.x" or a non-system path.
                    let argvInSystem = argv0.hasPrefix("/System/") || argv0.hasPrefix("/usr/libexec/")
                    if !argvInSystem {
                        reasons.append("presents a system/Apple daemon name (\(argv0)) but is not "
                            + "launched from a system path")
                        severity = .high
                        masqueradeFired = true
                    }
                }
            }

            // Executable or referenced path under a hidden system-adjacent dir.
            if let exe = exe, runsFromHiddenPath(exe) {
                reasons.append("executable runs from a hidden path (\(exe))")
                severity = .high
            }
            if commandReferencesHiddenPath(command) {
                reasons.append("command references a hidden path in /var/root, /var/tmp or /tmp")
                severity = .high
            }

            // A -c <path>/config.json argument from a hidden/suspicious location.
            var configPath: String? = nil
            var pools: [String]? = nil
            var wallet: String? = nil
            if let cfg = configArgument(command) {
                configPath = cfg
                if runsFromHiddenPath(cfg) || cfg.contains("/.") {
                    reasons.append("loads a config from a hidden/suspicious path (\(cfg))")
                    severity = .high
                }
                if let parsed = parseXmrigConfig(cfg) {       // readable only as root
                    pools = parsed.pools
                    wallet = parsed.wallet
                    if !parsed.pools.isEmpty {
                        reasons.append("config declares mining pool(s): \(parsed.pools.joined(separator: ", "))")
                        severity = .high
                    }
                }
            }

            if cpu >= cpuThreshold {
                reasons.append("using \(Int(cpu))% CPU (>= \(Int(cpuThreshold))% threshold)")
                if severity != .high { severity = .medium }
            }

            // Safety net: a validly code-signed binary (Apple or Developer-ID) that
            // lives OUTSIDE any hidden/temp path and carries NO real miner signature
            // (a known miner name, a stratum/pool/--algo cmdline hint, or a mining
            // config) must not be rated HIGH on a name/heuristic alone — legitimate
            // Developer-ID apps such as RealVNC Connect were tripping. Downgrade it to
            // medium "review". Masquerades (an Apple-named process whose real exe is
            // NOT Apple-signed) and anything in a hidden/temp path stay HIGH.
            if severity == .high && !masqueradeFired {
                let minerSig = Signatures.minerNames.contains { low.contains($0) }
                    || Signatures.cmdlineHints.contains { low.contains($0) }
                    || configPath != nil
                    || (pools?.isEmpty == false)
                // Base "lives in a hidden/temp path" on the BINARY's own location,
                // not on a path merely mentioned in its arguments — a legitimate
                // signed app (e.g. RealVNC) may reference its own dot-dir under
                // /var/root without being malware. A miner that passes a hidden
                // config on the cmdline is already caught by minerSig (configPath).
                let inHidden = (exe.map(runsFromHiddenPath) ?? false)
                    || (exe.map { $0.contains("/.") } ?? false)
                if !minerSig && !inHidden, let exe = exe, Persistence.signingInfo(exe).signed {
                    let auth = Persistence.signingInfo(exe).authority ?? "code-signed"
                    severity = .medium
                    reasons.append("binary is validly code-signed (\(auth)) and not in a hidden/temp "
                        + "path, with no miner signature — downgraded to review")
                }
            }

            // For a HIGH process, resolve the launchd job that started it (the
            // thing that respawns it) so it can be shown and removed.
            var launchedByLabel: String? = nil
            var launchedByPlist: String? = nil
            if severity == .high {
                let launcher = Launcher.forProcess(pid: pid)
                launchedByLabel = launcher.label
                launchedByPlist = launcher.plist
                if let lbl = launcher.label {
                    reasons.append("launched by launchd job \(lbl)"
                        + (launcher.plist.map { " (\($0))" } ?? " (in-memory, no plist on disk)"))
                }
            }

            if !reasons.isEmpty {
                findings.append(Finding(
                    kind: .process, severity: severity, pid: pid,
                    summary: String(command.prefix(120)),
                    command: command, cpuPercent: cpu, exePath: exe,
                    configPath: configPath, pools: pools, wallet: wallet,
                    launchedByLabel: launchedByLabel, launchedByPlist: launchedByPlist,
                    reasons: reasons
                ))
            }
        }
        return findings
    }

    // MARK: Network

    static func scanNetwork() -> [Finding] {
        var findings: [Finding] = []
        let raw = runCommand("/usr/sbin/lsof", ["-nP", "-iTCP", "-sTCP:ESTABLISHED"])
        let lines = raw.split(separator: "\n")
        guard lines.count > 1 else { return findings }

        for line in lines.dropFirst() {
            let parts = line.split(separator: " ", omittingEmptySubsequences: true)
            guard parts.count >= 9 else { continue }
            let pname = String(parts[0])
            let pid = Int(parts[1])
            let nameField = String(parts[8])   // e.g. 10.0.0.5:52344->45.77.0.1:4444

            guard let arrow = nameField.range(of: "->") else { continue }
            let remote = String(nameField[arrow.upperBound...])
            guard let colon = remote.lastIndex(of: ":") else { continue }
            let host = String(remote[remote.startIndex..<colon])
            let portStr = String(remote[remote.index(after: colon)...])
            let port = Int(portStr)

            var reasons: [String] = []
            var severity: Severity = .low

            if let port = port, Signatures.miningPorts.contains(port) {
                reasons.append("connected to mining-pool port \(port)")
                severity = .high
            }
            let lowHost = host.lowercased()
            if let what = Signatures.attackServers[host] {
                reasons.append("connected to a known \(what)")
                severity = .high
            }
            if let hit = Signatures.poolHostHints.first(where: { lowHost.contains($0) }) {
                reasons.append("remote host matches pool pattern '\(hit)'")
                severity = .high
            }

            if !reasons.isEmpty {
                findings.append(Finding(
                    kind: .network, severity: severity, pid: pid,
                    summary: "\(pname) -> \(remote)",
                    remote: remote, reasons: reasons
                ))
            }
        }
        return findings
    }
}
