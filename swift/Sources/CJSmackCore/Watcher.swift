import Foundation

/// Recheck / watch mode: periodically rescans processes, restart hooks, and
/// outbound connections, compares against a saved baseline, and alerts on any
/// NEW real threat. Read-only by default — it only notifies and logs. Blocking
/// mining pools automatically happens only when the caller opts in (autoIsolate).
public enum Watcher {

    public struct Baseline: Codable, Sendable {
        public var createdAt: String
        public var hookSignatures: [String]
        public var processSignatures: [String]
        public var poolEndpoints: [String]
        public var lastHighCPU: [String]
        public var alerted: [String]        // signatures already alerted on (alert once)
    }

    public struct CheckResult: Sendable {
        public var isBaseline: Bool
        public var newThreats: [String]
    }

    public static var stateDir: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".cryptojacker-smacker", isDirectory: true)
    }
    public static var baselineURL: URL { stateDir.appendingPathComponent("baseline.json") }

    // MARK: Signatures of the current state

    struct Snapshot { var hooks: [String]; var procs: [String]; var pools: [String]; var highCPU: [String] }

    static func snapshot() -> Snapshot {
        let scan = Scanner.scan(cpuThreshold: 80)
        let hooks = Persistence.realThreats(Persistence.scan()).map {
            "\($0.kind.rawValue)|\($0.label ?? "")|\($0.scriptSHA256 ?? $0.detail)"
        }
        let procs = scan.findings
            .filter { $0.kind == .process && $0.severity == .high }
            .map { $0.command ?? $0.summary }
        let pools = scan.findings
            .filter { $0.kind == .network }
            .map { $0.remote ?? $0.summary }
        let highCPU = scan.findings
            .filter { ($0.cpuPercent ?? 0) >= 80 }
            .map { $0.command ?? $0.summary }
        return Snapshot(hooks: hooks, procs: procs, pools: pools, highCPU: highCPU)
    }

    // MARK: Baseline persistence

    public static func loadBaseline() -> Baseline? {
        guard let data = try? Data(contentsOf: baselineURL) else { return nil }
        return try? JSONDecoder().decode(Baseline.self, from: data)
    }

    public static func saveBaseline(_ b: Baseline) {
        try? FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)
        if let data = try? JSONEncoder().encode(b) { try? data.write(to: baselineURL) }
    }

    public static func resetBaseline() {
        try? FileManager.default.removeItem(at: baselineURL)
    }

    static func establishBaseline(_ s: Snapshot) -> Baseline {
        let fmt = ISO8601DateFormatter()
        let b = Baseline(createdAt: fmt.string(from: Date()),
                         hookSignatures: s.hooks, processSignatures: s.procs,
                         poolEndpoints: s.pools, lastHighCPU: s.highCPU, alerted: [])
        saveBaseline(b)
        return b
    }

    // MARK: One check

    @discardableResult
    public static func check(autoIsolate: Bool, log: (String) -> Void) -> CheckResult {
        let now = snapshot()
        guard var base = loadBaseline() else {
            _ = establishBaseline(now)
            log("Baseline established: \(now.hooks.count) hook(s), \(now.procs.count) miner proc(s), "
                + "\(now.pools.count) pool conn(s). Future NEW threats will alert.")
            notify("Baseline set", "Cryptojacker Smacker is now watching this host.")
            return CheckResult(isBaseline: true, newThreats: [])
        }

        var news: [String] = []
        for s in now.hooks where !base.hookSignatures.contains(s) && !base.alerted.contains("hook:\(s)") {
            news.append("hook: \(s)")
        }
        for s in now.procs where !base.processSignatures.contains(s) && !base.alerted.contains("proc:\(s)") {
            news.append("process: \(s)")
        }
        for s in now.pools where !base.poolEndpoints.contains(s) && !base.alerted.contains("pool:\(s)") {
            news.append("outbound pool: \(s)")
        }
        // sustained high CPU: high now AND high last check, and not in the clean baseline
        for c in now.highCPU where base.lastHighCPU.contains(c)
            && !base.processSignatures.contains(c) && !base.alerted.contains("cpu:\(c)") {
            news.append("sustained high CPU: \(c)")
        }
        base.lastHighCPU = now.highCPU

        if !news.isEmpty {
            for n in news { log("NEW THREAT — \(n)") }
            notify("New threat detected",
                   "\(news.count) new item(s) on \(ProcessInfo.processInfo.hostName). See log.")
            if autoIsolate {
                let scan = Scanner.scan()
                let domains = Isolator.currentBlocked() + Isolator.poolHosts(from: scan)
                switch Isolator.write(domains: domains, apply: true) {
                case .wrote(let n): log("  auto-isolate: blocked \(n) pool domain(s) in /etc/hosts")
                case .permissionDenied: log("  auto-isolate: permission denied on /etc/hosts (needs root)")
                default: break
                }
            }
            // remember so we alert only once per signature
            base.alerted.append(contentsOf: now.hooks.map { "hook:\($0)" })
            base.alerted.append(contentsOf: now.procs.map { "proc:\($0)" })
            base.alerted.append(contentsOf: now.pools.map { "pool:\($0)" })
            base.alerted.append(contentsOf: now.highCPU.map { "cpu:\($0)" })
        }
        saveBaseline(base)
        return CheckResult(isBaseline: false, newThreats: news)
    }

    // MARK: Notification

    public static func notify(_ title: String, _ message: String) {
        func esc(_ s: String) -> String { s.replacingOccurrences(of: "\"", with: "'") }
        _ = runCommand("/usr/bin/osascript",
                       ["-e", "display notification \"\(esc(message))\" with title \"\(esc(title))\""])
    }
}
