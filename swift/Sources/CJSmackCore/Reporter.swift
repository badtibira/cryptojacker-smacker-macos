import Foundation

/// Builds an evidence report from one or more scans, extracting the wallet
/// identifier(s) and pool config from the miner's own command line.
/// Reads captured evidence only — contacts no pool and no blockchain.
public enum Reporter {

    public struct Wallet: Codable, Sendable, Hashable {
        public var address: String
        public var type: String     // monero | bitcoin | bitcoin_bech32 | ethereum | unknown
        public var via: String
    }

    public struct HostEvidence: Codable, Sendable {
        public var hostname: String
        public var scannedAt: String
        public var platform: String
        public var wallets: [Wallet]
        public var pools: [String]
        public var processes: [String]
        public var launchers: [String]   // launchd jobs that start/respawn the miner

        enum CodingKeys: String, CodingKey {
            case hostname, platform, wallets, pools, processes, launchers
            case scannedAt = "scanned_at"
        }
    }

    public struct Report: Codable, Sendable {
        public var generatedAt: String
        public var affectedHosts: Int
        public var distinctWallets: [String]
        public var distinctPools: [String]
        public var distinctLaunchers: [String]
        public var hosts: [HostEvidence]
        public var hooks: [Persistence.Item]
        public var disclaimer: String

        enum CodingKeys: String, CodingKey {
            case generatedAt = "report_generated_at"
            case affectedHosts = "affected_hosts"
            case distinctWallets = "distinct_wallets"
            case distinctPools = "distinct_pools"
            case distinctLaunchers = "distinct_launchers"
            case hosts
            case hooks = "persistence"
            case disclaimer
        }
    }

    // Address shapes (best-effort; report lists candidates, a human confirms).
    static let addrPatterns: [(type: String, pattern: String)] = [
        ("monero", "^[48][0-9A-Za-z]{94}$"),
        ("bitcoin", "^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$"),
        ("bitcoin_bech32", "^bc1[0-9ac-hj-np-z]{11,71}$"),
        ("ethereum", "^0x[0-9a-fA-F]{40}$"),
    ]
    static let walletFlags = ["-u", "--user", "--username", "--wallet", "-O", "--user-pass"]
    static let poolFlags = ["-o", "--url", "--pool"]

    static func classify(_ s: String) -> String? {
        for ap in addrPatterns {
            if s.range(of: ap.pattern, options: .regularExpression) != nil { return ap.type }
        }
        return nil
    }

    static func extractWallets(_ cmd: String) -> [Wallet] {
        var out: [Wallet] = []
        var seen = Set<String>()
        let toks = cmd.split(separator: " ").map(String.init)

        func add(_ raw: String, via: String, forced: String? = nil) {
            var val = raw.split(separator: ":").first.map(String.init) ?? raw
            var kind = forced ?? classify(val)
            if kind == nil && via.hasPrefix("flag") {
                // xmrig usernames are WALLET.worker or WALLET+worker — try the base.
                let base = val.split(whereSeparator: { $0 == "." || $0 == "+" }).first.map(String.init) ?? val
                if base != val, let k = classify(base) { val = base; kind = k }
            }
            if kind == nil { kind = via.hasPrefix("flag") ? "unknown" : nil }
            guard let finalKind = kind, !seen.contains(val) else { return }
            seen.insert(val)
            out.append(Wallet(address: val, type: finalKind, via: via))
        }

        for (i, tok) in toks.enumerated() {
            if walletFlags.contains(tok), i + 1 < toks.count {
                add(toks[i + 1], via: "flag \(tok)")
            }
            for fl in walletFlags where tok.hasPrefix(fl + "=") {
                add(String(tok.dropFirst(fl.count + 1)), via: "flag \(fl)=")
            }
        }
        // address-shaped tokens anywhere
        for ap in addrPatterns {
            if let r = cmd.range(of: ap.pattern.replacingOccurrences(of: "^", with: "").replacingOccurrences(of: "$", with: ""),
                                 options: .regularExpression) {
                add(String(cmd[r]), via: "pattern match", forced: ap.type)
            }
        }
        return out
    }

    static func extractPools(_ cmd: String) -> [String] {
        var out: [String] = []
        var seen = Set<String>()
        let toks = cmd.split(separator: " ").map(String.init)
        let poolRE = "([A-Za-z0-9._-]+):([0-9]{2,5})"

        func grab(_ cand: String) {
            if let r = cand.range(of: poolRE, options: .regularExpression) {
                let label = String(cand[r])
                if !seen.contains(label) { seen.insert(label); out.append(label) }
            }
        }
        for (i, tok) in toks.enumerated() {
            if poolFlags.contains(tok), i + 1 < toks.count { grab(toks[i + 1]) }
            for fl in poolFlags where tok.hasPrefix(fl + "=") {
                grab(String(tok.dropFirst(fl.count + 1)))
            }
        }
        return out
    }

    public static func build(from reports: [ScanReport],
                             hooks: [Persistence.Item] = []) -> Report {
        var hosts: [HostEvidence] = []
        for r in reports {
            var wallets: [Wallet] = []
            var walletSeen = Set<String>()
            var pools: [String] = []
            var poolSeen = Set<String>()
            var procs: [String] = []
            var launchers: [String] = []
            var launcherSeen = Set<String>()

            for f in r.findings {
                if f.kind == .process {
                    let cmd = f.command ?? f.summary
                    procs.append(cmd)
                    if let lbl = f.launchedByLabel {
                        let entry = lbl + (f.launchedByPlist.map { " (\($0))" } ?? " (in-memory)")
                        if !launcherSeen.contains(entry) { launcherSeen.insert(entry); launchers.append(entry) }
                    }
                    for w in extractWallets(cmd) where !walletSeen.contains(w.address) {
                        walletSeen.insert(w.address); wallets.append(w)
                    }
                    for p in extractPools(cmd) where !poolSeen.contains(p) {
                        poolSeen.insert(p); pools.append(p)
                    }
                    // Wallet + pools parsed from the miner's config file.
                    if let wal = f.wallet, !walletSeen.contains(wal) {
                        walletSeen.insert(wal)
                        let kind = classify(wal) ?? "unknown"
                        wallets.append(Wallet(address: wal, type: kind,
                                              via: "config \(f.configPath ?? "")"))
                    }
                    for p in f.pools ?? [] where !poolSeen.contains(p) {
                        poolSeen.insert(p); pools.append(p)
                    }
                } else if f.kind == .network, let remote = f.remote {
                    if !poolSeen.contains(remote) { poolSeen.insert(remote); pools.append(remote) }
                }
            }
            hosts.append(HostEvidence(
                hostname: r.hostname, scannedAt: r.scannedAt, platform: r.platform,
                wallets: wallets, pools: pools, processes: procs, launchers: launchers
            ))
        }

        let allWallets = Array(Set(hosts.flatMap { $0.wallets.map(\.address) })).sorted()
        let allPools = Array(Set(hosts.flatMap { $0.pools })).sorted()
        let allLaunchers = Array(Set(hosts.flatMap { $0.launchers })).sorted()
        return Report(
            generatedAt: ISO8601DateFormatter().string(from: Date()),
            affectedHosts: hosts.count,
            distinctWallets: allWallets,
            distinctPools: allPools,
            distinctLaunchers: allLaunchers,
            hosts: hosts,
            hooks: hooks,
            disclaimer: "Evidence collected from the reporter's own systems. Wallet and "
                + "pool values were extracted from the miner's own configuration/command "
                + "line. No third-party system was accessed and no blockchain action was "
                + "taken. Addresses are candidates; verify before submission."
        )
    }

    public static func text(_ r: Report) -> String {
        var l: [String] = []
        l.append("CRYPTOJACKING INCIDENT — EVIDENCE REPORT")
        l.append(String(repeating: "=", count: 44))
        l.append("Generated: \(r.generatedAt)")
        l.append("Affected hosts: \(r.affectedHosts)")
        l.append("")
        l.append("WALLET IDENTIFIER(S) (extracted from the miner's own config):")
        if r.distinctWallets.isEmpty {
            l.append("  (none found in captured command lines)")
        } else {
            r.distinctWallets.forEach { l.append("  - \($0)") }
        }
        l.append("")
        l.append("MINING POOL(S):")
        (r.distinctPools.isEmpty ? ["(none)"] : r.distinctPools).forEach { l.append("  - \($0)") }
        l.append("")
        l.append("RESTART SOURCE(S) (launchd job(s) that respawn the miner):")
        (r.distinctLaunchers.isEmpty ? ["(none identified)"] : r.distinctLaunchers).forEach { l.append("  - \($0)") }
        l.append("")
        l.append("PER-HOST DETAIL")
        l.append(String(repeating: "-", count: 44))
        for h in r.hosts {
            l.append("")
            l.append("Host: \(h.hostname)  (scanned \(h.scannedAt), \(h.platform))")
            for w in h.wallets { l.append("   wallet [\(w.type)] \(w.address)  (via \(w.via))") }
            for p in h.pools { l.append("   pool   \(p)") }
            for lch in h.launchers { l.append("   launch \(lch)") }
            for pr in h.processes { l.append("   proc   \(pr)") }
        }

        if !r.hooks.isEmpty {
            l.append("")
            l.append("PERSISTENCE / RESTART HOOKS")
            l.append(String(repeating: "-", count: 44))
            for h in r.hooks {
                let tag = h.appleSigned ? "APPLE" : h.severity.rawValue.uppercased()
                l.append("")
                l.append("[\(tag)] \(h.kind.rawValue)  \(h.label ?? "")")
                l.append("   \(h.detail)")
                if let auth = h.signingAuthority { l.append("   signed by: \(auth)") }
                for reason in h.reasons { l.append("    - \(reason)") }
                if let sp = h.scriptPath {
                    l.append("   referenced script: \(sp)")
                    if let sha = h.scriptSHA256 { l.append("   sha256: \(sha)") }
                    if let preview = h.scriptPreview {
                        l.append("   --- script contents ---")
                        for line in preview.split(separator: "\n", omittingEmptySubsequences: false) {
                            l.append("   | \(line)")
                        }
                        l.append("   --- end contents ---")
                    }
                }
            }
        }

        l.append("")
        l.append(r.disclaimer)
        return l.joined(separator: "\n")
    }

    public static func csv(_ r: Report) -> String {
        func esc(_ s: String) -> String {
            s.contains(",") || s.contains("\"")
                ? "\"\(s.replacingOccurrences(of: "\"", with: "\"\""))\""
                : s
        }
        var rows = ["hostname,scanned_at,wallet_type,wallet_address,pool,process"]
        for h in r.hosts {
            let wallets = h.wallets.isEmpty ? [Wallet(address: "", type: "", via: "")] : h.wallets
            let pools = h.pools.isEmpty ? [""] : h.pools
            let procs = h.processes.isEmpty ? [""] : h.processes
            let n = max(wallets.count, max(pools.count, procs.count))
            for i in 0..<n {
                let w = i < wallets.count ? wallets[i] : Wallet(address: "", type: "", via: "")
                let p = i < pools.count ? pools[i] : ""
                let pr = i < procs.count ? procs[i] : ""
                rows.append([h.hostname, h.scannedAt, w.type, w.address, p, pr]
                    .map(esc).joined(separator: ","))
            }
        }
        return rows.joined(separator: "\n") + "\n"
    }
}
