import Foundation

/// Blocks mining-pool domains via /etc/hosts, inside a marked, reversible block.
public enum Isolator {
    static let hostsPath = "/etc/hosts"
    static let begin = "# >>> cryptojacker-smacker blocklist >>>"
    static let end = "# <<< cryptojacker-smacker blocklist <<<"

    public static let seedDomains = [
        "pool.minexmr.com", "xmr.nanopool.org", "pool.supportxmr.com",
        "pool.hashvault.pro", "gulf.moneroocean.stream",
    ]

    static func readHosts() -> String {
        (try? String(contentsOfFile: hostsPath, encoding: .utf8)) ?? ""
    }

    /// Domains currently inside our managed block.
    public static func currentBlocked() -> [String] {
        let text = readHosts()
        guard let b = text.range(of: begin), let e = text.range(of: end),
              b.upperBound <= e.lowerBound else { return [] }
        let body = text[b.upperBound..<e.lowerBound]
        var domains: [String] = []
        for line in body.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.isEmpty || t.hasPrefix("#") { continue }
            let parts = t.split(separator: " ")
            if parts.count >= 2 { domains.append(String(parts[1])) }
        }
        return domains
    }

    static func renderBlock(_ domains: [String]) -> String {
        var lines = [begin,
                     "# Managed by cryptojacker-smacker. Edit via the app/CLI, not by hand."]
        for d in Array(Set(domains)).sorted() {
            lines.append("0.0.0.0 \(d)")
        }
        lines.append(end)
        return lines.joined(separator: "\n")
    }

    /// Returns the proposed new /etc/hosts contents for the given domain set.
    public static func proposedHosts(domains: [String]) -> String {
        let text = readHosts()
        let block = renderBlock(domains)
        if let b = text.range(of: begin), let e = text.range(of: end),
           b.lowerBound <= e.upperBound {
            var copy = text
            copy.replaceSubrange(b.lowerBound..<e.upperBound, with: block)
            return copy
        }
        let sep = (text.isEmpty || text.hasSuffix("\n")) ? "" : "\n"
        return text + sep + "\n" + block + "\n"
    }

    public enum WriteResult { case dryRun(String), wrote(Int), noChange, permissionDenied }

    /// Writes the managed block. Needs write access to /etc/hosts (admin).
    public static func write(domains: [String], apply: Bool) -> WriteResult {
        let existing = currentBlocked()
        if Set(domains) == Set(existing) { return .noChange }
        let proposed = proposedHosts(domains: domains)
        if !apply { return .dryRun(renderBlock(domains)) }
        do {
            try proposed.write(toFile: hostsPath, atomically: true, encoding: .utf8)
            return .wrote(Set(domains).count)
        } catch {
            return .permissionDenied
        }
    }

    /// Pool hostnames observed in a scan (skips bare IPs).
    public static func poolHosts(from report: ScanReport) -> [String] {
        var hosts: [String] = []
        for f in report.findings where f.kind == .network {
            guard let remote = f.remote, let colon = remote.lastIndex(of: ":") else { continue }
            let host = String(remote[remote.startIndex..<colon])
            if host.isEmpty { continue }
            // skip bare IPv4
            if host.range(of: "^[0-9.]+$", options: .regularExpression) != nil { continue }
            hosts.append(host)
        }
        return Array(Set(hosts)).sorted()
    }

    public static func flushDNSHint() -> String {
        "sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder"
    }

    // MARK: - Pool endpoints extracted from persistence (hooks)

    public struct PoolEndpoint: Codable, Sendable, Hashable {
        public var host: String      // hostname or IP literal
        public var port: Int?
        public var isIP: Bool
        public var source: String    // where it was found, for the report
    }

    static func isIPLiteral(_ s: String) -> Bool {
        s.range(of: "^[0-9]{1,3}(\\.[0-9]{1,3}){3}$", options: .regularExpression) != nil
    }

    /// Pull pool hosts/IPs out of the real-threat hooks: their referenced scripts
    /// (contents), injected startup lines, and plist ProgramArguments. Looks for
    /// stratum URLs, -o/--url/--pool args, host:port on common pool ports, and
    /// known pool domains. Each endpoint keeps the source it came from.
    public static func poolEndpoints(fromHooks items: [Persistence.Item]) -> [PoolEndpoint] {
        var out: [PoolEndpoint] = []
        var seen = Set<String>()

        func add(host: String, port: Int?, source: String) {
            let h = host.trimmingCharacters(in: CharacterSet(charactersIn: "\"' "))
            guard !h.isEmpty else { return }
            let key = "\(h):\(port ?? 0)"
            if seen.contains(key) { return }
            seen.insert(key)
            out.append(PoolEndpoint(host: h, port: port, isIP: isIPLiteral(h), source: source))
        }

        for item in items where !item.reviewed {
            // Gather every text blob this hook gives us.
            var blobs: [String] = [item.detail]
            if let lines = item.sourceLines { blobs.append(contentsOf: lines) }
            if let preview = item.scriptPreview { blobs.append(preview) }
            let src = "\(item.kind.rawValue) \(item.label ?? item.path ?? "")"
                .trimmingCharacters(in: .whitespaces)

            for blob in blobs {
                // 1. stratum+tcp:// or stratum+ssl:// URLs
                let stratum = "stratum\\+(?:tcp|ssl)://([A-Za-z0-9._-]+):([0-9]{2,5})"
                for m in matches(stratum, in: blob) where m.count == 3 {
                    add(host: m[1], port: Int(m[2]), source: "\(src) (stratum URL)")
                }
                // 2. -o / --url / --pool  HOST:PORT  (also =form)
                let toks = blob.split(whereSeparator: { $0 == " " || $0 == "=" }).map(String.init)
                for (i, t) in toks.enumerated() where ["-o", "--url", "--pool"].contains(t) && i + 1 < toks.count {
                    if let (h, p) = hostPort(toks[i + 1]) { add(host: h, port: p, source: "\(src) (\(t) arg)") }
                }
                // 3. any host:port on a known mining port
                let hp = "([A-Za-z0-9._-]+):([0-9]{2,5})"
                for m in matches(hp, in: blob) where m.count == 3 {
                    if let port = Int(m[2]), Signatures.miningPorts.contains(port) {
                        add(host: m[1], port: port, source: "\(src) (pool port \(port))")
                    }
                }
                // 4. known pool domains appearing bare
                let low = blob.lowercased()
                // Specific pool names only (skip the generic "pool." hint).
                for hint in Signatures.poolHostHints where hint != "pool." && low.contains(hint) {
                    if let range = low.range(of: "[a-z0-9_-]+(\\.[a-z0-9_-]+)*\(NSRegularExpression.escapedPattern(for: hint))[a-z0-9_-]*(\\.[a-z0-9_-]+)*",
                                             options: .regularExpression) {
                        let h = String(low[range])
                        // only keep things that look like a domain (contain a dot)
                        if h.contains(".") { add(host: h, port: nil, source: "\(src) (known pool domain)") }
                    }
                }
            }
        }
        return out
    }

    /// Pool endpoints from a process scan: network connections AND pool URLs
    /// parsed from a miner's config file (XMRig pools[].url). Keeps the source.
    public static func poolEndpoints(from report: ScanReport) -> [PoolEndpoint] {
        var out: [PoolEndpoint] = []
        var seen = Set<String>()
        func add(_ host: String, _ port: Int?, _ source: String) {
            let h = host.trimmingCharacters(in: CharacterSet(charactersIn: "\"' "))
            guard !h.isEmpty else { return }
            let key = "\(h):\(port ?? 0)"
            if seen.contains(key) { return }
            seen.insert(key)
            out.append(PoolEndpoint(host: h, port: port, isIP: isIPLiteral(h), source: source))
        }
        for f in report.findings {
            if f.kind == .network, let remote = f.remote, let (h, p) = hostPort(remote) {
                add(h, p, "live connection (pid \(f.pid.map(String.init) ?? "?"))")
            }
            for url in f.pools ?? [] {
                if let (h, p) = hostPort(url) { add(h, p, "miner config \(f.configPath ?? "")") }
            }
        }
        return out
    }

    static func hostPort(_ s: String) -> (String, Int?)? {
        let cleaned = s.replacingOccurrences(of: "stratum+tcp://", with: "")
                       .replacingOccurrences(of: "stratum+ssl://", with: "")
        guard let colon = cleaned.lastIndex(of: ":") else { return (cleaned, nil) }
        let host = String(cleaned[cleaned.startIndex..<colon])
        let port = Int(cleaned[cleaned.index(after: colon)...])
        return host.isEmpty ? nil : (host, port)
    }

    static func matches(_ pattern: String, in text: String) -> [[String]] {
        guard let re = try? NSRegularExpression(pattern: pattern) else { return [] }
        let ns = text as NSString
        return re.matches(in: text, range: NSRange(location: 0, length: ns.length)).map { m in
            (0..<m.numberOfRanges).map { idx -> String in
                let r = m.range(at: idx)
                return r.location == NSNotFound ? "" : ns.substring(with: r)
            }
        }
    }

    // MARK: - Blocking bare IPs via a pf anchor (opt-in, reversible)

    public static let pfAnchor = "com.cryptojackersmacker"
    static let pfRulesPath = "/etc/pf.anchors/com.cryptojackersmacker"

    public enum PFResult { case dryRun([String]), loaded(Int), permissionDenied, noPF, noChange }

    /// Blocks outbound traffic to the given IPs using a named pf anchor loaded
    /// directly with pfctl. Reversible with `removePFBlocks`. Needs root.
    public static func blockIPsViaPF(_ ips: [String], apply: Bool) -> PFResult {
        let uniq = Array(Set(ips.filter { isIPLiteral($0) })).sorted()
        if uniq.isEmpty { return .noChange }
        let rules = uniq.map { "block drop out quick to \($0)" }
        if !apply { return .dryRun(rules) }
        do {
            try (rules.joined(separator: "\n") + "\n")
                .write(toFile: pfRulesPath, atomically: true, encoding: .utf8)
        } catch {
            return .permissionDenied
        }
        _ = runCommand("/sbin/pfctl", ["-E"])                       // enable pf
        let out = runCommandCombined("/sbin/pfctl", ["-a", pfAnchor, "-f", pfRulesPath])
        if out.lowercased().contains("permission") { return .permissionDenied }
        return .loaded(uniq.count)
    }

    /// Removes the pf anchor rules we added.
    public static func removePFBlocks(apply: Bool) -> PFResult {
        if !apply { return .dryRun(["flush pf anchor \(pfAnchor)"]) }
        _ = runCommandCombined("/sbin/pfctl", ["-a", pfAnchor, "-F", "rules"])
        try? FileManager.default.removeItem(atPath: pfRulesPath)
        return .loaded(0)
    }
}
