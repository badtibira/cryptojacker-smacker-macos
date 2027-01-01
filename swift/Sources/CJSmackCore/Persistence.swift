import Foundation
import CommonCrypto   // SHA-256 on every macOS (CryptoKit needs 10.15+)

/// Scans and removes persistence ("restart hooks") a miner uses to survive
/// reboot: launchd daemons/agents, cron (including /etc/crontab system lines),
/// login items, periodic scripts, and shell startup files.
///
/// Dry-run by default and reversible. launchd services are `launchctl bootout`-ed
/// before their plist is moved; referenced hidden scripts are quarantined (and
/// only then optionally deleted); edits to shared files (/etc/crontab, shell
/// rc files, user crontab) are made after a full backup is saved to quarantine.
/// Apple-signed items (verified against the Apple anchor) and anything under
/// /System are never touched.
public enum Persistence {

    public enum Kind: String, Codable, Sendable {
        case launchDaemon       // /Library/LaunchDaemons
        case launchAgent        // /Library/LaunchAgents
        case userAgent          // ~/Library/LaunchAgents
        case cron               // crontab entries (user crontab or /etc/crontab)
        case loginItem          // System Events login items
        case periodic           // /etc/periodic/*
        case startup            // shell startup files (zlogin, zshrc, profile, ...)
        case startupItem        // legacy /Library/StartupItems/*
        case inMemoryJob        // launchctl list job with no plist on disk
        case stash              // hidden dot-file stash (e.g. in Group Containers)
        case sshKey             // an authorized_keys entry (SSH login key)
        case sudoers            // sudo rule that gives root with no password
        case loginHook          // LoginHook / LogoutHook in the login window preferences
    }

    public struct Item: Codable, Sendable {
        public var kind: Kind
        public var label: String?
        public var path: String?        // plist/periodic script we would quarantine
        public var program: String?     // executable it launches
        public var detail: String       // raw line / command for review
        public var severity: Severity
        public var appleSigned: Bool
        public var signingAuthority: String?   // code-signing identity, if any
        public var removable: Bool
        public var reviewed: Bool              // known-good (Apple / signed vendor): hidden by default
        public var reasons: [String]

        // Where a line-based edit must happen (/etc/crontab, a shell rc file, or
        // "crontab:NAME" for an account's own crontab) and the exact lines to remove.
        public var sourceFile: String?
        public var sourceLines: [String]?

        // Evidence for a referenced hidden script (contents + hash).
        public var scriptPath: String?
        public var scriptSHA256: String?
        public var scriptPreview: String?

        public init(kind: Kind, label: String?, path: String?, program: String?,
                    detail: String, severity: Severity, appleSigned: Bool,
                    removable: Bool, reasons: [String],
                    reviewed: Bool = false,
                    signingAuthority: String? = nil,
                    sourceFile: String? = nil, sourceLines: [String]? = nil,
                    scriptPath: String? = nil, scriptSHA256: String? = nil,
                    scriptPreview: String? = nil) {
            self.kind = kind; self.label = label; self.path = path
            self.program = program; self.detail = detail; self.severity = severity
            self.appleSigned = appleSigned; self.signingAuthority = signingAuthority
            self.removable = removable; self.reviewed = reviewed; self.reasons = reasons
            self.sourceFile = sourceFile; self.sourceLines = sourceLines
            self.scriptPath = scriptPath; self.scriptSHA256 = scriptSHA256
            self.scriptPreview = scriptPreview
        }
    }

    static let protectedPrefixes = ["/System/", "/usr/bin/", "/usr/sbin/",
                                    "/bin/", "/sbin/", "/usr/lib/", "/usr/libexec/"]

    static let startupFiles = [
        "/etc/zshenv", "/etc/zlogin", "/etc/zlogout", "/etc/zshrc", "/etc/zprofile",
        "/etc/profile", "/etc/bashrc",
        "~/.zshenv", "~/.zlogin", "~/.zlogout", "~/.zshrc", "~/.zprofile",
        "~/.bash_profile", "~/.bash_login", "~/.bash_logout", "~/.bashrc", "~/.profile",
    ]

    // MARK: - Scan

    public static func scan() -> [Item] {
        var items: [Item] = []
        items += scanLaunchd("/Library/LaunchDaemons", kind: .launchDaemon)
        items += scanLaunchd("/Library/LaunchAgents", kind: .launchAgent)
        items += scanLaunchd("/var/root/Library/LaunchAgents", kind: .launchAgent)
        for home in homesToScan() where home != "/var/root" {
            items += scanLaunchd("\(home)/Library/LaunchAgents", kind: .userAgent)
        }
        items += scanStartupItems()
        items += scanStashes()
        items += scanCron()
        items += scanLoginItems()
        items += scanPeriodic()
        items += scanLocalPeriodic()
        items += scanStartupFiles()
        items += scanLoginHooks()
        items += scanKnownAttackFiles()
        items += scanHiddenPayloads()
        items += scanTempBackups()
        items += scanSudoers()
        items += scanInMemoryJobs(knownPlists: Set(items.compactMap { $0.path }))
        // SSH keys last: a key written in the same half hour as a flagged
        // miner file is treated as the attacker's.
        let artifactTimes: [Date] = items.filter { $0.severity == .high }
            .compactMap { $0.path ?? $0.scriptPath }
            .compactMap { try? FileManager.default.attributesOfItem(atPath: $0) }
            .flatMap { [$0[.creationDate], $0[.modificationDate]].compactMap { $0 as? Date } }
            .filter { $0 > Date(timeIntervalSince1970: 315_532_800) }   // skip faked 1969 stamps
        items += scanSSHKeys(artifactTimes: artifactTimes)
        // De-dupe by (label, path) so an in-memory job already found on disk isn't
        // listed twice. Line-based items also compare the line: two bad crontab
        // lines share a label and must both be kept.
        var seen = Set<String>()
        let deduped = items.filter { item in
            let key = "\(item.label ?? "")|\(item.path ?? "")"
                + (item.sourceFile == nil ? "" : "|\(item.detail)")
            if seen.contains(key) { return false }
            seen.insert(key)
            return true
        }
        return deduped.filter { !$0.reasons.isEmpty }
    }

    /// Only the real threats — hides Apple-signed and signed-vendor (reviewed) items.
    public static func realThreats(_ items: [Item]) -> [Item] { items.filter { !$0.reviewed } }

    /// What `persist --remove` / `remediate` act on when nothing was ticked.
    /// SSH keys: only the known attacker keys on the block list — any other key
    /// may be yours. Periodic scripts, temp files and sudo rules: only HIGH ones.
    /// Tick the rest in the app, or use --select / --include-root-keys.
    public static func defaultTargets(_ items: [Item], includeRootKeys: Bool = false) -> [Item] {
        items.filter { item in
            switch item.kind {
            case .sshKey: return isBlockedKey(item) || (includeRootKeys && isRootKey(item))
            case .periodic, .stash, .sudoers, .loginHook: return item.severity == .high
            default: return true
            }
        }
    }

    // MARK: launchd plists

    static func scanLaunchd(_ dir: String, kind: Kind) -> [Item] {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(atPath: dir) else { return [] }
        var out: [Item] = []
        for entry in entries where entry.hasSuffix(".plist") {
            let path = "\(dir)/\(entry)"
            let (label, program, args, allStrings) = plistInfo(path)
            let cmd = ([program].compactMap { $0 } + args).joined(separator: " ")
            var reasons: [String] = []
            var severity: Severity = .low
            var payloadPath: String? = nil   // the hidden binary/script we must quarantine

            // A com.apple.* job that lives under /Library (Apple ships its own jobs
            // to /System/Library, never /Library) is a masquerade *suspect*. On its
            // own that is NOT dispositive — we require corroboration below, so a
            // legitimate Apple/MDM plist running a real Apple binary doesn't cry HIGH.
            let jobLabel = (label ?? entry.replacingOccurrences(of: ".plist", with: ""))
            let masquerade = jobLabel.hasPrefix("com.apple.") && !path.hasPrefix("/System/")

            // Hidden payload path referenced ANYWHERE in the plist (Program, args,
            // StandardOutPath/StandardErrorPath, WorkingDirectory, …). The real exe
            // is often only here while Program is a bare /bin/sh decoy.
            let suspRefs = suspiciousPlistReferences(allStrings)
            if !suspRefs.isEmpty {
                reasons.append("plist references hidden payload path(s): \(suspRefs.joined(separator: ", "))")
                severity = .high
                payloadPath = suspRefs.first(where: { !$0.lowercased().hasSuffix(".log") }) ?? suspRefs.first
            }

            if let p = program, looksLikeMiner(path: p, cmd: cmd) {
                reasons.append("launches a miner-like program (\(p))")
                severity = .high
                if payloadPath == nil { payloadPath = p }
            }
            if let p = program, inSuspiciousLocation(p) {
                reasons.append("program sits in a suspicious location (\(p))")
                severity = .high
                if payloadPath == nil { payloadPath = p }
            }
            if matchesMinerCmd(cmd) {
                reasons.append("arguments match mining signatures")
                severity = .high
            }

            // A label from the published attacks. Apple ships none of them, so this
            // holds even when the program is genuine: com.apple.zzsshd runs
            // Apple's own sshd to give the attacker a second way in.
            let knownAttack = !path.hasPrefix("/System/")
                && (KnownAttack.isLabel(jobLabel)
                    || KnownAttack.isLabel(entry.replacingOccurrences(of: ".plist", with: "")))
            if knownAttack {
                reasons.append("job name used in the 2026 Screen Sharing attacks (CVE-2026-65400)")
                severity = .high
            }

            // The program the plist runs: is it a real NON-Apple binary? (The decoy
            // /bin/sh is Apple-signed, so for that case corroboration comes from the
            // hidden-payload reference above, not from the program.)
            let programNonApple: Bool = {
                guard let p = program, FileManager.default.fileExists(atPath: p) else { return false }
                return !signingInfo(p).appleAnchor
            }()

            // A masquerade suspect is a real threat only with corroboration: a hidden
            // payload ref, a miner signature, or a non-Apple program. Name-only (an
            // Apple-named plist in /Library that runs a genuine Apple binary with no
            // payload) is surfaced as medium "review", never HIGH / auto-removed.
            let corroborated = knownAttack || !suspRefs.isEmpty || matchesMinerCmd(cmd) || programNonApple
                || (program.map { looksLikeMiner(path: $0, cmd: cmd) || inSuspiciousLocation($0) } ?? false)
            if masquerade {
                if corroborated {
                    reasons.append("Apple-named job (\(jobLabel)) in \(path) with malicious corroboration — masquerade")
                    severity = .high
                } else {
                    reasons.append("Apple-named job (\(jobLabel)) installed outside /System (runs an Apple binary, no payload) — review by hand")
                    if severity == .low { severity = .medium }
                }
            }

            if !reasons.isEmpty {
                var removable = !isProtected(path)
                var reviewed = false
                var authority: String? = nil
                var appleAnchor = false

                let masqueradeThreat = masquerade && corroborated

                // Signing only decides legitimacy when this ISN'T a corroborated
                // masquerade or a hidden-payload hit — in those cases the decoy
                // /bin/sh being Apple-signed tells us nothing, so never downgrade.
                if !masqueradeThreat && !knownAttack && suspRefs.isEmpty {
                    let sign = signingInfo(program ?? path)
                    appleAnchor = sign.appleAnchor
                    authority = sign.authority
                    if masquerade {
                        // Name-only masquerade: already medium above; surfaced for
                        // manual review, not auto-removed.
                        removable = false
                    } else if sign.appleAnchor {
                        reasons.append("Apple-signed (Apple anchor) — left in place")
                        severity = .low; removable = false; reviewed = true
                    } else if let vendor = sign.knownVendor {
                        reasons.append("signed by \(sign.authority ?? vendor) (known vendor: \(vendor)) — left in place")
                        severity = .low; removable = false; reviewed = true
                    } else if sign.signed {
                        reasons.append("signed by \(sign.authority ?? "a third-party Developer ID") "
                                       + "— review, not auto-removed")
                        severity = .medium; removable = false; reviewed = true
                    } else if let p = program, isSavantLocation(p),
                              !matchesMinerCmd(cmd), !looksLikeMiner(path: p, cmd: cmd) {
                        reasons.append("in Savant's install folder but the code signature could not be "
                                       + "verified as Savant's [\(signingDiagnosis(p))] — check by hand, not auto-removed")
                        severity = .medium; removable = false
                    }
                }

                // Evidence for the hidden payload (NOT the /bin/sh decoy).
                let script = scriptEvidence(forPath: payloadPath)
                out.append(Item(
                    kind: kind, label: label, path: path, program: program ?? payloadPath,
                    detail: cmd.isEmpty ? path : cmd,
                    severity: severity,
                    appleSigned: appleAnchor,
                    removable: removable,
                    reasons: reasons,
                    reviewed: reviewed,
                    signingAuthority: authority,
                    scriptPath: script?.0, scriptSHA256: script?.1, scriptPreview: script?.2
                ))
            }
        }
        return out
    }

    static func parsePlist(_ path: String) -> (String?, String?, [String]) {
        let (label, program, args, _) = plistInfo(path)
        return (label, program, args)
    }

    /// Parses a launchd plist into (Label, program, extra-args, every string value
    /// found anywhere in the plist). The flattened strings let us inspect fields a
    /// miner hides its payload in — StandardOutPath/StandardErrorPath (the real exe
    /// is often only here while Program is a bare /bin/sh), WorkingDirectory,
    /// EnvironmentVariables, nested ProgramArguments, etc.
    static func plistInfo(_ path: String) -> (String?, String?, [String], [String]) {
        let json = runCommand("/usr/bin/plutil", ["-convert", "json", "-o", "-", path])
        guard let data = json.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return (nil, nil, [], [])
        }
        let label = obj["Label"] as? String
        var program = obj["Program"] as? String
        var args = (obj["ProgramArguments"] as? [String]) ?? []
        if program == nil, let first = args.first { program = first }
        if !args.isEmpty { args = Array(args.dropFirst()) }

        var strings: [String] = []
        func flatten(_ any: Any) {
            if let s = any as? String { strings.append(s) }
            else if let a = any as? [Any] { a.forEach(flatten) }
            else if let d = any as? [String: Any] { d.values.forEach(flatten) }
        }
        flatten(obj)
        return (label, program, args, strings)
    }

    /// Hidden/world-writable payload paths that a legitimate Apple or vendor
    /// launchd plist never points at (program, args, StandardOutPath, etc.).
    static func suspiciousPlistReferences(_ strings: [String]) -> [String] {
        var hits: [String] = []
        let patterns = [
            "(/private)?/var/root/\\.[^\\s\"']+",   // e.g. /var/root/.mds/mds_stores, /var/root/.xmr
            "/var/tmp/\\.[^\\s\"']+",               // e.g. /var/tmp/.navcmd.<id>
            "(/private)?/tmp/\\.[^\\s\"']+",
            "/users/shared/\\.[^\\s\"']+",
        ]
        for s in strings {
            let low = s.lowercased()
            for p in patterns where low.range(of: p, options: .regularExpression) != nil {
                if !hits.contains(s) { hits.append(s) }
            }
        }
        return hits
    }

    // MARK: cron

    static func scanCron() -> [Item] {
        var out: [Item] = []
        // (sourceFile marker, raw text, hasUserField)
        var blobs: [(src: String, text: String, userField: Bool)] = []
        for user in crontabUsers() {
            blobs.append(("crontab:\(user)", runCommand("/usr/bin/crontab", crontabArgs(user) + ["-l"]), false))
        }
        if let etc = try? String(contentsOfFile: "/etc/crontab", encoding: .utf8) {
            blobs.append(("/etc/crontab", etc, true))
        }
        for (src, text, _) in blobs {
            for rawLine in text.split(separator: "\n") {
                let l = rawLine.trimmingCharacters(in: .whitespaces)
                if l.isEmpty || l.hasPrefix("#") { continue }
                guard looksLikeMiner(path: l, cmd: l) || matchesMinerCmd(l)
                        || inSuspiciousLocation(l) else { continue }

                let scriptPath = referencedScript(in: l)
                let script = scriptEvidence(forPath: scriptPath)
                out.append(Item(
                    kind: .cron,
                    label: src,
                    path: scriptPath,                 // the hidden script we quarantine
                    program: scriptPath,
                    detail: l,
                    severity: .high,
                    appleSigned: false,
                    removable: true,                  // we can edit the backing file
                    reasons: ["\(src) entry matches miner/suspicious-path signatures"],
                    sourceFile: src,
                    sourceLines: [l],
                    scriptPath: script?.0, scriptSHA256: script?.1, scriptPreview: script?.2
                ))
            }
        }
        return out
    }

    // MARK: login items

    static func scanLoginItems() -> [Item] {
        let script = "tell application \"System Events\" to get the path of every login item"
        let raw = runCommand("/usr/bin/osascript", ["-e", script])
        var out: [Item] = []
        for p in raw.split(separator: ",") {
            let path = p.trimmingCharacters(in: .whitespaces)
            if path.isEmpty { continue }
            if looksLikeMiner(path: path, cmd: path) || inSuspiciousLocation(path) {
                out.append(Item(
                    kind: .loginItem, label: path, path: path, program: path,
                    detail: path, severity: .high, appleSigned: isAppleSigned(path),
                    removable: false,
                    reasons: ["login item matches miner/suspicious-path signatures"]
                ))
            }
        }
        return out
    }

    // MARK: periodic scripts

    /// The scripts macOS itself ships in /etc/periodic. Anything else in these
    /// folders runs as root on a schedule and needs a reason to be there.
    static let stockPeriodic: [String: Set<String>] = [
        "daily":   ["110.clean-tmps", "130.clean-msgs", "140.clean-rwho", "199.rotate-fax",
                    "310.accounting", "400.status-disks", "420.status-network",
                    "430.status-rwho", "999.local"],
        "weekly":  ["310.locate", "320.whatis", "340.noid", "999.local"],
        "monthly": ["199.rotate-fax", "200.accounting", "999.local"],
    ]

    /// Names seen in this incident's droppers. Matched against the name with
    /// Finder's " 2" copy suffix removed.
    static let iocNamePattern =
        "(navrun|navcmd|navout|txmd5zrv|xm5my|cfprefs|\\.mds|\\.xmr|xmrig)"

    /// Hidden paths in /var/root, /var/tmp, /tmp or /Users/Shared written anywhere
    /// in a script (quotes and trailing punctuation left out).
    static func hiddenPathRefs(in text: String) -> [String] {
        let re = try! NSRegularExpression(
            pattern: "(/private)?/(var/root|var/tmp|tmp|Users/Shared)/\\.[^\\s\"'`;|&)]+",
            options: [.caseInsensitive])
        let ns = text as NSString
        var hits: [String] = []
        for m in re.matches(in: text, range: NSRange(location: 0, length: ns.length)) {
            let h = ns.substring(with: m.range)
            if !hits.contains(h) { hits.append(h) }
        }
        return hits
    }

    /// Strips Finder's duplicate suffix: "600.cfprefs 2" -> "600.cfprefs".
    static func baseName(_ name: String) -> String {
        name.replacingOccurrences(of: " [0-9]+$", with: "", options: .regularExpression)
    }

    static func matchesIOCName(_ name: String) -> Bool {
        baseName(name).lowercased().range(of: iocNamePattern, options: .regularExpression) != nil
    }

    /// True when the file's modified or created date is before 1980 — e.g. the
    /// "Dec 31 1969" (Unix time 0) stamp an attacker sets with `touch -t`.
    static func hasFakeOldTimestamp(_ path: String) -> Bool {
        guard let a = try? FileManager.default.attributesOfItem(atPath: path) else { return false }
        let cutoff = Date(timeIntervalSince1970: 315_532_800)   // 1980-01-01 UTC
        let dates = [a[.modificationDate], a[.creationDate]].compactMap { $0 as? Date }
        return dates.contains { $0 < cutoff }
    }

    static func timestampText(_ path: String) -> String {
        guard let a = try? FileManager.default.attributesOfItem(atPath: path) else { return "?" }
        let f = DateFormatter(); f.dateFormat = "yyyy-MM-dd HH:mm"
        let c = (a[.creationDate] as? Date).map { f.string(from: $0) } ?? "?"
        let m = (a[.modificationDate] as? Date).map { f.string(from: $0) } ?? "?"
        return "created \(c), modified \(m)"
    }

    /// Mach-O binary, or an executable regular file.
    static func isExecutablePayload(_ path: String) -> Bool {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: path, isDirectory: &isDir), !isDir.boolValue else { return false }
        if let h = FileHandle(forReadingAtPath: path) {
            let d = h.readData(ofLength: 4); h.closeFile()   // close() is 10.15+
            let magics: [[UInt8]] = [[0xcf, 0xfa, 0xed, 0xfe], [0xce, 0xfa, 0xed, 0xfe],
                                     [0xfe, 0xed, 0xfa, 0xcf], [0xfe, 0xed, 0xfa, 0xce],
                                     [0xca, 0xfe, 0xba, 0xbe]]
            if magics.contains([UInt8](d)) { return true }
        }
        if let perms = (try? fm.attributesOfItem(atPath: path))?[.posixPermissions] as? NSNumber {
            return perms.intValue & 0o111 != 0
        }
        return false
    }

    static func scanPeriodic() -> [Item] {
        let fm = FileManager.default
        var out: [Item] = []
        let dirs: [(String, String)] = [
            ("daily", "/etc/periodic/daily"), ("weekly", "/etc/periodic/weekly"),
            ("monthly", "/etc/periodic/monthly"),
            ("daily", "/usr/local/etc/periodic/daily"), ("weekly", "/usr/local/etc/periodic/weekly"),
            ("monthly", "/usr/local/etc/periodic/monthly"),
        ]
        for (period, dir) in dirs {
            guard let entries = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            let stock = dir.hasPrefix("/etc/") ? (stockPeriodic[period] ?? []) : []
            for entry in entries.sorted() {
                let path = "\(dir)/\(entry)"
                let data = fm.contents(atPath: path) ?? Data()
                let text = String(data: data, encoding: .utf8)
                    ?? String(decoding: data, as: UTF8.self)
                let isStock = stock.contains(entry)
                var reasons: [String] = []
                var strong = false

                if matchesMinerCmd(text) || looksLikeMiner(path: path, cmd: text) {
                    reasons.append("periodic script contains miner signatures"); strong = true
                }
                let refs = hiddenPathRefs(in: text)
                if !refs.isEmpty {
                    reasons.append("runs/points at hidden file(s): \(refs.joined(separator: ", "))")
                    strong = true
                }
                if !isStock {
                    if matchesIOCName(entry) {
                        reasons.append("name matches this incident's dropper names (navrun/txmd5zrv/cfprefs/xm5…)")
                        strong = true
                    }
                    if hasFakeOldTimestamp(path) {
                        reasons.append("timestamp faked to 1969/1970 (\(timestampText(path)))")
                        strong = true
                    }
                    if entry.hasPrefix(".") {
                        reasons.append("hidden file inside a root-run periodic folder"); strong = true
                    }
                    if String(data: data, encoding: .utf8) == nil && !data.isEmpty {
                        reasons.append("binary (not a script) in a periodic folder"); strong = true
                    }
                    if dir.hasPrefix("/etc/") {
                        reasons.append("not one of Apple's \(period) periodic scripts — runs as root every \(period == "daily" ? "day" : period == "weekly" ? "week" : "month")")
                    }
                }
                guard !reasons.isEmpty, !(dir.hasPrefix("/usr/local/") && !strong) else { continue }

                let refPath = refs.first { fm.fileExists(atPath: $0) }
                let script = scriptEvidence(forPath: path)
                out.append(Item(
                    kind: .periodic, label: path, path: path, program: refPath,
                    detail: "\(path)  (\(timestampText(path)))",
                    severity: strong ? .high : .medium, appleSigned: false,
                    removable: !isProtected(path),
                    reasons: strong ? reasons : reasons + ["no other sign of the miner — check by hand"],
                    scriptPath: refPath ?? script?.0, scriptSHA256: script?.1, scriptPreview: script?.2
                ))
            }
        }
        out += scanPeriodicConf()
        return out
    }

    /// /etc/periodic.conf(.local) can add extra script folders (local_periodic)
    /// or point *_local at another script. Flag lines that reach hidden paths.
    static func scanPeriodicConf() -> [Item] {
        var out: [Item] = []
        for path in ["/etc/periodic.conf", "/etc/periodic.conf.local"] {
            guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
            let bad = text.split(separator: "\n").map {
                $0.trimmingCharacters(in: .whitespaces)
            }.filter { l in
                !l.isEmpty && !l.hasPrefix("#")
                    && (!suspiciousPlistReferences([l]).isEmpty || matchesMinerCmd(l)
                        || matchesIOCName(l))
            }
            if !bad.isEmpty {
                out.append(Item(
                    kind: .startup, label: path, path: nil, program: nil,
                    detail: bad.joined(separator: " ⏎ "), severity: .high,
                    appleSigned: false, removable: true,
                    reasons: ["periodic config adds a hidden/miner script to the root schedule"],
                    sourceFile: path, sourceLines: bad))
            }
        }
        return out
    }

    // MARK: hidden payloads in temp / root folders

    /// Top-level hidden files in the folders this miner drops into. Flagged when
    /// the name matches the incident's dropper names, the timestamp is faked to
    /// 1969/1970, or it is a hidden executable/Mach-O binary.
    static func scanHiddenPayloads() -> [Item] {
        let fm = FileManager.default
        var out: [Item] = []
        var seen = Set<String>()
        for root in ["/private/var/tmp", "/private/tmp", "/private/var/root", "/Users/Shared",
                     "/etc/periodic"] {
            guard let entries = try? fm.contentsOfDirectory(atPath: root) else { continue }
            for name in entries.sorted() where name.hasPrefix(".") {
                let path = "\(root)/\(name)"
                let real = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
                guard !seen.contains(real) else { continue }
                var reasons: [String] = []
                if matchesIOCName(name) {
                    reasons.append("name matches this incident's dropper names")
                }
                if hasFakeOldTimestamp(path) {
                    reasons.append("timestamp faked to 1969/1970 (\(timestampText(path)))")
                }
                if isExecutablePayload(path) {
                    reasons.append("hidden executable program")
                }
                if name.lowercased().hasSuffix("_done") && matchesIOCName(name) {
                    reasons.append("installer 'finished' marker")
                }
                guard !reasons.isEmpty else { continue }
                seen.insert(real)
                let script = scriptEvidence(forPath: path)
                out.append(Item(
                    kind: .stash, label: path, path: path, program: nil,
                    detail: "\(path)  (\(timestampText(path)))",
                    severity: .high, appleSigned: false, removable: !isProtected(path),
                    reasons: reasons,
                    scriptPath: script?.0, scriptSHA256: script?.1, scriptPreview: script?.2
                ))
            }
        }
        return out
    }

    // MARK: SSH authorized keys

    /// One item per key per file, for every authorized_keys* file in each account:
    /// authorized_keys, authorized_keys2 (sshd can read it as a second key file)
    /// and copies such as "authorized_keys 3". /var/root and /private/var/root are
    /// the same folder, so files are de-duplicated by their real path.
    /// HIGH when the key is on the attacker block list, the file was written
    /// within 30 min of a flagged miner file, or it is a root key with no comment;
    /// otherwise medium (check by hand — it may be your own admin key).
    static func scanSSHKeys(artifactTimes: [Date]) -> [Item] {
        let fm = FileManager.default
        var homes = ["/private/var/root"]
        if let users = try? fm.contentsOfDirectory(atPath: "/Users") {
            homes += users.sorted().filter { !$0.hasPrefix(".") && $0 != "Shared" }.map { "/Users/\($0)" }
        }
        var seenFiles = Set<String>()
        var out: [Item] = []
        for home in homes {
            let isRoot = home.hasSuffix("/var/root")
            let who = isRoot ? "root" : URL(fileURLWithPath: home).lastPathComponent
            let files = ((try? fm.contentsOfDirectory(atPath: "\(home)/.ssh")) ?? [])
                .filter { $0.lowercased().hasPrefix("authorized_keys") }.sorted()
            for file in files {
                let path = "\(home)/.ssh/\(file)"
                let real = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
                guard seenFiles.insert(real).inserted, let lines = fileLines(path) else { continue }
                let attrs = try? fm.attributesOfItem(atPath: path)
                let fileTimes = [attrs?[.creationDate], attrs?[.modificationDate]].compactMap { $0 as? Date }
                let nearMiner = fileTimes.contains { t in
                    artifactTimes.contains { abs($0.timeIntervalSince(t)) <= 30 * 60 }
                }
                // The same key can be listed twice in one file with different
                // comments: one item, all of its lines.
                var order: [String] = []
                var keys: [String: (key: AuthorizedKey, lines: [String])] = [:]
                for line in lines where !line.isEmpty && !line.hasPrefix("#") {
                    let key = parseAuthorizedKey(line)
                        ?? AuthorizedKey(options: "", type: "unreadable key line:",
                                         fingerprint: String(line.prefix(60)), comment: "?")
                    if keys[key.fingerprint] == nil {
                        order.append(key.fingerprint)
                        keys[key.fingerprint] = (key, [line])
                    } else if !keys[key.fingerprint]!.lines.contains(line) {
                        keys[key.fingerprint]!.lines.append(line)
                    }
                }
                for fp in order {
                    let (key, keyLines) = keys[fp]!
                    let blocked = isBlockedFingerprint(fp)
                    var reasons: [String] = []
                    var high = blocked
                    if blocked { reasons.append("known attacker key from this incident (on the block list)") }
                    if nearMiner {
                        reasons.append("key file written within 30 min of the miner's files (\(timestampText(path)))")
                        high = true
                    }
                    if isRoot {
                        reasons.append("lets someone log in as root over SSH")
                        if key.comment.isEmpty { high = true }
                    }
                    if file != "authorized_keys" {
                        reasons.append(file == "authorized_keys2"
                            ? "in authorized_keys2, which SSH can be set up to read as a second key file"
                            : "in a copy of the key file (\(file))")
                    }
                    if key.comment.isEmpty { reasons.append("key has no label/comment") }
                    if !key.options.isEmpty { reasons.append("key options: \(key.options)") }
                    if reasons.isEmpty { reasons.append("authorized SSH key — confirm it is yours") }
                    if !blocked {
                        reasons.append("not a known attacker key — check by hand, it may be yours. Only removed if you select it")
                    }
                    out.append(Item(
                        kind: .sshKey,
                        // The file is part of the label: the same key in two files
                        // is two things to remove.
                        label: "\(who) \(key.type) \(key.fingerprint) in \(file)",
                        path: nil, program: nil,
                        detail: "\(real): \(key.type) \(key.fingerprint)"
                            + (key.comment.isEmpty ? " (no comment)" : " \(key.comment)"),
                        severity: high ? .high : .medium, appleSigned: false, removable: true,
                        reasons: reasons, sourceFile: real, sourceLines: keyLines))
                }
            }
        }
        return out
    }

    struct AuthorizedKey { var options: String; var type: String; var fingerprint: String; var comment: String }

    /// Parses "[options] type base64 [comment]" and computes the same
    /// SHA256:… fingerprint `ssh-keygen -l` prints.
    static func parseAuthorizedKey(_ line: String) -> AuthorizedKey? {
        let toks = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        // The key type is followed by its base64 blob. Checking both keeps an
        // option such as command="… ssh-x" from being taken for the key.
        guard let ti = toks.indices.dropLast().first(where: { i in
            ["ssh-", "ecdsa-", "sk-"].contains { toks[i].hasPrefix($0) }
                && toks[i + 1].hasPrefix("AAAA") && decodeKeyBlob(toks[i + 1]) != nil
        }), let blob = decodeKeyBlob(toks[ti + 1]) else { return nil }
        let fp = "SHA256:" + sha256(blob).base64EncodedString().replacingOccurrences(of: "=", with: "")
        return AuthorizedKey(options: toks[..<ti].joined(separator: " "), type: toks[ti],
                             fingerprint: fp,
                             comment: toks.dropFirst(ti + 2).joined(separator: " "))
    }

    /// Base64 key blob, with or without its "=" padding.
    static func decodeKeyBlob(_ text: String) -> Data? {
        let bare = text.replacingOccurrences(of: "=", with: "")
        return Data(base64Encoded: bare + String(repeating: "=", count: (4 - bare.count % 4) % 4))
    }

    /// SHA-256 via CommonCrypto, so the CLI runs on macOS 10.13/10.14 too.
    static func sha256(_ data: Data) -> Data {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { buf in
            _ = CC_SHA256(buf.baseAddress, CC_LONG(buf.count), &digest)
        }
        return Data(digest)
    }

    /// Whether Remote Login (sshd) is switched on. nil if it can't be read.
    public static func remoteLoginEnabled() -> Bool? {
        let out = runCommandCombined("/bin/launchctl", ["print-disabled", "system"])
        guard let line = out.split(separator: "\n").first(where: { $0.contains("\"com.openssh.sshd\"") })
        else { return out.isEmpty ? nil : false }
        return line.contains("=> enabled") || line.contains("=> false")
    }

    // MARK: shell startup files

    static func scanStartupFiles() -> [Item] {
        var out: [Item] = []
        let homes = homesToScan()
        let paths = startupFiles.flatMap { spec in
            spec.hasPrefix("~/") ? homes.map { $0 + String(spec.dropFirst(1)) } : [spec]
        }
        for path in paths {
            guard let lines = fileLines(path) else { continue }
            var badLines: [String] = []
            var scriptHit: String? = nil
            for l in lines {
                if l.isEmpty || l.hasPrefix("#") { continue }
                if isStockStartupLine(l) { continue }   // never flag Apple defaults
                // Require a real injected-launcher signal or a miner signature.
                if lineIsInjectedLauncher(l) || matchesMinerCmd(l) {
                    badLines.append(l)
                    if scriptHit == nil { scriptHit = referencedScript(in: l) }
                }
            }
            if !badLines.isEmpty {
                let script = scriptEvidence(forPath: scriptHit)
                out.append(Item(
                    kind: .startup, label: path, path: nil, program: nil,
                    detail: badLines.joined(separator: " ⏎ "),
                    severity: .high, appleSigned: false, removable: true,
                    reasons: ["shell startup file contains an injected background launcher"],
                    sourceFile: path, sourceLines: badLines,
                    scriptPath: script?.0, scriptSHA256: script?.1, scriptPreview: script?.2
                ))
            }
        }
        return out
    }

    // MARK: legacy StartupItems

    static func scanStartupItems() -> [Item] {
        let fm = FileManager.default
        var out: [Item] = []
        for base in ["/Library/StartupItems", "/System/Library/StartupItems"] {
            guard let bundles = try? fm.contentsOfDirectory(atPath: base) else { continue }
            for bundle in bundles {
                let dir = "\(base)/\(bundle)"
                guard let files = try? fm.contentsOfDirectory(atPath: dir) else { continue }
                for file in files {
                    let path = "\(dir)/\(file)"
                    guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
                    if matchesMinerCmd(text) || looksLikeMiner(path: path, cmd: text) {
                        let script = scriptEvidence(forPath: path)
                        out.append(Item(
                            kind: .startupItem, label: bundle, path: dir, program: path,
                            detail: path, severity: .high,
                            appleSigned: base.hasPrefix("/System/"),
                            removable: !base.hasPrefix("/System/"),
                            reasons: ["legacy StartupItem contains miner signatures"],
                            scriptPath: script?.0, scriptSHA256: script?.1, scriptPreview: script?.2
                        ))
                    }
                }
            }
        }
        return out
    }

    // MARK: hidden stashes (dropper caches)

    /// Directories where miners hide a dropper/config/stash as a hidden dot-file,
    /// disguised with an Apple-looking name (e.g. a hidden
    /// ".com.apple.containermanagerd.metadata.plist" inside a Group Container).
    /// Apple's own files here are NOT hidden, so a dot-file is already suspicious;
    /// we additionally require a miner/payload string so real hidden caches aren't
    /// swept up blindly.
    static func scanStashes() -> [Item] {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser.path
        let roots = [
            "/var/root/Library/Group Containers",
            "/private/var/root/Library/Group Containers",
            "\(home)/Library/Group Containers",
        ]
        var out: [Item] = []
        var seenPaths = Set<String>()
        for root in roots {
            // Default options (do NOT skip hidden files — those are what we hunt).
            guard let base = fm.enumerator(at: URL(fileURLWithPath: root),
                                           includingPropertiesForKeys: [.isRegularFileKey],
                                           options: []) else { continue }
            for case let url as URL in base {
                let path = url.path
                let name = url.lastPathComponent
                guard name.hasPrefix(".") else { continue }           // hidden only
                guard !seenPaths.contains(path) else { continue }
                var isDir: ObjCBool = false
                guard fm.fileExists(atPath: path, isDirectory: &isDir), !isDir.boolValue else { continue }
                // Require a payload/miner signature in the file (contents or name).
                let text = (try? String(contentsOfFile: path, encoding: .utf8)) ?? ""
                let blob = (name + " " + text)
                let low = blob.lowercased()
                let poolHit = Signatures.poolHostHints.contains { low.contains($0) }
                let payloadTokens = ["/.mds", "mds_stores", "navcmd", "/.xmr", "/var/root/.",
                                     "/var/tmp/.", "stratum", "xmrig"]
                let tokenHit = payloadTokens.contains { low.contains($0) }
                if matchesMinerCmd(blob) || !suspiciousPlistReferences([text]).isEmpty
                    || looksLikeMiner(path: path, cmd: text) || poolHit || tokenHit
                    || name.lowercased().range(of: "\\.(mds|xmr|navcmd)", options: .regularExpression) != nil {
                    seenPaths.insert(path)
                    let script = scriptEvidence(forPath: path)
                    out.append(Item(
                        kind: .stash, label: name, path: path, program: nil,
                        detail: path, severity: .high, appleSigned: false,
                        removable: !isProtected(path),
                        reasons: ["hidden dot-file stash with miner/payload content (\(path))"],
                        scriptPath: script?.0, scriptSHA256: script?.1, scriptPreview: script?.2
                    ))
                }
            }
        }
        return out
    }

    // MARK: in-memory launchd jobs (no plist on disk)

    /// Walks every running launchd job (`launchctl list`) and flags the ones whose
    /// resolved program/arguments point at a hidden path, a config.json, /var/tmp,
    /// /var/root, or a com.apple.* label not backed by a plist under /System — this
    /// is what catches the KeepAlive job that respawns a killed miner even when its
    /// plist has already been deleted from disk.
    static func scanInMemoryJobs(knownPlists: Set<String>) -> [Item] {
        var out: [Item] = []
        for job in Launcher.listJobs() {
            let label = job.label
            if label.isEmpty { continue }
            let info = Launcher.printJob(label: label)
            let plist = info.plist
            // If we already reported this plist from an on-disk scan, skip it.
            if let plist, knownPlists.contains(plist) { continue }

            let program = info.program
            // A label from the published attacks, whatever program it runs. Only
            // removed when launchd names a plist outside /System; otherwise review.
            if KnownAttack.isLabel(label), plist?.hasPrefix("/System/") != true {
                out.append(Item(
                    kind: .inMemoryJob, label: label, path: plist, program: program,
                    detail: ([program].compactMap { $0 } + info.args).joined(separator: " "),
                    severity: plist == nil ? .medium : .high, appleSigned: false,
                    removable: plist != nil,
                    reasons: ["running job has a name used in the 2026 Screen Sharing attacks (CVE-2026-65400)"]))
                continue
            }
            // Apple's own security jobs (XProtect, MRT, …) are skipped — but only
            // when the program is unresolved or VERIFIES as Apple. The label alone
            // proves nothing: an unsigned binary in /tmp calling itself
            // com.apple.XProtect.* is the most dangerous masquerade of all, so it
            // falls through and is flagged like any other.
            if isAppleSecurityLabel(label) && !isUnverifiedProgram(program) { continue }
            // A job whose program sits on the sealed system volume or verifies as
            // Apple-signed (code signature "anchor apple", or SIP-restricted — see
            // signingInfo) is benign. /Library/Apple (XProtect) is NOT trusted by
            // path any more: it has to pass the signature/SIP check.
            if let p = program, isAppleManagedPath(p) || signingInfo(p).appleAnchor { continue }
            let cmd = ([program].compactMap { $0 } + info.args).joined(separator: " ")
            var reasons: [String] = []
            var severity: Severity = .low

            if let p = program, looksLikeMiner(path: p, cmd: cmd) {
                reasons.append("in-memory job launches a miner-like program (\(p))")
                severity = .high
            }
            if let p = program, inSuspiciousLocation(p) {
                reasons.append("in-memory job program sits in a suspicious location (\(p))")
                severity = .high
            }
            if matchesMinerCmd(cmd) {
                reasons.append("in-memory job arguments match mining signatures")
                severity = .high
            }
            if cmd.contains("config.json") || cmd.contains("/var/root/.") || cmd.contains("/.mds") {
                reasons.append("in-memory job references a hidden config (\(cmd))")
                severity = .high
            }
            // com.apple.* masquerade — but ONLY with positive evidence: a resolved
            // program that is a real NON-Apple binary. launchctl's in-memory table
            // is full of legitimate com.apple.* jobs whose plist/path we can't parse,
            // so a missing plist is NOT evidence (that caused a clean-Mac false-
            // positive flood). An unresolved or Apple-signed program is left alone.
            if label.hasPrefix("com.apple."), let p = program,
               FileManager.default.fileExists(atPath: p),
               !signingInfo(p).appleAnchor {
                // Say WHY it failed, so a false positive can be diagnosed from a
                // screenshot: the codesign verdict, the SIP flag, and any
                // non-ASCII lookalike characters in the label or path.
                reasons.append("Apple-named in-memory job runs a non-Apple binary (\(p)) — masquerade"
                               + " [\(signingDiagnosis(p))]")
                severity = .high
            }
            // Lookalike characters (Cyrillic "А", zero-width spaces, …) in an
            // Apple-looking label or path are a deliberate disguise: always HIGH.
            // launchd labels are reverse-DNS ASCII, so ANY non-ASCII label counts;
            // a non-ASCII program path counts when it is dressed up as Apple.
            do {
                let appleish = label.lowercased().contains("apple")
                    || (program ?? "").lowercased().contains("apple")
                let odd = nonASCIIDescription(label)
                    + (appleish ? nonASCIIDescription(program ?? "") : [])
                if !odd.isEmpty {
                    reasons.append("label/path contains non-ASCII lookalike characters (\(odd.joined(separator: ", "))) — disguise")
                    severity = .high
                }
            }

            if reasons.isEmpty { continue }

            // Savant (RacePointMedia) installs its apps under a hidden
            // ".SavantOS <ver>" folder, which trips the hidden-path rule. When the
            // ONLY evidence is that location (no miner signature, no hidden
            // config, no Apple-name masquerade), a Savant-located program is not
            // treated as a HIGH threat: verified Savant signature → benign/hidden;
            // signature not verifiable → medium "check by hand", never auto-removed.
            let strongEvidence = (program.map { looksLikeMiner(path: $0, cmd: cmd) } ?? false)
                || matchesMinerCmd(cmd)
                || cmd.contains("config.json") || cmd.contains("/var/root/.") || cmd.contains("/.mds")
                || label.hasPrefix("com.apple.")
            if !strongEvidence, let p = program, isSavantLocation(p) {
                let sign = signingInfo(p)
                if sign.knownVendor != nil {
                    reasons = ["Savant (RacePointMedia) app, signed by \(sign.authority ?? "Savant") "
                               + "and verified by Apple's Developer ID chain — known vendor, left in place"]
                    severity = .low
                    out.append(Item(
                        kind: .inMemoryJob, label: label, path: plist, program: program,
                        detail: cmd.isEmpty ? label : cmd,
                        severity: severity, appleSigned: false,
                        removable: false, reasons: reasons, reviewed: true,
                        signingAuthority: sign.authority,
                        scriptPath: nil, scriptSHA256: nil, scriptPreview: nil
                    ))
                } else {
                    reasons = ["in Savant's install folder but the code signature could not be verified as "
                               + "Savant's [\(signingDiagnosis(p))] — check by hand, not auto-removed"]
                    severity = .medium
                    out.append(Item(
                        kind: .inMemoryJob, label: label, path: plist, program: program,
                        detail: cmd.isEmpty ? label : cmd,
                        severity: severity, appleSigned: false,
                        removable: false, reasons: reasons, reviewed: false,
                        signingAuthority: sign.authority,
                        scriptPath: nil, scriptSHA256: nil, scriptPreview: nil
                    ))
                }
                continue
            }

            // A job whose program is Apple-anchored or validly signed is surfaced
            // for review, not auto-removed (same policy as on-disk plists).
            var removable = true
            var reviewed = false
            var authority: String? = nil
            var appleAnchor = false
            if let p = program {
                let sign = signingInfo(p)
                appleAnchor = sign.appleAnchor
                authority = sign.authority
                if sign.appleAnchor {
                    reasons.append("Apple-signed (Apple anchor) — left in place")
                    severity = .low; removable = false; reviewed = true
                } else if let vendor = sign.knownVendor {
                    reasons.append("signed by \(sign.authority ?? vendor) (known vendor: \(vendor)) — left in place")
                    severity = .low; removable = false; reviewed = true
                } else if sign.signed {
                    reasons.append("signed by \(sign.authority ?? "a third-party Developer ID") — review, not auto-removed")
                    severity = .medium; removable = false; reviewed = true
                }
            }
            let script = scriptEvidence(for: program)
            out.append(Item(
                kind: .inMemoryJob, label: label, path: plist, program: program,
                detail: cmd.isEmpty ? label : cmd,
                severity: severity, appleSigned: appleAnchor,
                removable: removable, reasons: reasons, reviewed: reviewed,
                signingAuthority: authority,
                scriptPath: script?.0, scriptSHA256: script?.1, scriptPreview: script?.2
            ))
        }
        return out
    }

    // MARK: - Heuristics

    /// Apple's own security jobs that must NEVER be touched or booted out.
    static func isAppleSecurityLabel(_ label: String) -> Bool {
        let prefixes = [
            "com.apple.XProtect", "com.apple.Xprotect", "com.apple.XprotectFramework",
            "com.apple.MRT", "com.apple.mrt", "com.apple.MRTa",
            "com.apple.security.", "com.apple.trustd", "com.apple.syspolicy",
            "com.apple.malware", "com.apple.CrashReporterSupportHelper",
        ]
        return prefixes.contains { label.hasPrefix($0) }
    }

    /// True when a program path lives on the sealed, read-only system volume
    /// (macOS 11+), where only Apple can put files. /Library/Apple is NOT in this
    /// list: it is on the writable data volume, so it is trusted only after
    /// signingInfo verifies the binary (signature or SIP flag). The path is
    /// normalised first so "/usr/bin/../../tmp/x" can't borrow a trusted prefix.
    public static func isAppleManagedPath(_ p: String) -> Bool {
        let n = normalizedPath(p)
        return ["/System/", "/usr/libexec/", "/bin/", "/sbin/",
                "/usr/bin/", "/usr/sbin/", "/usr/lib/"].contains { n.hasPrefix($0) }
    }

    /// Lexically normalised absolute path ("." and ".." removed, no symlink
    /// resolution — symlinks on the sealed volume are Apple's own).
    static func normalizedPath(_ p: String) -> String {
        URL(fileURLWithPath: p).standardized.path
    }

    /// True when `program` names a file that exists on disk but does NOT verify
    /// as Apple (unsigned, ad-hoc, or third-party signed). nil / missing → false:
    /// no binary means no evidence.
    public static func isUnverifiedProgram(_ program: String?) -> Bool {
        guard let p = program, FileManager.default.fileExists(atPath: p) else { return false }
        return !signingInfo(p).appleAnchor
    }

    /// SF_RESTRICTED (sys/stat.h): set only on System Integrity Protection-
    /// protected files. With SIP on, nobody but Apple's installer can create or
    /// modify such a file, not even root.
    static let sfRestricted: UInt32 = 0x0008_0000

    /// True when the file itself carries the SIP "restricted" flag. Uses lstat
    /// on the fully symlink-resolved path, so a link pointing out of a protected
    /// folder is judged by its real target.
    public static func isSIPRestricted(_ path: String) -> Bool {
        let real = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
        var st = stat()
        guard lstat(real, &st) == 0 else { return false }
        return (UInt32(st.st_flags) & sfRestricted) != 0
    }

    static func looksLikeMiner(path: String, cmd: String) -> Bool {
        let low = (path + " " + cmd).lowercased()
        return Signatures.minerNames.contains { low.contains($0) }
    }

    static func matchesMinerCmd(_ cmd: String) -> Bool {
        let low = cmd.lowercased()
        return Signatures.cmdlineHints.contains { low.contains($0) }
            || Signatures.minerNames.contains { low.contains($0) }
    }

    /// Lines that are part of a stock macOS shell startup file and must never be
    /// flagged or removed (path_helper, default zsh history/keybinding setup, …).
    /// `eval`, backticks and `source` are normal shell and are NOT signals.
    static func isStockStartupLine(_ line: String) -> Bool {
        // `export PATH=…; /var/tmp/.x &` is not a stock line.
        if !hiddenPathRefs(in: line).isEmpty || matchesMinerCmd(line) { return false }
        let low = line.lowercased()
        if low.contains("/usr/libexec/path_helper") { return true }
        // Default /etc/zshrc and /etc/profile content.
        let stock = ["histfile=", "histsize=", "savehist=", "setopt ", "unsetopt ",
                     "bindkey", "zstyle", "autoload", "zkbd", "ps1=", "typeset ",
                     "umask ", "export path", "biff", "mesg "]
        return stock.contains(where: { low.contains($0) })
    }

    /// An injected background launcher needs a REAL indicator, not just eval /
    /// backticks / source (which are ordinary shell). Required signals: disown,
    /// nohup, setsid, a trailing `&`, curl/wget piped to a shell, base64 -d,
    /// /dev/tcp, or a reference to a hidden file in /tmp, /var/tmp or /Users/Shared.
    static func lineIsInjectedLauncher(_ line: String) -> Bool {
        if isStockStartupLine(line) { return false }
        let low = line.lowercased()

        if low.contains("disown") || low.contains("nohup") || low.contains("setsid") { return true }
        if low.contains("base64 -d") || low.contains("base64 --decode") { return true }
        if low.contains("/dev/tcp/") { return true }

        // curl/wget piped into a shell
        if (low.contains("curl ") || low.contains("wget ")) &&
            (low.contains("| sh") || low.contains("|sh") ||
             low.contains("| bash") || low.contains("|bash") ||
             low.contains("| zsh") || low.contains("|zsh")) {
            return true
        }

        // reference to a hidden file under a world-writable / shared location
        for p in ["(/private)?/tmp/\\.[^\\s\"']+",
                  "/var/tmp/\\.[^\\s\"']+",
                  "/users/shared/\\.[^\\s\"']+"] {
            if low.range(of: p, options: .regularExpression) != nil { return true }
        }

        // a trailing & that backgrounds the command (but not "&&")
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        if trimmed.hasSuffix("&") && !trimmed.hasSuffix("&&") { return true }

        return false
    }

    static func inSuspiciousLocation(_ path: String) -> Bool {
        if path.hasPrefix("/tmp/") || path.hasPrefix("/var/tmp/")
            || path.hasPrefix("/private/tmp/") || path.contains("/Users/Shared/") {
            return true
        }
        for comp in path.split(separator: "/") where comp.hasPrefix(".") { return true }
        return false
    }

    static func isProtected(_ path: String) -> Bool {
        protectedPrefixes.contains { path.hasPrefix($0) }
    }

    public struct SignInfo {
        public var appleAnchor: Bool
        public var signed: Bool
        public var authority: String?
        /// Set ("Savant") when the binary is validly signed with an Apple-issued
        /// Developer ID whose leaf names a known vendor. nil otherwise.
        public var knownVendor: String? = nil
    }

    /// Known third-party vendors, matched against the leaf
    /// certificate of a signature that ALSO satisfies "anchor apple generic"
    /// (i.e. Apple issued the Developer ID — the name can't be self-made).
    static let knownVendorMarkers: [(marker: String, vendor: String)] = [
        ("savant", "Savant"), ("racepoint", "Savant"), ("race point", "Savant"),
    ]

    /// Folders where Savant (RacePointMedia) installs its apps and services.
    public static func isSavantLocation(_ rawPath: String) -> Bool {
        let p = normalizedPath(rawPath)
        let patterns = [
            "^/Users/[^/]+/Library/Application Support/Savant/",
            "^/Library/Application Support/Savant/",
            "^/var/root/Library/Application Support/Savant/",
            "^(/Users/[^/]+)?/Applications/RacePointMedia/",
            "/RPMInstallLink/Applications/RacePointMedia/",
        ]
        return patterns.contains { p.range(of: $0, options: .regularExpression) != nil }
    }

    /// Non-ASCII scalars in a string, as "U+0410" style codes (empty if clean).
    static func nonASCIIDescription(_ s: String) -> [String] {
        s.unicodeScalars.filter { !$0.isASCII }
            .map { "U+" + String($0.value, radix: 16, uppercase: true) }
    }

    /// One-line signing verdict for a reason string, e.g.
    /// "codesign: unsigned; SIP flag: no".
    public static func signingDiagnosis(_ path: String) -> String {
        let p = normalizedPath(path)
        let verify = runCommandCombined("/usr/bin/codesign", ["--verify", "--verbose=1", p])
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: p + ": ", with: "")
            .replacingOccurrences(of: "\n", with: " ")
        let verdict = verify.isEmpty ? "valid" : String(verify.prefix(120))
        let auth = signingInfo(p).authority ?? "none"
        return "codesign: \(verdict); authority: \(auth); SIP flag: \(isSIPRestricted(p) ? "yes" : "no")"
    }

    /// Code-signing status of a binary. `appleAnchor` is true ONLY for Apple's
    /// own OS software (requirement "anchor apple") — Developer-ID / third-party
    /// signatures satisfy "anchor apple generic" but NOT "anchor apple", so a
    /// vendor daemon like Savant's is reported as signed-third-party, not Apple.
    public static func signingInfo(_ rawPath: String) -> SignInfo {
        let path = normalizedPath(rawPath)
        // /System, /bin, /sbin, /usr/{bin,sbin,libexec,lib} live on the sealed,
        // read-only system volume (macOS 11+): only Apple can put files there.
        let sealed = ["/System/", "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/"]
        if sealed.contains(where: { path.hasPrefix($0) }) {
            return SignInfo(appleAnchor: true, signed: true, authority: "Apple (system)")
        }
        // SIP-protected Apple staging areas under /var/db — e.g. the
        // com.apple.xpc.roleaccountd.staging/exec/*.xpc OS-update + instruments
        // services. Only Apple can write there, and a normal-user process can't
        // even codesign-read them, so treat a com.apple.* path here as Apple
        // instead of mislabelling it an unsigned masquerade.
        let appleStaging = ["/var/db/com.apple.", "/private/var/db/com.apple."]
        if appleStaging.contains(where: { path.hasPrefix($0) }) {
            return SignInfo(appleAnchor: true, signed: true, authority: "Apple (var/db staging)")
        }
        // /Library/Apple/System/Library is where macOS keeps XProtect and MRT. It
        // is SIP-protected, so only Apple can write there. Trusted by path as a
        // backstop for hosts where codesign and the SIP flag can't be read —
        // but only for a plain-ASCII path (no lookalike characters) that is
        // still inside that folder after symlinks are resolved.
        let appleLib = "/Library/Apple/System/Library/"
        if path.hasPrefix(appleLib), nonASCIIDescription(path).isEmpty,
           URL(fileURLWithPath: path).resolvingSymlinksInPath().path.hasPrefix(appleLib) {
            return SignInfo(appleAnchor: true, signed: true, authority: "Apple (/Library/Apple, SIP)")
        }
        guard FileManager.default.fileExists(atPath: path) else {
            return SignInfo(appleAnchor: false, signed: false, authority: nil)
        }
        var appleAnchor = runStatus("/usr/bin/codesign",
            ["--verify", "-R=anchor apple", path]) == 0
        let signed = runStatus("/usr/bin/codesign", ["--verify", path]) == 0
        var authority: String? = nil
        if signed {
            let info = runCommandCombined("/usr/bin/codesign", ["-dvvv", path])
            for line in info.split(separator: "\n") where line.hasPrefix("Authority=") {
                authority = String(line.dropFirst("Authority=".count))
                break
            }
        }
        // Apple's own non-OS software (Xcode, CoreSimulator, OS-update staging)
        // is signed with an Apple-issued leaf rather than plain "anchor apple".
        if !appleAnchor, let a = authority,
           a == "Software Signing" || a.hasPrefix("Apple Mac OS Application Signing")
            || a.hasPrefix("Apple iPhone OS Application Signing") {
            appleAnchor = true
        }
        // Fallback for Apple's SIP-protected locations (/Library/Apple — where
        // macOS keeps XProtect — and similar): if codesign couldn't confirm the
        // Apple anchor (e.g. a non-admin read was refused), the SIP "restricted"
        // flag on the file itself is proof only Apple put it there. A copy in
        // /tmp, a home folder or a hidden dir never carries that flag.
        if !appleAnchor && isSIPRestricted(path) {
            appleAnchor = true
            if authority == nil { authority = "Apple (SIP-protected)" }
        }
        // Known vendor (Savant): Apple-issued Developer ID + leaf names the vendor.
        var vendor: String? = nil
        if !appleAnchor, signed, let a = authority?.lowercased(),
           let hit = knownVendorMarkers.first(where: { a.contains($0.marker) }),
           runStatus("/usr/bin/codesign", ["--verify", "-R=anchor apple generic", path]) == 0 {
            vendor = hit.vendor
        }
        return SignInfo(appleAnchor: appleAnchor, signed: signed || appleAnchor,
                        authority: authority, knownVendor: vendor)
    }

    static func isAppleSigned(_ path: String) -> Bool { signingInfo(path).appleAnchor }

    /// Finds a referenced script path in a command line (e.g. the arg to bash).
    static func referencedScript(in line: String) -> String? {
        let shells = ["/bin/bash", "/bin/sh", "/bin/zsh", "bash", "sh", "zsh",
                      "/usr/bin/python", "/usr/bin/python3", "python", "python3"]
        let toks = line.split(separator: " ").map(String.init)
        // A hidden payload path wins; else the last absolute-path token that isn't a
        // shell interpreter or a device ("> /dev/null" must never be quarantined).
        if let hidden = hiddenPathRefs(in: line).first { return hidden }
        for tok in toks.reversed()
        where tok.hasPrefix("/") && !tok.hasPrefix("/dev/") && !shells.contains(tok) {
            return tok
        }
        return nil
    }

    /// (path, sha256, preview) for a script, or nil.
    static func scriptEvidence(for program: String?) -> (String, String, String)? {
        scriptEvidence(forPath: program)
    }
    static func scriptEvidence(forPath path: String?) -> (String, String, String)? {
        guard let path, FileManager.default.fileExists(atPath: path) else { return nil }
        let shaOut = runCommand("/usr/bin/shasum", ["-a", "256", path])
        let sha = shaOut.split(separator: " ").first.map(String.init) ?? "?"
        var preview = (try? String(contentsOfFile: path, encoding: .utf8)) ?? "(unreadable)"
        if preview.count > 4000 { preview = String(preview.prefix(4000)) + "\n…(truncated)" }
        return (path, sha, preview)
    }

    // MARK: - Remove

    public struct Outcome { public var item: Item; public var acted: Bool; public var note: String }

    @discardableResult
    public static func remove(_ item: Item, apply: Bool, deleteAfterQuarantine: Bool,
                              log: (String) -> Void) -> Outcome {
        if item.appleSigned || isProtectedItem(item) {
            log("skip \(item.label ?? item.detail): Apple-signed or system path.")
            return Outcome(item: item, acted: false, note: "skipped (protected)")
        }
        // Hard guard: never bootout/remove Apple's security jobs (XProtect, MRT, …),
        // even if one somehow reached here — that would disable Mac protection.
        // The one exception is an impostor whose program is on disk and does NOT
        // verify as Apple — re-checked here, at removal time — or whose exact name
        // is one the attackers used (com.apple.XprotectService; Apple has no such job).
        if let label = item.label, isAppleSecurityLabel(label), !KnownAttack.isLabel(label),
           !isUnverifiedProgram(item.program) {
            log("skip \(label): Apple security service (XProtect/MRT) — never touched.")
            return Outcome(item: item, acted: false, note: "skipped (Apple security)")
        }

        switch item.kind {
        case .launchDaemon, .launchAgent, .userAgent:
            if !item.removable {
                log("skip \(item.label ?? item.detail): "
                    + "\(item.signingAuthority.map { "signed by \($0)" } ?? "not removable") — review by hand.")
                return Outcome(item: item, acted: false, note: "skipped (signed/not removable)")
            }
            if let label = item.label {
                for domain in bootoutDomains(item) {
                    log((apply ? "[apply] " : "[dry-run] would ")
                        + "launchctl bootout \(domain)/\(label)")
                    if apply { _ = runCommand("/bin/launchctl", ["bootout", "\(domain)/\(label)"]) }
                }
            }
            quarantinePayload(item, apply: apply, delete: deleteAfterQuarantine, log: log)
            return quarantineBacking(item, apply: apply, delete: deleteAfterQuarantine, log: log)

        case .periodic, .startupItem, .stash:
            if !item.removable {
                log("skip \(item.label ?? item.detail): not removable — review by hand.")
                return Outcome(item: item, acted: false, note: "skipped (not removable)")
            }
            // /etc/daily.local etc.: take out the bad lines, keep the file.
            if item.kind == .periodic, let src = item.sourceFile, let lines = item.sourceLines {
                let done = removeLines(from: src, lines: lines, isUserCrontab: false,
                                       apply: apply, log: log)
                return Outcome(item: item, acted: done, note: "periodic file cleaned")
            }
            return quarantineBacking(item, apply: apply, delete: deleteAfterQuarantine, log: log)

        case .sudoers:
            return removeSudoers(item, apply: apply, delete: deleteAfterQuarantine, log: log)

        case .loginHook:
            return removeLoginHook(item, apply: apply, delete: deleteAfterQuarantine, log: log)

        case .inMemoryJob:
            if !item.removable {
                log("skip \(item.label ?? item.detail): signed/not removable — review by hand.")
                return Outcome(item: item, acted: false, note: "skipped (signed/not removable)")
            }
            // Bootout the in-memory job from every domain we can, then quarantine
            // its plist/program if one is on disk.
            if let label = item.label {
                for domain in ["system", "gui/\(getuid())", "user/\(getuid())"] {
                    log((apply ? "[apply] " : "[dry-run] would ")
                        + "launchctl bootout \(domain)/\(label)")
                    if apply { _ = runCommand("/bin/launchctl", ["bootout", "\(domain)/\(label)"]) }
                }
            }
            quarantinePayload(item, apply: apply, delete: deleteAfterQuarantine, log: log)
            if item.path != nil {
                return quarantineBacking(item, apply: apply, delete: deleteAfterQuarantine, log: log)
            }
            return Outcome(item: item, acted: apply, note: "in-memory job booted out")

        case .cron:
            // 1. quarantine (and optionally delete) the referenced hidden script
            if let script = item.scriptPath ?? item.path {
                let qid = Responder.quarantine(path: script, apply: apply, log: log)
                if deleteAfterQuarantine, let qid {
                    _ = Responder.deleteQuarantined(qid: qid, apply: apply, log: log)
                }
            }
            // 2. remove the offending line from the backing crontab (with backup)
            if let src = item.sourceFile, let lines = item.sourceLines {
                removeLines(from: src, lines: lines, isUserCrontab: src.hasPrefix("crontab:"),
                            apply: apply, log: log)
            }
            return Outcome(item: item, acted: apply, note: "cron cleaned")

        case .sshKey:
            // back up authorized_keys, then remove just this key's line
            // (owner and permissions kept, so sshd still accepts the other keys)
            var done = false
            if let src = item.sourceFile, let lines = item.sourceLines {
                done = removeLines(from: src, lines: lines, isUserCrontab: false,
                                   apply: apply, log: log)
            }
            return Outcome(item: item, acted: done, note: "SSH key removed")

        case .startup:
            // back up the file, then strip the injected line(s)
            var done = false
            if let src = item.sourceFile, let lines = item.sourceLines {
                done = removeLines(from: src, lines: lines, isUserCrontab: false,
                                   apply: apply, log: log)
            }
            return Outcome(item: item, acted: done, note: "startup file cleaned")

        case .loginItem:
            if let name = item.label {
                let script = "tell application \"System Events\" to delete "
                    + "(every login item whose path is \"\(name)\")"
                log((apply ? "[apply] " : "[dry-run] would ") + "remove login item \(name)")
                if apply { _ = runCommand("/usr/bin/osascript", ["-e", script]) }
            }
            return Outcome(item: item, acted: apply, note: "login item")
        }
    }

    static func isProtectedItem(_ item: Item) -> Bool {
        if let p = item.path, isProtected(p) { return true }
        return false
    }

    /// Quarantines (and optionally deletes) the hidden payload a plist points at —
    /// the real binary/script behind a /bin/sh decoy. Never touches a protected
    /// system path, so an Apple interpreter like /bin/sh is left alone.
    static func quarantinePayload(_ item: Item, apply: Bool, delete: Bool, log: (String) -> Void) {
        guard let payload = item.scriptPath, payload != item.path,
              !isProtected(payload),
              FileManager.default.fileExists(atPath: payload) else { return }
        log("  payload: \(payload)")
        let qid = Responder.quarantine(path: payload, apply: apply, log: log)
        if delete, let qid { _ = Responder.deleteQuarantined(qid: qid, apply: apply, log: log) }
    }

    static func quarantineBacking(_ item: Item, apply: Bool, delete: Bool,
                                  log: (String) -> Void) -> Outcome {
        guard let path = item.path else {
            return Outcome(item: item, acted: false, note: "no file to quarantine")
        }
        let qid = Responder.quarantine(path: path, apply: apply, log: log)
        if delete, let qid {
            _ = Responder.deleteQuarantined(qid: qid, apply: apply, log: log)
        }
        return Outcome(item: item, acted: apply && qid != nil, note: "quarantined plist/script")
    }
}

// MARK: - process helpers

/// Like runCommand but merges stderr into stdout.
public func runCommandCombined(_ launchPath: String, _ args: [String]) -> String {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: launchPath)
    process.arguments = args
    let pipe = Pipe()
    process.standardOutput = pipe
    process.standardError = pipe
    do { try process.run() } catch { return "" }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    return String(data: data, encoding: .utf8) ?? ""
}

/// Runs a command and returns its exit status (nonzero on any failure).
public func runStatus(_ launchPath: String, _ args: [String]) -> Int32 {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: launchPath)
    process.arguments = args
    process.standardOutput = Pipe()
    process.standardError = Pipe()
    do { try process.run() } catch { return -1 }
    process.waitUntilExit()
    return process.terminationStatus
}
