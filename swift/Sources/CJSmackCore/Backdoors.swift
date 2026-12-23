import Foundation

// Checks added in 1.6.0 after an independent clean-up script found items the
// tool had missed on a live host: /etc/{daily,weekly,monthly}.local, non-hidden
// backup copies in temp folders, and passwordless-sudo files. (Root SSH keys and
// shell startup files live in Persistence.swift.)
extension Persistence {

    // MARK: - Reading files line by line

    /// Every line of a file, trimmed. Splits on the newline BYTE and decodes
    /// loosely, so Windows line endings or one invalid UTF-8 byte can't hide a
    /// line from the scan. nil if the file can't be read.
    static func fileLines(_ path: String) -> [String]? {
        guard let data = FileManager.default.contents(atPath: path) else { return nil }
        return data.split(separator: 0x0A, omittingEmptySubsequences: false).map(trimmedLine)
    }

    static func trimmedLine(_ bytes: Data) -> String {
        String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Home folders whose dotfiles we check. A normal user sees only their own;
    /// root checks root's and every account in /Users.
    static func homesToScan() -> [String] {
        var homes = [FileManager.default.homeDirectoryForCurrentUser.path]
        if geteuid() == 0 {
            homes.append("/var/root")
            let users = (try? FileManager.default.contentsOfDirectory(atPath: "/Users")) ?? []
            homes += users.sorted().filter { !$0.hasPrefix(".") && $0 != "Shared" }.map { "/Users/\($0)" }
        }
        var seen = Set<String>()
        return homes.filter { seen.insert($0).inserted }
    }

    // MARK: - Other accounts' crontabs and launch agents

    /// Accounts whose crontab we can read: our own, and as root everyone's.
    static func crontabUsers() -> [String] {
        let me = NSUserName()
        guard geteuid() == 0 else { return [me] }
        let tabs = (try? FileManager.default.contentsOfDirectory(atPath: "/usr/lib/cron/tabs")) ?? []
        return [me] + tabs.sorted().filter { $0 != me && !$0.hasPrefix(".") && !$0.hasPrefix("tmp.") }
    }

    /// Only root may use -u.
    static func crontabArgs(_ user: String) -> [String] { geteuid() == 0 ? ["-u", user] : [] }

    static func ownerID(_ path: String) -> uid_t? {
        var st = stat()
        return stat(path, &st) == 0 ? st.st_uid : nil
    }

    /// The launchd domains a job may be loaded in. As root, getuid() is 0, so a
    /// user's agent has to be looked up by the owner of the home folder it is in.
    static func bootoutDomains(_ item: Item) -> [String] {
        if item.kind == .launchDaemon { return ["system"] }
        guard geteuid() == 0 else { return ["gui/\(getuid())"] }
        var homes = homesToScan()
        if item.kind == .userAgent, let path = item.path {
            homes = homes.filter { path.hasPrefix($0 + "/") }
        }
        return Set(homes.compactMap(ownerID)).sorted().map { "gui/\($0)" }
    }

    // MARK: - /etc/daily.local, weekly.local, monthly.local

    static let localPeriodicFiles = [("daily", "/etc/daily.local"),
                                     ("weekly", "/etc/weekly.local"),
                                     ("monthly", "/etc/monthly.local")]

    /// A line that starts something hidden, a miner, or downloaded/encoded code.
    /// Narrower than lineIsInjectedLauncher: a plain `nohup` or `&` is not enough,
    /// because these files can hold an administrator's own jobs.
    static func lineRunsPayload(_ line: String) -> Bool {
        let low = line.lowercased()
        return !hiddenPathRefs(in: line).isEmpty
            || matchesMinerCmd(line)
            || low.range(of: dropperNamePattern, options: .regularExpression) != nil
            || low.range(of: "(curl|wget)[^|]*\\|\\s*(ba|z|da)?sh", options: .regularExpression) != nil
            || low.range(of: "base64\\s+(-d|--decode)", options: .regularExpression) != nil
            || low.contains("/dev/tcp/")
    }

    /// macOS's own 999.local scripts run these three files as root. macOS ships
    /// none of them. Malicious lines are HIGH and removed one by one; a file with
    /// only other commands is medium (check by hand).
    static func scanLocalPeriodic() -> [Item] {
        var out: [Item] = []
        for (period, path) in localPeriodicFiles {
            guard let all = fileLines(path) else { continue }
            let lines = all.filter { !$0.isEmpty && !$0.hasPrefix("#") }
            guard !lines.isEmpty else { continue }
            let schedule = "macOS runs this file as root on its \(period) schedule"
            let bad = lines.filter(lineRunsPayload)
            if !bad.isEmpty {
                let ref = bad.flatMap { hiddenPathRefs(in: $0) }
                    .first { FileManager.default.fileExists(atPath: $0) }
                let script = scriptEvidence(forPath: ref)
                out.append(Item(
                    kind: .periodic, label: path, path: nil, program: ref,
                    detail: bad.joined(separator: " ⏎ "), severity: .high,
                    appleSigned: false, removable: true,
                    reasons: ["\(bad.count) line(s) start a hidden file or miner", schedule],
                    sourceFile: path, sourceLines: bad,
                    scriptPath: script?.0, scriptSHA256: script?.1, scriptPreview: script?.2))
            } else {
                let faked = hasFakeOldTimestamp(path)
                out.append(Item(
                    kind: .periodic, label: path, path: path, program: nil,
                    detail: lines.joined(separator: " ⏎ "), severity: faked ? .high : .medium,
                    appleSigned: false, removable: true,
                    reasons: [schedule, "macOS does not ship this file"]
                        + (faked ? ["timestamp faked to 1969/1970 (\(timestampText(path)))"]
                                 : ["no sign of the miner in it — check by hand"])))
            }
        }
        return out
    }

    // MARK: - Non-hidden backups and droppers in temp folders

    /// Dropper names specific enough to trust on a file that ISN'T hidden.
    /// (iocNamePattern also has "cfprefs", which real Apple files use.)
    static let dropperNamePattern = "(navrun|navcmd|navout|navi-bak|txmd5zrv|xm5my|xmrig)"

    /// Copies of the files this miner edits: zshenv.bak, crontab.old, sudoers~ …
    static let configBackupPattern =
        "^(zshenv|zshrc|zprofile|zlogin|zlogout|profile|bashrc|bash_profile|crontab|sudoers"
        + "|authorized_keys2?|periodic\\.conf|(daily|weekly|monthly)\\.local)"
        + "(~|[ ._-].*(bak|backup|orig|old|save|copy).*)$"

    /// Files in the temp folders (and one folder down) that have no leading dot,
    /// so scanHiddenPayloads doesn't look at them. The miner keeps copies of its
    /// edited startup files here to put the hook back after a clean-up.
    static func scanTempBackups() -> [Item] {
        let fm = FileManager.default
        var out: [Item] = []
        for root in ["/private/var/tmp", "/private/tmp", "/Users/Shared"] {
            var paths: [String] = []
            for name in ((try? fm.contentsOfDirectory(atPath: root)) ?? []).sorted() {
                let path = "\(root)/\(name)"
                let type = (try? fm.attributesOfItem(atPath: path))?[.type] as? FileAttributeType
                if type == .typeRegular {
                    if !name.hasPrefix(".") { paths.append(path) }
                } else if type == .typeDirectory {
                    paths += ((try? fm.contentsOfDirectory(atPath: path)) ?? []).sorted()
                        .map { "\(path)/\($0)" }
                        .filter { (try? fm.attributesOfItem(atPath: $0))?[.type] as? FileAttributeType == .typeRegular }
                }
            }
            for path in paths {
                if let item = tempFileItem(path, topLevel: !path.dropFirst(root.count + 1).contains("/")) {
                    out.append(item)
                }
            }
        }
        // Copies kept beside the real files. macOS and admins keep honest backups
        // here too, so only the dropper names or the launcher line count.
        for root in ["/etc", "/private/var/root"] {
            for name in ((try? fm.contentsOfDirectory(atPath: root)) ?? []).sorted() where !name.hasPrefix(".") {
                let path = "\(root)/\(name)"
                let low = baseName(name).lowercased()
                let attrs = try? fm.attributesOfItem(atPath: path)
                guard attrs?[.type] as? FileAttributeType == .typeRegular else { continue }
                var reasons: [String] = []
                if low.range(of: dropperNamePattern, options: .regularExpression) != nil {
                    reasons.append("name matches this incident's dropper/backup names")
                }
                if low.range(of: configBackupPattern, options: .regularExpression) != nil,
                   ((attrs?[.size] as? NSNumber)?.intValue ?? 0) < 1_000_000,
                   (fileLines(path) ?? []).contains(where: { !$0.hasPrefix("#") && lineRunsPayload($0) }) {
                    reasons.append("copy of a startup file that contains the miner's launcher line, so it can put the hook back")
                }
                guard !reasons.isEmpty else { continue }
                let script = scriptEvidence(forPath: path)
                out.append(Item(kind: .stash, label: path, path: path, program: nil,
                                detail: "\(path)  (\(timestampText(path)))", severity: .high,
                                appleSigned: false, removable: true, reasons: reasons,
                                scriptPath: script?.0, scriptSHA256: script?.1, scriptPreview: script?.2))
            }
        }
        return out
    }

    private static func tempFileItem(_ path: String, topLevel: Bool) -> Item? {
        let name = URL(fileURLWithPath: path).lastPathComponent
        let low = baseName(name).lowercased()
        var reasons: [String] = []
        var high = false
        if low.range(of: dropperNamePattern, options: .regularExpression) != nil {
            reasons.append("name matches this incident's dropper/backup names"); high = true
        }
        if low.range(of: configBackupPattern, options: .regularExpression) != nil {
            reasons.append("backup copy of a system startup/login file, kept in a temp folder")
            // Only small text files: these are copies of config files.
            let size = ((try? FileManager.default.attributesOfItem(atPath: path))?[.size] as? NSNumber)?.intValue ?? 0
            let lines = size < 1_000_000 ? (fileLines(path) ?? []) : []
            if lines.contains(where: { !$0.hasPrefix("#") && lineRunsPayload($0) }) {
                reasons.append("contains the miner's launcher line, so it can put the hook back"); high = true
            }
            if lines.contains(where: { isBlockedFingerprint(parseAuthorizedKey($0)?.fingerprint) }) {
                reasons.append("contains a known attacker SSH key"); high = true
            }
            if lines.contains(where: { grantsPasswordlessRoot($0) }) {
                reasons.append("contains a passwordless-root sudo rule"); high = true
            }
            if hasFakeOldTimestamp(path) { high = true }
        }
        if (topLevel || !reasons.isEmpty), hasFakeOldTimestamp(path) {
            reasons.append("timestamp faked to 1969/1970 (\(timestampText(path)))")
        }
        guard !reasons.isEmpty else { return nil }
        if !high { reasons.append("no other sign of the miner — check by hand") }
        let script = scriptEvidence(forPath: path)
        return Item(kind: .stash, label: path, path: path, program: nil,
                    detail: "\(path)  (\(timestampText(path)))",
                    severity: high ? .high : .medium, appleSigned: false, removable: true,
                    reasons: reasons,
                    scriptPath: script?.0, scriptSHA256: script?.1, scriptPreview: script?.2)
    }

    // MARK: - Blocked SSH keys

    /// Attacker keys recovered from infected hosts (`ssh-keygen -lf` format).
    /// Removed wherever they are found, in any account.
    public static let blockedKeyFingerprints: Set<String> = [
        "SHA256:NwLUebnxFR7t51cea2hopY4KLL+L4Je8mnOih7PmG0c",
        "SHA256:jlyw3SDrUSznIzwA8/dLRSgHa3dL1fK2TcNL9HCDDkE",
        "SHA256:Qz+SGSSy6uVMqlI/RNAEvEUaNi8FabD+Xa1Y7+3CQHM",
    ]

    static func isBlockedFingerprint(_ fp: String?) -> Bool {
        fp.map(blockedKeyFingerprints.contains) ?? false
    }

    /// True for an sshKey item whose key is on the block list.
    public static func isBlockedKey(_ item: Item) -> Bool {
        item.kind == .sshKey
            && (item.sourceLines ?? []).contains { isBlockedFingerprint(parseAuthorizedKey($0)?.fingerprint) }
    }

    /// True for an SSH key that can log in as root.
    public static func isRootKey(_ item: Item) -> Bool {
        item.kind == .sshKey && (item.sourceFile ?? "").contains("/var/root/")
    }

    // MARK: - sudo rules

    /// "#" starts a comment in a sudoers file, except "#501", which is user id 501.
    static func isSudoersComment(_ line: String) -> Bool {
        line.range(of: "^#(?![0-9])", options: .regularExpression) != nil
    }

    /// The rule without a trailing "# note".
    static func withoutSudoersComment(_ rule: String) -> String {
        rule.replacingOccurrences(of: "\\s#(?![0-9]).*$", with: "", options: .regularExpression)
    }

    /// Active rules in a sudoers file: "\" continuations joined, comments dropped.
    static func sudoersRules(_ path: String) -> [String]? {
        guard let lines = fileLines(path) else { return nil }
        var rules: [String] = []
        var pending = ""
        for line in lines {
            if line.hasSuffix("\\") { pending += line.dropLast() + " "; continue }
            let rule = (pending + line).trimmingCharacters(in: .whitespaces)
            pending = ""
            if !rule.isEmpty && !isSudoersComment(rule) { rules.append(rule) }
        }
        let rest = pending.trimmingCharacters(in: .whitespaces)
        if !rest.isEmpty && !isSudoersComment(rest) { rules.append(rest) }
        return rules
    }

    /// "… NOPASSWD: ALL" — any command as root without a password. Allows other
    /// tags ("NOPASSWD: SETENV: ALL") and ALL later in the command list. Also true
    /// for "Defaults !authenticate".
    static func grantsPasswordlessRoot(_ rule: String) -> Bool {
        guard !isSudoersComment(rule) else { return false }
        let code = withoutSudoersComment(rule)
        // "Defaults !authenticate" switches the password off for every rule.
        if code.range(of: "^Defaults\\S*\\s.*!\\s*authenticate\\b", options: .regularExpression) != nil { return true }
        return code.range(of: "NOPASSWD\\s*:((?!PASSWD\\s*:)[^=])*(?<![\\w!])ALL\\s*($|,|:)",
                          options: .regularExpression) != nil
    }

    /// Names Savant's own sudoers files use. A name is easy to fake, so these are
    /// shown as medium (check by hand), never silently trusted and never
    /// removed unless ticked.
    static let savantNamePattern = "savant|racepoint|nalpeiron|rpm"

    static func scanSudoers() -> [Item] {
        let fm = FileManager.default
        var out: [Item] = []
        let dir = "/etc/sudoers.d"
        for name in ((try? fm.contentsOfDirectory(atPath: dir)) ?? []).sorted() {
            let path = "\(dir)/\(name)"
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: path, isDirectory: &isDir), !isDir.boolValue else { continue }
            guard let rules = sudoersRules(path) else {
                out.append(Item(
                    kind: .sudoers, label: path, path: path, program: nil,
                    detail: "\(path)  (\(timestampText(path)))", severity: .medium,
                    appleSigned: false, removable: true,
                    reasons: ["sudo rules file that only root can read — scan as admin to check it"]))
                continue
            }
            let open = rules.filter(grantsPasswordlessRoot)
            let limited = rules.filter { withoutSudoersComment($0).contains("NOPASSWD") }
            guard !open.isEmpty || !limited.isEmpty else { continue }
            let savant = name.lowercased().range(of: savantNamePattern, options: .regularExpression) != nil
            var reasons: [String] = []
            if open.isEmpty {
                reasons.append("lets some commands run as root without a password — check by hand")
            } else {
                reasons.append("gives root with no password (NOPASSWD: ALL or !authenticate)")
                if savant { reasons.append("named like one of Savant's own files — check by hand before removing") }
            }
            if hasFakeOldTimestamp(path) {
                reasons.append("timestamp faked to 1969/1970 (\(timestampText(path)))")
            }
            // scriptPath stays nil on purpose: remediate quarantines every
            // scriptPath, which would undo a restore after a failed visudo check.
            out.append(Item(
                kind: .sudoers, label: path, path: path, program: nil,
                detail: (open.isEmpty ? limited : open).joined(separator: " ⏎ "),
                severity: !open.isEmpty && !savant ? .high : .medium,
                appleSigned: false, removable: true, reasons: reasons))
        }
        // /etc/sudoers itself is reported, never edited: one mistake there locks
        // everyone out of sudo, and Savant/admin rules live in it.
        let open = (sudoersRules("/etc/sudoers") ?? []).filter(grantsPasswordlessRoot)
        if !open.isEmpty {
            out.append(Item(
                kind: .sudoers, label: "/etc/sudoers", path: nil, program: nil,
                detail: open.joined(separator: " ⏎ "), severity: .medium,
                appleSigned: false, removable: false,
                reasons: ["main sudo file gives root with no password (NOPASSWD: ALL or !authenticate)",
                          "never edited by this tool — if the rule isn't yours, remove it with: sudo visudo"]))
        }
        return out
    }

    /// Runs `visudo -c`. `problems` is its output without the "parsed OK" lines.
    private static func checkSudo() -> (status: Int32, problems: Set<String>) {
        let visudo = "/usr/sbin/visudo"
        let status = runStatus(visudo, ["-c"])
        let lines = runCommandCombined(visudo, ["-c"]).split(separator: "\n").map(String.init)
        return (status, Set(lines.filter { !$0.contains("parsed OK") }))
    }

    /// Quarantines a sudoers.d file, then checks sudo still works. If removing it
    /// caused a new `visudo -c` problem, the file goes straight back. Problems
    /// that were there before (Savant's own files can have odd permissions) don't
    /// count. Deletion only happens after the check passes.
    static func removeSudoers(_ item: Item, apply: Bool, delete: Bool,
                              log: (String) -> Void) -> Outcome {
        guard item.removable, let path = item.path, path.hasPrefix("/etc/sudoers.d/") else {
            log("skip \(item.label ?? item.detail): never edited by this tool — use sudo visudo.")
            return Outcome(item: item, acted: false, note: "skipped (not removable)")
        }
        guard apply else {
            _ = Responder.quarantine(path: path, apply: false, log: log)
            log("[dry-run] would run visudo -c, and put the file back if sudo stopped working")
            return Outcome(item: item, acted: false, note: "sudoers file")
        }
        let before = checkSudo()
        guard before.status >= 0 else {
            log("! can't run visudo, so sudo couldn't be checked afterwards — \(path) left in place.")
            return Outcome(item: item, acted: false, note: "skipped (no visudo)")
        }
        guard let qid = Responder.quarantine(path: path, apply: true, log: log) else {
            return Outcome(item: item, acted: false, note: "quarantine failed")
        }
        let after = checkSudo()
        let broke = after.status != 0
            && (before.status == 0 || !after.problems.isSubset(of: before.problems))
        if broke {
            log("! visudo -c failed after removing \(path) — putting it back:")
            after.problems.sorted().forEach { log("    \($0)") }
            _ = Responder.restore(qid: qid, apply: true, log: log)
            return Outcome(item: item, acted: false, note: "restored (sudo check failed)")
        }
        log(after.status == 0 ? "  visudo -c: sudo OK"
                              : "  visudo -c: same problems as before the removal, nothing new")
        if delete { _ = Responder.deleteQuarantined(qid: qid, apply: true, log: log) }
        return Outcome(item: item, acted: true, note: "sudoers file removed")
    }

    // MARK: - Removing lines from a file

    /// Files macOS doesn't ship. If taking the bad lines out would leave broken
    /// shell syntax, the whole file can be quarantined instead.
    static let notShippedByMacOS: Set<String> = [
        "/etc/zshenv", "/etc/zlogin", "/etc/zlogout",
        "/etc/daily.local", "/etc/weekly.local", "/etc/monthly.local",
    ]

    /// Syntax check without running anything. nil when it isn't a shell file.
    static func shellSyntaxOK(_ file: String, for source: String) -> Bool? {
        let name = URL(fileURLWithPath: source).lastPathComponent
        if name.range(of: "^\\.?(zshenv|zshrc|zprofile|zlogin|zlogout)$", options: .regularExpression) != nil {
            return runStatus("/bin/zsh", ["-f", "-n", file]) == 0
        }
        if name.hasSuffix(".local")
            || name.range(of: "^\\.?(profile|bashrc|bash_profile|bash_login|bash_logout)$",
                          options: .regularExpression) != nil {
            return runStatus("/bin/bash", ["-n", file]) == 0
        }
        return nil
    }

    /// Removes exact lines from a file (or the user crontab), after backing the
    /// original up into quarantine. Works on bytes, so everything else in the
    /// file is kept exactly as it was. Returns false if nothing was changed.
    @discardableResult
    static func removeLines(from source: String, lines: [String],
                            isUserCrontab: Bool, apply: Bool, log: (String) -> Void) -> Bool {
        let fm = FileManager.default
        log((apply ? "[apply] " : "[dry-run] would ")
            + "remove \(lines.count) line(s) from \(source) (backup saved first)")
        guard apply else { return false }

        let userArgs = isUserCrontab ? crontabArgs(String(source.dropFirst("crontab:".count))) : []
        guard let original = isUserCrontab
                ? runCommand("/usr/bin/crontab", userArgs + ["-l"]).data(using: .utf8)
                : fm.contents(atPath: source) else {
            log("  ! could not read \(source) (try sudo) — nothing changed")
            return false
        }
        let toRemove = Set(lines.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) })
        let kept = Data(original.split(separator: 0x0A, omittingEmptySubsequences: false)
            .filter { !toRemove.contains(trimmedLine($0)) }
            .joined(separator: [0x0A]))
        guard kept != original else {
            log("  flagged line(s) no longer in \(source) — nothing changed")
            return false
        }

        // Backup. Several keys can come out of one file in the same second, so
        // each edit gets its own folder. No backup, no edit.
        let name = URL(fileURLWithPath: source).lastPathComponent
        let stamp = Responder.timestamp()
        var backupDir = Responder.quarantineDir.appendingPathComponent("\(stamp)-\(name).bak", isDirectory: true)
        var n = 2
        while fm.fileExists(atPath: backupDir.path) {
            backupDir = Responder.quarantineDir.appendingPathComponent("\(stamp)-\(name)-\(n).bak", isDirectory: true)
            n += 1
        }
        let backup = backupDir.appendingPathComponent("original")
        let candidate = backupDir.appendingPathComponent("cleaned")
        do {
            try fm.createDirectory(at: backupDir, withIntermediateDirectories: true)
            try original.write(to: backup)
            try kept.write(to: candidate)
        } catch {
            log("  ! could not save a backup: \(error.localizedDescription) — \(source) not changed")
            return false
        }
        defer { try? fm.removeItem(at: candidate) }
        log("  backup of \(source) saved to \(backupDir.path)")

        if isUserCrontab {
            guard runStatus("/usr/bin/crontab", userArgs + [candidate.path]) == 0 else {
                log("  ! could not reinstall the crontab — nothing changed")
                return false
            }
            log("  reinstalled \(source) without the flagged line(s)")
            return true
        }

        // A multi-line hook (if … / fi) can lose only its middle. /etc/zshenv is
        // read by every zsh, so never write a version that no longer parses.
        if shellSyntaxOK(backup.path, for: source) == true,
           shellSyntaxOK(candidate.path, for: source) == false {
            if notShippedByMacOS.contains(source) {
                log("  removing only those lines would break \(source); macOS doesn't ship it, so moving the whole file")
                return Responder.quarantine(path: source, apply: true, log: log) != nil
            }
            log("  ! removing only those lines would break \(source) — not changed. Edit it by hand.")
            return false
        }

        do {
            // Keep owner/group/mode: sshd rejects an authorized_keys file
            // that ends up root-owned or group-writable.
            var before = stat()
            let known = stat(source, &before) == 0
            try kept.write(to: URL(fileURLWithPath: source), options: .atomic)
            if known, chown(source, before.st_uid, before.st_gid) != 0
                || chmod(source, before.st_mode & 0o7777) != 0 {
                log("  ! could not restore the owner/permissions of \(source) — check them by hand")
            }
            log("  rewrote \(source) without the flagged line(s)")
            return true
        } catch {
            log("  ! could not rewrite \(source): \(error.localizedDescription) (try sudo)")
            return false
        }
    }
}
