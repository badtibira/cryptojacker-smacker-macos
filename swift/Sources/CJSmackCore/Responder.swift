import Foundation

/// Kills, quarantines, deletes-if-safe, and restores flagged miners.
/// Every method is dry-run unless `apply` is true, and reversible.
public enum Responder {

    public static var quarantineDir: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".cryptojacker-smacker/quarantine", isDirectory: true)
    }

    static let protectedPrefixes = ["/System/", "/usr/bin/", "/usr/sbin/",
                                    "/bin/", "/sbin/", "/usr/lib/", "/dev/"]

    public struct Action {
        public var message: String
        public var changed: Bool
    }

    // MARK: Kill

    @discardableResult
    public static func kill(pid: Int, apply: Bool, log: (String) -> Void) -> Bool {
        guard pidAlive(pid) else {
            log("pid \(pid) is not running; nothing to kill.")
            return true
        }
        log((apply ? "[apply] " : "[dry-run] would ") + "send SIGTERM to pid \(pid)")
        guard apply else { return true }

        if Foundation.kill(pid_t(pid), SIGTERM) != 0 && errno == EPERM {
            log("! no permission to kill pid \(pid) (run with admin rights).")
            return false
        }
        for _ in 0..<10 {
            usleep(200_000)
            if !pidAlive(pid) { return true }
        }
        log("[apply] send SIGKILL to pid \(pid)")
        _ = Foundation.kill(pid_t(pid), SIGKILL)
        return !pidAlive(pid)
    }

    static func pidAlive(_ pid: Int) -> Bool {
        let r = Foundation.kill(pid_t(pid), 0)
        if r == 0 { return true }
        return errno == EPERM   // exists but not ours
    }

    /// Children of a pid, from the full process table (ps). One level.
    static func children(of pid: Int) -> [Int] {
        let raw = runCommand("/bin/ps", ["-axo", "pid=,ppid="])
        var kids: [Int] = []
        for line in raw.split(separator: "\n") {
            let cols = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard cols.count >= 2, let p = Int(cols[0]), let pp = Int(cols[1]) else { continue }
            if pp == pid { kids.append(p) }
        }
        return kids
    }

    /// Kills a process and all of its descendants, leaves first then the root,
    /// so a parent can't respawn a just-killed child mid-sweep.
    @discardableResult
    public static func killTree(pid: Int, apply: Bool, log: (String) -> Void) -> Bool {
        var order: [Int] = []
        var stack = [pid]
        var guardCount = 0
        while let p = stack.popLast() {
            guardCount += 1
            if guardCount > 2000 { break }   // cycle guard
            if !order.contains(p) { order.append(p) }
            stack.append(contentsOf: children(of: p))
        }
        // A shell whose command line mentions a hidden path can be flagged while it
        // is running this tool; killing it would stop the clean-up halfway.
        if order.contains(Int(getpid())) {
            log("skip pid \(pid): it is running this tool.")
            return false
        }
        // kill deepest (last-discovered) first, root last
        var ok = true
        for p in order.reversed() {
            if !kill(pid: p, apply: apply, log: log) { ok = false }
        }
        return ok
    }

    /// Copies files (plists, config.json, scripts, stashes) into a timestamped
    /// evidence folder, read-only, before anything is removed. Returns the folder.
    @discardableResult
    public static func saveEvidence(paths: [String], apply: Bool,
                                    log: (String) -> Void) -> URL? {
        let fm = FileManager.default
        let existing = paths.filter { !$0.isEmpty && fm.fileExists(atPath: $0) }
        guard !existing.isEmpty else {
            log("no on-disk evidence files to copy.")
            return nil
        }
        let dir = evidenceDir.appendingPathComponent(timestamp(), isDirectory: true)
        log((apply ? "[apply] " : "[dry-run] would ")
            + "copy \(existing.count) evidence file(s) -> \(dir.path)/")
        guard apply else { return dir }
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        var index: [[String: String]] = []
        for (i, p) in existing.enumerated() {
            let src = URL(fileURLWithPath: p)
            // Prefix the index so same-named files (config.json, …) don't collide.
            let dest = dir.appendingPathComponent("\(i)-\(src.lastPathComponent)")
            do {
                try fm.copyItem(at: src, to: dest)
                try? fm.setAttributes([.posixPermissions: 0o400], ofItemAtPath: dest.path)
                let sha = runCommand("/usr/bin/shasum", ["-a", "256", p])
                    .split(separator: " ").first.map(String.init) ?? "?"
                index.append(["original_path": p, "stored_as": dest.path, "sha256": sha])
                log("  saved \(p)")
            } catch {
                log("  ! could not copy \(p): \(error.localizedDescription)")
            }
        }
        if let data = try? JSONSerialization.data(withJSONObject: index, options: [.prettyPrinted]) {
            try? data.write(to: dir.appendingPathComponent("evidence-index.json"))
        }
        return dir
    }

    public static var evidenceDir: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".cryptojacker-smacker/evidence", isDirectory: true)
    }

    /// The deepest hidden ancestor DIRECTORY of a payload path under a world-
    /// writable / root stash location — e.g. /var/root/.mds/config.json →
    /// /var/root/.mds. Returns nil if there's no hidden component, so we only ever
    /// escalate to quarantining a whole directory when that directory is itself a
    /// hidden stash (never a normal system dir).
    public static func hiddenStashAncestor(of path: String) -> String? {
        let roots = ["/var/root/", "/private/var/root/", "/var/tmp/", "/private/var/tmp/",
                     "/tmp/", "/private/tmp/", "/Users/Shared/"]
        guard let root = roots.first(where: { path.hasPrefix($0) }) else { return nil }
        let rest = String(path.dropFirst(root.count))           // e.g. ".mds/config.json"
        guard let first = rest.split(separator: "/").first, first.hasPrefix(".") else { return nil }
        // Folders other programs share: take only the item inside, so removing
        // /var/root/.config/sysmond leaves the rest of /var/root/.config alone.
        if [".config", ".local", ".cache", ".ssh"].contains(String(first)) {
            let parts = rest.split(separator: "/")
            return parts.count > 1 ? root + parts[0] + "/" + parts[1] : nil
        }
        return root + first                                     // e.g. /var/root/.mds
    }

    /// Known hidden miner stashes that exist on disk right now: the .mds dir and the
    /// .navcmd*/.xmr/.xd droppers this family uses. Returned so remediation can
    /// quarantine them even if the live process path didn't resolve.
    public static func knownMinerStashes() -> [String] {
        let fm = FileManager.default
        var hits: [String] = []
        // Fixed hidden dirs.
        for d in ["/var/root/.mds", "/private/var/root/.mds",
                  "/var/root/.mdx", "/var/root/.config/sysmond", "/var/root/.config/sysmond.log",
                  "/var/root/.xmr", "/var/root/.xd"] {
            if fm.fileExists(atPath: d) { hits.append(d) }
        }
        // Dropper files matching .navcmd*, .xmr, .xd under the temp dirs.
        for dir in ["/var/tmp", "/private/var/tmp", "/tmp", "/private/tmp"] {
            guard let entries = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            for e in entries where e.hasPrefix(".") {
                let low = e.lowercased()
                if low.hasPrefix(".navcmd") || low == ".xmr" || low == ".xd"
                    || low.hasPrefix(".xmr") || low.hasPrefix(".xd") || low.hasPrefix(".xm5my") {
                    hits.append("\(dir)/\(e)")
                }
            }
        }
        return Array(Set(hits))
    }

    // MARK: Quarantine

    /// Moves a binary into quarantine; returns a quarantine id or nil.
    public static func quarantine(path: String, apply: Bool, log: (String) -> Void) -> String? {
        let fm = FileManager.default
        let src = URL(fileURLWithPath: path)
        guard fm.fileExists(atPath: src.path) else {
            log("binary \(path) not found on disk; skipping quarantine.")
            return nil
        }
        let resolved = src.resolvingSymlinksInPath().path
        if protectedPrefixes.contains(where: { resolved.hasPrefix($0) }) {
            log("! \(path) is in a protected system location; refusing to touch it.")
            return nil
        }

        let stamp = Self.timestamp()
        // Same-named files (e.g. 600.cfprefs in daily, weekly and monthly) can be
        // quarantined in the same second: give each its own folder.
        var qid = "\(stamp)-\(src.lastPathComponent)"
        var n = 2
        while fm.fileExists(atPath: quarantineDir.appendingPathComponent(qid).path) {
            qid = "\(stamp)-\(src.lastPathComponent)-\(n)"; n += 1
        }
        let destDir = quarantineDir.appendingPathComponent(qid, isDirectory: true)
        log((apply ? "[apply] " : "[dry-run] would ")
            + "move \(path) -> \(destDir.path)/ (quarantine)")
        guard apply else { return qid }

        do {
            try fm.createDirectory(at: destDir, withIntermediateDirectories: true)
            let dest = destDir.appendingPathComponent(src.lastPathComponent)
            let mode = (try? fm.attributesOfItem(atPath: src.path))?[.posixPermissions] as? NSNumber
            try fm.moveItem(at: src, to: dest)
            try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: dest.path)
            var manifest: [String: String] = [
                "quarantined_at": ISO8601DateFormatter().string(from: Date()),
                "original_path": src.path,
                "stored_as": dest.path,
            ]
            // Put back by restore: sudo ignores a sudoers file with the wrong mode.
            if let mode { manifest["mode"] = String(mode.intValue, radix: 8) }
            let data = try JSONSerialization.data(withJSONObject: manifest,
                                                  options: [.prettyPrinted])
            try data.write(to: destDir.appendingPathComponent("manifest.json"))
            log("quarantined as \(qid)")
            return qid
        } catch {
            log("! quarantine failed: \(error.localizedDescription)")
            return nil
        }
    }

    // MARK: Delete (only quarantined items)

    @discardableResult
    public static func deleteQuarantined(qid: String, apply: Bool, log: (String) -> Void) -> Bool {
        let fm = FileManager.default
        let qdir = quarantineDir.appendingPathComponent(qid, isDirectory: true)
        guard fm.fileExists(atPath: qdir.path) else {
            log("quarantine id \(qid) not found; refusing to delete anything.")
            return false
        }
        log((apply ? "[apply] " : "[dry-run] would ")
            + "permanently delete quarantined item \(qid)")
        guard apply else { return true }
        do {
            try fm.removeItem(at: qdir)
            log("deleted \(qid)")
            return true
        } catch {
            log("! delete failed: \(error.localizedDescription)")
            return false
        }
    }

    // MARK: Restore

    @discardableResult
    public static func restore(qid: String, apply: Bool, log: (String) -> Void) -> Bool {
        let fm = FileManager.default
        let qdir = quarantineDir.appendingPathComponent(qid, isDirectory: true)
        let manifestURL = qdir.appendingPathComponent("manifest.json")
        guard let data = try? Data(contentsOf: manifestURL),
              let manifest = try? JSONSerialization.jsonObject(with: data) as? [String: String],
              let originalPath = manifest["original_path"],
              let storedPath = manifest["stored_as"] else {
            log("no manifest for \(qid); cannot restore.")
            return false
        }
        log((apply ? "[apply] " : "[dry-run] would ")
            + "restore \(storedPath) -> \(originalPath)")
        guard apply else { return true }
        do {
            let original = URL(fileURLWithPath: originalPath)
            try fm.createDirectory(at: original.deletingLastPathComponent(),
                                   withIntermediateDirectories: true)
            try fm.moveItem(at: URL(fileURLWithPath: storedPath), to: original)
            if let mode = manifest["mode"].flatMap({ Int($0, radix: 8) }) {
                try? fm.setAttributes([.posixPermissions: mode], ofItemAtPath: original.path)
            }
            try? fm.removeItem(at: qdir)
            log("restored \(originalPath)")
            return true
        } catch {
            log("! restore failed: \(error.localizedDescription)")
            return false
        }
    }

    static func timestamp() -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyyMMdd-HHmmss"
        return f.string(from: Date())
    }
}
