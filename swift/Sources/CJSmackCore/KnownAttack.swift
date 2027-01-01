import Foundation

/// Names published for the 2026 Screen Sharing attacks (CVE-2026-65400), where
/// two rival groups installed Monero miners. Sources:
///  - WithSecure, "No honour among cryptojackers" (file names, labels, servers)
///    https://www.withsecure.com/en/resources-hub/w-labs/macos-cryptojacking-via-screensharing-rce/
///  - Status CI-host postmortem, https://discuss.status.app/t/6741
///  - MacRumors victim report, https://forums.macrumors.com/threads/2489230/
/// Command-line fragments and server addresses are in Signatures (Models.swift).
enum KnownAttack {

    /// launchd labels the attackers used. None is a label macOS itself ships.
    static let launchdLabels: Set<String> = [
        "com.apple.metadata.fetch", "com.apple.metadata.fetch2",
        "com.apple.metadata.syncagent", "com.apple.metadata.sync",
        "com.apple.xprotectservice", "com.apple.update.helper",
        "com.apple.mdx.stores", "com.apple.mds.stores",
        "com.apple.mdworker.sync4", "com.apple.mdworker.interval4",
        "com.apple.backupd.service",
        "com.apple.zzsshd",               // a second SSH server that lets root log in
        "com.xmr.miner", "com.navi.pf5900",
    ]

    /// Exact label, or the label plus the per-host id one of them carries
    /// ("com.apple.metadata.fetch2.<id>"). Finder's " 2" copy suffix is ignored.
    static func isLabel(_ label: String) -> Bool {
        let low = Persistence.baseName(label).lowercased()
        return launchdLabels.contains(low) || low.hasPrefix("com.apple.metadata.fetch2.")
    }

    /// Miner files and folders in root's home.
    static let rootPaths = [
        "/private/var/root/.mds", "/private/var/root/.mdx",
        "/private/var/root/.config/sysmond", "/private/var/root/.config/sysmond.log",
        "/private/var/root/xmrig",
    ]

    /// Where the remote-control implant was to be installed. The names are plain
    /// enough that other software could use them, so signed files are only listed.
    static let implantPaths = ["syncagent", "XprotectService", "mdsync", "updagent"]
        .map { "/usr/local/libexec/\($0)" }
}

extension Persistence {

    /// Files and folders at the exact places the attackers used.
    static func scanKnownAttackFiles() -> [Item] {
        let fm = FileManager.default
        var out: [Item] = []
        for path in KnownAttack.rootPaths + KnownAttack.implantPaths where fm.fileExists(atPath: path) {
            var severity: Severity = .high
            var reasons = ["at a location used in the 2026 Screen Sharing attacks (CVE-2026-65400)"]
            if KnownAttack.implantPaths.contains(path), let who = signingInfo(path).authority {
                severity = .medium
                reasons.append("but signed by \(who) — check by hand")
            }
            let script = scriptEvidence(forPath: path)
            out.append(Item(
                kind: .stash, label: path, path: path, program: nil,
                detail: "\(path)  (\(timestampText(path)))", severity: severity,
                appleSigned: false, removable: true, reasons: reasons,
                scriptPath: script?.0, scriptSHA256: script?.1, scriptPreview: script?.2))
        }
        return out
    }

    // MARK: login hooks

    /// A LoginHook runs as root every time someone logs in. It is an old setting
    /// that macOS still obeys and hardly anything legitimate uses. Files named
    /// "com.apple.loginwindow 2.plist" are copies the attackers left behind.
    static func scanLoginHooks() -> [Item] {
        let fm = FileManager.default
        var out: [Item] = []
        for dir in ["/private/var/root/Library/Preferences", "/Library/Preferences"] {
            for name in ((try? fm.contentsOfDirectory(atPath: dir)) ?? []).sorted()
            where name.hasPrefix("com.apple.loginwindow") && name.hasSuffix(".plist") {
                let path = "\(dir)/\(name)"
                guard let data = fm.contents(atPath: path),
                      let prefs = (try? PropertyListSerialization.propertyList(from: data, format: nil))
                        as? [String: Any] else { continue }
                for key in ["LoginHook", "LogoutHook"] {
                    guard let hook = prefs[key] as? String, !hook.isEmpty else { continue }
                    let text = fileLines(hook) ?? []
                    let bad = lineRunsPayload(hook) || inSuspiciousLocation(hook)
                        || text.contains { !$0.hasPrefix("#") && lineRunsPayload($0) }
                    let script = bad ? scriptEvidence(forPath: hook) : nil
                    out.append(Item(
                        kind: .loginHook, label: "\(path) \(key)", path: path, program: hook,
                        detail: "\(key) = \(hook)", severity: bad ? .high : .medium,
                        appleSigned: false, removable: true,
                        reasons: ["runs as root at every \(key == "LoginHook" ? "login" : "logout")",
                                  bad ? "starts a hidden file or miner"
                                      : "no sign of the miner in it — check by hand"],
                        sourceFile: path, sourceLines: [key],
                        scriptPath: script?.0, scriptSHA256: script?.1, scriptPreview: script?.2))
                }
            }
        }
        return out
    }

    /// Removes only the hook setting, because the file also holds ordinary login
    /// window preferences. A copy of the file is saved first. Stray " 2" copies
    /// aren't live settings, so those are quarantined whole.
    static func removeLoginHook(_ item: Item, apply: Bool, delete: Bool,
                                log: (String) -> Void) -> Outcome {
        guard let path = item.sourceFile, let key = item.sourceLines?.first else {
            return Outcome(item: item, acted: false, note: "nothing to remove")
        }
        quarantinePayload(item, apply: apply, delete: delete, log: log)
        guard path.hasSuffix("/com.apple.loginwindow.plist") else {
            return quarantineBacking(item, apply: apply, delete: delete, log: log)
        }
        let saved = Responder.saveEvidence(paths: [path], apply: apply, log: log)
        log((apply ? "[apply] " : "[dry-run] would ") + "remove \(key) from \(path)")
        guard apply else { return Outcome(item: item, acted: false, note: "dry-run") }
        // `defaults` rather than editing the file: macOS caches preferences.
        let domain = String(path.dropLast(".plist".count))
        guard saved.map({ FileManager.default.fileExists(atPath: $0.path) }) == true,
              runStatus("/usr/bin/defaults", ["delete", domain, key]) == 0 else {
            log("! could not remove \(key) from \(path) (run with admin rights).")
            return Outcome(item: item, acted: false, note: "login hook NOT removed")
        }
        return Outcome(item: item, acted: true, note: "login hook removed")
    }
}
