import Foundation

/// Which threats the user ticked in the app. The app writes this to a temp file
/// and passes `--select FILE` to the admin-elevated CLI, which then acts ONLY
/// on items whose `selectionKey` is listed. Keys are stable across the user's
/// scan and the root re-scan (pid for processes, launchd label for jobs).
public struct Selection: Codable, Sendable {
    public var findings: [String]
    public var hooks: [String]

    public init(findings: [String], hooks: [String]) {
        self.findings = findings
        self.hooks = hooks
    }

    public var isEmpty: Bool { findings.isEmpty && hooks.isEmpty }

    public func includes(_ f: Finding) -> Bool { findings.contains(f.selectionKey) }
    public func includes(_ h: Persistence.Item) -> Bool { hooks.contains(h.selectionKey) }

    public static func load(_ path: String) -> Selection? {
        guard let d = FileManager.default.contents(atPath: path) else { return nil }
        return try? JSONDecoder().decode(Selection.self, from: d)
    }

    /// Writes the selection to a fresh temp file and returns its path.
    public func writeTemp() -> String? {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("cjsmack-selection-\(UUID().uuidString).json")
        guard let d = try? JSONEncoder().encode(self),
              (try? d.write(to: url, options: .atomic)) != nil else { return nil }
        return url.path
    }
}

extension Finding {
    /// Stable id for selection: the pid when there is one, else the summary.
    public var selectionKey: String {
        if let pid { return "\(kind.rawValue)|pid:\(pid)" }
        return "\(kind.rawValue)|\(summary)"
    }
}

extension Persistence.Item {
    /// Stable id for selection: the launchd label when there is one (unique per
    /// domain, and the same whether scanned as the user or as root), else the
    /// backing file plus the exact line/command.
    public var selectionKey: String {
        // Every line of one crontab has the same label, so add the line itself.
        if kind == .cron { return "\(kind.rawValue)|\(label ?? "")|\(detail)" }
        // Two accounts can hold an agent with the same label.
        if kind == .userAgent, let path { return "\(kind.rawValue)|\(path)" }
        if let label, !label.isEmpty { return "\(kind.rawValue)|label:\(label)" }
        return "\(kind.rawValue)|\(path ?? "")|\(detail)"
    }
}
