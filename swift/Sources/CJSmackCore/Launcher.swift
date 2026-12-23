import Foundation

/// Resolves the launchd job that started (and keeps respawning) a process, and
/// enumerates in-memory launchd jobs that have no healthy on-disk plist.
public enum Launcher {

    /// (label, plist path, program) of the launchd job behind a pid, best-effort.
    /// Uses `launchctl procinfo`; richer when run as root.
    public static func forProcess(pid: Int) -> (label: String?, plist: String?, program: String?) {
        let out = runCommandCombined("/bin/launchctl", ["procinfo", String(pid)])
        var label: String?
        var plist: String?
        var program: String?
        for raw in out.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if plist == nil, let r = line.range(of: "/[^ \t\"]*\\.plist", options: .regularExpression) {
                plist = String(line[r])
            }
            if program == nil, line.hasPrefix("program path = ") {
                program = String(line.dropFirst("program path = ".count))
            }
            if label == nil {
                for key in ["service = ", "service name = ", "label = "] where line.hasPrefix(key) {
                    label = String(line.dropFirst(key.count)).trimmingCharacters(in: .whitespaces)
                    break
                }
            }
        }
        if label == nil, let plist {
            label = (plist as NSString).lastPathComponent.replacingOccurrences(of: ".plist", with: "")
        }
        return (label, plist, program)
    }

    /// In-memory jobs from `launchctl list`: (pid, label). pid nil when not running.
    public static func listJobs() -> [(pid: Int?, label: String)] {
        let out = runCommand("/bin/launchctl", ["list"])
        var jobs: [(Int?, String)] = []
        for line in out.split(separator: "\n").dropFirst() {   // header: PID Status Label
            let cols = line.split(separator: "\t", omittingEmptySubsequences: false)
            guard cols.count >= 3 else { continue }
            let pid = Int(cols[0].trimmingCharacters(in: .whitespaces))
            let label = cols[2].trimmingCharacters(in: .whitespaces)
            if !label.isEmpty { jobs.append((pid, label)) }
        }
        return jobs
    }

    /// (plist path, program, args) for a job, trying system then the gui domain.
    public static func printJob(label: String) -> (plist: String?, program: String?, args: [String]) {
        for domain in ["system/\(label)", "gui/\(getuid())/\(label)"] {
            let out = runCommandCombined("/bin/launchctl", ["print", domain])
            if out.isEmpty || out.lowercased().contains("could not find service") { continue }
            var plist: String?
            var program: String?
            var args: [String] = []
            var inArgs = false
            for raw in out.split(separator: "\n") {
                let line = raw.trimmingCharacters(in: .whitespaces)
                if plist == nil, let r = line.range(of: "/[^ \t\"]*\\.plist", options: .regularExpression) {
                    plist = String(line[r])
                }
                if line.hasPrefix("program = ") { program = String(line.dropFirst("program = ".count)) }
                if line.hasPrefix("arguments = {") { inArgs = true; continue }
                if inArgs {
                    if line == "}" { inArgs = false }
                    else { args.append(line) }
                }
            }
            // launchctl print often omits `program =` and only lists arguments;
            // fall back to the first argument as the program, then drop it from args.
            if program == nil, let first = args.first { program = first; args = Array(args.dropFirst()) }
            if plist != nil || program != nil || !args.isEmpty { return (plist, program, args) }
        }
        return (nil, nil, [])
    }
}
