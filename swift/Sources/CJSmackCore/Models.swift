import Foundation

/// Toolkit version, shown in the app's Activity log and by `cjsmack version`, so
/// a stale build on a Mac is obvious at a glance. Keep in step with ../VERSION.
public enum ToolVersion {
    public static let string = "1.6.4"
}

/// Severity of an indicator. High = name/cmdline/pool-port match; medium = CPU only.
public enum Severity: String, Codable, Sendable {
    case high, medium, low

    public var order: Int {
        switch self {
        case .high: return 0
        case .medium: return 1
        case .low: return 2
        }
    }
}

public enum FindingKind: String, Codable, Sendable {
    case process, network
}

/// One indicator of cryptojacking. Indicators, not proof — review before acting.
public struct Finding: Codable, Sendable {
    public var kind: FindingKind
    public var severity: Severity
    public var pid: Int?
    public var summary: String
    public var command: String?      // full process command line, if kind == .process
    public var cpuPercent: Double?
    public var remote: String?       // "host:port", if kind == .network
    public var exePath: String?      // real executable path (proc_pidpath), if known
    public var configPath: String?   // config file the process loads, if any
    public var pools: [String]?      // pool URLs parsed from that config
    public var wallet: String?       // wallet/user parsed from that config
    public var launchedByLabel: String?  // launchd job that started this process
    public var launchedByPlist: String?  // that job's plist on disk, if any
    public var reasons: [String]

    public init(kind: FindingKind, severity: Severity, pid: Int?, summary: String,
                command: String? = nil, cpuPercent: Double? = nil,
                remote: String? = nil, exePath: String? = nil,
                configPath: String? = nil, pools: [String]? = nil, wallet: String? = nil,
                launchedByLabel: String? = nil, launchedByPlist: String? = nil,
                reasons: [String]) {
        self.launchedByLabel = launchedByLabel
        self.launchedByPlist = launchedByPlist
        self.kind = kind
        self.severity = severity
        self.pid = pid
        self.summary = summary
        self.command = command
        self.cpuPercent = cpuPercent
        self.remote = remote
        self.exePath = exePath
        self.configPath = configPath
        self.pools = pools
        self.wallet = wallet
        self.reasons = reasons
    }
}

/// A full scan result for one host. Encodes to the same shape the Python tools use.
public struct ScanReport: Codable, Sendable {
    public var scannedAt: String
    public var hostname: String
    public var platform: String
    public var cpuThreshold: Double
    public var findings: [Finding]

    enum CodingKeys: String, CodingKey {
        case scannedAt = "scanned_at"
        case hostname
        case platform
        case cpuThreshold = "cpu_threshold"
        case findings
    }

    public init(scannedAt: String, hostname: String, platform: String,
                cpuThreshold: Double, findings: [Finding]) {
        self.scannedAt = scannedAt
        self.hostname = hostname
        self.platform = platform
        self.cpuThreshold = cpuThreshold
        self.findings = findings
    }
}

// MARK: - Signatures (shared by scanner and reporter)

public enum Signatures {
    /// Known miner binary / process name substrings (lowercased).
    public static let minerNames = [
        "xmrig", "minerd", "cpuminer", "cgminer", "bfgminer", "ethminer",
        "nicehash", "nbminer", "phoenixminer", "lolminer", "t-rex", "trex",
        "xmr-stak", "cryptonight", "randomx", "kryptex", "teamredminer",
        "gminer", "srbminer",
    ]

    /// Command-line fragments that suggest mining config.
    public static let cmdlineHints = [
        "stratum+tcp", "stratum+ssl", "--coin", "--algo", "randomx",
        "cryptonight", "--donate-level", "--rig-id", "--worker", "xmrpool",
        "pool.minexmr",
    ] + attackHints

    /// From the 2026 Screen Sharing attacks; sources are in KnownAttack.swift.
    /// "mds_stores" is left out because macOS has a program with that name.
    static let attackHints = [
        "c3pool", "mdx_stores", "/.config/sysmond", "update-helper/1.0", "185.182.9.153",
        "thomson-cartoons-researcher-nested",
        "46lerxknrvhb", "4auz9xnsffcp",      // start of the two published wallets
    ]

    /// Servers in those attacks. Addresses get reused, so this list will age.
    static let attackServers = [
        "185.182.9.153": "server that delivered the 2026 Screen Sharing malware",
        "57.129.119.218": "C3Pool mining server seen in the 2026 Screen Sharing attacks",
    ]

    /// Ports commonly used by mining pools.
    public static let miningPorts: Set<Int> = [
        3333, 4444, 5555, 7777, 8888, 9999, 14433, 14444, 3032, 3256,
        5730, 45560, 45700, 20535,
    ]

    /// Hostname fragments seen in well-known public pools.
    public static let poolHostHints = [
        "minexmr", "nanopool", "supportxmr", "hashvault", "moneroocean",
        "pool.", "xmrpool", "miningpool", "f2pool", "nicehash", "ethermine",
        "2miners", "herominers", "c3pool", "c3pool.org",
    ]
}

// MARK: - Shell helper

/// Runs a command and returns stdout. Never throws on a non-zero exit.
@discardableResult
public func runCommand(_ launchPath: String, _ args: [String]) -> String {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: launchPath)
    process.arguments = args
    let pipe = Pipe()
    process.standardOutput = pipe
    process.standardError = Pipe()
    do {
        try process.run()
    } catch {
        return ""
    }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    return String(data: data, encoding: .utf8) ?? ""
}
