// LoginItem.swift: "Open at Login" through a per-user LaunchAgent.
//
// Enabled means the file ~/Library/LaunchAgents/com.rtl8821au.menu.plist exists. Enabling writes
// the plist (made with PropertyListSerialization) and loads it with
//   /bin/launchctl bootstrap gui/<uid> <plist>
// Disabling unloads it with `launchctl bootout gui/<uid> <plist>` and deletes the file.
// With dryRun set nothing is written and launchctl is never run; the steps are only reported.

import Foundation
import Darwin

struct LoginItem {
    static let label = "com.rtl8821au.menu"
    static let launchctlPath = "/bin/launchctl"

    var agentsDirectory: String
    var executablePath: String
    var uid: uid_t
    var dryRun: Bool
    /// Overridable only so the self test can point it at a recording stand-in inside a scratch
    /// directory. The app itself always uses /bin/launchctl.
    var launchctlPath: String

    init(agentsDirectory: String? = nil, executablePath: String? = nil, uid: uid_t = getuid(), dryRun: Bool = false,
         launchctlPath: String = LoginItem.launchctlPath) {
        self.agentsDirectory = agentsDirectory ?? (NSHomeDirectory() + "/Library/LaunchAgents")
        self.executablePath = executablePath ?? LoginItem.currentExecutablePath()
        self.uid = uid
        self.dryRun = dryRun
        self.launchctlPath = launchctlPath
    }

    var plistPath: String { agentsDirectory + "/" + LoginItem.label + ".plist" }
    var domainTarget: String { "gui/\(uid)" }

    /// Toggle state: whether the LaunchAgent file exists.
    var isEnabled: Bool { FileManager.default.fileExists(atPath: plistPath) }

    struct Outcome: Equatable {
        /// Human readable steps taken (or, in a dry run, that would be taken).
        var steps: [String] = []
        /// Set when the file change succeeded but launchctl failed. The setting still takes effect at
        /// the next login.
        var warning: String? = nil
    }

    enum Failure: Error { case write(String) }

    func plistDictionary() -> [String: Any] {
        [
            "Label": LoginItem.label,
            "ProgramArguments": [executablePath],
            "RunAtLoad": true,
            "KeepAlive": false,
            "ProcessType": "Interactive",
        ]
    }

    func plistData() throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: plistDictionary(), format: .xml, options: 0)
    }

    func enable() throws -> Outcome {
        var outcome = Outcome()
        let data = try plistData()
        let bootstrap = ["bootstrap", domainTarget, plistPath]
        if dryRun {
            outcome.steps = ["would write \(plistPath) (\(data.count) bytes)",
                             "would run \(launchctlPath) \(bootstrap.joined(separator: " "))"]
            return outcome
        }
        do {
            try FileManager.default.createDirectory(atPath: agentsDirectory, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o755])
            try data.write(to: URL(fileURLWithPath: plistPath), options: .atomic)
            _ = chmod(plistPath, 0o644)
        } catch {
            throw Failure.write("Could not write \(plistPath): \(error.localizedDescription)")
        }
        outcome.steps.append("wrote \(plistPath)")
        var result = run(bootstrap)
        if result.status != 0 {
            // Possibly an older copy is still loaded. Unload it and try once more.
            _ = run(["bootout", domainTarget, plistPath])
            result = run(bootstrap)
        }
        outcome.steps.append("launchctl \(bootstrap.joined(separator: " ")) exited \(result.status)")
        if result.status != 0 {
            outcome.warning = "launchctl could not load the login item (\(result.output.trimmingCharacters(in: .whitespacesAndNewlines))). It will start at your next login."
        }
        return outcome
    }

    func disable() throws -> Outcome {
        var outcome = Outcome()
        let bootout = ["bootout", domainTarget, plistPath]
        // When this very process was started by the agent, bootout would terminate it. Skip the
        // unload then: with the plist removed the agent no longer starts at the next login.
        let startedByAgent = ProcessInfo.processInfo.environment["XPC_SERVICE_NAME"] == LoginItem.label
        if dryRun {
            outcome.steps = startedByAgent
                ? ["would skip launchctl bootout (this process was started by the agent)"]
                : ["would run \(launchctlPath) \(bootout.joined(separator: " "))"]
            outcome.steps.append("would delete \(plistPath)")
            return outcome
        }
        if startedByAgent {
            outcome.steps.append("skipped launchctl bootout (this process was started by the agent)")
        } else if FileManager.default.fileExists(atPath: plistPath) {
            let result = run(bootout)
            outcome.steps.append("launchctl \(bootout.joined(separator: " ")) exited \(result.status)")
        }
        do {
            if FileManager.default.fileExists(atPath: plistPath) { try FileManager.default.removeItem(atPath: plistPath) }
            outcome.steps.append("deleted \(plistPath)")
        } catch {
            throw Failure.write("Could not delete \(plistPath): \(error.localizedDescription)")
        }
        return outcome
    }

    private func run(_ arguments: [String]) -> (status: Int32, output: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: launchctlPath)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        do { try process.run() } catch { return (-1, "could not run launchctl: \(error.localizedDescription)") }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    /// Absolute path of the running executable with symlinks resolved.
    static func currentExecutablePath() -> String {
        var size: UInt32 = 0
        _NSGetExecutablePath(nil, &size)
        var buffer = [CChar](repeating: 0, count: Int(size) + 1)
        if _NSGetExecutablePath(&buffer, &size) == 0 {
            return URL(fileURLWithPath: String(cString: buffer)).resolvingSymlinksInPath().path
        }
        return URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL.path
    }
}
