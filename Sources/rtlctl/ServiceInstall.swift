// ServiceInstall.swift: `rtlctl install`, `uninstall` and `status`.
//
//   sudo rtlctl install [--ssid NAME [--channel N] [--default-route]] [--fw PATH] [--dry-run]
//   sudo rtlctl uninstall [--dry-run] [--keep-config]
//        rtlctl status [--dry-run]
//
// install and uninstall build a list of PlannedAction values (ServiceModel.swift). With --dry-run the
// list is printed, otherwise the very same list is executed, so the dry run shows exactly what would
// happen. The Wi-Fi passphrase is only ever read with readpassphrase() from the terminal, never from
// arguments, the environment, a pipe or a file, and only the derived key (PMK) is written to disk.
import Foundation
import RTL8821AU

// MARK: - Messages and exits

private func serviceFail(_ message: String, code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data(("rtlctl: " + message + "\n").utf8))
    exit(code)
}

private func serviceUsageFailure(_ error: Error, usage: String) -> Never {
    FileHandle.standardError.write(Data(("rtlctl: \(error)\n" + usage + "\n").utf8))
    exit(2)
}

private let installUsage = "usage: sudo rtlctl install [--ssid NAME [--channel N] [--default-route]] [--fw PATH] [--dry-run]"
private let uninstallUsage = "usage: sudo rtlctl uninstall [--dry-run] [--keep-config]"
private let statusUsage = "usage: rtlctl status [--dry-run]"

// MARK: - File operations

/// POSIX file operations for a root install. Files are written to a temporary name and renamed into
/// place, so a reader never sees half a file and a running binary is replaced by a new inode (copying
/// over a running, signed binary can get it killed).
enum FileInstaller {
    private static func errorText(_ what: String, _ path: String) -> ServiceError {
        ServiceError("\(what) \(path): \(String(cString: strerror(errno)))")
    }

    static func makeDirectory(_ path: String, mode: UInt16) throws {
        // Missing parents get the same mode. Existing parents are left alone, only the final directory is set.
        var current = ""
        let parts = path.split(separator: "/").map(String.init)
        for (index, part) in parts.enumerated() {
            current += "/" + part
            let isLast = index == parts.count - 1
            var st = stat()
            if lstat(current, &st) == 0 {
                guard st.st_mode & S_IFMT == S_IFDIR else { throw ServiceError("\(current) exists and is not a directory.") }
                if !isLast { continue }
            } else {
                guard errno == ENOENT else { throw errorText("cannot look at", current) }
                guard mkdir(current, mode_t(mode)) == 0 else { throw errorText("cannot create", current) }
            }
            guard chmod(current, mode_t(isLast ? mode : ServiceModes.directory)) == 0 else { throw errorText("cannot set the mode of", current) }
            guard chown(current, uid_t(ServiceModes.ownerUID), gid_t(ServiceModes.ownerGID)) == 0 else { throw errorText("cannot set the owner of", current) }
        }
    }

    static func atomicWrite(_ data: Data, to path: String, mode: UInt16) throws {
        let directory = (path as NSString).deletingLastPathComponent
        let name = (path as NSString).lastPathComponent
        let temporary = directory + "/." + name + ".tmp.\(getpid())"
        unlink(temporary)
        // Created 0600 so a secret is never readable by others, even for an instant.
        let fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw errorText("cannot create", temporary) }
        var finished = false
        defer { if !finished { close(fd); unlink(temporary) } }
        var offset = 0
        try data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            while offset < raw.count {
                let n = write(fd, raw.baseAddress.map { $0 + offset }, raw.count - offset)
                if n < 0 { if errno == EINTR { continue }; throw errorText("cannot write", temporary) }
                offset += n
            }
        }
        guard fchmod(fd, mode_t(mode)) == 0 else { throw errorText("cannot set the mode of", temporary) }
        guard fchown(fd, uid_t(ServiceModes.ownerUID), gid_t(ServiceModes.ownerGID)) == 0 else { throw errorText("cannot set the owner of", temporary) }
        guard fsync(fd) == 0 else { throw errorText("cannot flush", temporary) }
        guard close(fd) == 0 else { finished = true; unlink(temporary); throw errorText("cannot close", temporary) }
        finished = true
        guard rename(temporary, path) == 0 else {
            let e = errorText("cannot move into place", path)
            unlink(temporary)
            throw e
        }
    }

    static func remove(file path: String) throws {
        if unlink(path) != 0 && errno != ENOENT { throw errorText("cannot remove", path) }
    }

    static func remove(tree path: String) throws {
        var st = stat()
        guard lstat(path, &st) == 0 else { return }
        do { try FileManager.default.removeItem(atPath: path) } catch { throw ServiceError("cannot remove \(path): \(error.localizedDescription)") }
    }

    static func remove(emptyDirectory path: String) throws {
        if rmdir(path) != 0 && errno != ENOENT && errno != ENOTEMPTY && errno != EEXIST { throw errorText("cannot remove", path) }
    }
}

/// A root service must not run files that a normal user can replace. This looks at every existing
/// directory on the way to a target and reports the ones that are not root owned or are writable by
/// group or others.
enum InstallSafety {
    static func problems(forDirectory path: String) -> [String] {
        var probe = path
        while probe != "/" && !probe.isEmpty && !FileManager.default.fileExists(atPath: probe) {
            probe = (probe as NSString).deletingLastPathComponent
        }
        let resolved = URL(fileURLWithPath: probe.isEmpty ? "/" : probe).resolvingSymlinksInPath().path
        var problems: [String] = []
        var current = ""
        var stops = ["/"]
        for part in resolved.split(separator: "/") { current += "/" + part; stops.append(current) }
        for stop in stops {
            var st = stat()
            guard lstat(stop, &st) == 0, st.st_mode & S_IFMT == S_IFDIR else { continue }
            if !PathSafety.isSafeDirectory(owner: UInt32(st.st_uid), mode: UInt16(st.st_mode & 0o7777)) {
                problems.append("\(stop) is owned by uid \(st.st_uid) with mode \(ServiceModes.octal(UInt16(st.st_mode & 0o777))); a root service must not live below a directory that other users can change")
            }
        }
        return problems
    }

    static func allProblems() -> [String] {
        [ServicePaths.binaryDirectory, ServicePaths.shareDirectory, ServicePaths.configDirectory, "/Library/LaunchDaemons"]
            .flatMap { problems(forDirectory: $0) }
    }
}

// MARK: - Plan execution

private func performPlan(_ plan: [PlannedAction], payload: (PlannedPayload) throws -> Data, runner: CommandRunning) throws {
    for action in plan {
        switch action {
        case let .makeDirectory(path, mode):
            try FileInstaller.makeDirectory(path, mode: mode)
        case let .writeFile(path, mode, kind):
            try FileInstaller.atomicWrite(try payload(kind), to: path, mode: mode)
        case let .copyFile(from, to, mode):
            guard let data = FileManager.default.contents(atPath: from) else { throw ServiceError("cannot read \(from)") }
            try FileInstaller.atomicWrite(data, to: to, mode: mode)
        case let .run(argv, ignoreFailure, retries):
            var result = runner.run(argv)
            var attempt = 0
            while !result.succeeded && attempt < retries {
                attempt += 1
                Thread.sleep(forTimeInterval: 1)
                result = runner.run(argv)
            }
            if !result.succeeded && !ignoreFailure {
                let why = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
                throw ServiceError("\(argv.joined(separator: " ")) failed (status \(result.status)): \(why)")
            }
        case let .removeFile(path): try FileInstaller.remove(file: path)
        case let .removeTree(path): try FileInstaller.remove(tree: path)
        case let .removeDirectoryIfEmpty(path): try FileInstaller.remove(emptyDirectory: path)
        }
        print("  done: \(action.text)")
    }
}

private func printDryRun(_ plan: [PlannedAction]) {
    for action in plan { print("  would \(action.text)") }
}

/// The path of this running program, with symlinks resolved.
private func currentExecutablePath() -> String? {
    var size: UInt32 = 0
    _ = _NSGetExecutablePath(nil, &size)
    var buffer = [CChar](repeating: 0, count: Int(size) + 1)
    guard _NSGetExecutablePath(&buffer, &size) == 0 else { return nil }
    return URL(fileURLWithPath: String(cString: buffer)).resolvingSymlinksInPath().path
}

// MARK: - Passphrase prompt

/// A C buffer for a typed secret. It is wiped with memset_s (which the optimiser may not remove) as
/// soon as it is no longer needed and again when it is freed.
private final class SecretBuffer {
    static let capacity = 128
    private let pointer = UnsafeMutablePointer<CChar>.allocate(capacity: capacity)

    init() { pointer.initialize(repeating: 0, count: Self.capacity) }
    deinit { wipe(); pointer.deallocate() }

    func wipe() { _ = memset_s(pointer, Self.capacity, 0, Self.capacity) }
    var byteCount: Int { strlen(pointer) }
    func matches(_ other: SecretBuffer) -> Bool { strcmp(pointer, other.pointer) == 0 }
    /// The typed bytes, without creating a Swift String. The caller's array is short lived and the buffer is wiped separately.
    func bytes() -> [UInt8] { (0..<byteCount).map { UInt8(bitPattern: pointer[$0]) } }

    /// 0x02 is RPP_REQUIRE_TTY: it reads from the controlling terminal and fails without one.
    func read(prompt: String) -> Bool { readpassphrase(prompt, pointer, Self.capacity, 0x02) != nil }
}

/// Asks for the passphrase twice and returns the derived 32 byte key. Never returns the passphrase.
private func promptForPMK(ssid: String) -> [UInt8] {
    let first = SecretBuffer(), second = SecretBuffer()
    defer { first.wipe(); second.wipe() }
    guard first.read(prompt: "Wi-Fi passphrase for \"\(ssid)\" (input is hidden): ") else {
        serviceFail("install asks for the Wi-Fi passphrase and needs an interactive terminal. Run it from Terminal with sudo. Nothing was changed.")
    }
    guard second.read(prompt: "Type it again to confirm: ") else {
        serviceFail("No confirmation was entered. Nothing was changed.")
    }
    guard first.matches(second) else { serviceFail("The two entries did not match. Nothing was changed. Run the command again.") }
    if let problem = PassphrasePolicy.problem(byteCount: first.byteCount) { serviceFail(problem + " Nothing was changed.") }
    let pmk = Session.derivePMK(passphraseBytes: first.bytes(), ssid: ssid)
    return pmk
}

// MARK: - install

func runInstallCommand(_ args: [String]) -> Never {
    let options: InstallOptions
    do { options = try InstallOptions.parse(args) } catch { serviceUsageFailure(error, usage: installUsage) }

    // Validate the inputs first, also for a dry run.
    let firmwareSource = options.firmwareSource ?? ServicePaths.defaultFirmwareSource
    guard let firmware = FileManager.default.contents(atPath: firmwareSource), !firmware.isEmpty else {
        serviceFail("cannot read the firmware at \(firmwareSource). Run from the project directory or pass --fw PATH.")
    }
    guard let licenseSource = ServicePlans.licenseCandidates(firmwareSource: firmwareSource)
        .first(where: { FileManager.default.isReadableFile(atPath: $0) }) else {
        serviceFail("cannot find \(ServicePaths.licenseFileName) next to the firmware. Its licence requires the notice to be installed together with the firmware binary.")
    }
    guard let executable = currentExecutablePath() else { serviceFail("cannot determine the path of this program.") }

    let plan = ServicePlans.install(options, executableSource: executable, firmwareSource: firmwareSource, licenseSource: licenseSource)
    let unsafe = InstallSafety.allProblems()

    if options.dryRun {
        print("DRY RUN: nothing is changed, no passphrase is asked.")
        if let ssid = options.ssid {
            print("  would prompt twice for the Wi-Fi passphrase of \"\(ssid)\" (hidden, terminal only), derive the 32 byte key with PBKDF2 and store only that key")
        } else {
            print("  no network is preset: networks are added from the menu bar app, which sends only a derived key to the service")
        }
        printDryRun(plan)
        for u in unsafe { print("  problem: \(u)") }
        if geteuid() != 0 { print("  note: a real install must run as root (sudo)") }
        print("DRY RUN done: \(plan.count) steps\(unsafe.isEmpty ? "" : ", \(unsafe.count) problem(s) to fix before a real install").")
        exit(0)
    }

    guard geteuid() == 0 else {
        serviceFail("install must run as root, because it writes to /Library and /usr/local and loads a LaunchDaemon. Run:\n  sudo \(shellQuoted(executable)) install \(args.map(shellQuoted).joined(separator: " "))")
    }
    if let first = unsafe.first { serviceFail("refusing to install: \(first)") }

    var configData = Data()
    let plistData: Data
    do {
        if let ssid = options.ssid {
            let pmk = promptForPMK(ssid: ssid)
            let config = ServiceConfig(ssid: ssid, pmkHex: HexCoding.encode(pmk), channel: options.channel,
                                       defaultRoute: options.defaultRoute, firmwarePath: ServicePaths.firmware)
            configData = try config.encoded()
            plistData = try LaunchdPlist.xml(configPath: ServicePaths.configFile)
        } else {
            plistData = try LaunchdPlist.xml()
        }
    } catch { serviceFail("cannot prepare the service files: \(error)") }

    print("Installing the \(ServicePaths.label) service:")
    do {
        try performPlan(plan, payload: { kind in
            switch kind {
            case .config: return configData
            case .launchdPlist: return plistData
            }
        }, runner: ProcessRunner())
    } catch {
        serviceFail("install failed: \(error)\nThe steps above this message were done. `rtlctl uninstall` removes them.")
    }
    print("""
    Installed and started. Networks are saved by the service in \(ServicePaths.networkStore) (root only). Only derived keys are stored, never passphrases.
      status : \(ServicePaths.binary) status
      log    : tail -f \(ServicePaths.logFile)
      remove : sudo \(ServicePaths.binary) uninstall
    """)
    exit(0)
}

// MARK: - uninstall

func runUninstallCommand(_ args: [String]) -> Never {
    let options: UninstallOptions
    do { options = try UninstallOptions.parse(args) } catch { serviceUsageFailure(error, usage: uninstallUsage) }
    let plan = ServicePlans.uninstall(options)

    if options.dryRun {
        print("DRY RUN: nothing is changed.")
        printDryRun(plan)
        if options.keepConfig { print("  would keep \(ServicePaths.configFile)") }
        print("  would leave the log file \(ServicePaths.logFile) in place")
        print("DRY RUN done: \(plan.count) steps.")
        exit(0)
    }
    guard geteuid() == 0 else {
        serviceFail("uninstall must run as root. Run:\n  sudo \(shellQuoted(currentExecutablePath() ?? "rtlctl")) uninstall \(args.map(shellQuoted).joined(separator: " "))")
    }
    print("Removing the \(ServicePaths.label) service:")
    do {
        try performPlan(plan, payload: { _ in Data() }, runner: ProcessRunner())
    } catch { serviceFail("uninstall failed: \(error)") }
    print("Removed." + (options.keepConfig ? " The configuration was kept." : "") + " The log file \(ServicePaths.logFile) was left in place.")
    exit(0)
}

// MARK: - status

/// Records the commands status would run instead of running them (status --dry-run).
private final class RecordingRunner: CommandRunning {
    private(set) var commands: [[String]] = []
    func run(_ argv: [String]) -> CommandResult {
        commands.append(argv)
        return CommandResult(status: -1, output: "not run (dry run)")
    }
}

/// The last 64 KB of the log file.
private func readLogTail() -> (text: String, problem: String?) {
    guard FileManager.default.fileExists(atPath: ServicePaths.logFile) else { return ("", "no log file yet") }
    guard let handle = FileHandle(forReadingAtPath: ServicePaths.logFile) else { return ("", "cannot read the log file (try sudo)") }
    defer { try? handle.close() }
    do {
        let size = try handle.seekToEnd()
        try handle.seek(toOffset: size > 65_536 ? size - 65_536 : 0)
        let data = try handle.readToEnd() ?? Data()
        return (String(decoding: data, as: UTF8.self), nil)
    } catch { return ("", "cannot read the log file: \(error.localizedDescription)") }
}

/// Quotes an argument for the command a user is told to type.
private func shellQuoted(_ arg: String) -> String {
    let plain = arg.allSatisfy { $0.isLetter || $0.isNumber || "-_./=:@".contains($0) }
    return plain && !arg.isEmpty ? arg : "'" + arg.replacingOccurrences(of: "'", with: "'\\''") + "'"
}

func runStatusCommand(_ args: [String]) -> Never {
    let options: StatusOptions
    do { options = try StatusOptions.parse(args) } catch { serviceUsageFailure(error, usage: statusUsage) }

    var report = StatusReport()
    let fm = FileManager.default
    report.plistExists = fm.fileExists(atPath: ServicePaths.plist)
    report.configExists = fm.fileExists(atPath: ServicePaths.configFile)
    if report.configExists {
        if let data = fm.contents(atPath: ServicePaths.configFile) {
            do { report.config = try ServiceConfig.decode(data) } catch { report.configProblem = "\(error)" }
        } else {
            report.configProblem = "cannot be read (it is root only, try sudo)"
        }
    }

    let recorder = RecordingRunner()
    let runner: CommandRunning = options.dryRun ? recorder : ProcessRunner()

    let launchctl = runner.run([ServicePaths.launchctl, "print", ServicePaths.serviceTarget])
    if launchctl.succeeded { report.launchctl = LaunchctlSummary.parse(launchctl.output) }
    else if options.dryRun { report.launchctlProblem = launchctl.output }
    else {
        let line = launchctl.output.split(separator: "\n").first.map(String.init) ?? "no output"
        report.launchctlProblem = "not loaded or not visible (\(line))"
    }

    report.dongleCheck = options.dryRun ? "not checked (dry run)" : (RTL8821AU.isPresent() ? "present (USB 2357:0120)" : "not present")

    let log = readLogTail()
    report.logLines = LogTail.lastLines(log.text, count: 15)
    report.logProblem = log.problem
    report.leasedAddress = LogTail.lastTunnelAddress(in: LogTail.lastLines(log.text, count: 2000))

    let ifconfig = runner.run([ServicePaths.ifconfig])
    if ifconfig.succeeded { report.tunnels = IfconfigParser.tunnelInterfaces(ifconfig.output) }

    if options.dryRun {
        print("DRY RUN: only files are read, nothing is executed.")
        for c in recorder.commands { print("  would run \(c.joined(separator: " "))") }
        print("  would check RTL8821AU.isPresent() (a USB registry lookup, the dongle is not opened)")
    }
    for line in report.render() { print(line) }
    exit(0)
}
