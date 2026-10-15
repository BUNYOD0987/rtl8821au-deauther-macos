// Options.swift: command line parsing, single instance lock, diagnostics.

import Foundation
import Darwin

enum RunMode: Equatable {
    case app
    case selftest(full: Bool)
    case dumpMenu(scenario: String?, live: Bool)
    case dryRunLogin(enable: Bool)
    case renderImages(directory: String)
    case help
    case version
}

struct OptionsError: Error { var message: String }

struct AppOptions {
    var mode: RunMode = .app
    var socketPath: String = ControlClient.defaultSocketPath
    var lockFile: String? = nil
    var quitAfter: TimeInterval? = nil
    var printMenuAfter: TimeInterval? = nil
    var verbose = false
    var agentsDirectory: String? = nil
    var scratchDirectory: String? = nil

    static let usage = """
    Dongle Wi-Fi menu bar app

    usage: DongleWiFi [options]
      --socket PATH           control socket (default: $RTL_SOCKET or /var/run/rtl8821au.sock)
      --selftest [--full]     run the checks and exit (PASS/FAIL lines, non-zero exit on failure);
                              --full also runs state changing commands and only works against the mock daemon
      --scratch-dir DIR       with --selftest: also exercise the login item against a fake launchctl in DIR
      --dump-menu [NAME]      print the menu structure for a built-in scenario and exit
                              (connected, connecting, joining, reconnecting, idle, error, nodongle, down,
                              scanning, empty, unsupported); with --live use the data from the socket
      --dry-run-login enable|disable [--agents-dir DIR]
                              print what Open at Login would do; nothing is written or run
      --render-images DIR     write PNGs of the menu bar and row icons
      --lock-file PATH        single instance lock file (default: per-user temporary directory)
      --quit-after SECONDS    quit the app after a while (for tests)
      --print-menu-after SECS run the app, then print the live menu (as built by menuWillOpen) to stdout (for tests)
      --verbose               log state changes to stderr (never request bodies)
      --version, --help
    """

    static func parse(_ arguments: [String], environment: [String: String]) -> Result<AppOptions, OptionsError> {
        var options = AppOptions()
        var socket: String? = nil
        var mode: RunMode = .app
        var full = false
        var live = false
        var scenario: String? = nil
        var wantsSelftest = false
        var wantsDump = false
        var loginAction: Bool? = nil
        var imagesDirectory: String? = nil
        var index = 1
        func value(_ name: String) -> String? {
            guard index + 1 < arguments.count else { return nil }
            index += 1
            return arguments[index]
        }
        while index < arguments.count {
            let argument = arguments[index]
            switch argument {
            case "--socket":
                guard let v = value(argument) else { return .failure(OptionsError(message: "--socket needs a path")) }
                socket = v
            case "--selftest": wantsSelftest = true
            case "--full": full = true
            case "--live": live = true
            case "--scratch-dir":
                guard let v = value(argument) else { return .failure(OptionsError(message: "--scratch-dir needs a path")) }
                options.scratchDirectory = v
            case "--dump-menu":
                wantsDump = true
                if index + 1 < arguments.count, !arguments[index + 1].hasPrefix("-") {
                    index += 1
                    scenario = arguments[index]
                }
            case "--dry-run-login":
                guard let v = value(argument), v == "enable" || v == "disable" else {
                    return .failure(OptionsError(message: "--dry-run-login needs enable or disable"))
                }
                loginAction = (v == "enable")
            case "--agents-dir":
                guard let v = value(argument) else { return .failure(OptionsError(message: "--agents-dir needs a path")) }
                options.agentsDirectory = v
            case "--render-images":
                guard let v = value(argument) else { return .failure(OptionsError(message: "--render-images needs a directory")) }
                imagesDirectory = v
            case "--lock-file":
                guard let v = value(argument) else { return .failure(OptionsError(message: "--lock-file needs a path")) }
                options.lockFile = v
            case "--quit-after":
                guard let v = value(argument), let seconds = TimeInterval(v), seconds > 0 else {
                    return .failure(OptionsError(message: "--quit-after needs a number of seconds"))
                }
                options.quitAfter = seconds
            case "--print-menu-after":
                guard let v = value(argument), let seconds = TimeInterval(v), seconds > 0 else {
                    return .failure(OptionsError(message: "--print-menu-after needs a number of seconds"))
                }
                options.printMenuAfter = seconds
            case "--verbose": options.verbose = true
            case "--version": mode = .version
            case "--help", "-h": mode = .help
            default:
                // macOS may add its own arguments (-psn_..., -NSxxx, -AppleLanguages ...). Ignore them.
                if argument.hasPrefix("-psn_") || argument.hasPrefix("-NS") || argument.hasPrefix("-Apple") {
                    if argument.hasPrefix("-NS") || argument.hasPrefix("-Apple"), index + 1 < arguments.count,
                       !arguments[index + 1].hasPrefix("-") { index += 1 }
                } else {
                    return .failure(OptionsError(message: "unknown argument \(argument)"))
                }
            }
            index += 1
        }
        if mode == .app {
            if wantsSelftest { mode = .selftest(full: full) }
            else if wantsDump { mode = .dumpMenu(scenario: scenario, live: live) }
            else if let enable = loginAction { mode = .dryRunLogin(enable: enable) }
            else if let directory = imagesDirectory { mode = .renderImages(directory: directory) }
        }
        options.mode = mode
        options.socketPath = socket ?? environment["RTL_SOCKET"].flatMap { $0.isEmpty ? nil : $0 } ?? ControlClient.defaultSocketPath
        return .success(options)
    }
}

enum Diagnostics {
    static var verbose = false

    /// Never pass request bodies or secrets here.
    static func log(_ text: @autoclosure () -> String) {
        guard verbose else { return }
        FileHandle.standardError.write(Data(("DongleWiFi: " + text() + "\n").utf8))
    }
}

enum SingleInstance {
    static func defaultLockPath() -> String {
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
        let length = confstr(_CS_DARWIN_USER_TEMP_DIR, &buffer, buffer.count)
        let directory = length > 0 ? String(cString: buffer) : NSTemporaryDirectory()
        return (directory as NSString).appendingPathComponent("com.rtl8821au.menu.lock")
    }

    /// Takes an exclusive, non-blocking lock. Returns false when another instance holds it. The
    /// descriptor is kept open for the life of the process; the kernel drops the lock on exit or
    /// crash, so a stale lock cannot lock us out.
    static func acquire(path: String) -> Bool {
        let fd = open(path, O_CREAT | O_RDWR, 0o600)
        if fd < 0 { return true }   // cannot create the lock file: do not refuse to run
        if flock(fd, LOCK_EX | LOCK_NB) != 0 {
            close(fd)
            return false
        }
        return true
    }
}
