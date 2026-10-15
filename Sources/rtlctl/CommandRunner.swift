// CommandRunner.swift: runs one external program and captures its output. Foundation only, so the
// route and install logic can be tested with a fake runner instead of touching the system.
import Foundation

struct CommandResult: Equatable {
    /// Exit status, or -1 when the program could not be started or was killed after a timeout.
    var status: Int32
    /// Standard output and standard error together.
    var output: String
    var succeeded: Bool { status == 0 }
}

protocol CommandRunning {
    /// `argv[0]` is the absolute path of the program.
    func run(_ argv: [String]) -> CommandResult
}

/// Collects the bytes a reader thread produces.
private final class OutputBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    func set(_ d: Data) { lock.lock(); data = d; lock.unlock() }
    func get() -> Data { lock.lock(); defer { lock.unlock() }; return data }
}

final class ProcessRunner: CommandRunning {
    let timeout: TimeInterval
    init(timeout: TimeInterval = 20) { self.timeout = timeout }

    func run(_ argv: [String]) -> CommandResult {
        guard let program = argv.first else { return CommandResult(status: -1, output: "no command given") }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: program)
        process.arguments = Array(argv.dropFirst())
        // A fixed environment: the daemon runs under launchd with almost none, and the messages that
        // callers look for ("not in table") should not depend on the user's locale.
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"]
        process.standardInput = FileHandle.nullDevice
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe

        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }
        do { try process.run() } catch {
            return CommandResult(status: -1, output: "cannot run \(program): \(error)")
        }
        // Read while the program runs so a large output can never fill the pipe and block it.
        let box = OutputBox()
        let readerDone = DispatchSemaphore(value: 0)
        let reader = pipe.fileHandleForReading
        DispatchQueue.global().async {
            box.set(reader.readDataToEndOfFile())
            readerDone.signal()
        }
        var timedOut = false
        if exited.wait(timeout: .now() + timeout) == .timedOut {
            timedOut = true
            process.terminate()
            if exited.wait(timeout: .now() + 2) == .timedOut { kill(process.processIdentifier, SIGKILL); _ = exited.wait(timeout: .now() + 2) }
        }
        _ = readerDone.wait(timeout: .now() + 2)
        var text = String(decoding: box.get(), as: UTF8.self)
        if timedOut { text += "\n(\(program) did not finish within \(Int(timeout)) s and was stopped)" }
        return CommandResult(status: timedOut ? -1 : process.terminationStatus, output: text)
    }
}
