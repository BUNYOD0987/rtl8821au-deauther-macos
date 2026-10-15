// Control.swift: saved networks, shared service state and the local control socket used by the menu bar app.
//
// Protocol (version 1): newline delimited JSON over a Unix socket, one request line, one response line.
// The socket is group readable by `admin` only. The Wi-Fi key crossing it is the derived PMK, never a passphrase.
import Foundation
import RTL8821AU

// MARK: - Saved networks

struct SavedNetwork: Codable, Equatable {
    var ssid: String
    var pmkHex: String
    var lastChannel: Int?
}

private struct StoreFile: Codable {
    var version = 1
    var autoConnect = true
    var preferred: String?
    var networks: [SavedNetwork] = []
}

/// Persistent list of known networks, readable only by root. Every change is written atomically.
final class NetworkStore: @unchecked Sendable {
    static let defaultPath = ServicePaths.configDirectory + "/networks.json"
    let path: String
    private let lock = NSLock()
    private var file = StoreFile()

    init(path: String = NetworkStore.defaultPath) { self.path = path }

    func load() {
        lock.lock(); defer { lock.unlock() }
        guard let data = FileManager.default.contents(atPath: path) else { return }
        if let f = try? JSONDecoder().decode(StoreFile.self, from: data) {
            file = f
            file.networks.removeAll { (try? ServiceConfig.validatePMKHex($0.pmkHex)) == nil }   // drop entries with a malformed key
        } else {
            DaemonLog.write("warning: could not read \(path), starting with no saved networks")
        }
    }

    var autoConnect: Bool { lock.lock(); defer { lock.unlock() }; return file.autoConnect }
    var networks: [SavedNetwork] { lock.lock(); defer { lock.unlock() }; return file.networks }
    var preferred: String? { lock.lock(); defer { lock.unlock() }; return file.preferred }
    func network(_ ssid: String) -> SavedNetwork? { networks.first { $0.ssid == ssid } }
    var allKeys: [String] { networks.map { $0.pmkHex } }

    func setAutoConnect(_ on: Bool) { mutate { $0.autoConnect = on } }
    func setPreferred(_ ssid: String?) { mutate { $0.preferred = ssid } }
    func setLastChannel(_ ssid: String, _ channel: Int) {
        mutate { f in if let i = f.networks.firstIndex(where: { $0.ssid == ssid }) { f.networks[i].lastChannel = channel } }
    }
    func upsert(ssid: String, pmkHex: String) {
        mutate { f in
            if let i = f.networks.firstIndex(where: { $0.ssid == ssid }) { f.networks[i].pmkHex = pmkHex }
            else { f.networks.append(SavedNetwork(ssid: ssid, pmkHex: pmkHex, lastChannel: nil)) }
        }
    }
    func forget(_ ssid: String) {
        mutate { f in
            f.networks.removeAll { $0.ssid == ssid }
            if f.preferred == ssid { f.preferred = nil }
        }
    }

    private func mutate(_ change: (inout StoreFile) -> Void) {
        lock.lock(); defer { lock.unlock() }
        change(&file)
        save()
    }

    /// Temp file with mode 0600 in the same directory, then rename: the key is never world readable, not even briefly.
    private func save() {
        guard let data = try? JSONEncoder().encode(file) else { return }
        let dir = (path as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
        let temp = path + ".tmp"
        let fd = open(temp, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        guard fd >= 0 else { DaemonLog.write("warning: cannot write \(temp): \(String(cString: strerror(errno)))"); return }
        let written = data.withUnsafeBytes { write(fd, $0.baseAddress, data.count) }
        fchmod(fd, 0o600)
        close(fd)
        guard written == data.count, rename(temp, path) == 0 else {
            DaemonLog.write("warning: cannot save \(path): \(String(cString: strerror(errno)))"); unlink(temp); return
        }
        DaemonLog.setRedactor(Redactor(secrets: file.networks.flatMap { Redactor.forKey(hex: $0.pmkHex).secrets }))
    }
}

// MARK: - Shared state

/// What the supervisor is doing, plus requests from clients. All access goes through the lock.
final class ControlState: @unchecked Sendable {
    enum Phase: String { case noDongle, idle, connecting, connected, reconnecting }

    struct ConnectedInfo {
        var ssid: String, bssid: String, channel: Int, band: String
        var address: String, gateway: String, interface: String
        var since: Date
    }

    struct JoinRequest { var ssid: String; var pmkHex: String? }

    private let cond = NSCondition()
    private var dongle = false
    private var phase: Phase = .noDongle
    private var targetSSID: String?
    private var connected: ConnectedInfo?
    private var lastError: String?
    private var scanning = false
    private var scanResults: [ScanResult] = []
    private var scanTime: Date?
    private var scanRequested = false
    private var join: JoinRequest?
    private var interruptFlag: AtomicFlag?
    private var liveSignal: (() -> Int?)?
    private var lastClient = Date.distantPast
    private var verboseLogging = false
    private var forceBroadcastDHCPFlag = false
    private var pausedForDevelopment = false
    private var rejected: Set<String> = []        // networks whose key was refused, not retried until the user joins again

    // MARK: Supervisor side

    func setDongle(_ present: Bool) {
        cond.lock()
        dongle = present
        if !present { phase = .noDongle; connected = nil; liveSignal = nil }
        else if phase == .noDongle { phase = .idle }
        cond.broadcast(); cond.unlock()
    }

    func attemptStarted(ssid: String, reconnecting: Bool, interrupt: AtomicFlag) {
        cond.lock()
        phase = reconnecting ? .reconnecting : .connecting
        targetSSID = ssid; connected = nil; interruptFlag = interrupt
        cond.unlock()
    }

    func markConnected(_ info: ConnectedInfo, signal: @escaping () -> Int?) {
        cond.lock(); phase = .connected; connected = info; lastError = nil; liveSignal = signal; cond.unlock()
    }

    /// `keepReconnecting` leaves the state at "reconnecting" while the service keeps trying to get the link back.
    func attemptEnded(error: String?, credentialsRejected: Bool, keepReconnecting: Bool = false) {
        cond.lock()
        phase = !dongle ? .noDongle : (keepReconnecting ? .reconnecting : .idle)
        if let error { lastError = error }
        if credentialsRejected, let t = targetSSID { rejected.insert(t) }
        if !keepReconnecting { targetSSID = nil }
        connected = nil; liveSignal = nil; interruptFlag = nil
        cond.broadcast(); cond.unlock()
    }

    func setError(_ message: String?) { cond.lock(); lastError = message; cond.unlock() }

    func beginScan() { cond.lock(); scanning = true; scanRequested = false; cond.unlock() }
    func finishScan(_ results: [ScanResult]?) {
        cond.lock()
        scanning = false
        if let results { scanResults = results; scanTime = Date() }
        cond.broadcast(); cond.unlock()
    }

    func takeJoin() -> JoinRequest? { cond.lock(); defer { cond.unlock() }; let j = join; join = nil; return j }
    var forceBroadcastDHCP: Bool { cond.lock(); defer { cond.unlock() }; return forceBroadcastDHCPFlag }
    func setForceBroadcastDHCP(_ on: Bool) { cond.lock(); forceBroadcastDHCPFlag = on; cond.unlock() }
    var verbose: Bool { cond.lock(); defer { cond.unlock() }; return verboseLogging }
    func setVerbose(_ on: Bool) { cond.lock(); verboseLogging = on; cond.unlock() }
    var isPaused: Bool { cond.lock(); defer { cond.unlock() }; return pausedForDevelopment }
    /// Pausing ends the current connection and keeps the service off the dongle until resumed (for development tools).
    func setPaused(_ on: Bool) {
        cond.lock(); pausedForDevelopment = on; let f = on ? interruptFlag : nil; cond.broadcast(); cond.unlock()
        f?.set()
    }
    var hasJoinPending: Bool { cond.lock(); defer { cond.unlock() }; return join != nil }
    func wake() { cond.lock(); cond.broadcast(); cond.unlock() }
    var scanWanted: Bool { cond.lock(); defer { cond.unlock() }; return scanRequested }
    var scanAge: TimeInterval? { cond.lock(); defer { cond.unlock() }; return scanTime.map { Date().timeIntervalSince($0) } }
    var latestScan: [ScanResult] { cond.lock(); defer { cond.unlock() }; return scanResults }
    func isRejected(_ ssid: String) -> Bool { cond.lock(); defer { cond.unlock() }; return rejected.contains(ssid) }
    var clientRecentlySeen: Bool { cond.lock(); defer { cond.unlock() }; return Date().timeIntervalSince(lastClient) < 45 }
    var currentPhase: Phase { cond.lock(); defer { cond.unlock() }; return phase }

    /// Sleeps until something changes or `seconds` pass. Returns early when a client asks for something.
    func waitForWork(seconds: TimeInterval) {
        cond.lock(); defer { cond.unlock() }
        if join != nil || scanRequested { return }
        _ = cond.wait(until: Date().addingTimeInterval(seconds))
    }

    // MARK: Client side

    func touchClient() { cond.lock(); lastClient = Date(); cond.unlock() }

    func requestScan() {
        cond.lock(); scanRequested = true; let f = interruptFlag; cond.broadcast(); cond.unlock()
        f?.set()                                  // a scan needs the radio: end the current connection, it resumes afterwards
    }

    func requestJoin(_ request: JoinRequest) {
        cond.lock(); join = request; rejected.remove(request.ssid); lastError = nil; let f = interruptFlag; cond.broadcast(); cond.unlock()
        f?.set()
    }

    func requestDisconnect() {
        cond.lock(); join = nil; targetSSID = nil; let f = interruptFlag; cond.broadcast(); cond.unlock()
        f?.set()
    }

    func interruptIf(connectedTo ssid: String) {
        cond.lock(); let hit = targetSSID == ssid; let f = interruptFlag; cond.unlock()
        if hit { f?.set() }
    }

    func clearRejected(_ ssid: String) { cond.lock(); rejected.remove(ssid); cond.unlock() }

    struct Snapshot {
        var dongle: Bool, phase: Phase, target: String?, connected: ConnectedInfo?, lastError: String?
        var scanning: Bool, scanAge: TimeInterval?, results: [ScanResult], signal: Int?
    }

    func snapshot() -> Snapshot {
        cond.lock()
        let live = liveSignal
        let s = Snapshot(dongle: dongle, phase: phase, target: targetSSID, connected: connected, lastError: lastError,
                         scanning: scanning, scanAge: scanTime.map { Date().timeIntervalSince($0) }, results: scanResults, signal: nil)
        cond.unlock()
        var out = s
        out.signal = live?()                       // outside the lock: it reads another object
        return out
    }
}

// MARK: - The socket server

final class ControlServer: @unchecked Sendable {
    static let defaultPath = "/var/run/rtl8821au.sock"
    private let path: String
    private let state: ControlState
    private let store: NetworkStore
    private var listener: Int32 = -1

    init(path: String, state: ControlState, store: NetworkStore) {
        self.path = path; self.state = state; self.store = store
    }

    func start() throws {
        unlink(path)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ServiceError("cannot create the control socket: \(String(cString: strerror(errno)))") }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { close(fd); throw ServiceError("control socket path is too long") }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in for (i, b) in bytes.enumerated() { buf[i] = b } }
        let len = socklen_t(MemoryLayout<sockaddr_un>.size)
        let bound = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, len) } }
        guard bound == 0 else { let e = String(cString: strerror(errno)); close(fd); throw ServiceError("cannot bind \(path): \(e)") }
        // Only root and the admin group may talk to the service.
        chmod(path, 0o660)
        if let g = getgrnam("admin") { chown(path, 0, g.pointee.gr_gid) }
        guard listen(fd, 8) == 0 else { close(fd); throw ServiceError("cannot listen on \(path)") }
        listener = fd
        let t = Thread { [weak self] in self?.acceptLoop() }
        t.name = "rtlctl-control"
        t.start()
        DaemonLog.write("control socket ready at \(path)")
    }

    func stop() {
        if listener >= 0 { close(listener); listener = -1 }
        unlink(path)
    }

    private func acceptLoop() {
        while listener >= 0 {
            let client = accept(listener, nil, nil)
            if client < 0 { if errno == EINTR { continue }; return }
            var timeout = timeval(tv_sec: 3, tv_usec: 0)
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            DispatchQueue.global().async { [weak self] in self?.serve(client) }
        }
    }

    private func serve(_ client: Int32) {
        defer { close(client) }
        var line = [UInt8]()
        var byte: UInt8 = 0
        while line.count < 65536 {
            let n = read(client, &byte, 1)
            if n <= 0 { break }
            if byte == 10 { break }
            line.append(byte)
        }
        guard !line.isEmpty else { return }
        state.touchClient()
        let response: [String: Any]
        if let obj = (try? JSONSerialization.jsonObject(with: Data(line))) as? [String: Any], let cmd = obj["cmd"] as? String {
            response = handle(cmd: cmd, request: obj)
        } else {
            response = ["ok": false, "error": "malformed request"]
        }
        guard var out = try? JSONSerialization.data(withJSONObject: response) else { return }
        out.append(10)
        out.withUnsafeBytes { _ = write(client, $0.baseAddress, out.count) }
    }

    // MARK: Commands

    private func fail(_ message: String) -> [String: Any] { ["ok": false, "error": message] }

    func handle(cmd: String, request: [String: Any]) -> [String: Any] {
        switch cmd {
        case "status": return status()
        case "networks": return networks()
        case "saved":
            return ["ok": true, "networks": store.networks.map { n -> [String: Any] in
                var d: [String: Any] = ["ssid": n.ssid]
                d["lastChannel"] = n.lastChannel.map { $0 as Any } ?? NSNull()
                return d
            }]
        case "scan":
            state.requestScan()
            return ["ok": true]
        case "join":
            guard let ssid = request["ssid"] as? String, (1...32).contains(ssid.utf8.count) else { return fail("a network name of 1 to 32 bytes is required") }
            var pmk: String?
            if let hex = request["pmkHex"] as? String {
                do { try ServiceConfig.validatePMKHex(hex) } catch { return fail("\(error)") }
                pmk = hex.lowercased()
            } else if store.network(ssid) == nil {
                return fail("\"\(ssid)\" is not a saved network, a password is needed to join it")
            }
            state.requestJoin(.init(ssid: ssid, pmkHex: pmk))
            return ["ok": true]
        case "disconnect":
            store.setAutoConnect(false)
            state.requestDisconnect()
            return ["ok": true]
        case "setAutoConnect":
            guard let on = request["enabled"] as? Bool else { return fail("enabled must be true or false") }
            store.setAutoConnect(on)
            if !on { state.requestDisconnect() } else { state.touchClient() }
            return ["ok": true]
        case "forget":
            guard let ssid = request["ssid"] as? String else { return fail("ssid is required") }
            store.forget(ssid)
            state.interruptIf(connectedTo: ssid)
            return ["ok": true]
        case "setVerbose":
            guard let on = request["enabled"] as? Bool else { return fail("enabled must be true or false") }
            state.setVerbose(on)
            DaemonLog.write("verbose logging \(on ? "on" : "off") (applies from the next connection)")
            return ["ok": true]
        case "setBroadcastDHCP":                    // development: use the standard broadcast DHCP reply even on TKIP networks
            guard let on = request["enabled"] as? Bool else { return fail("enabled must be true or false") }
            state.setForceBroadcastDHCP(on)
            DaemonLog.write("broadcast DHCP replies \(on ? "forced" : "automatic") (applies from the next connection)")
            return ["ok": true]
        case "pause":
            state.setPaused(true)
            DaemonLog.write("paused: the dongle is released until resumed")
            return ["ok": true]
        case "resume":
            state.setPaused(false)
            DaemonLog.write("resumed")
            return ["ok": true]
        case "ping": return ["ok": true, "version": 1]
        default: return fail("unknown command \"\(cmd)\"")
        }
    }

    private func status() -> [String: Any] {
        let s = state.snapshot()
        var d: [String: Any] = ["ok": true, "version": 1, "state": s.phase.rawValue, "autoConnect": store.autoConnect, "scanning": s.scanning,
                                "paused": state.isPaused]
        func opt(_ v: Any?) -> Any { v ?? NSNull() }
        d["ssid"] = opt(s.connected?.ssid ?? s.target)
        d["bssid"] = opt(s.connected?.bssid)
        d["channel"] = opt(s.connected?.channel)
        d["band"] = opt(s.connected?.band)
        d["rssi"] = opt(s.signal)
        d["address"] = opt(s.connected?.address)
        d["gateway"] = opt(s.connected?.gateway)
        d["interface"] = opt(s.connected?.interface)
        d["connectedSeconds"] = opt(s.connected.map { Int(Date().timeIntervalSince($0.since)) })
        d["lastError"] = opt(s.lastError)
        switch s.phase {
        case .noDongle: d["message"] = "The dongle is not plugged in"
        case .idle: d["message"] = s.scanning ? "Scanning for networks" : "Not connected"
        case .connecting: d["message"] = "Connecting to \(s.target ?? "a network")"
        case .reconnecting: d["message"] = "Reconnecting to \(s.target ?? "the network")"
        case .connected: d["message"] = "Connected to \(s.connected?.ssid ?? "a network")"
        }
        if state.isPaused { d["message"] = "Paused: the dongle is released" }
        return d
    }

    private func networks() -> [String: Any] {
        let s = state.snapshot()
        let saved = Set(store.networks.map { $0.ssid })
        let connectedSSID = s.connected?.ssid
        let items: [[String: Any]] = s.results.map { r in
            ["ssid": r.ssid, "bssid": r.bssid, "channel": r.channel, "band": r.band, "rssi": r.rssi, "security": r.security,
             "supported": r.supported, "saved": saved.contains(r.ssid), "connected": r.ssid == connectedSSID, "hidden": false]
        }
        var d: [String: Any] = ["ok": true, "scanning": s.scanning, "results": items]
        d["scanAgeSeconds"] = s.scanAge.map { $0 as Any } ?? NSNull()
        return d
    }
}
