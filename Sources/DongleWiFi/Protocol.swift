// Protocol.swift: the control protocol (version 1) spoken with the root Wi-Fi service.
//
// The service listens on a Unix domain stream socket and speaks newline-delimited JSON: the client
// writes one JSON object plus "\n" and reads one JSON object line back. This file holds
//   * tolerant parsing helpers (unknown fields are ignored, missing optional fields are fine,
//     wrongly typed fields degrade to "absent" instead of failing),
//   * the model types for status, scan results and saved networks,
//   * ControlClient, a small blocking POSIX socket client with a hard 3 second deadline.
// Nothing here logs request bodies, because a join request carries key material.

import Foundation
import Darwin

// MARK: - Errors

enum ControlError: Error, Equatable {
    /// Could not connect at all: the service is not running (or the path is wrong).
    case unreachable(String)
    /// Connected but the service did not answer within the deadline.
    case timeout
    /// A socket level error after connecting.
    case io(String)
    /// The service answered with something that is not a valid response object.
    case badResponse(String)
    /// The service answered {"ok": false, "error": "..."}.
    case service(String)

    var message: String {
        switch self {
        case .unreachable(let why): return "The Wi-Fi service is not running (\(why))."
        case .timeout: return "The Wi-Fi service did not answer in time."
        case .io(let why): return "Communication with the Wi-Fi service failed (\(why))."
        case .badResponse(let why): return "The Wi-Fi service sent an unexpected reply (\(why))."
        case .service(let text): return text
        }
    }
}

// MARK: - Tolerant JSON accessors

enum JSONField {
    static func string(_ value: Any?) -> String? {
        guard let s = value as? String else { return nil }
        return s
    }

    /// A string that is present and not empty. The service uses null or "" for "not applicable".
    static func text(_ value: Any?) -> String? {
        guard let s = string(value), !s.isEmpty else { return nil }
        return s
    }

    static func int(_ value: Any?) -> Int? {
        if let number = value as? NSNumber {
            if CFGetTypeID(number) == CFBooleanGetTypeID() { return nil }
            let d = number.doubleValue
            guard d.isFinite, abs(d) < 1e12 else { return nil }
            return Int(d.rounded(.towardZero))
        }
        if let s = value as? String, let i = Int(s.trimmingCharacters(in: .whitespaces)) { return i }
        return nil
    }

    static func double(_ value: Any?) -> Double? {
        if let number = value as? NSNumber {
            if CFGetTypeID(number) == CFBooleanGetTypeID() { return nil }
            let d = number.doubleValue
            return d.isFinite ? d : nil
        }
        if let s = value as? String, let d = Double(s.trimmingCharacters(in: .whitespaces)), d.isFinite { return d }
        return nil
    }

    static func bool(_ value: Any?) -> Bool? {
        if let number = value as? NSNumber { return number.boolValue }
        if let s = value as? String {
            switch s.lowercased() {
            case "true", "yes", "1": return true
            case "false", "no", "0": return false
            default: return nil
            }
        }
        return nil
    }
}

// MARK: - Models

enum ServiceState: Equatable {
    case noDongle, idle, connecting, connected, reconnecting
    case unknown(String)

    init(raw: String?) {
        switch raw {
        case "noDongle": self = .noDongle
        case "idle": self = .idle
        case "connecting": self = .connecting
        case "connected": self = .connected
        case "reconnecting": self = .reconnecting
        default: self = .unknown(raw ?? "")
        }
    }
}

struct ServiceStatus: Equatable {
    var version: Int?
    var state: ServiceState
    var message: String
    var ssid: String?
    var bssid: String?
    var channel: Int?
    var band: String?
    var rssi: Int?
    var address: String?
    var gateway: String?
    var interface: String?
    var connectedSeconds: Int?
    var autoConnect: Bool
    var scanning: Bool
    var lastError: String?
    /// Set only by the mock daemon. Lets `--selftest --full` refuse to run state changing
    /// commands against a real service.
    var isMock: Bool

    init(json: [String: Any]) {
        version = JSONField.int(json["version"])
        state = ServiceState(raw: JSONField.string(json["state"]))
        message = JSONField.string(json["message"]) ?? ""
        ssid = JSONField.text(json["ssid"])
        bssid = JSONField.text(json["bssid"])
        channel = JSONField.int(json["channel"])
        band = JSONField.text(json["band"])
        rssi = JSONField.int(json["rssi"])
        address = JSONField.text(json["address"])
        gateway = JSONField.text(json["gateway"])
        interface = JSONField.text(json["interface"])
        connectedSeconds = JSONField.int(json["connectedSeconds"])
        autoConnect = JSONField.bool(json["autoConnect"]) ?? false
        scanning = JSONField.bool(json["scanning"]) ?? false
        lastError = JSONField.text(json["lastError"])
        isMock = JSONField.bool(json["mock"]) ?? false
    }

    init(state: ServiceState, message: String = "", ssid: String? = nil, bssid: String? = nil,
         channel: Int? = nil, band: String? = nil, rssi: Int? = nil, address: String? = nil,
         gateway: String? = nil, interface: String? = nil, connectedSeconds: Int? = nil,
         autoConnect: Bool = true, scanning: Bool = false, lastError: String? = nil) {
        self.version = 1
        self.state = state
        self.message = message
        self.ssid = ssid
        self.bssid = bssid
        self.channel = channel
        self.band = band
        self.rssi = rssi
        self.address = address
        self.gateway = gateway
        self.interface = interface
        self.connectedSeconds = connectedSeconds
        self.autoConnect = autoConnect
        self.scanning = scanning
        self.lastError = lastError
        self.isMock = false
    }
}

struct ScanResult: Equatable {
    var ssid: String
    var bssid: String?
    var channel: Int?
    var band: String?
    var rssi: Int?
    var security: String
    var supported: Bool
    var saved: Bool
    var connected: Bool

    /// Returns nil for entries that cannot be shown: no SSID (hidden networks come with an empty
    /// ssid) or an explicit hidden flag.
    init?(json: [String: Any]) {
        guard let ssid = JSONField.text(json["ssid"]) else { return nil }
        if JSONField.bool(json["hidden"]) == true { return nil }
        self.ssid = ssid
        bssid = JSONField.text(json["bssid"])
        channel = JSONField.int(json["channel"])
        band = JSONField.text(json["band"])
        rssi = JSONField.int(json["rssi"])
        security = JSONField.string(json["security"]) ?? ""
        supported = JSONField.bool(json["supported"]) ?? true
        saved = JSONField.bool(json["saved"]) ?? false
        connected = JSONField.bool(json["connected"]) ?? false
    }

    init(ssid: String, bssid: String? = nil, channel: Int? = nil, band: String? = nil, rssi: Int? = nil,
         security: String = "WPA2-PSK", supported: Bool = true, saved: Bool = false, connected: Bool = false) {
        self.ssid = ssid
        self.bssid = bssid
        self.channel = channel
        self.band = band
        self.rssi = rssi
        self.security = security
        self.supported = supported
        self.saved = saved
        self.connected = connected
    }
}

struct NetworksReply: Equatable {
    var scanning: Bool
    var scanAgeSeconds: Double?
    var results: [ScanResult]

    init(json: [String: Any]) {
        scanning = JSONField.bool(json["scanning"]) ?? false
        scanAgeSeconds = JSONField.double(json["scanAgeSeconds"])
        var seen = Set<String>()
        var list: [ScanResult] = []
        if let array = json["results"] as? [Any] {
            for element in array {
                guard let dict = element as? [String: Any], let result = ScanResult(json: dict) else { continue }
                if seen.insert(result.ssid).inserted { list.append(result) }
            }
        }
        results = list
    }

    init(scanning: Bool, scanAgeSeconds: Double? = nil, results: [ScanResult]) {
        self.scanning = scanning
        self.scanAgeSeconds = scanAgeSeconds
        self.results = results
    }
}

struct SavedNetwork: Equatable {
    var ssid: String
    var lastChannel: Int?

    static func parseList(json: [String: Any]) -> [SavedNetwork] {
        var seen = Set<String>()
        var list: [SavedNetwork] = []
        guard let array = json["networks"] as? [Any] else { return [] }
        for element in array {
            guard let dict = element as? [String: Any], let ssid = JSONField.text(dict["ssid"]) else { continue }
            if seen.insert(ssid).inserted { list.append(SavedNetwork(ssid: ssid, lastChannel: JSONField.int(dict["lastChannel"]))) }
        }
        return list
    }
}

// MARK: - Client

/// Blocking client. Opens a fresh connection per request and closes it afterwards. Call it from a
/// background queue, never from the main thread.
struct ControlClient {
    static let defaultSocketPath = "/var/run/rtl8821au.sock"
    static let maxResponseBytes = 4 * 1024 * 1024

    var socketPath: String
    var timeout: TimeInterval = 3.0

    init(socketPath: String, timeout: TimeInterval = 3.0) {
        self.socketPath = socketPath
        self.timeout = timeout
    }

    // Typed commands

    func status() throws -> ServiceStatus {
        ServiceStatus(json: try request(["cmd": "status"]))
    }

    func networks() throws -> NetworksReply {
        NetworksReply(json: try request(["cmd": "networks"]))
    }

    func saved() throws -> [SavedNetwork] {
        SavedNetwork.parseList(json: try request(["cmd": "saved"]))
    }

    func scan() throws { _ = try request(["cmd": "scan"]) }
    func disconnect() throws { _ = try request(["cmd": "disconnect"]) }
    func setAutoConnect(_ enabled: Bool) throws { _ = try request(["cmd": "setAutoConnect", "enabled": enabled]) }
    func forget(ssid: String) throws { _ = try request(["cmd": "forget", "ssid": ssid]) }

    /// `pmkHex` nil joins an already saved network.
    func join(ssid: String, pmkHex: String?) throws {
        var body: [String: Any] = ["cmd": "join", "ssid": ssid]
        if let pmkHex = pmkHex { body["pmkHex"] = pmkHex }
        _ = try request(body)
    }

    // Transport

    /// Sends one request object and returns the response object. Throws `.service` when the
    /// service answers ok:false.
    func request(_ body: [String: Any]) throws -> [String: Any] {
        guard JSONSerialization.isValidJSONObject(body),
              var line = try? JSONSerialization.data(withJSONObject: body, options: [.sortedKeys]) else {
            throw ControlError.badResponse("request could not be encoded")
        }
        line.append(0x0A)
        // The connect and the exchange each get their own full timeout.
        let fd = try connectSocket(deadline: Date().addingTimeInterval(timeout))
        defer { close(fd) }
        let deadline = Date().addingTimeInterval(timeout)
        try writeAll(fd, line, deadline: deadline)
        let reply = try readLine(fd, deadline: deadline)
        return try ControlClient.parseResponse(reply)
    }

    /// Parses one response line. Pure, so it is covered by the self test with malformed input.
    static func parseResponse(_ data: Data) throws -> [String: Any] {
        let object: Any
        do {
            object = try JSONSerialization.jsonObject(with: data, options: [])
        } catch {
            throw ControlError.badResponse("not valid JSON")
        }
        guard let dict = object as? [String: Any] else { throw ControlError.badResponse("not a JSON object") }
        guard let ok = JSONField.bool(dict["ok"]) else { throw ControlError.badResponse("no ok field") }
        if !ok { throw ControlError.service(JSONField.text(dict["error"]) ?? "The service reported an error.") }
        return dict
    }

    private func connectSocket(deadline: Date) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ControlError.unreachable(String(cString: strerror(errno))) }
        var ok = false
        defer { if !ok { close(fd) } }

        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8CString)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        guard pathBytes.count <= capacity else {
            throw ControlError.unreachable("socket path is longer than \(capacity - 1) bytes")
        }
        withUnsafeMutableBytes(of: &address.sun_path) { raw in
            for (index, byte) in pathBytes.enumerated() { raw[index] = UInt8(bitPattern: byte) }
        }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

        while true {
            let result = withUnsafePointer(to: &address) { pointer -> Int32 in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            if result == 0 { break }
            let code = errno
            if code == EINTR { continue }
            if code == EISCONN { break }
            if code == EINPROGRESS {
                try wait(fd, events: Int16(POLLOUT), deadline: deadline)
                var soError: Int32 = 0
                var length = socklen_t(MemoryLayout<Int32>.size)
                _ = getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &length)
                if soError != 0 { throw ControlError.unreachable(String(cString: strerror(soError))) }
                break
            }
            if code == EAGAIN {
                // The service's listen backlog is full. Retry briefly until the deadline.
                if Date() >= deadline { throw ControlError.timeout }
                usleep(30_000)
                continue
            }
            throw ControlError.unreachable(String(cString: strerror(code)))
        }
        ok = true
        return fd
    }

    private func wait(_ fd: Int32, events: Int16, deadline: Date) throws {
        while true {
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 { throw ControlError.timeout }
            var descriptor = pollfd(fd: fd, events: events, revents: 0)
            let milliseconds = Int32(min(max(remaining * 1000.0, 1.0), 3000.0))
            let result = poll(&descriptor, 1, milliseconds)
            if result > 0 { return }
            if result < 0 && errno != EINTR { throw ControlError.io(String(cString: strerror(errno))) }
        }
    }

    private func writeAll(_ fd: Int32, _ data: Data, deadline: Date) throws {
        var offset = 0
        let total = data.count
        try data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            guard let base = raw.baseAddress else { return }
            while offset < total {
                let written = write(fd, base + offset, total - offset)
                if written > 0 { offset += written; continue }
                if written < 0 {
                    let code = errno
                    if code == EINTR { continue }
                    if code == EAGAIN || code == EWOULDBLOCK { try wait(fd, events: Int16(POLLOUT), deadline: deadline); continue }
                    if code == EPIPE || code == ECONNRESET { throw ControlError.io("connection closed by the service") }
                    throw ControlError.io(String(cString: strerror(code)))
                }
            }
        }
    }

    private func readLine(_ fd: Int32, deadline: Date) throws -> Data {
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 8192)
        while true {
            let count = chunk.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
            if count > 0 {
                buffer.append(chunk, count: count)
                if let newline = buffer.firstIndex(of: 0x0A) { return buffer.prefix(upTo: newline) }
                if buffer.count > ControlClient.maxResponseBytes { throw ControlError.badResponse("reply too large") }
                continue
            }
            if count == 0 {
                // EOF. Accept a final line that lacks the newline.
                if buffer.isEmpty { throw ControlError.io("the service closed the connection without replying") }
                return buffer
            }
            let code = errno
            if code == EINTR { continue }
            if code == EAGAIN || code == EWOULDBLOCK { try wait(fd, events: Int16(POLLIN), deadline: deadline); continue }
            if code == ECONNRESET { throw ControlError.io("connection reset by the service") }
            throw ControlError.io(String(cString: strerror(code)))
        }
    }
}
