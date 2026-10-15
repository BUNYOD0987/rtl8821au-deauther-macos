// MenuModel.swift: pure logic that turns cached service data into what the menu shows.
//
// Nothing here touches AppKit, so the layout can be tested (--selftest) and printed
// (--dump-menu) without a screen. MenuRenderer.swift turns these specs into NSMenuItems.

import Foundation

/// What the UI should present, after merging the service status with the local "just joined" state.
enum DisplayState: Equatable {
    case serviceDown
    case noDongle
    case idle
    case connecting(String?)
    case reconnecting(String?)
    case connected(String?)
    case unknown(String)
}

/// Local, transient state between sending a join and seeing the result in the status.
struct PendingJoin: Equatable {
    var ssid: String
    var startedAt: Date
    /// The lastError that was already showing when the join was sent. A different (or reappearing)
    /// error afterwards counts as the failure of this join.
    var errorBaseline: String?
    var alerted = false
}

enum MenuAction: Equatable {
    case joinSaved(String)
    case joinNew(String)
    case scan
    case disconnect
    case joinOther
    case forget(String)
    case toggleAutoJoin
    case toggleOpenAtLogin
    case viewLog
    case about
    case quit
}

struct MenuItemSpec: Equatable {
    enum Style: Equatable { case normal, header, detail, sectionHeader }

    var title: String = ""
    var style: Style = .normal
    var enabled: Bool = true
    var checked: Bool = false
    var action: MenuAction? = nil
    var tooltip: String? = nil
    /// Signal strength 0 to 3 for network rows, nil for everything else.
    var signalBars: Int? = nil
    var secured: Bool = false
    var saved: Bool = false
    var submenu: [MenuItemSpec]? = nil
    var isSeparator: Bool = false

    static let separator = MenuItemSpec(isSeparator: true)
}

struct StatusIcon: Equatable {
    var symbol: String
    /// SF Symbol variable value (0 to 1) for the "wifi" symbol, nil for a normal rendering.
    var variableValue: Double?
    /// True while connecting or reconnecting: the app cycles the variable value.
    var animated: Bool
    /// Used when the symbol name is unknown to this macOS version.
    var fallbackSymbol: String
}

struct MenuInput {
    /// nil means the service could not be reached.
    var status: ServiceStatus?
    var networks: NetworksReply?
    var saved: [SavedNetwork]?
    var pending: PendingJoin?
    var openAtLogin: Bool
    var logExists: Bool
    var versionString: String
    /// Why the service could not be reached (shown under "Service not running"), if known.
    var serviceProblem: String? = nil
    /// True when the service is not reachable and the dongle is not plugged in. The service stops by itself then.
    var dongleUnplugged = false
}

enum MenuModel {
    static let detailSeparator = "  \u{00B7}  "

    // MARK: State

    static func displayState(status: ServiceStatus?, pending: PendingJoin?, dongleUnplugged: Bool = false) -> DisplayState {
        guard let status = status else { return dongleUnplugged ? .noDongle : .serviceDown }
        if status.state == .noDongle { return .noDongle }
        if let pending = pending, !(status.state == .connected && status.ssid == pending.ssid) {
            return .connecting(pending.ssid)
        }
        switch status.state {
        case .idle: return .idle
        case .connecting: return .connecting(status.ssid)
        case .reconnecting: return .reconnecting(status.ssid)
        case .connected: return .connected(status.ssid)
        case .unknown(let raw): return .unknown(raw)
        case .noDongle: return .noDongle
        }
    }

    static func headerTitle(_ state: DisplayState, status: ServiceStatus?) -> String {
        switch state {
        case .serviceDown: return "Service not running"
        case .noDongle: return "Dongle not plugged in"
        case .idle: return "Not connected"
        case .connecting(let ssid): return ssid.map { "Connecting to \(displayName($0))..." } ?? "Connecting..."
        case .reconnecting(let ssid): return ssid.map { "Reconnecting to \(displayName($0))..." } ?? "Reconnecting..."
        case .connected(let ssid): return ssid.map { "Connected to \(displayName($0))" } ?? "Connected"
        case .unknown:
            if let message = status?.message, !message.isEmpty { return message }
            return "Unknown state"
        }
    }

    /// The small lines under the header. Connected shows the link details; other states show the
    /// service's own short message and the last error.
    static func detailLines(_ state: DisplayState, status: ServiceStatus?, serviceProblem: String? = nil) -> [String] {
        switch state {
        case .serviceDown:
            return [serviceProblem ?? "The Wi-Fi service did not answer"]
        case .connected:
            guard let status = status else { return [] }
            var parts: [String] = []
            if let band = status.band, let channel = status.channel {
                parts.append("\(band) ch \(channel)")
            } else if let band = status.band {
                parts.append(band)
            } else if let channel = status.channel {
                parts.append("Channel \(channel)")
            }
            if let rssi = status.rssi { parts.append("\(rssi) dBm") }
            if let address = status.address { parts.append(address) }
            if let interface = status.interface { parts.append(interface) }
            return parts.isEmpty ? [] : [parts.joined(separator: detailSeparator)]
        default:
            guard let status = status else { return [] }
            var lines: [String] = []
            let header = headerTitle(state, status: status)
            if !status.message.isEmpty && status.message.caseInsensitiveCompare(header) != .orderedSame {
                lines.append(status.message)
            }
            if let error = status.lastError { lines.append("Last error: \(error)") }
            return lines
        }
    }

    static func icon(_ state: DisplayState, status: ServiceStatus?) -> StatusIcon {
        switch state {
        case .serviceDown:
            return StatusIcon(symbol: "exclamationmark.triangle", variableValue: nil, animated: false, fallbackSymbol: "exclamationmark.triangle")
        case .noDongle:
            return StatusIcon(symbol: "cable.connector.slash", variableValue: nil, animated: false, fallbackSymbol: "wifi.slash")
        case .idle, .unknown:
            if status?.lastError != nil {
                return StatusIcon(symbol: "wifi.exclamationmark", variableValue: nil, animated: false, fallbackSymbol: "wifi.slash")
            }
            return StatusIcon(symbol: "wifi.slash", variableValue: nil, animated: false, fallbackSymbol: "wifi.slash")
        case .connecting, .reconnecting:
            return StatusIcon(symbol: "wifi", variableValue: 0.0, animated: true, fallbackSymbol: "arrow.triangle.2.circlepath")
        case .connected:
            return StatusIcon(symbol: "wifi", variableValue: nil, animated: false, fallbackSymbol: "wifi")
        }
    }

    static func tooltip(_ state: DisplayState, status: ServiceStatus?, pending: PendingJoin?, serviceProblem: String? = nil) -> String {
        let header = headerTitle(state, status: status)
        if state == .serviceDown, let problem = serviceProblem { return "\(header). \(problem)" }
        if pending == nil, let message = status?.message, !message.isEmpty { return message }
        return header
    }

    /// A short explanation for a failed connection to the service socket.
    static func describeUnreachable(_ error: ControlError) -> String {
        switch error {
        case .unreachable(let why):
            let lower = why.lowercased()
            if lower.contains("permission") { return "No permission to use the service socket" }
            if lower.contains("no such file") { return "The service socket does not exist" }
            if lower.contains("refused") { return "The service socket is not accepting connections" }
            if lower.contains("longer than") { return "The socket path is too long" }
            return "Could not connect to the service (\(why))"
        case .timeout: return "The Wi-Fi service is not answering"
        default: return "The Wi-Fi service sent an unexpected reply"
        }
    }

    // MARK: Network rows

    /// 0 to 3 bars from RSSI in dBm.
    static func signalBars(rssi: Int) -> Int {
        if rssi >= -60 { return 3 }
        if rssi >= -70 { return 2 }
        if rssi >= -82 { return 1 }
        return 0
    }

    static func isSecured(security: String) -> Bool {
        let lower = security.lowercased()
        return !(lower == "open" || lower == "none" || lower.hasPrefix("open"))
    }

    static func unsupportedReason(security: String) -> String {
        let lower = security.lowercased()
        if !isSecured(security: security) { return "Open networks are not supported by this adapter" }
        if lower.contains("wep") { return "WEP networks are not supported" }
        if lower.contains("wpa3") || lower.contains("sae") { return "WPA3 networks are not supported yet" }
        if lower.contains("enterprise") || lower.contains("eap") || lower.contains("802.1x") {
            return "Enterprise (802.1X) networks are not supported"
        }
        return security.isEmpty ? "This network type is not supported" : "\(security) networks are not supported"
    }

    /// Titles must not contain control characters (a hostile SSID could try).
    static func displayName(_ ssid: String) -> String {
        let cleaned = ssid.unicodeScalars.map { scalar -> String in
            scalar.value < 0x20 || scalar.value == 0x7F ? "?" : String(scalar)
        }.joined()
        return cleaned
    }

    private static func rowTooltip(_ entry: ScanResult, saved: Bool) -> String {
        var parts: [String] = []
        if !entry.supported {
            parts.append(unsupportedReason(security: entry.security))
        } else if !entry.security.isEmpty {
            parts.append(entry.security)
        }
        if let channel = entry.channel {
            parts.append(entry.band.map { "\($0) channel \(channel)" } ?? "channel \(channel)")
        } else if let band = entry.band {
            parts.append(band)
        }
        if let rssi = entry.rssi { parts.append("\(rssi) dBm") }
        if saved && entry.supported { parts.append("saved") }
        return parts.joined(separator: ", ")
    }

    // MARK: Menu

    static func build(_ input: MenuInput) -> [MenuItemSpec] {
        let status = input.status
        let state = displayState(status: status, pending: input.pending, dongleUnplugged: input.dongleUnplugged)
        var items: [MenuItemSpec] = []

        // Header and details.
        items.append(MenuItemSpec(title: headerTitle(state, status: status), style: .header, enabled: false))
        for line in detailLines(state, status: status, serviceProblem: input.serviceProblem) {
            items.append(MenuItemSpec(title: line, style: .detail, enabled: false))
        }
        items.append(.separator)

        let serviceUp = status != nil
        let dongleUsable = serviceUp && status?.state != .noDongle

        // Networks.
        if dongleUsable {
            items.append(MenuItemSpec(title: "Networks", style: .sectionHeader, enabled: false))
            let scanning = (status?.scanning ?? false) || (input.networks?.scanning ?? false)
            if scanning {
                items.append(MenuItemSpec(title: "Scanning...", enabled: false))
            }
            let savedSet = Set((input.saved ?? []).map { $0.ssid })
            var results = input.networks?.results ?? []
            if case .connected(let connectedSSID?) = state, !results.contains(where: { $0.ssid == connectedSSID }) {
                // The scan results do not (yet) include the network we are on. Show it anyway.
                results.insert(ScanResult(ssid: connectedSSID, bssid: status?.bssid, channel: status?.channel,
                                          band: status?.band, rssi: status?.rssi, security: "WPA2-PSK",
                                          supported: true, saved: true, connected: true), at: 0)
            }
            for entry in results {
                let isSaved = entry.saved || savedSet.contains(entry.ssid)
                let isConnected: Bool
                if case .connected(let ssid?) = state { isConnected = (ssid == entry.ssid) } else { isConnected = false }
                var row = MenuItemSpec(title: displayName(entry.ssid))
                row.checked = isConnected
                row.enabled = entry.supported
                row.secured = isSecured(security: entry.security)
                row.saved = isSaved
                row.signalBars = entry.rssi.map(signalBars(rssi:)) ?? 0
                row.tooltip = rowTooltip(entry, saved: isSaved)
                if entry.supported { row.action = isSaved ? .joinSaved(entry.ssid) : .joinNew(entry.ssid) }
                items.append(row)
            }
            if results.isEmpty && !scanning {
                items.append(MenuItemSpec(title: "No networks found", enabled: false))
            }
            items.append(.separator)
        }

        // Commands.
        var scan = MenuItemSpec(title: "Scan for Networks", enabled: dongleUsable && !(status?.scanning ?? false), action: .scan)
        if case .connected = state { scan.tooltip = "Scanning pauses the connection for several seconds" }
        items.append(scan)

        switch state {
        case .connected, .connecting, .reconnecting:
            items.append(MenuItemSpec(title: "Disconnect", action: .disconnect,
                                      tooltip: "Disconnects now and turns Auto-Join off"))
        default: break
        }

        items.append(MenuItemSpec(title: "Join Other Network...", enabled: dongleUsable, action: .joinOther,
                                  tooltip: "For hidden networks: enter the network name and password"))

        let saved = input.saved ?? []
        var forget = MenuItemSpec(title: "Forget Network", enabled: serviceUp && !saved.isEmpty)
        forget.submenu = saved.isEmpty
            ? [MenuItemSpec(title: "No saved networks", enabled: false)]
            : saved.map { MenuItemSpec(title: displayName($0.ssid), action: .forget($0.ssid)) }
        items.append(forget)
        items.append(.separator)

        items.append(MenuItemSpec(title: "Auto-Join", enabled: serviceUp, checked: status?.autoConnect ?? false,
                                  action: .toggleAutoJoin, tooltip: "Join saved networks automatically"))
        items.append(MenuItemSpec(title: "Open at Login", checked: input.openAtLogin, action: .toggleOpenAtLogin))
        items.append(.separator)

        items.append(MenuItemSpec(title: "View Log...", enabled: input.logExists, action: .viewLog,
                                  tooltip: input.logExists ? nil : "No log file at /var/log/rtl8821au.log"))
        items.append(MenuItemSpec(title: "About Dongle Wi-Fi \(input.versionString)", action: .about))
        items.append(MenuItemSpec(title: "Quit", action: .quit))
        return items
    }
}

// MARK: - Join tracking

enum JoinEvent: Equatable {
    case succeeded
    case failed(String)
    case timedOut
    case cancelled
}

enum JoinTracker {
    static let timeout: TimeInterval = 40

    /// Advances the pending join with the latest status. Returns an event when the join is over
    /// (and the caller should clear `pending`). `status` nil means the service is unreachable.
    static func update(pending: inout PendingJoin, status: ServiceStatus?, now: Date) -> JoinEvent? {
        guard let status = status else { return .cancelled }
        if status.state == .noDongle { return .cancelled }
        if status.state == .connected && status.ssid == pending.ssid { return .succeeded }
        if status.lastError == nil { pending.errorBaseline = nil }
        if let error = status.lastError, error != pending.errorBaseline, !pending.alerted {
            pending.alerted = true
            return .failed(error)
        }
        if now.timeIntervalSince(pending.startedAt) > timeout { return .timedOut }
        return nil
    }

    /// Short advice appended to the failure alert when the error text hints at a wrong password.
    static func looksLikeWrongPassword(_ error: String) -> Bool {
        let lower = error.lowercased()
        return lower.contains("passphrase") || lower.contains("password") || lower.contains("handshake") || lower.contains("psk")
    }
}
