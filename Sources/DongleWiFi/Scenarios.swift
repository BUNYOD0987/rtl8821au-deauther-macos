// Scenarios.swift: canned fake data for --dump-menu and the self test. All names are invented.

import Foundation

enum Scenarios {
    static let names = ["connected", "connecting", "joining", "reconnecting", "idle", "error",
                        "nodongle", "down", "scanning", "empty", "unsupported"]

    static let networks: [ScanResult] = [
        ScanResult(ssid: "HomeNet-5G", bssid: "aa:bb:cc:00:11:01", channel: 149, band: "5 GHz", rssi: -52, security: "WPA2-PSK", supported: true, saved: true, connected: false),
        ScanResult(ssid: "FTC-2025-RC", bssid: "aa:bb:cc:00:11:02", channel: 6, band: "2.4 GHz", rssi: -61, security: "WPA2-PSK", supported: true, saved: false, connected: false),
        ScanResult(ssid: "CoffeeShop Guest", bssid: "aa:bb:cc:00:11:03", channel: 11, band: "2.4 GHz", rssi: -70, security: "Open", supported: false),
        ScanResult(ssid: "Legacy-WEP", bssid: "aa:bb:cc:00:11:04", channel: 1, band: "2.4 GHz", rssi: -75, security: "WEP", supported: false),
        ScanResult(ssid: "Corp-Enterprise", bssid: "aa:bb:cc:00:11:05", channel: 36, band: "5 GHz", rssi: -66, security: "WPA2-Enterprise", supported: false),
        ScanResult(ssid: "WPA3-Only", bssid: "aa:bb:cc:00:11:06", channel: 44, band: "5 GHz", rssi: -60, security: "WPA3-SAE", supported: false),
        ScanResult(ssid: "Far-Neighbour", bssid: "aa:bb:cc:00:11:07", channel: 3, band: "2.4 GHz", rssi: -88, security: "WPA2-PSK", supported: true),
    ]

    static let savedNetworks = [SavedNetwork(ssid: "HomeNet-5G", lastChannel: 149), SavedNetwork(ssid: "Old-Lab-Net", lastChannel: nil)]

    static func connectedStatus() -> ServiceStatus {
        ServiceStatus(state: .connected, message: "Connected to HomeNet-5G", ssid: "HomeNet-5G",
                      bssid: "aa:bb:cc:00:11:01", channel: 149, band: "5 GHz", rssi: -58,
                      address: "192.168.43.12", gateway: "192.168.43.1", interface: "utun4",
                      connectedSeconds: 123, autoConnect: true)
    }

    /// nil for an unknown name.
    static func input(_ name: String) -> MenuInput? {
        var input = MenuInput(status: nil, networks: NetworksReply(scanning: false, scanAgeSeconds: 12.5, results: networks),
                              saved: savedNetworks, pending: nil, openAtLogin: false, logExists: true, versionString: "1.0")
        switch name {
        case "connected":
            input.status = connectedStatus()
        case "connecting":
            input.status = ServiceStatus(state: .connecting, message: "Authenticating", ssid: "FTC-2025-RC", channel: 6, band: "2.4 GHz")
        case "joining":
            input.status = ServiceStatus(state: .idle, message: "")
            input.pending = PendingJoin(ssid: "FTC-2025-RC", startedAt: Date(), errorBaseline: nil)
        case "reconnecting":
            input.status = ServiceStatus(state: .reconnecting, message: "Lost the link, trying again", ssid: "HomeNet-5G")
        case "idle":
            input.status = ServiceStatus(state: .idle, message: "Not connected")
        case "error":
            input.status = ServiceStatus(state: .idle, message: "", lastError: "4-way handshake failed (wrong passphrase?)")
        case "nodongle":
            input.status = ServiceStatus(state: .noDongle, message: "Plug in the TP-Link adapter")
            input.networks = nil
        case "down":
            input.serviceProblem = "The service socket does not exist"
            input.status = nil
            input.networks = nil
            input.saved = nil
        case "scanning":
            input.status = ServiceStatus(state: .idle, message: "", scanning: true)
            input.networks = NetworksReply(scanning: true, scanAgeSeconds: 40, results: Array(networks.prefix(2)))
        case "empty":
            input.status = ServiceStatus(state: .idle, message: "")
            input.networks = NetworksReply(scanning: false, scanAgeSeconds: 3, results: [])
        case "unsupported":
            input.status = ServiceStatus(state: .idle, message: "")
            input.networks = NetworksReply(scanning: false, results: Array(networks[2...5]))
        default:
            return nil
        }
        return input
    }
}
