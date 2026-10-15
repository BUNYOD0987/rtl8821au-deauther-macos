// Development commands: save a derived key once so tests can reconnect without retyping the passphrase,
// and a no-root throughput test.
import Foundation
import RTL8821AU

enum KeyStore {
    struct Saved: Codable { var ssid: String; var pmkHex: String }

    /// ~/.config/rtl8821au/key.json of the invoking user (also correct under sudo).
    static func defaultPath() -> String {
        let user = ProcessInfo.processInfo.environment["SUDO_USER"]
        let home = user.flatMap { getpwnam($0)?.pointee.pw_dir }.map { String(cString: $0) } ?? NSHomeDirectory()
        return home + "/.config/rtl8821au/key.json"
    }

    static func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }
    static func bytes(_ h: String) -> [UInt8]? {
        guard h.count % 2 == 0 else { return nil }
        var out: [UInt8] = []; var i = h.startIndex
        while i < h.endIndex { let j = h.index(i, offsetBy: 2); guard let v = UInt8(h[i..<j], radix: 16) else { return nil }; out.append(v); i = j }
        return out
    }

    static func save(ssid: String, pmk: [UInt8], path: String) throws {
        let url = URL(fileURLWithPath: path)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let data = try JSONEncoder().encode(Saved(ssid: ssid, pmkHex: hex(pmk)))
        // Create with 0600 from the start, never world readable even briefly.
        let fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        guard fd >= 0 else { throw NSError(domain: "KeyStore", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(errno))]) }
        defer { close(fd) }
        _ = data.withUnsafeBytes { write(fd, $0.baseAddress, data.count) }
        fchmod(fd, 0o600)
        // When run with sudo, hand the file back to the real user.
        if let u = ProcessInfo.processInfo.environment["SUDO_USER"], let pw = getpwnam(u) {
            fchown(fd, pw.pointee.pw_uid, pw.pointee.pw_gid)
            chown(url.deletingLastPathComponent().path, pw.pointee.pw_uid, pw.pointee.pw_gid)
        }
    }

    static func load(ssid: String, path: String) -> [UInt8]? {
        guard let d = FileManager.default.contents(atPath: path), let s = try? JSONDecoder().decode(Saved.self, from: d),
              s.ssid == ssid, let b = bytes(s.pmkHex), b.count == 32 else { return nil }
        return b
    }
}

func askPassphraseTwice(for ssid: String) -> String {
    func ask(_ prompt: String) -> String? {
        var buf = [CChar](repeating: 0, count: 130)
        guard readpassphrase(prompt, &buf, buf.count, 0x02) != nil else { return nil }
        let text = String(cString: buf)
        buf.withUnsafeMutableBytes { memset($0.baseAddress!, 0, $0.count) }
        return text
    }
    guard let first = ask("Wi-Fi passphrase for \(ssid) (input is hidden): ") else {
        FileHandle.standardError.write(Data("This needs an interactive terminal.\n".utf8)); exit(1)
    }
    guard let again = ask("Type it again to confirm: "), again == first else {
        FileHandle.standardError.write(Data("The two entries did not match. Nothing was saved.\n".utf8)); exit(1)
    }
    guard first.utf8.count >= 8, first.utf8.count <= 63 else {
        FileHandle.standardError.write(Data("A WPA2 passphrase is 8 to 63 characters.\n".utf8)); exit(1)
    }
    return first
}

/// rtlctl savekey --ssid NAME [--keyfile PATH]
func cmdSaveKey(ssid: String, keyfile: String?) {
    let path = keyfile ?? KeyStore.defaultPath()
    let pass = askPassphraseTwice(for: ssid)
    let pmk = Session.derivePMK(passphrase: pass, ssid: ssid)
    do {
        try KeyStore.save(ssid: ssid, pmk: pmk, path: path)
        print("Saved the derived key (not the passphrase) for \"\(ssid)\" to \(path), readable only by you.")
        print("Delete that file at any time to forget it.")
    } catch { print("FAIL: could not save: \(error)"); exit(1) }
}

func rateIndex(named name: String) -> UInt8? {
    let n = name.lowercased()
    let table: [String: UInt8] = ["cck1": 0, "cck2": 1, "cck5": 2, "cck11": 3, "ofdm6": 4, "ofdm9": 5, "ofdm12": 6,
                                  "ofdm18": 7, "ofdm24": 8, "ofdm36": 9, "ofdm48": 10, "ofdm54": 11]
    if let r = table[n] { return r }
    if n.hasPrefix("mcs"), let m = Int(n.dropFirst(3)), (0...31).contains(m) { return UInt8(12 + m) }
    if n.hasPrefix("vht"), let m = Int(n.dropFirst(3)), (0...9).contains(m) { return UInt8(44 + m) }
    return nil
}

func rateLabel(_ r: UInt8) -> String {
    let names = ["1M", "2M", "5.5M", "11M", "6M", "9M", "12M", "18M", "24M", "36M", "48M", "54M"]
    if Int(r) < names.count { return names[Int(r)] }
    if r >= 44 { return "VHT\(Int(r) - 44)" }
    return "MCS\(Int(r) - 12)"
}

/// rtlctl speedtest --ssid NAME [--chan N] [--rates ofdm24,ofdm54,mcs7] [--host IP] [--count N]
func cmdSpeedTest(chip: RTL8821AU, ssid: String, args: [String], firmware: [UInt8]) {
    func opt(_ n: String) -> String? { guard let i = args.firstIndex(of: n), i + 1 < args.count else { return nil }; return args[i + 1] }
    let keyfile = opt("--keyfile") ?? KeyStore.defaultPath()
    guard let pmk = KeyStore.load(ssid: ssid, path: keyfile) else {
        print("No saved key for \"\(ssid)\" at \(keyfile). Run:  rtlctl savekey --ssid \(ssid)"); exit(1)
    }
    // "auto" lets the rate controller choose; anything else forces that rate.
    let rateSpecs = (opt("--rates") ?? "ofdm24,ofdm54").split(separator: ",").map(String.init)
    let rateNames = rateSpecs.map { String($0.split(separator: ":")[0]) }
    let aggFlags: [Bool?] = rateSpecs.map { $0.hasSuffix(":noagg") ? false : ($0.hasSuffix(":agg") ? true : nil) }
    let rates: [UInt8] = rateNames.map { $0.lowercased() == "auto" ? 255 : (rateIndex(named: $0) ?? 255) }
    var sta: Station?
    do {
        try chip.initialize(firmware: firmware)
        let station = try Station(chip: chip)
        sta = station
        station.log = { print("  \($0)") }
        if args.contains("--no-iqk") { station.calibrationEnabled = false }
        if let ch = opt("--chan").flatMap({ Int($0) }) { _ = try station.find(ssid: ssid, channel: ch) }
        else { _ = try station.findBest(ssid: ssid, channels: RTL8821AU.channels5GHz) }
        try station.authenticate()
        try station.associate(ssid: ssid, ht: !args.contains("--legacy"), maxWidth: opt("--width").flatMap { Int($0) } ?? 20)
        let session = Session(sta: station)
        session.verbose = args.contains("--verbose") || args.contains("--tcpdebug")
        session.log = { print("  \($0)") }
        if args.contains("--no-agg") { session.aggregationEnabled = false }
        if let n = opt("--agg-retries").flatMap({ UInt32($0) }) { session.aggregateRetries = n }
        if let n = opt("--probe-interval").flatMap({ Int($0) }) { session.rateControl?.probeInterval = n }
        if args.contains("--unicast-dhcp") { session.unicastDHCPReplies = true }
        try session.handshake(pmk: pmk, ssid: ssid)
        let lease = try session.dhcp()
        let host = opt("--host") ?? lease.router ?? ""
        print("joined \(ssid) on channel \(station.channel) (\(station.vhtActive ? "802.11ac" : station.htActive ? "802.11n" : "legacy"), \(station.width.label)), address \(lease.address), testing against \(host)")
        if let ap = station.apInfo {
            print(String(format: "  AP A-MPDU: HT max length %d, start spacing code %d; VHT max exponent %d (%d bytes); VHT rx MCS map 0x%04x",
                         ap.maxAmpduBytes, ap.ampduDensity, Int((ap.vhtCapInfo >> 23) & 7), (1 << (13 + Int((ap.vhtCapInfo >> 23) & 7))) - 1, ap.vhtRxMCSMap))
        }
        print("  signal \(session.signalDBm.map { "\($0) dBm" } ?? "unknown")")
        if args.contains("--verify-agg"), let router = lease.router {
            if let c = try session.verifyAggregation(host: router) {
                print("  aggregation check: \(c.withoutAggregation)/\(c.sent) replies without, \(c.withAggregation)/\(c.sent) with. \(c.note)")
            } else { print("  aggregation check: nothing to check") }
        }
        let count = opt("--count").flatMap { Int($0) } ?? 300
        func use(_ r: UInt8) { if r == 255 { session.autoRate = true } else { session.autoRate = false; session.dataRate = r } }
        func label(_ r: UInt8) -> String { r == 255 ? "auto" : rateLabel(r) }
        for r in rates {
            use(r)
            let before = session.rxRates
            let res = try session.echoBurst(host: host, payload: opt("--payload").flatMap { Int($0) } ?? 1400, count: count,
                                            window: opt("--window").flatMap { Int($0) } ?? 8)
            var used: [String] = []
            for (k, v) in session.rxRates.sorted(by: { $0.key < $1.key }) {
                let d = v - (before[k] ?? 0)
                if d > 0 { used.append("\(rateLabel(k)) x\(d)") }
            }
            print(String(format: "  TX rate %@: %d/%d replies, %.1f%% loss, %.1f Mbit/s each way in %.1fs   AP->us rates: %@",
                         label(r), res.received, res.sent, res.lossPercent, res.mbitPerSecondEachWay, res.seconds, used.joined(separator: ", ")))
        }
        if args.contains("--dns") {
            // Large UDP answers to tiny questions: loads the downlink without TCP effects. Needs the Internet path to 1.1.1.1.
            for r in rates {
                use(r)
                let before = session.rxRates
                let res = try session.dnsDownlinkTest(server: opt("--dnsserver") ?? "208.67.222.222", name: opt("--dnsname") ?? "apple.com", window: opt("--dnswindow").flatMap { Int($0) } ?? 200, seconds: 5)
                var used: [String] = []
                for (k, v) in session.rxRates.sorted(by: { $0.key < $1.key }) {
                    let d = v - (before[k] ?? 0)
                    if d > 0 { used.append("\(rateLabel(k)) x\(d)") }
                }
                print(String(format: "  DOWNLINK (DNS answers): %.1f Mbit/s, %d/%d answered (%.0f%% lost)  [TX rate %@]  AP->us: %@",
                             res.mbitPerSecond, res.answers, res.queries, res.lossPercent, label(r), used.joined(separator: ", ")))
            }
        }
        if let bulk = opt("--bulk") {
            // --bulk IP[:PORT] runs against tools/bulk_server.py: uplink to PORT, downlink from PORT+1, on the local network.
            let parts = bulk.split(separator: ":")
            let ip = String(parts[0]); let port = parts.count > 1 ? UInt16(parts[1]) ?? 5201 : 5201
            for (n, r) in rates.enumerated() {
                use(r)
                if let f = aggFlags[n] { session.aggregationEnabled = f; session.rateControl?.framesPerExchange = f && session.aggregationActive ? 12 : 1 }
                let up = try session.tcpUpload(server: ip, port: port, seconds: 8, window: opt("--sendwindow").flatMap { Int($0) } ?? 65535)
                print(String(format: "  UPLOAD   %@%@: %.1f Mbit/s (%.1f MB in %.1fs, %d fast retransmits, %d timeouts)",
                             label(r), session.aggregationEnabled ? "+agg" : "", up.mbitPerSecond, Double(up.bytesAcked) / 1e6, up.seconds, up.retransmissions, up.timeouts))
                let down = try session.tcpDownload(server: ip, host: ip, path: "/", maxSeconds: 6, port: port + 1, raw: true)
                print(String(format: "  DOWNLOAD %@%@: %.1f Mbit/s (%.1f MB in %.1fs, %d old + %d gap segments)",
                             label(r), session.aggregationEnabled ? "+agg" : "", down.mbitPerSecond, Double(down.bytes) / 1e6, down.seconds, down.oldSegments, down.gapSegments))
            }
        }
        if args.contains("--download") {
            // Plain HTTP test file from a CDN, resolved with the system resolver (not through the dongle).
            let hostName = opt("--dlhost") ?? "cachefly.cachefly.net"
            let path = opt("--dlpath") ?? "/100mb.test"
            var server = ""
            if let h = gethostbyname(hostName), h.pointee.h_addrtype == AF_INET, let first = h.pointee.h_addr_list[0] {
                server = (0..<4).map { String(UInt8(bitPattern: first[$0])) }.joined(separator: ".")
            }
            if server.isEmpty { print("  could not resolve \(hostName)") }
            else {
                for r in rates {
                    use(r)
                    let res = try session.tcpDownload(server: server, host: hostName, path: path, maxSeconds: 8)
                    print(String(format: "  TCP download via %@ (%@): %.1f Mbit/s (%.1f MB in %.1fs, %d out-of-order = %d old + %d gap, HTTP \"%@\")  [TX rate %@]",
                                 hostName, server, res.mbitPerSecond, Double(res.bytes) / 1e6, res.seconds, res.retransmissions, res.oldSegments, res.gapSegments, res.status, label(r)))
                }
            }
        }
        let rs = session.reorderStats
        print("  rx: \(station.rx.transfers) USB transfers, \(station.rx.framesSeen) frames, \(station.rx.crcErrors) CRC errors; session: \(session.stats.txFrames) tx, \(session.stats.rxFrames) rx data, \(session.stats.rxDecryptFail) decrypt/replay drops")
        if let rc = session.rateControl {
            print("  rate control: \(rc.summary(label: rateLabel)); TX reports \(session.txReports), failed \(session.txReportFailures); final rates \(session.txFinalRates.sorted { $0.key < $1.key }.map { "\(rateLabel($0.key)) x\($0.value)" }.joined(separator: ", "))")
        }
        print("  tx aggregation: \(session.aggregationActive ? "active" : "off"), \(session.txAggregated) frames sent with AGGEN")
        print("  block ack agreements: \(session.baAgreements); reorder: \(rs.inOrder) in order, \(rs.duplicates) duplicates, \(rs.slides) window slides, \(rs.holesGivenUp) holes given up")
        station.disconnect()
    } catch { sta?.disconnect(); print("FAIL: \(error)"); exit(1) }
}
