// SelfTest.swift: `DongleWiFi --selftest [--full] [--socket PATH] [--scratch-dir DIR]`.
//
// Prints PASS/FAIL lines and exits non-zero on any failure. No UI is started.
//   default   PMK known answer tests, parser and menu logic, and a read-only protocol round trip
//             (status, networks, saved, one bad command) against the socket. Safe to run against the
//             real service: it never scans, joins, forgets or disconnects.
//   --full    also drives scan, join, forget, auto join and disconnect. Refuses to run unless the
//             service identifies itself as the mock daemon (status carries "mock": true).
//   --scratch-dir DIR   additionally runs client robustness tests against stub servers and exercises
//             the login item write path against a recording stand-in for launchctl, all inside DIR.

import Foundation
import Darwin

final class SelfTest {
    private(set) var passed = 0
    private(set) var failed = 0

    func check(_ name: String, _ condition: Bool, _ detail: @autoclosure () -> String = "") {
        if condition {
            passed += 1
            print("PASS: \(name)")
        } else {
            failed += 1
            let extra = detail()
            print("FAIL: \(name)" + (extra.isEmpty ? "" : " (\(extra))"))
        }
    }

    static func run(options: AppOptions, full: Bool) -> Int32 {
        let test = SelfTest()
        test.pmkTests()
        test.parserTests()
        test.menuTests()
        test.joinTrackerTests()
        test.iconTests()
        test.loginItemTests(scratch: options.scratchDirectory)
        if let scratch = options.scratchDirectory { test.stubServerTests(scratch: scratch) }
        test.protocolRoundTrip(socketPath: options.socketPath)
        if full { test.fullExercise(socketPath: options.socketPath) }
        print("\(test.passed) passed, \(test.failed) failed")
        return test.failed == 0 ? 0 : 1
    }

    // MARK: PMK

    func pmkTests() {
        let kat = PMK.deriveHex(passphrase: "password", ssid: "IEEE")
        check("PMK known answer (password, IEEE)", kat == "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e", kat ?? "nil")
        let second = PMK.deriveHex(passphrase: "ThisIsAPassword", ssid: "ThisIsASSID")
        check("PMK IEEE 802.11i vector (ThisIsAPassword, ThisIsASSID)",
              second == "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af", second ?? "nil")
        let long = PMK.deriveHex(passphrase: String(repeating: "a", count: 63), ssid: String(repeating: "Z", count: 32))
        check("PMK longest inputs (63 byte passphrase, 32 byte SSID, value cross-checked with Python hashlib)",
              long == "2d43d0dabfdd635377172efa1fc4b4b87dbfc4219193909ded9a7cfb89a3097b", long ?? "nil")
        check("PMK hex is 64 lowercase hex characters", (kat ?? "").count == 64 && kat == kat?.lowercased())

        check("passphrase 7 bytes rejected", PMK.validate(passphrase: Array("1234567".utf8)) == .tooShort(7))
        check("passphrase 8 bytes accepted", PMK.validate(passphrase: Array("12345678".utf8)) == nil)
        check("passphrase 63 bytes accepted", PMK.validate(passphrase: Array(String(repeating: "x", count: 63).utf8)) == nil)
        check("passphrase 64 bytes rejected", PMK.validate(passphrase: Array(String(repeating: "x", count: 64).utf8)) == .tooLong(64))
        check("non-ASCII passphrase rejected", PMK.validate(passphrase: Array("p\u{00E4}ssword1".utf8)) == .notPrintableASCII)
        check("control character rejected", PMK.validate(passphrase: Array("pass\tword1".utf8)) == .notPrintableASCII)
        check("space and tilde accepted", PMK.validate(passphrase: Array("a b~c!d?e".utf8)) == nil)
        check("SSID length 0 rejected", !PMK.validate(ssid: ""))
        check("SSID length 32 accepted", PMK.validate(ssid: String(repeating: "s", count: 32)))
        check("SSID length 33 rejected", !PMK.validate(ssid: String(repeating: "s", count: 33)))

        var buffer = Array("password".utf8)
        let hex = try? PMK.deriveAndWipe(passphrase: &buffer, ssid: "IEEE")
        check("deriveAndWipe returns the PMK and empties the buffer", hex == kat && buffer.isEmpty)
        var bad = Array("short".utf8)
        var threw = false
        do { _ = try PMK.deriveAndWipe(passphrase: &bad, ssid: "IEEE") } catch { threw = true }
        check("deriveAndWipe rejects a short passphrase and still wipes", threw && bad.isEmpty)
    }

    // MARK: Parsing

    func parserTests() {
        let malformed: [String] = ["", "{", "[1,2]", "null", "\"text\"", "{}", "{\"ok\":\"maybe\"}", "\u{0}\u{1}garbage", "{\"ok\":true", "12"]
        var allThrew = true
        for text in malformed {
            do { _ = try ControlClient.parseResponse(Data(text.utf8)); allThrew = false } catch {}
        }
        check("malformed responses throw instead of crashing", allThrew)
        check("invalid UTF-8 response throws", (try? ControlClient.parseResponse(Data([0xFF, 0xFE, 0x7B]))) == nil)

        var message = ""
        do { _ = try ControlClient.parseResponse(Data("{\"ok\":false,\"error\":\"nope\"}".utf8)) } catch let e as ControlError { message = e.message } catch {}
        check("ok:false surfaces the service's error text", message == "nope", message)
        var fallback = ""
        do { _ = try ControlClient.parseResponse(Data("{\"ok\":false}".utf8)) } catch let e as ControlError { fallback = e.message } catch {}
        check("ok:false without text gets a default message", !fallback.isEmpty)

        let minimal = try? ControlClient.parseResponse(Data("{\"ok\":true,\"state\":\"idle\"}".utf8))
        let s1 = minimal.map(ServiceStatus.init(json:))
        check("status with only state parses", s1?.state == .idle && s1?.ssid == nil && s1?.autoConnect == false && s1?.scanning == false)

        let odd = try? ControlClient.parseResponse(Data("""
            {"ok":true,"version":1,"state":"connected","ssid":"X","bssid":null,"channel":149.0,"band":"5 GHz",
             "rssi":"-58","address":"","autoConnect":1,"scanning":false,"lastError":null,"future":{"a":[1,2]},"interface":5}
            """.utf8))
        let s2 = odd.map(ServiceStatus.init(json:))
        check("status tolerates odd types and unknown fields",
              s2?.state == .connected && s2?.channel == 149 && s2?.rssi == -58 && s2?.address == nil
              && s2?.autoConnect == true && s2?.interface == nil && s2?.bssid == nil, "\(String(describing: s2))")

        let unknown = (try? ControlClient.parseResponse(Data("{\"ok\":true,\"state\":\"warpdrive\"}".utf8))).map(ServiceStatus.init(json:))
        check("unknown state is kept as unknown", unknown?.state == .unknown("warpdrive"))

        let net = try? ControlClient.parseResponse(Data("""
            {"ok":true,"scanning":true,"scanAgeSeconds":12.5,"results":[
              {"ssid":"A","rssi":-50,"security":"WPA2-PSK","supported":true,"saved":true,"connected":true,"extra":1},
              {"ssid":"","rssi":-60,"hidden":true},
              {"ssid":"Hid","hidden":true},
              {"ssid":"A","rssi":-70},
              "garbage", 7, null,
              {"ssid":"B"},
              {"bssid":"aa"}
            ]}
            """.utf8))
        let reply = net.map(NetworksReply.init(json:))
        check("networks skips hidden, empty, duplicate and malformed entries",
              reply?.results.map { $0.ssid } == ["A", "B"] && reply?.scanning == true && reply?.scanAgeSeconds == 12.5,
              "\(reply?.results.map { $0.ssid } ?? [])")
        check("missing optional network fields get defaults",
              reply?.results.last.map { $0.supported && !$0.saved && !$0.connected && $0.security == "" } == true)

        let saved = (try? ControlClient.parseResponse(Data("{\"ok\":true,\"networks\":[{\"ssid\":\"X\",\"lastChannel\":149},{\"ssid\":\"Y\",\"lastChannel\":null},{\"nope\":1},{\"ssid\":\"X\"}]}".utf8))).map(SavedNetwork.parseList(json:))
        check("saved list parses and de-duplicates", saved == [SavedNetwork(ssid: "X", lastChannel: 149), SavedNetwork(ssid: "Y", lastChannel: nil)])
    }

    // MARK: Menu

    private func specs(_ scenario: String) -> [MenuItemSpec] {
        MenuModel.build(Scenarios.input(scenario)!)
    }

    private func find(_ items: [MenuItemSpec], _ title: String) -> MenuItemSpec? {
        items.first { $0.title == title }
    }

    func menuTests() {
        let connected = specs("connected")
        check("connected: header", connected.first?.title == "Connected to HomeNet-5G" && connected.first?.enabled == false)
        let detail = connected.dropFirst().first
        check("connected: detail line has band, channel, dBm, address and interface",
              detail.map { $0.style == .detail && !$0.enabled && $0.title.contains("5 GHz ch 149") && $0.title.contains("-58 dBm")
                           && $0.title.contains("192.168.43.12") && $0.title.contains("utun4") } == true, detail?.title ?? "none")
        check("connected: the connected network is checked and joinable rows have actions",
              find(connected, "HomeNet-5G")?.checked == true && find(connected, "FTC-2025-RC")?.action == .joinNew("FTC-2025-RC")
              && find(connected, "HomeNet-5G")?.action == .joinSaved("HomeNet-5G"))
        check("connected: secured and saved markers", find(connected, "HomeNet-5G").map { $0.secured && $0.saved && $0.signalBars == 3 } == true)
        check("connected: unsupported networks are disabled with an explanation and no action",
              ["CoffeeShop Guest", "Legacy-WEP", "Corp-Enterprise", "WPA3-Only"].allSatisfy { name in
                  find(connected, name).map { !$0.enabled && $0.action == nil && ($0.tooltip ?? "").contains("not supported") } == true
              })
        check("connected: has Disconnect, Scan, Join Other, Forget submenu, Auto-Join checked",
              find(connected, "Disconnect") != nil && find(connected, "Scan for Networks")?.enabled == true
              && find(connected, "Join Other Network...")?.enabled == true
              && find(connected, "Forget Network")?.submenu?.map({ $0.title }) == ["HomeNet-5G", "Old-Lab-Net"]
              && find(connected, "Auto-Join")?.checked == true)
        check("connected: Open at Login, View Log, About with version, Quit",
              find(connected, "Open at Login")?.checked == false && find(connected, "View Log...")?.enabled == true
              && find(connected, "About Dongle Wi-Fi 1.0") != nil && find(connected, "Quit") != nil)
        check("connected: a section header comes before the network rows",
              connected.first(where: { $0.style == .sectionHeader })?.title == "Networks")

        let connecting = specs("connecting")
        check("connecting: header and Disconnect", connecting.first?.title == "Connecting to FTC-2025-RC..." && find(connecting, "Disconnect") != nil)
        check("connecting: shows the service message as detail", connecting.dropFirst().first?.title == "Authenticating")
        let reconnecting = specs("reconnecting")
        check("reconnecting: header and Disconnect", reconnecting.first?.title == "Reconnecting to HomeNet-5G..." && find(reconnecting, "Disconnect") != nil)
        let joining = specs("joining")
        check("joining: transient Connecting header right after a join", joining.first?.title == "Connecting to FTC-2025-RC..." && find(joining, "Disconnect") != nil)

        let idle = specs("idle")
        check("idle: Not connected, no Disconnect", idle.first?.title == "Not connected" && find(idle, "Disconnect") == nil)
        let error = specs("error")
        check("idle with an error shows it", error.contains { $0.title == "Last error: 4-way handshake failed (wrong passphrase?)" })

        let noDongle = specs("nodongle")
        check("noDongle: header, no network section, Scan and Join Other disabled",
              noDongle.first?.title == "Dongle not plugged in" && !noDongle.contains { $0.style == .sectionHeader }
              && find(noDongle, "Scan for Networks")?.enabled == false && find(noDongle, "Join Other Network...")?.enabled == false)

        let down = specs("down")
        check("service down: header, no networks, controls disabled, still quit-able",
              down.first?.title == "Service not running" && !down.contains { $0.style == .sectionHeader }
              && find(down, "Scan for Networks")?.enabled == false && find(down, "Auto-Join")?.enabled == false
              && find(down, "Forget Network")?.enabled == false && find(down, "Quit")?.enabled == true)

        let scanning = specs("scanning")
        check("scanning: Scanning... is shown disabled, Scan is disabled",
              find(scanning, "Scanning...")?.enabled == false && find(scanning, "Scan for Networks")?.enabled == false)
        let empty = specs("empty")
        check("empty: No networks found", find(empty, "No networks found")?.enabled == false)

        // The connected network is shown even when the scan results lack it.
        var missing = Scenarios.input("connected")!
        missing.networks = NetworksReply(scanning: false, results: [Scenarios.networks[1]])
        let withSynthetic = MenuModel.build(missing)
        check("connected network missing from scan results is added and checked", find(withSynthetic, "HomeNet-5G")?.checked == true)

        // A saved network that is not in the scan results still appears in Forget.
        check("signal bars thresholds", MenuModel.signalBars(rssi: -50) == 3 && MenuModel.signalBars(rssi: -65) == 2
              && MenuModel.signalBars(rssi: -80) == 1 && MenuModel.signalBars(rssi: -90) == 0)
        check("control characters in SSIDs are neutralised in titles", MenuModel.displayName("a\nb\u{7}") == "a?b?")
    }

    func joinTrackerTests() {
        let start = Date()
        var pending = PendingJoin(ssid: "Net", startedAt: start, errorBaseline: "old problem")
        let idleOld = ServiceStatus(state: .idle, lastError: "old problem")
        check("join: an unchanged old error does not fire", JoinTracker.update(pending: &pending, status: idleOld, now: start.addingTimeInterval(2)) == nil)
        let connecting = ServiceStatus(state: .connecting, ssid: "Net")
        check("join: connecting keeps waiting", JoinTracker.update(pending: &pending, status: connecting, now: start.addingTimeInterval(4)) == nil)
        let failed = ServiceStatus(state: .idle, lastError: "4-way handshake failed (wrong passphrase?)")
        check("join: a new error fires once",
              JoinTracker.update(pending: &pending, status: failed, now: start.addingTimeInterval(8)) == .failed("4-way handshake failed (wrong passphrase?)")
              && JoinTracker.update(pending: &pending, status: failed, now: start.addingTimeInterval(10)) == nil)

        var again = PendingJoin(ssid: "Net", startedAt: start, errorBaseline: "same text")
        _ = JoinTracker.update(pending: &again, status: ServiceStatus(state: .connecting, ssid: "Net"), now: start.addingTimeInterval(1))
        check("join: the same error text reappearing after it was cleared fires",
              JoinTracker.update(pending: &again, status: ServiceStatus(state: .idle, lastError: "same text"), now: start.addingTimeInterval(5)) == .failed("same text"))

        var ok = PendingJoin(ssid: "Net", startedAt: start, errorBaseline: nil)
        check("join: success when connected to that network",
              JoinTracker.update(pending: &ok, status: ServiceStatus(state: .connected, ssid: "Net"), now: start.addingTimeInterval(5)) == .succeeded)
        var other = PendingJoin(ssid: "Net", startedAt: start, errorBaseline: nil)
        check("join: still connected to a different network does not count as success",
              JoinTracker.update(pending: &other, status: ServiceStatus(state: .connected, ssid: "Other"), now: start.addingTimeInterval(1)) == nil)
        var slow = PendingJoin(ssid: "Net", startedAt: start, errorBaseline: nil)
        check("join: gives up after about 40 seconds without an error",
              JoinTracker.update(pending: &slow, status: ServiceStatus(state: .connecting, ssid: "Net"), now: start.addingTimeInterval(41)) == .timedOut)
        var gone = PendingJoin(ssid: "Net", startedAt: start, errorBaseline: nil)
        check("join: cancelled when the service goes away", JoinTracker.update(pending: &gone, status: nil, now: start) == .cancelled)
        check("wrong password wording detected", JoinTracker.looksLikeWrongPassword("auth failed, wrong passphrase?") && !JoinTracker.looksLikeWrongPassword("no such network"))
    }

    func iconTests() {
        func icon(_ s: DisplayState, _ status: ServiceStatus? = nil) -> StatusIcon { MenuModel.icon(s, status: status) }
        check("icon: connected is wifi", icon(.connected("x")).symbol == "wifi" && !icon(.connected("x")).animated)
        check("icon: connecting and reconnecting animate", icon(.connecting("x")).animated && icon(.reconnecting("x")).animated)
        check("icon: idle is wifi.slash", icon(.idle).symbol == "wifi.slash")
        check("icon: idle with an error is wifi.exclamationmark", icon(.idle, ServiceStatus(state: .idle, lastError: "x")).symbol == "wifi.exclamationmark")
        check("icon: no dongle", icon(.noDongle).symbol == "cable.connector.slash")
        check("icon: service down", icon(.serviceDown).symbol == "exclamationmark.triangle")
        let resolved = [icon(.connected("x")), icon(.connecting("x")), icon(.idle), icon(.idle, ServiceStatus(state: .idle, lastError: "x")),
                        icon(.noDongle), icon(.serviceDown)].allSatisfy { Icons.statusImage($0) != nil }
        check("icon: every symbol (or its fallback) exists on this macOS", resolved)
    }

    // MARK: Login item

    func loginItemTests(scratch: String?) {
        let item = LoginItem(agentsDirectory: "/nonexistent/agents", executablePath: "/Applications/Dongle Wi-Fi.app/Contents/MacOS/DongleWiFi", uid: 501, dryRun: true)
        check("login item plist path", item.plistPath == "/nonexistent/agents/com.rtl8821au.menu.plist")
        if let data = try? item.plistData(),
           let object = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] {
            check("login item plist keys",
                  object["Label"] as? String == "com.rtl8821au.menu"
                  && object["ProgramArguments"] as? [String] == ["/Applications/Dongle Wi-Fi.app/Contents/MacOS/DongleWiFi"]
                  && object["RunAtLoad"] as? Bool == true && object["KeepAlive"] as? Bool == false
                  && object["ProcessType"] as? String == "Interactive", "\(object)")
        } else {
            check("login item plist keys", false, "plist did not round trip")
        }
        let plan = try? item.enable()
        check("login item dry run enable only reports (nothing written)",
              plan?.steps.count == 2 && plan?.steps.last?.contains("bootstrap gui/501 /nonexistent/agents/com.rtl8821au.menu.plist") == true
              && !FileManager.default.fileExists(atPath: item.plistPath), "\(plan?.steps ?? [])")
        let off = try? item.disable()
        check("login item dry run disable only reports", off?.steps.contains { $0.contains("bootout gui/501") || $0.contains("skip") } == true)

        guard let scratch = scratch else {
            print("SKIP: login item write path (needs --scratch-dir)")
            return
        }
        let directory = scratch + "/login-test"
        try? FileManager.default.removeItem(atPath: directory)
        do { try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true) } catch {
            check("login item scratch directory", false, "\(error)"); return
        }
        let record = directory + "/launchctl-calls.txt"
        let fake = directory + "/fake-launchctl"
        let script = "#!/bin/sh\necho \"$@\" >> '\(record)'\nexit 0\n"
        guard (try? script.write(toFile: fake, atomically: true, encoding: .utf8)) != nil, chmod(fake, 0o755) == 0 else {
            check("login item fake launchctl", false, "could not create the stand-in"); return
        }
        let live = LoginItem(agentsDirectory: directory + "/LaunchAgents", executablePath: "/tmp/Fake App/DongleWiFi", uid: 501, dryRun: false, launchctlPath: fake)
        check("login item starts disabled", !live.isEnabled)
        let on = try? live.enable()
        let calls1 = (try? String(contentsOfFile: record, encoding: .utf8)) ?? ""
        check("login item enable writes the plist and bootstraps",
              live.isEnabled && on?.warning == nil && calls1 == "bootstrap gui/501 \(live.plistPath)\n", calls1)
        let mode = (try? FileManager.default.attributesOfItem(atPath: live.plistPath)[.posixPermissions] as? Int) ?? 0
        check("login item plist is world readable, not writable", mode == 0o644, String(mode, radix: 8))
        let reread = (try? Data(contentsOf: URL(fileURLWithPath: live.plistPath))).flatMap { try? PropertyListSerialization.propertyList(from: $0, options: [], format: nil) as? [String: Any] }
        check("login item plist on disk keeps a path with spaces", (reread?["ProgramArguments"] as? [String]) == ["/tmp/Fake App/DongleWiFi"])
        let offResult = try? live.disable()
        let calls2 = (try? String(contentsOfFile: record, encoding: .utf8)) ?? ""
        check("login item disable boots out and removes the plist",
              !live.isEnabled && offResult != nil && calls2.hasSuffix("bootout gui/501 \(live.plistPath)\n"), calls2)
    }

    // MARK: Client robustness against stub servers

    func stubServerTests(scratch: String) {
        let base = scratch + "/s"
        var counter = 0
        try? FileManager.default.createDirectory(atPath: scratch, withIntermediateDirectories: true)
        func attempt(_ name: String, behavior: @escaping (Int32) -> Void, timeout: TimeInterval = 3, expect: (Result<[String: Any], ControlError>, TimeInterval) -> Bool) {
            counter += 1
            let path = base + "\(counter).sock"   // short on purpose: socket paths are limited to 103 bytes
            unlink(path)
            guard let server = StubServer(path: path, handler: behavior) else {
                check("stub server \(name)", false, "could not listen at \(path)")
                return
            }
            defer { server.stop(); unlink(path) }
            let client = ControlClient(socketPath: path, timeout: timeout)
            let started = Date()
            let result: Result<[String: Any], ControlError>
            do { result = .success(try client.request(["cmd": "status"])) }
            catch let error as ControlError { result = .failure(error) }
            catch { result = .failure(.io("\(error)")) }
            let elapsed = Date().timeIntervalSince(started)
            check("client vs stub: \(name)", expect(result, elapsed), "\(result) after \(String(format: "%.1f", elapsed))s")
        }
        attempt("silent server times out after about 3 s", behavior: { fd in StubServer.readRequest(fd); sleep(5) }) { result, elapsed in
            if case .failure(.timeout) = result { return elapsed > 2.5 && elapsed < 4.5 }
            return false
        }
        attempt("garbage reply is a bad response", behavior: { fd in StubServer.readRequest(fd); StubServer.write(fd, "this is not json\n") }) { result, _ in
            if case .failure(.badResponse) = result { return true }
            return false
        }
        attempt("connection closed without reply is an io error", behavior: { fd in StubServer.readRequest(fd) }) { result, _ in
            if case .failure(.io) = result { return true }
            return false
        }
        attempt("reply without trailing newline is accepted", behavior: { fd in StubServer.readRequest(fd); StubServer.write(fd, "{\"ok\":true,\"state\":\"idle\"}") }) { result, _ in
            if case .success(let dict) = result { return dict["state"] as? String == "idle" }
            return false
        }
        attempt("reply split across writes is reassembled", behavior: { fd in
            StubServer.readRequest(fd)
            StubServer.write(fd, "{\"ok\":tr"); usleep(150_000); StubServer.write(fd, "ue,\"state\":\"idle\"}\n")
        }) { result, _ in
            if case .success(let dict) = result { return dict["state"] as? String == "idle" }
            return false
        }
        attempt("only the first line is used", behavior: { fd in
            StubServer.readRequest(fd); StubServer.write(fd, "{\"ok\":true,\"state\":\"idle\"}\nextra junk\n")
        }) { result, _ in
            if case .success(let dict) = result { return dict["state"] as? String == "idle" }
            return false
        }

        let started = Date()
        let missing = ControlClient(socketPath: base + "-does-not-exist.sock")
        var missingResult = "no error"
        do { _ = try missing.status() } catch let error as ControlError { if case .unreachable = error { missingResult = "unreachable" } else { missingResult = "\(error)" } } catch {}
        check("missing socket is reported as service not running, quickly", missingResult == "unreachable" && Date().timeIntervalSince(started) < 1, missingResult)
        let tooLong = ControlClient(socketPath: "/" + String(repeating: "x", count: 200))
        var longResult = "no error"
        do { _ = try tooLong.status() } catch let error as ControlError { if case .unreachable = error { longResult = "unreachable" } else { longResult = "\(error)" } } catch {}
        check("over-long socket path is reported as unreachable, not a crash", longResult == "unreachable", longResult)
    }

    // MARK: Protocol round trip (read only)

    func protocolRoundTrip(socketPath: String) {
        let client = ControlClient(socketPath: socketPath)
        let status: ServiceStatus
        do {
            status = try client.status()
        } catch {
            check("protocol: status round trip", false, (error as? ControlError)?.message ?? "\(error)")
            return
        }
        let knownState: Bool
        if case .unknown = status.state { knownState = false } else { knownState = true }
        check("protocol: status round trip", knownState && status.version != nil, "state=\(status.state) version=\(String(describing: status.version))")
        if status.state != .noDongle {
            if let reply = try? client.networks() {
                check("protocol: networks round trip", reply.results.allSatisfy { !$0.ssid.isEmpty }, "\(reply.results.count) results")
            } else {
                check("protocol: networks round trip", false, "request failed")
            }
        } else {
            print("SKIP: protocol networks (no dongle)")
        }
        if let list = try? client.saved() {
            check("protocol: saved round trip", list.allSatisfy { !$0.ssid.isEmpty }, "\(list.count) saved")
        } else {
            check("protocol: saved round trip", false, "request failed")
        }
        var rejected = false
        do { _ = try client.request(["cmd": "definitely-not-a-command"]) } catch is ControlError { rejected = true } catch {}
        check("protocol: unknown command is an error, not success", rejected)
        var badJoin = false
        do { _ = try client.request(["cmd": "join"]) } catch is ControlError { badJoin = true } catch {}
        check("protocol: join without an ssid is an error", badJoin)
    }

    // MARK: Full exercise (mock daemon only)

    private func waitFor(_ seconds: TimeInterval, _ condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while Date() < deadline {
            if condition() { return true }
            usleep(200_000)
        }
        return condition()
    }

    func fullExercise(socketPath: String) {
        let client = ControlClient(socketPath: socketPath)
        guard let first = try? client.status() else {
            check("full: service reachable", false, "status failed")
            return
        }
        guard first.isMock else {
            check("full: refusing to run state changing commands", false, "the service does not identify itself as the mock daemon")
            return
        }
        func status() -> ServiceStatus? { try? client.status() }
        func call(_ body: [String: Any]) -> [String: Any]? { try? client.request(body) }

        check("full: mock reset", call(["cmd": "_mock", "action": "reset"]) != nil)
        check("full: starts idle with auto join off", status().map { $0.state == .idle && !$0.autoConnect } == true)

        check("full: setAutoConnect true", (try? client.setAutoConnect(true)) != nil && status()?.autoConnect == true)
        check("full: setAutoConnect false", (try? client.setAutoConnect(false)) != nil && status()?.autoConnect == false)

        check("full: scan accepted", (try? client.scan()) != nil)
        check("full: status reports scanning", status()?.scanning == true)
        check("full: networks reports scanning", (try? client.networks())?.scanning == true)
        check("full: scan finishes within 8 s", waitFor(8) { status()?.scanning == false })
        if let reply = try? client.networks() {
            check("full: scan results include supported and unsupported networks, hidden skipped",
                  reply.results.contains { $0.ssid == "HomeNet-5G" && $0.supported } && reply.results.contains { !$0.supported }
                  && reply.results.allSatisfy { !$0.ssid.isEmpty } && reply.scanAgeSeconds != nil, "\(reply.results.map { $0.ssid })")
        } else {
            check("full: networks after scan", false)
        }

        check("full: join saved network accepted", (try? client.join(ssid: "HomeNet-5G", pmkHex: nil)) != nil)
        check("full: state goes to connecting", status().map { $0.state == .connecting || $0.state == .connected } == true)
        check("full: connected within 10 s", waitFor(10) { status()?.state == .connected })
        if let s = status() {
            check("full: connected details", s.ssid == "HomeNet-5G" && s.address != nil && s.interface != nil && s.rssi != nil && s.channel != nil, "\(s)")
        }
        if let reply = try? client.networks() {
            check("full: network list marks the connected one", reply.results.first { $0.ssid == "HomeNet-5G" }.map { $0.connected && $0.saved } == true)
        }

        // Scan while connected pauses the link in the mock, like the real service.
        check("full: scan while connected accepted", (try? client.scan()) != nil)
        check("full: scan while connected finishes and the link returns", waitFor(14) { status().map { !$0.scanning && $0.state == .connected } == true })

        // New network with the right passphrase, derived locally exactly like the app does.
        var good = Array("robotics-2025".utf8)
        let goodKey = try? PMK.deriveAndWipe(passphrase: &good, ssid: "FTC-2025-RC")
        check("full: join new network with a derived PMK", goodKey != nil && (try? client.join(ssid: "FTC-2025-RC", pmkHex: goodKey)) != nil)
        check("full: connects to the new network", waitFor(10) { status().map { $0.state == .connected && $0.ssid == "FTC-2025-RC" } == true })
        check("full: new network is saved", (try? client.saved())?.contains { $0.ssid == "FTC-2025-RC" } == true)

        // Wrong passphrase ends in lastError.
        var wrong = Array("not-the-password".utf8)
        let wrongKey = try? PMK.deriveAndWipe(passphrase: &wrong, ssid: "Guest-WPA2")
        let baseline = status()?.lastError
        var pending = PendingJoin(ssid: "Guest-WPA2", startedAt: Date(), errorBaseline: baseline)
        check("full: join with a wrong passphrase is accepted at first", wrongKey != nil && (try? client.join(ssid: "Guest-WPA2", pmkHex: wrongKey)) != nil)
        var event: JoinEvent?
        let sawEvent = waitFor(12) {
            guard let s = status() else { return false }
            event = JoinTracker.update(pending: &pending, status: s, now: Date())
            return event != nil
        }
        if case .failed(let text)? = event {
            check("full: wrong passphrase shows up as lastError and the join tracker fires", sawEvent && !text.isEmpty, text)
        } else {
            check("full: wrong passphrase shows up as lastError and the join tracker fires", false, "event=\(String(describing: event))")
        }
        check("full: not connected after the failed join", status().map { $0.state != .connected } == true)

        check("full: forget removes a saved network", (try? client.forget(ssid: "FTC-2025-RC")) != nil && (try? client.saved())?.contains { $0.ssid == "FTC-2025-RC" } == false)

        check("full: join a saved network again", (try? client.join(ssid: "HomeNet-5G", pmkHex: nil)) != nil && waitFor(10) { status()?.state == .connected })
        check("full: disconnect goes idle and turns auto join off", (try? client.disconnect()) != nil
              && waitFor(5) { status().map { $0.state == .idle && !$0.autoConnect } == true })

        check("full: unplug shows noDongle", call(["cmd": "_mock", "action": "unplug"]) != nil && status()?.state == .noDongle)
        check("full: replug returns to idle", call(["cmd": "_mock", "action": "plug"]) != nil && waitFor(5) { status()?.state == .idle })
        check("full: join unsaved network without a key is an error", {
            do { try client.join(ssid: "Nowhere-Net", pmkHex: nil); return false } catch is ControlError { return true } catch { return false }
        }())
    }
}

// MARK: - Stub server used by the robustness tests

final class StubServer {
    private var listener: Int32 = -1
    private var running = true
    private let handler: (Int32) -> Void

    init?(path: String, handler: @escaping (Int32) -> Void) {
        self.handler = handler
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8CString)
        guard bytes.count <= MemoryLayout.size(ofValue: address.sun_path) else { close(fd); return nil }
        withUnsafeMutableBytes(of: &address.sun_path) { raw in
            for (i, b) in bytes.enumerated() { raw[i] = UInt8(bitPattern: b) }
        }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard bound == 0, listen(fd, 4) == 0 else { close(fd); return nil }
        listener = fd
        let thread = Thread { [weak self] in self?.acceptLoop() }
        thread.start()
    }

    private func acceptLoop() {
        while running {
            var descriptor = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
            if poll(&descriptor, 1, 100) > 0 {
                let client = accept(listener, nil, nil)
                if client >= 0 {
                    let work = handler
                    Thread { work(client); close(client) }.start()
                }
            }
        }
        close(listener)
    }

    func stop() { running = false }

    static func readRequest(_ fd: Int32) {
        var byte: UInt8 = 0
        while read(fd, &byte, 1) == 1 { if byte == 0x0A { return } }
    }

    static func write(_ fd: Int32, _ text: String) {
        let bytes = Array(text.utf8)
        _ = bytes.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
    }
}
