// AppDelegate.swift: the status item, the poll loop and every menu action.
//
// Threading rules: all cached state below is touched on the main thread only. Socket work runs
// on two background serial queues (`pollQueue` for the periodic reads, `commandQueue` for user
// actions) and hands results back with DispatchQueue.main.async. The main thread never waits on
// the socket.

import AppKit

enum AppInfo {
    static let fallbackVersion = "1.0"
    static let logPath = "/var/log/rtl8821au.log"
    static var version: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? fallbackVersion
    }
}

private struct PollResult {
    var status: Result<ServiceStatus, ControlError>
    var networks: NetworksReply?
    var saved: [SavedNetwork]?
    var fetchedNetworks = false
}

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let options: AppOptions
    private let client: ControlClient
    private let loginItem = LoginItem()
    private let pollQueue = DispatchQueue(label: "com.rtl8821au.menu.poll")
    private let commandQueue = DispatchQueue(label: "com.rtl8821au.menu.command")

    private var statusItem: NSStatusItem!
    private let menu = NSMenu(title: "Dongle Wi-Fi")
    private var pollTimer: Timer?
    private var animationTimer: Timer?
    private var animationFrame = 0
    private var activityToken: NSObjectProtocol?

    // Cached service data (main thread only). `status == nil` means "service not running".
    private var status: ServiceStatus?
    private var networks: NetworksReply?
    private var saved: [SavedNetwork]?
    private var pending: PendingJoin?
    private var didPoll = false
    private var failureStreak = 0
    private var pollInFlight = false
    private var forceNetworksNext = false
    private var lastNetworksFetch = Date.distantPast
    private var serviceProblem: String?
    private var dongleUnplugged = false
    private var lastLoggedStatus: ServiceStatus?
    private var currentIcon: StatusIcon?

    private var menuIsOpen = false
    private var openAtLogin = false
    private var modalActive = false
    private var deferredAlerts: [() -> Void] = []

    static let pollInterval: TimeInterval = 2.0
    static let networksRefreshInterval: TimeInterval = 10.0

    init(options: AppOptions) {
        self.options = options
        self.client = ControlClient(socketPath: options.socketPath)
        super.init()
    }

    // MARK: Lifecycle

    func applicationDidFinishLaunching(_ notification: Notification) {
        // A menu bar app with no windows can be App Napped (timers stretched) or terminated when idle.
        // Polling every 2 seconds must stay accurate, so opt out of both. Idle system sleep stays allowed.
        activityToken = ProcessInfo.processInfo.beginActivity(options: [.userInitiatedAllowingIdleSystemSleep],
                                                              reason: "Polling the Wi-Fi service")
        ProcessInfo.processInfo.disableAutomaticTermination("Menu bar item")
        ProcessInfo.processInfo.disableSuddenTermination()

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        statusItem.autosaveName = "com.rtl8821au.menu.statusitem"
        menu.autoenablesItems = false
        menu.delegate = self
        statusItem.menu = menu

        openAtLogin = loginItem.isEnabled
        rebuildMenu()
        updateStatusItem()

        let timer = Timer(timeInterval: AppDelegate.pollInterval, repeats: true) { [weak self] _ in self?.refresh() }
        timer.tolerance = 0.2
        RunLoop.main.add(timer, forMode: .common)   // .common so it also fires while a menu is open
        pollTimer = timer
        refresh(forceNetworks: true)

        NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            self?.refresh(forceNetworks: true)
        }

        if let seconds = options.printMenuAfter {
            // Test hook: behave as if the menu was opened, then print what it contains.
            DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { [weak self] in
                guard let self = self else { return }
                self.menuWillOpen(self.menu)
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
                    print("live menu:")
                    print(DumpMenu.lines(for: self.menu, indent: "  ").joined(separator: "\n"))
                    self.menuDidClose(self.menu)
                }
            }
        }
        if let seconds = options.quitAfter {
            DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { NSApp.terminate(nil) }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    // MARK: Polling

    private func refresh(forceNetworks: Bool = false) {
        if pollInFlight {
            if forceNetworks { forceNetworksNext = true }
            return
        }
        pollInFlight = true
        let force = forceNetworks || forceNetworksNext
        forceNetworksNext = false
        let stale = Date().timeIntervalSince(lastNetworksFetch) > AppDelegate.networksRefreshInterval
        let cachedScanning = networks?.scanning ?? false
        let client = self.client
        pollQueue.async {
            var result: PollResult
            do {
                let status = try client.status()
                result = PollResult(status: .success(status))
                if force || stale || cachedScanning || status.scanning {
                    result.fetchedNetworks = true
                    if status.state != .noDongle { result.networks = try? client.networks() }
                    result.saved = try? client.saved()
                }
            } catch let error as ControlError {
                result = PollResult(status: .failure(error))
            } catch {
                result = PollResult(status: .failure(.io(error.localizedDescription)))
            }
            DispatchQueue.main.async { self.apply(result) }
        }
    }

    private func apply(_ result: PollResult) {
        pollInFlight = false
        switch result.status {
        case .success(let newStatus):
            failureStreak = 0
            didPoll = true
            serviceProblem = nil
            dongleUnplugged = false
            status = newStatus
            if newStatus.state == .noDongle { networks = nil }
        case .failure(let error):
            failureStreak += 1
            serviceProblem = MenuModel.describeUnreachable(error)
            switch error {
            case .unreachable:
                // The service stops by itself when the dongle is unplugged, so an unreachable service with no
                // dongle on the USB bus is the normal "unplugged" state, not a problem.
                dongleUnplugged = !DonglePresence.isPluggedIn()
                markServiceDown()
            default:
                // Connected but slow or garbled: keep the last known state for a few polls
                // before declaring the service gone.
                if failureStreak >= 3 { markServiceDown() }
            }
        }
        if result.fetchedNetworks { lastNetworksFetch = Date() }
        if let reply = result.networks { networks = reply }
        if let list = result.saved { saved = list }
        if forceNetworksNext { refresh() }

        evaluatePending()
        logTransitions()
        updateStatusItem()
        if menuIsOpen { rebuildMenu() }
    }

    private func markServiceDown() {
        status = nil
        networks = nil
        saved = nil
        didPoll = true
    }

    private func logTransitions() {
        guard Diagnostics.verbose, status != lastLoggedStatus else { return }
        lastLoggedStatus = status
        if let s = status {
            Diagnostics.log("status state=\(s.state) ssid=\(s.ssid ?? "-") rssi=\(s.rssi.map(String.init) ?? "-") scanning=\(s.scanning) autoConnect=\(s.autoConnect) lastError=\(s.lastError ?? "-")")
        } else {
            Diagnostics.log("service not reachable")
        }
    }

    // MARK: Pending join

    private func evaluatePending() {
        guard var current = pending else { return }
        if let event = JoinTracker.update(pending: &current, status: status, now: Date()) {
            pending = nil
            if case .failed(let error) = event {
                presentWhenIdle { [weak self] in self?.showJoinFailure(ssid: current.ssid, error: error) }
            }
        } else {
            pending = current
        }
    }

    // MARK: Status item

    private func updateStatusItem() {
        guard let button = statusItem?.button else { return }
        guard didPoll else {
            button.toolTip = "Dongle Wi-Fi"
            if button.image == nil { button.image = Icons.statusImage(MenuModel.icon(.idle, status: nil)) }
            return
        }
        let display = MenuModel.displayState(status: status, pending: pending, dongleUnplugged: dongleUnplugged)
        let icon = MenuModel.icon(display, status: status)
        let tip = MenuModel.tooltip(display, status: status, pending: pending, serviceProblem: serviceProblem)
        button.toolTip = tip
        button.setAccessibilityLabel("Dongle Wi-Fi. \(tip)")
        if icon != currentIcon {
            currentIcon = icon
            animationFrame = 0
            setImage(for: icon, on: button)
        }
        if icon.animated {
            if animationTimer == nil {
                let timer = Timer(timeInterval: 0.5, repeats: true) { [weak self] _ in
                    guard let self = self, let icon = self.currentIcon, icon.animated, let button = self.statusItem?.button else { return }
                    self.animationFrame += 1
                    self.setImage(for: icon, on: button)
                }
                RunLoop.main.add(timer, forMode: .common)
                animationTimer = timer
            }
        } else {
            animationTimer?.invalidate()
            animationTimer = nil
        }
    }

    private func setImage(for icon: StatusIcon, on button: NSStatusBarButton) {
        if let image = Icons.statusImage(icon, frame: animationFrame) {
            button.image = image
            button.title = ""
        } else {
            button.image = nil
            button.title = "Wi-Fi"
        }
    }

    // MARK: Menu

    func menuWillOpen(_ menu: NSMenu) {
        menuIsOpen = true
        openAtLogin = loginItem.isEnabled
        rebuildMenu()
        refresh(forceNetworks: true)
    }

    func menuDidClose(_ menu: NSMenu) {
        menuIsOpen = false
    }

    private func rebuildMenu() {
        let input = MenuInput(status: status, networks: networks, saved: saved, pending: pending,
                              openAtLogin: openAtLogin,
                              logExists: FileManager.default.fileExists(atPath: AppInfo.logPath),
                              versionString: AppInfo.version, serviceProblem: serviceProblem, dongleUnplugged: dongleUnplugged)
        MenuRenderer.render(MenuModel.build(input), into: menu, target: self, action: #selector(menuItemChosen(_:)))
    }

    @objc private func menuItemChosen(_ sender: NSMenuItem) {
        guard let info = sender.representedObject as? MenuItemInfo, let action = info.spec.action else { return }
        // Let the menu finish closing before any alert appears.
        DispatchQueue.main.async { self.perform(action) }
    }

    private func perform(_ action: MenuAction) {
        switch action {
        case .joinSaved(let ssid): joinNetwork(ssid: ssid, saved: true)
        case .joinNew(let ssid): joinNetwork(ssid: ssid, saved: false)
        case .joinOther: askAndJoin(ssid: nil, note: nil)
        case .scan: scan()
        case .disconnect: disconnect()
        case .forget(let ssid): forget(ssid: ssid)
        case .toggleAutoJoin: toggleAutoJoin()
        case .toggleOpenAtLogin: toggleOpenAtLogin()
        case .viewLog: viewLog()
        case .about: about()
        case .quit: NSApp.terminate(nil)
        }
    }

    // MARK: Modal helpers

    private func withModal<T>(_ body: () -> T) -> T {
        modalActive = true
        defer {
            modalActive = false
            if !deferredAlerts.isEmpty {
                let next = deferredAlerts.removeFirst()
                DispatchQueue.main.async { self.presentWhenIdle(next) }   // re-queues if another alert started meanwhile
            }
        }
        return body()
    }

    /// Alerts raised from the poll loop must not stack on top of an alert that is already showing.
    private func presentWhenIdle(_ block: @escaping () -> Void) {
        if modalActive {
            deferredAlerts.append(block)
        } else {
            DispatchQueue.main.async(execute: block)   // not inside the poll handler: unwind first
        }
    }

    private func showError(_ message: String, info: String? = nil) {
        withModal { _ = Prompts.alert(message, info: info, style: .warning) }
    }

    // MARK: Actions

    private func currentDisplay() -> DisplayState {
        MenuModel.displayState(status: status, pending: pending, dongleUnplugged: dongleUnplugged)
    }

    private func joinNetwork(ssid: String, saved isSaved: Bool) {
        if case .connected(let current?) = currentDisplay(), current == ssid { return }
        if pending?.ssid == ssid { return }   // already joining this one
        if isSaved {
            sendJoin(ssid: ssid, pmkHex: nil)
        } else {
            askAndJoin(ssid: ssid, note: nil)
        }
    }

    /// Prompts for the password (and the name when `ssid` is nil), derives the PMK locally and joins.
    private func askAndJoin(ssid: String?, note: String?) {
        let entry = withModal { PasswordPrompt.ask(ssid: ssid, errorNote: note) }
        guard var chosen = entry else { return }
        do {
            let hex = try PMK.deriveAndWipe(passphrase: &chosen.passphrase, ssid: chosen.ssid)
            sendJoin(ssid: chosen.ssid, pmkHex: hex)
        } catch let failure as PMK.Failure {
            showError("Cannot join \"\(MenuModel.displayName(chosen.ssid))\"", info: failure.message)
        } catch {
            showError("Cannot join \"\(MenuModel.displayName(chosen.ssid))\"", info: error.localizedDescription)
        }
    }

    private func sendJoin(ssid: String, pmkHex: String?) {
        pending = PendingJoin(ssid: ssid, startedAt: Date(), errorBaseline: status?.lastError)
        updateStatusItem()
        if menuIsOpen { rebuildMenu() }
        Diagnostics.log("join requested ssid=\(ssid) newCredentials=\(pmkHex != nil)")
        let client = self.client
        commandQueue.async {
            do {
                try client.join(ssid: ssid, pmkHex: pmkHex)
                DispatchQueue.main.async { self.refresh(forceNetworks: true) }
            } catch {
                let text = (error as? ControlError)?.message ?? error.localizedDescription
                DispatchQueue.main.async {
                    self.pending = nil
                    self.updateStatusItem()
                    self.presentWhenIdle { self.showJoinFailure(ssid: ssid, error: text) }
                }
            }
        }
    }

    /// "Could not join NAME: <error>" with the options to retry or forget.
    private func showJoinFailure(ssid: String, error: String) {
        let name = MenuModel.displayName(ssid)
        let hint = JoinTracker.looksLikeWrongPassword(error)
            ? "The password may be wrong. Try again with the correct password, or forget the network."
            : "You can try again or forget the network."
        let choice = withModal {
            Prompts.alert("Could not join \(name): \(error)", info: hint,
                          buttons: ["Try Again", "Forget Network", "Cancel"], style: .warning)
        }
        switch choice {
        case 0: askAndJoin(ssid: ssid, note: JoinTracker.looksLikeWrongPassword(error) ? "The previous password did not work." : nil)
        case 1: sendForget(ssid: ssid)
        default: break
        }
    }

    private func scan() {
        if case .connected = currentDisplay() {
            let proceed = withModal {
                Prompts.confirm("Scan for networks?",
                                info: "While connected, a scan interrupts your connection for several seconds.",
                                accept: "Scan", style: .informational)
            }
            if !proceed { return }
        }
        let client = self.client
        commandQueue.async {
            do {
                try client.scan()
                DispatchQueue.main.async { self.refresh(forceNetworks: true) }
            } catch {
                let text = (error as? ControlError)?.message ?? error.localizedDescription
                DispatchQueue.main.async { self.showError("Could not start a scan", info: text) }
            }
        }
    }

    private func disconnect() {
        pending = nil
        updateStatusItem()
        let client = self.client
        commandQueue.async {
            do {
                try client.disconnect()
                DispatchQueue.main.async { self.refresh(forceNetworks: false) }
            } catch {
                let text = (error as? ControlError)?.message ?? error.localizedDescription
                DispatchQueue.main.async { self.showError("Could not disconnect", info: text) }
            }
        }
    }

    private func forget(ssid: String) {
        let name = MenuModel.displayName(ssid)
        let proceed = withModal {
            Prompts.confirm("Forget \"\(name)\"?",
                            info: "The saved password for this network is removed. You will have to enter it again to rejoin.",
                            accept: "Forget")
        }
        if proceed { sendForget(ssid: ssid) }
    }

    private func sendForget(ssid: String) {
        let client = self.client
        commandQueue.async {
            do {
                try client.forget(ssid: ssid)
                DispatchQueue.main.async { self.refresh(forceNetworks: true) }
            } catch {
                let text = (error as? ControlError)?.message ?? error.localizedDescription
                DispatchQueue.main.async { self.showError("Could not forget the network", info: text) }
            }
        }
    }

    private func toggleAutoJoin() {
        guard let current = status else { return }
        let enabled = !current.autoConnect
        status?.autoConnect = enabled      // optimistic, corrected by the next poll
        if menuIsOpen { rebuildMenu() }
        let client = self.client
        commandQueue.async {
            do {
                try client.setAutoConnect(enabled)
                DispatchQueue.main.async { self.refresh() }
            } catch {
                let text = (error as? ControlError)?.message ?? error.localizedDescription
                DispatchQueue.main.async {
                    self.showError("Could not change Auto-Join", info: text)
                    self.refresh()
                }
            }
        }
    }

    private func toggleOpenAtLogin() {
        let enable = !loginItem.isEnabled
        let item = loginItem
        commandQueue.async {
            do {
                let outcome = try (enable ? item.enable() : item.disable())
                DispatchQueue.main.async {
                    self.openAtLogin = item.isEnabled
                    if let warning = outcome.warning { self.showError("Open at Login is set", info: warning) }
                }
            } catch {
                DispatchQueue.main.async {
                    self.openAtLogin = item.isEnabled
                    self.showError("Could not change Open at Login", info: "\(error)")
                }
            }
        }
    }

    private func viewLog() {
        let url = URL(fileURLWithPath: AppInfo.logPath)
        guard FileManager.default.fileExists(atPath: AppInfo.logPath) else {
            showError("No log file yet", info: "\(AppInfo.logPath) does not exist.")
            return
        }
        if let console = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.Console") {
            NSWorkspace.shared.open([url], withApplicationAt: console, configuration: NSWorkspace.OpenConfiguration()) { _, error in
                if let error = error {
                    DispatchQueue.main.async { self.showError("Could not open the log", info: error.localizedDescription) }
                }
            }
        } else {
            NSWorkspace.shared.open(url)
        }
    }

    private func about() {
        var lines = ["Version \(AppInfo.version)", "Control protocol version 1", "Socket: \(options.socketPath)"]
        if let version = status?.version { lines.append("Service protocol version: \(version)") }
        withModal { _ = Prompts.alert("Dongle Wi-Fi", info: lines.joined(separator: "\n")) }
    }
}
