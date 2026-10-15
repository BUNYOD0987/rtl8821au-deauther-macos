// DumpMenu.swift: debug modes that need no screen.
//   --dump-menu [scenario]   builds the real NSMenu for a scenario (or live data) and prints it
//   --dry-run-login ...      prints what Open at Login would do
//   --render-images DIR      writes PNGs of the icons

import AppKit

enum DumpMenu {
    static func run(scenario: String?, live: Bool, options: AppOptions) -> Int32 {
        _ = NSApplication.shared
        var input: MenuInput
        var title: String
        if live {
            let client = ControlClient(socketPath: options.socketPath)
            input = MenuInput(status: nil, networks: nil, saved: nil, pending: nil,
                              openAtLogin: LoginItem().isEnabled,
                              logExists: FileManager.default.fileExists(atPath: AppInfo.logPath),
                              versionString: AppInfo.version)
            do {
                let status = try client.status()
                input.status = status
                if status.state != .noDongle { input.networks = try? client.networks() }
                input.saved = try? client.saved()
            } catch let error as ControlError {
                // Service down: status stays nil, exactly what the app would show.
                input.serviceProblem = MenuModel.describeUnreachable(error)
            } catch {}
            title = "live data from \(options.socketPath)"
        } else {
            let name = scenario ?? "connected"
            guard let scenarioInput = Scenarios.input(name) else {
                FileHandle.standardError.write(Data("unknown scenario \(name). Known: \(Scenarios.names.joined(separator: ", "))\n".utf8))
                return 2
            }
            input = scenarioInput
            title = "scenario \(name)"
        }
        print(describe(input, title: title))
        return 0
    }

    static func describe(_ input: MenuInput, title: String) -> String {
        var out: [String] = []
        let display = MenuModel.displayState(status: input.status, pending: input.pending)
        let icon = MenuModel.icon(display, status: input.status)
        let image = Icons.statusImage(icon)
        out.append("== \(title)")
        out.append("icon: \(icon.symbol)\(icon.variableValue.map { " (variable \($0))" } ?? "") animated=\(icon.animated) resolved=\(image != nil)")
        out.append("tooltip: \(MenuModel.tooltip(display, status: input.status, pending: input.pending, serviceProblem: input.serviceProblem))")
        let menu = NSMenu(title: "Dongle Wi-Fi")
        menu.autoenablesItems = false
        MenuRenderer.render(MenuModel.build(input), into: menu, target: nil, action: Selector(("dumpOnly:")))
        out.append("menu:")
        out.append(contentsOf: lines(for: menu, indent: "  "))
        return out.joined(separator: "\n")
    }

    static func lines(for menu: NSMenu, indent: String) -> [String] {
        var out: [String] = []
        for item in menu.items {
            if item.isSeparatorItem { out.append(indent + "--------"); continue }
            let info = item.representedObject as? MenuItemInfo
            var flags: [String] = []
            flags.append(item.isEnabled ? "enabled" : "disabled")
            if item.state == .on { flags.append("checked") }
            if let spec = info?.spec {
                if spec.style != .normal { flags.append("style=\(spec.style)") }
                if let action = spec.action { flags.append("action=\(action)") }
                if let bars = spec.signalBars { flags.append("bars=\(bars)") }
                if spec.signalBars != nil && spec.secured { flags.append("lock") }
                if spec.saved { flags.append("saved") }
            }
            if item.image != nil { flags.append("image") }
            if item.keyEquivalent != "" { flags.append("key=\(item.keyEquivalent)") }
            var line = indent + "\"\(item.title)\"  [" + flags.joined(separator: ", ") + "]"
            if let tip = item.toolTip, !tip.isEmpty { line += "  tip: \(tip)" }
            out.append(line)
            if let sub = item.submenu {
                out.append(indent + "  submenu:")
                out.append(contentsOf: lines(for: sub, indent: indent + "    "))
            }
        }
        return out
    }

    static func dryRunLogin(enable: Bool, options: AppOptions) -> Int32 {
        let item = LoginItem(agentsDirectory: options.agentsDirectory, dryRun: true)
        do {
            let outcome = try (enable ? item.enable() : item.disable())
            print("Open at Login dry run (\(enable ? "enable" : "disable")), currently \(item.isEnabled ? "enabled" : "disabled")")
            for step in outcome.steps { print("  " + step) }
            if enable, let text = try? String(decoding: item.plistData(), as: UTF8.self) {
                print("plist that would be written:")
                print(text)
            }
            return 0
        } catch {
            FileHandle.standardError.write(Data("dry run failed: \(error)\n".utf8))
            return 1
        }
    }

    static func renderImages(directory: String) -> Int32 {
        _ = NSApplication.shared
        do { try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true) }
        catch { FileHandle.standardError.write(Data("cannot create \(directory): \(error)\n".utf8)); return 1 }
        var written = 0
        func save(_ image: NSImage?, _ name: String) {
            guard let image = image, let data = Icons.pngData(image) else {
                print("could not render \(name)")
                return
            }
            let path = directory + "/" + name + ".png"
            if (try? data.write(to: URL(fileURLWithPath: path))) != nil { written += 1; print("wrote \(path)") }
        }
        let states: [(String, DisplayState, ServiceStatus?)] = [
            ("icon-connected", .connected("x"), nil), ("icon-connecting", .connecting("x"), nil),
            ("icon-idle", .idle, nil), ("icon-idle-error", .idle, ServiceStatus(state: .idle, lastError: "x")),
            ("icon-nodongle", .noDongle, nil), ("icon-down", .serviceDown, nil),
        ]
        for (name, state, status) in states {
            let icon = MenuModel.icon(state, status: status)
            if icon.animated {
                for frame in 0..<4 { save(Icons.statusImage(icon, frame: frame), "\(name)-\(frame)") }
            } else {
                save(Icons.statusImage(icon), name)
            }
        }
        for bars in 0...3 {
            save(Icons.networkImage(bars: bars, secured: true), "row-secured-\(bars)")
            save(Icons.networkImage(bars: bars, secured: false), "row-open-\(bars)")
        }
        let prompts: [(String, String?, String, String, String?)] = [
            ("prompt-password", "FTC-2025-RC", "", "robotics-2025", nil),
            ("prompt-password-short", "FTC-2025-RC", "", "abc", "The previous password did not work."),
            ("prompt-other-network", nil, "Hidden-Lab", "hidden-lab-pass", nil),
        ]
        for (name, ssid, sampleSSID, password, note) in prompts {
            if let data = PasswordPrompt.snapshotPNG(ssid: ssid, sampleSSID: sampleSSID, samplePassword: password, errorNote: note) {
                let path = directory + "/" + name + ".png"
                if (try? data.write(to: URL(fileURLWithPath: path))) != nil { written += 1; print("wrote \(path)") }
            } else {
                print("could not render \(name)")
            }
        }
        return written > 0 ? 0 : 1
    }
}
