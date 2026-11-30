// Деаутер.app — панель управления демоном com.rtl8821au.deauth.
import AppKit

let daemonLabel = "com.rtl8821au.deauth"
let plistPath = "/Library/LaunchDaemons/\(daemonLabel).plist"
let logPath = "/var/log/rtl8821au-deauth.log"

enum Palette {
    static let card = NSColor(white: 1, alpha: 0.055)
    static let cardBorder = NSColor(white: 1, alpha: 0.11)
    static let text = NSColor(srgbRed: 0.96, green: 0.96, blue: 0.98, alpha: 1)
    static let secondary = NSColor(srgbRed: 0.66, green: 0.66, blue: 0.71, alpha: 1)
    static let tertiary = NSColor(srgbRed: 0.48, green: 0.48, blue: 0.53, alpha: 1)
    static let green = NSColor(srgbRed: 0.22, green: 0.86, blue: 0.4, alpha: 1)
    static let yellow = NSColor(srgbRed: 1.0, green: 0.84, blue: 0.04, alpha: 1)
    static let red = NSColor(srgbRed: 1.0, green: 0.32, blue: 0.28, alpha: 1)
    static let teal = NSColor(srgbRed: 0.36, green: 0.8, blue: 1.0, alpha: 1)
    static let orange = NSColor(srgbRed: 1.0, green: 0.62, blue: 0.04, alpha: 1)
    static let logGreen = NSColor(srgbRed: 0.38, green: 0.85, blue: 0.48, alpha: 1)
    static let logRed = NSColor(srgbRed: 1.0, green: 0.46, blue: 0.42, alpha: 1)
    static let logText = NSColor(srgbRed: 0.87, green: 0.87, blue: 0.9, alpha: 1)
    static let console = NSColor(white: 0, alpha: 0.25)
}

final class Card: NSView {
    init(radius: CGFloat = 20) {
        super.init(frame: .zero)
        wantsLayer = true
        layer?.backgroundColor = Palette.card.cgColor
        layer?.cornerRadius = radius
        layer?.borderWidth = 1
        layer?.borderColor = Palette.cardBorder.cgColor
        layer?.shadowColor = NSColor.black.cgColor
        layer?.shadowOpacity = 0.35
        layer?.shadowRadius = 10
        layer?.shadowOffset = NSSize(width: 0, height: 5)
    }
    required init?(coder: NSCoder) { fatalError() }
}

func label(_ text: String, size: CGFloat, weight: NSFont.Weight = .regular, rounded: Bool = false,
           color: NSColor = Palette.text) -> NSTextField {
    let l = NSTextField(labelWithString: text)
    if rounded, let d = NSFont.systemFont(ofSize: size, weight: weight).fontDescriptor.withDesign(.rounded) {
        l.font = NSFont(descriptor: d, size: size)
    } else {
        l.font = NSFont.systemFont(ofSize: size, weight: weight)
    }
    l.textColor = color
    return l
}

/// Кнопка с вертикальным градиентом и ховером.
final class GradientButton: NSButton {
    var gradTop: NSColor = .white { didSet { needsDisplay = true } }
    var gradBottom: NSColor = .white { didSet { needsDisplay = true } }
    var titleColor: NSColor = .black { didSet { needsDisplay = true } }
    private var hovered = false
    private var tracking: NSTrackingArea?

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let tracking { removeTrackingArea(tracking) }
        let t = NSTrackingArea(rect: bounds, options: [.mouseEnteredAndExited, .activeInKeyWindow], owner: self)
        addTrackingArea(t); tracking = t
    }
    override func mouseEntered(with event: NSEvent) { hovered = true; needsDisplay = true }
    override func mouseExited(with event: NSEvent) { hovered = false; needsDisplay = true }
    override func draw(_ dirtyRect: NSRect) {
        let path = NSBezierPath(roundedRect: bounds, xRadius: 13, yRadius: 13)
        var top = gradTop, bottom = gradBottom
        if hovered { top = top.blended(withFraction: 0.12, of: .white)!; bottom = bottom.blended(withFraction: 0.12, of: .white)! }
        NSGradient(colors: [bottom, top])!.draw(in: path, angle: -90)
        let attrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.systemFont(ofSize: 14.5, weight: .semibold),
            .foregroundColor: isEnabled ? titleColor : titleColor.withAlphaComponent(0.45),
        ]
        let s = NSAttributedString(string: title, attributes: attrs)
        let size = s.size()
        s.draw(at: NSPoint(x: (bounds.width - size.width) / 2, y: (bounds.height - size.height) / 2))
    }
}

/// Маленькая чип-метка с фоном.
final class Chip: NSView {
    let field = NSTextField(labelWithString: "")
    init(text: String = "", color: NSColor = Palette.green, bold: Bool = false) {
        super.init(frame: .zero)
        wantsLayer = true
        layer?.backgroundColor = color.withAlphaComponent(0.16).cgColor
        layer?.cornerRadius = 9
        field.stringValue = text
        field.font = NSFont.systemFont(ofSize: 11, weight: bold ? .bold : .medium)
        field.textColor = color
        addSubview(field)
        field.sizeToFit()
        var f = field.frame
        f.origin = NSPoint(x: 10, y: (18 - f.height) / 2)
        field.frame = f
        frame = NSRect(x: 0, y: 0, width: f.width + 20, height: 18)
    }
    required init?(coder: NSCoder) { fatalError() }
    func setText(_ t: String) {
        field.stringValue = t
        field.sizeToFit()
        var f = field.frame
        f.origin = NSPoint(x: 10, y: (18 - f.height) / 2)
        field.frame = f
        frame.size.width = f.width + 20
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    var window: NSWindow!
    var statusDot: NSView!
    var statusChip: Chip!
    var statusTitle: NSTextField!
    var statusSub: NSTextField!
    var toggleButton: GradientButton!
    var statNums: [NSTextField] = []
    var statChips: [NSView] = []
    var recDot: NSView!
    var totalLabel: NSTextField!
    var logView: NSTextView!
    var busy = false
    var lastTail = ""
    var blink = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 780, height: 620),
                         styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                         backing: .buffered, defer: false)
        window = w
        w.titlebarAppearsTransparent = true
        w.titleVisibility = .hidden
        w.backgroundColor = .clear
        w.isOpaque = false
        w.isMovableByWindowBackground = true
        w.center()
        w.minSize = NSSize(width: 660, height: 540)

        // стеклянный фон
        let glass = NSVisualEffectView(frame: NSRect(x: 0, y: 0, width: 780, height: 620))
        glass.material = .hudWindow
        glass.blendingMode = .behindWindow
        glass.state = .active
        glass.autoresizingMask = [.width, .height]

        let root = NSView(frame: NSRect(x: 0, y: 0, width: 780, height: 620))
        root.autoresizingMask = [.width, .height]
        root.wantsLayer = true
        let tint = CAGradientLayer()
        tint.frame = root.bounds
        tint.colors = [NSColor(srgbRed: 0.05, green: 0.05, blue: 0.075, alpha: 0.86).cgColor,
                       NSColor(srgbRed: 0.04, green: 0.04, blue: 0.06, alpha: 0.94).cgColor]
        tint.startPoint = CGPoint(x: 0.5, y: 0); tint.endPoint = CGPoint(x: 0.5, y: 1)
        root.layer?.addSublayer(tint)
        root.wantsLayer = true
        glass.addSubview(root)
        w.contentView = glass

        // ---- шапка: иконка + имя + чип версии
        let iconView = NSImageView(image: NSApp.applicationIconImage)
        iconView.frame = NSRect(x: 88, y: 548, width: 34, height: 34)
        iconView.autoresizingMask = [.minXMargin]
        root.addSubview(iconView)

        let title = label("Деаутер", size: 23, weight: .bold, rounded: true)
        title.frame = NSRect(x: 132, y: 552, width: 240, height: 30)
        title.autoresizingMask = [.minXMargin]
        root.addSubview(title)

        let ver = Chip(text: "v1.0", color: Palette.secondary)
        ver.frame = NSRect(x: 248, y: 556, width: 48, height: 20)
        ver.autoresizingMask = [.minXMargin]
        root.addSubview(ver)

        let sub = label("глушилка wi-fi на свистке · работает в локальной зоне", size: 12, color: Palette.secondary)
        sub.frame = NSRect(x: 88, y: 524, width: 500, height: 18)
        sub.autoresizingMask = [.minXMargin]
        root.addSubview(sub)

        // ---- статусная карточка
        let statusCard = Card()
        statusCard.frame = NSRect(x: 24, y: 424, width: 732, height: 92)
        statusCard.autoresizingMask = [.width, .minXMargin]
        root.addSubview(statusCard)

        statusDot = NSView(frame: NSRect(x: 30, y: 37, width: 18, height: 18))
        statusDot.wantsLayer = true
        statusDot.layer?.cornerRadius = 9
        statusDot.layer?.backgroundColor = Palette.tertiary.cgColor
        statusCard.addSubview(statusDot)

        statusChip = Chip(text: "—", color: Palette.tertiary, bold: true)
        statusChip.frame.origin = NSPoint(x: 62, y: 50)
        statusCard.addSubview(statusChip)

        statusTitle = label("проверяю…", size: 20, weight: .bold, rounded: true)
        statusTitle.frame = NSRect(x: 62, y: 44, width: 380, height: 30)
        statusCard.addSubview(statusTitle)

        statusSub = label("", size: 12, color: Palette.secondary)
        statusSub.frame = NSRect(x: 62, y: 24, width: 380, height: 18)
        statusCard.addSubview(statusSub)

        toggleButton = GradientButton(title: "Включить", target: self, action: #selector(toggle(_:)))
        toggleButton.frame = NSRect(x: statusCard.frame.width - 172, y: 22, width: 152, height: 48)
        toggleButton.autoresizingMask = [.minXMargin]
        toggleButton.isBordered = false
        toggleButton.setGreen()
        statusCard.addSubview(toggleButton)

        // ---- статистика
        let defs: [(String, String, NSColor)] = [
            ("Точки доступа", "dot.radiowaves.left.and.right", Palette.green),
            ("Станции", "person.2", Palette.teal),
            ("Фреймы за цикл", "bolt.fill", Palette.orange),
        ]
        let cardW: CGFloat = 230.67, gap: CGFloat = 20
        for i in 0..<3 {
            let c = Card(radius: 18)
            c.frame = NSRect(x: 24 + CGFloat(i) * (cardW + gap), y: 298, width: cardW, height: 106)
            c.autoresizingMask = [.width, .minXMargin]
            root.addSubview(c)
            let iconBG = NSView(frame: NSRect(x: 18, y: 68, width: 26, height: 26))
            iconBG.wantsLayer = true
            iconBG.layer?.backgroundColor = defs[i].2.withAlphaComponent(0.18).cgColor
            iconBG.layer?.cornerRadius = 7
            let sym = NSImageView(image: NSImage(systemSymbolName: defs[i].1, accessibilityDescription: nil)!)
            sym.contentTintColor = defs[i].2
            sym.frame = NSRect(x: 4, y: 4, width: 18, height: 18)
            iconBG.addSubview(sym)
            c.addSubview(iconBG)
            let cap = label(defs[i].0.uppercased(), size: 9.5, color: Palette.secondary)
            cap.frame = NSRect(x: 54, y: 74, width: cardW - 60, height: 14)
            c.addSubview(cap)
            let num = label("—", size: 30, weight: .bold, rounded: true)
            num.frame = NSRect(x: 18, y: 18, width: cardW - 36, height: 40)
            c.addSubview(num)
            statNums.append(num); statChips.append(iconBG)
        }

        // ---- консоль
        let logCard = Card(radius: 16)
        logCard.frame = NSRect(x: 24, y: 58, width: 732, height: 220)
        logCard.autoresizingMask = [.width, .height, .minXMargin]
        root.addSubview(logCard)

        let logTitle = label("ЖУРНАЛ", size: 9.5, color: Palette.secondary)
        logTitle.frame = NSRect(x: 18, y: 192, width: 120, height: 14)
        logCard.addSubview(logTitle)

        recDot = NSView(frame: NSRect(x: logCard.frame.width - 60, y: 194, width: 8, height: 8))
        recDot.wantsLayer = true
        recDot.layer?.cornerRadius = 4
        recDot.layer?.backgroundColor = Palette.logGreen.cgColor
        recDot.autoresizingMask = [.minXMargin]
        recDot.isHidden = true
        logCard.addSubview(recDot)
        let recText = label("живой", size: 9.5, color: Palette.logGreen)
        recText.frame = NSRect(x: logCard.frame.width - 46, y: 192, width: 50, height: 14)
        recText.autoresizingMask = [.minXMargin]
        logCard.addSubview(recText)

        let scroll = NSScrollView(frame: NSRect(x: 10, y: 8, width: 712, height: 178))
        scroll.autoresizingMask = [.width, .height]
        scroll.hasVerticalScroller = true
        scroll.drawsBackground = false
        scroll.scrollerStyle = .overlay
        logView = NSTextView(frame: NSRect(x: 0, y: 0, width: 712, height: 178))
        logView.isEditable = false
        logView.drawsBackground = false
        logView.textContainerInset = NSSize(width: 8, height: 6)
        scroll.documentView = logView
        logCard.addSubview(scroll)

        // ---- подвал
        totalLabel = label("", size: 11, color: Palette.tertiary)
        totalLabel.frame = NSRect(x: 24, y: 32, width: 500, height: 16)
        totalLabel.autoresizingMask = [.width, .minXMargin]
        root.addSubview(totalLabel)

        let hint = label(logPath, size: 10, color: Palette.tertiary)
        hint.frame = NSRect(x: 24, y: 12, width: 500, height: 14)
        hint.autoresizingMask = [.width, .minXMargin]
        root.addSubview(hint)

        NSApp.activate(ignoringOtherApps: true)
        w.makeKeyAndOrderFront(nil)

        refresh()
        Timer.scheduledTimer(timeInterval: 1.5, target: self, selector: #selector(refresh), userInfo: nil, repeats: true)
        Timer.scheduledTimer(timeInterval: 0.7, target: self, selector: #selector(blinkTick), userInfo: nil, repeats: true)
    }

    @objc func blinkTick() {
        blink.toggle()
        recDot.alphaValue = blink ? 1 : 0.25
    }

    // MARK: состояние демона

    enum State { case running, waiting, off }

    func daemonState() -> State {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = ["print", "system/\(daemonLabel)"]
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
        do { try p.run() } catch { return .off }
        p.waitUntilExit()
        let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        guard let line = out.split(separator: "\n").first(where: { $0.contains("state =") }) else { return .off }
        if line.contains("running") { return .running }
        if line.contains("spawn scheduled") { return .waiting }
        return .off
    }

    struct Stats {
        var cycle = 0, aps = 0, stations = 0, frames = 0
        var reconn = 0, silent = 0
        var totalFrames = 0, totalStations = 0, totalReconn = 0, hadTotal = false
    }

    func lastStats(from tail: String) -> Stats {
        var s = Stats()
        for sline in tail.split(separator: "\n") {
            let line = String(sline)
            if let r = try? NSRegularExpression(pattern: #"cycle (\d+): (\d+) access point\(s\), (\d+) station\(s\), (\d+) frame\(s\)(?:, (\d+) reconnect\(s\) blocked, (\d+) station\(s\) went silent)?"#),
               let m = r.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)) {
                func g(_ i: Int) -> Int? { guard let rg = Range(m.range(at: i), in: line) else { return nil }; return Int(line[rg]) }
                if let c = g(1), let a = g(2), let st = g(3), let f = g(4) {
                    s.cycle = c; s.aps = a; s.stations = st; s.frames = f
                    s.reconn = g(5) ?? 0; s.silent = g(6) ?? 0
                }
            }
            if let r = try? NSRegularExpression(pattern: #"done: (\d+) deauthentication frame\(s\) over \d+ cycle\(s\), (\d+) station\(s\) seen(?:, (\d+) reconnect\(s\) blocked)?"#),
               let m = r.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)),
               let r1 = Range(m.range(at: 1), in: line), let f = Int(line[r1]),
               let r2 = Range(m.range(at: 2), in: line), let st = Int(line[r2]) {
                s.totalFrames = f; s.totalStations = st; s.hadTotal = true
                if let r3 = Range(m.range(at: 3), in: line) { s.totalReconn = Int(line[r3]) ?? 0 }
            }
        }
        return s
    }

    func logTail() -> String {
        guard let d = FileManager.default.contents(atPath: logPath), !d.isEmpty else { return "(лог пуст)" }
        let chunk = d.count > 16384 ? d.suffix(16384) : d
        var lines = String(decoding: chunk, as: UTF8.self).split(separator: "\n", omittingEmptySubsequences: false)
        if lines.count > 250 { lines = Array(lines.suffix(250)) }
        return lines.joined(separator: "\n")
    }

    func attributedLog(_ text: String) -> NSAttributedString {
        let out = NSMutableAttributedString()
        let mono = NSFont.monospacedSystemFont(ofSize: 10.5, weight: .regular)
        for sline in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let s = String(sline)
            var color = Palette.logText
            if s.contains("cycle ") { color = Palette.logGreen }
            else if s.contains("FAIL") || s.contains("error") { color = Palette.logRed }
            out.append(NSAttributedString(string: s + "\n", attributes: [.font: mono, .foregroundColor: color]))
        }
        return out
    }

    @objc func refresh() {
        guard !busy else { return }
        let state = daemonState()
        let tail = logTail()
        let stats = lastStats(from: tail)
        DispatchQueue.main.async {
            switch state {
            case .running:
                self.apply(stateColor: Palette.green, chip: "РАБОТАЕТ",
                           title: "Работает",
                           sub: stats.cycle > 0
                               ? "за цикл: +\(stats.reconn) не пустил назад · \(stats.silent) утихли"
                               : "свисток активен · фреймы в эфире")
                self.toggleButton.title = "Выключить"; self.toggleButton.setRed()
                self.recDot.isHidden = false
                self.setPulse(true)
            case .waiting:
                self.apply(stateColor: Palette.yellow, chip: "ЖДЁТ СВИСТОК",
                           title: "Ждёт свисток", sub: "воткни свисток в USB — заработает сам")
                self.toggleButton.title = "Выключить"; self.toggleButton.setRed()
                self.recDot.isHidden = true
                self.setPulse(false)
            case .off:
                self.apply(stateColor: Palette.tertiary, chip: "ВЫКЛЮЧЕН",
                           title: "Выключен", sub: "демон остановлен")
                self.toggleButton.title = "Включить"; self.toggleButton.setGreen()
                self.recDot.isHidden = true
                self.setPulse(false)
            }
            self.statNums[0].stringValue = stats.cycle > 0 ? "\(stats.aps)" : "—"
            self.statNums[1].stringValue = stats.cycle > 0 ? "\(stats.stations)" : "—"
            self.statNums[2].stringValue = stats.cycle > 0 ? "\(stats.frames)" : "—"
            if stats.hadTotal {
                self.totalLabel.stringValue = "последний сеанс: всего \(stats.totalFrames) фреймов · \(stats.totalStations) станций · \(stats.totalReconn) возвратов заблокировано"
            } else if stats.cycle > 0 {
                self.totalLabel.stringValue = "всего блокировок возвратов за сеанс: \(stats.reconn)"
            } else { self.totalLabel.stringValue = "" }
            if tail != self.lastTail {
                self.lastTail = tail
                self.logView.textStorage?.setAttributedString(self.attributedLog(tail))
                self.logView.scrollRangeToVisible(NSRange(location: (tail as NSString).length, length: 0))
            }
        }
    }

    func apply(stateColor: NSColor, chip: String, title: String, sub: String) {
        statusDot.layer?.backgroundColor = stateColor.cgColor
        statusDot.layer?.shadowColor = stateColor.cgColor
        statusDot.layer?.shadowOpacity = 0.9
        statusDot.layer?.shadowRadius = 7
        statusDot.layer?.shadowOffset = .zero
        statusChip.layer?.backgroundColor = stateColor.withAlphaComponent(0.16).cgColor
        statusChip.setText(chip)
        statusTitle.stringValue = title
        statusSub.stringValue = sub
    }

    func setPulse(_ on: Bool) {
        statusDot.layer?.removeAnimation(forKey: "pulse")
        guard on else { return }
        let a = CABasicAnimation(keyPath: "opacity")
        a.fromValue = 1.0; a.toValue = 0.35
        a.duration = 0.9; a.autoreverses = true; a.repeatCount = .infinity
        statusDot.layer?.add(a, forKey: "pulse")
    }

    // MARK: вкл/выкл (пароль спрашивает macOS)

    @objc func toggle(_ sender: NSButton) {
        guard !busy else { return }
        let state = daemonState()
        busy = true
        toggleButton.isEnabled = false
        toggleButton.title = "секунду…"
        let script: String
        if state == .off {
            script = "do shell script \"launchctl bootstrap system \(plistPath)\" with administrator privileges"
        } else {
            script = "do shell script \"launchctl bootout system \(daemonLabel)\" with administrator privileges"
        }
        DispatchQueue.global().async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            p.arguments = ["-e", script]
            let err = Pipe(); p.standardError = err; p.standardOutput = Pipe()
            do { try p.run() } catch {}
            p.waitUntilExit()
            let msg = String(data: err.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            DispatchQueue.main.async {
                self.busy = false
                self.toggleButton.isEnabled = true
                if p.terminationStatus != 0 && msg.contains("user canceled") {
                    self.statusSub.stringValue = "отменено — нужен пароль Mac"
                }
                self.refresh()
            }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

extension GradientButton {
    func setGreen() {
        gradTop = NSColor(srgbRed: 0.24, green: 0.9, blue: 0.42, alpha: 1)
        gradBottom = NSColor(srgbRed: 0.13, green: 0.72, blue: 0.3, alpha: 1)
        titleColor = NSColor(srgbRed: 0.02, green: 0.1, blue: 0.05, alpha: 1)
    }
    func setRed() {
        gradTop = NSColor(srgbRed: 1.0, green: 0.36, blue: 0.32, alpha: 1)
        gradBottom = NSColor(srgbRed: 0.82, green: 0.2, blue: 0.17, alpha: 1)
        titleColor = .white
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
