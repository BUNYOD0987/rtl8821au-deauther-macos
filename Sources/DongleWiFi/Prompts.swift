// Prompts.swift: the alerts. Everything here runs on the main thread.

import AppKit

enum Prompts {
    static func activate() {
        if #available(macOS 14.0, *) { NSApp.activate() } else { NSApp.activate(ignoringOtherApps: true) }
    }

    /// Simple informational or confirmation alert. Returns true when the first button was chosen.
    @discardableResult
    static func alert(_ message: String, info: String? = nil, buttons: [String] = ["OK"], style: NSAlert.Style = .informational) -> Int {
        let alert = NSAlert()
        alert.alertStyle = style
        if style == .informational, let icon = Icons.alertIcon() { alert.icon = icon }
        alert.messageText = message
        if let info = info { alert.informativeText = info }
        for title in buttons { alert.addButton(withTitle: title) }
        activate()
        let response = alert.runModal()
        return response.rawValue - NSApplication.ModalResponse.alertFirstButtonReturn.rawValue
    }

    static func confirm(_ message: String, info: String, accept: String, style: NSAlert.Style = .warning) -> Bool {
        alert(message, info: info, buttons: [accept, "Cancel"], style: style) == 0
    }
}

/// The password sheet: an NSAlert with a secure text field accessory, an optional network name
/// field (Join Other Network), a Show password checkbox, and a live validity hint.
final class PasswordPrompt: NSObject, NSTextFieldDelegate {
    struct Entry {
        var ssid: String
        /// UTF-8 bytes of the typed password. The caller must wipe them after use (PMK.deriveAndWipe).
        var passphrase: [UInt8]
    }

    private let fixedSSID: String?
    private let alert = NSAlert()
    private let ssidField = NSTextField(frame: NSRect(x: 0, y: 78, width: 320, height: 24))
    private let secureField = NSSecureTextField(frame: NSRect(x: 0, y: 44, width: 320, height: 24))
    private let plainField = NSTextField(frame: NSRect(x: 0, y: 44, width: 320, height: 24))
    private let hint = NSTextField(labelWithString: "")
    private let showBox = NSButton(checkboxWithTitle: "Show password", target: nil, action: nil)

    private init(ssid: String?) {
        fixedSSID = ssid
        super.init()
    }

    /// Asks for the password of a known network (`ssid` set) or for a network name and password
    /// (`ssid` nil). Returns nil when cancelled.
    static func ask(ssid: String?, errorNote: String? = nil) -> Entry? {
        let prompt = PasswordPrompt(ssid: ssid)
        return prompt.run(errorNote: errorNote)
    }

    /// Builds the alert and its accessory view (shared by the real prompt and the image renderer).
    private func prepare(errorNote: String?) {
        let askForSSID = fixedSSID == nil
        let height: CGFloat = askForSSID ? 106 : 72
        let container = NSView(frame: NSRect(x: 0, y: 0, width: 320, height: height))

        // Frames are relative to the container, bottom up: checkbox, hint, password, (network name).
        ssidField.placeholderString = "Network name"
        secureField.placeholderString = "Password"
        plainField.placeholderString = "Password"
        plainField.isHidden = true
        hint.font = NSFont.systemFont(ofSize: 11)
        hint.textColor = .secondaryLabelColor
        hint.frame = NSRect(x: 0, y: 24, width: 320, height: 14)
        showBox.frame = NSRect(x: 0, y: 2, width: 200, height: 18)
        showBox.target = self
        showBox.action = #selector(toggleShow(_:))

        for field in [ssidField, secureField, plainField] { field.delegate = self }
        if askForSSID { container.addSubview(ssidField) }
        container.addSubview(secureField)
        container.addSubview(plainField)
        container.addSubview(hint)
        container.addSubview(showBox)

        if let ssid = fixedSSID {
            alert.messageText = "Enter the password for \"\(MenuModel.displayName(ssid))\""
            alert.informativeText = (errorNote.map { $0 + "\n\n" } ?? "")
                + "The password is turned into a key on this Mac. Only the key is sent to the Wi-Fi service."
        } else {
            alert.messageText = "Join a Wi-Fi network"
            alert.informativeText = "Enter the name and password of the network, for example a hidden network. "
                + "Only a key derived from the password is sent to the Wi-Fi service."
        }
        alert.alertStyle = .informational
        if let icon = Icons.alertIcon() { alert.icon = icon }
        alert.addButton(withTitle: "Join")
        alert.addButton(withTitle: "Cancel")
        alert.accessoryView = container
        alert.window.initialFirstResponder = askForSSID ? ssidField : secureField
        validate()
    }

    private func run(errorNote: String?) -> Entry? {
        prepare(errorNote: errorNote)
        Prompts.activate()
        let response = alert.runModal()
        defer { clearFields() }
        guard response == .alertFirstButtonReturn else { return nil }

        let ssid = fixedSSID ?? ssidField.stringValue
        let text = showBox.state == .on ? plainField.stringValue : secureField.stringValue
        return Entry(ssid: ssid, passphrase: Array(text.utf8))
    }

    /// Debug helper for --render-images: the prompt as a PNG, with sample text typed in. No screen needed.
    static func snapshotPNG(ssid: String?, sampleSSID: String, samplePassword: String, errorNote: String?) -> Data? {
        let prompt = PasswordPrompt(ssid: ssid)
        prompt.prepare(errorNote: errorNote)
        prompt.ssidField.stringValue = sampleSSID
        prompt.secureField.stringValue = samplePassword
        prompt.validate()
        prompt.alert.window.appearance = NSAppearance(named: .aqua)
        prompt.alert.layout()
        guard let view = prompt.alert.window.contentView,
              let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return nil }
        view.cacheDisplay(in: view.bounds, to: rep)
        let image = NSImage(size: view.bounds.size)
        image.addRepresentation(rep)
        return Icons.pngData(image, scale: 2)   // composited over white, the window background is not captured
    }

    @objc private func toggleShow(_ sender: NSButton) {
        let showing = sender.state == .on
        if showing {
            plainField.stringValue = secureField.stringValue
            secureField.stringValue = ""
        } else {
            secureField.stringValue = plainField.stringValue
            plainField.stringValue = ""
        }
        plainField.isHidden = !showing
        secureField.isHidden = showing
        alert.window.makeFirstResponder(showing ? plainField : secureField)
        validate()
    }

    func controlTextDidChange(_ notification: Notification) { validate() }

    private var currentPassword: [UInt8] {
        Array((showBox.state == .on ? plainField.stringValue : secureField.stringValue).utf8)
    }

    private func validate() {
        var ok = true
        var message = ""
        var bytes = currentPassword
        defer { PMK.wipe(&bytes) }
        if !bytes.isEmpty, let problem = PMK.validate(passphrase: bytes) {
            ok = false
            message = problem.message
        } else if bytes.isEmpty {
            ok = false
        }
        if fixedSSID == nil {
            let ssid = ssidField.stringValue
            if !PMK.validate(ssid: ssid) {
                ok = false
                if !ssid.isEmpty { message = "The network name must be 1 to 32 bytes" }
            }
        }
        hint.stringValue = message
        alert.buttons.first?.isEnabled = ok
    }

    /// Best effort: blank the fields so the text is not kept by the controls (see PMK.swift).
    private func clearFields() {
        secureField.stringValue = ""
        plainField.stringValue = ""
        ssidField.stringValue = ""
    }
}
