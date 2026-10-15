// MenuRenderer.swift: turns MenuItemSpec values into NSMenuItems, and draws the icons.

import AppKit

/// Stored in NSMenuItem.representedObject so clicks and the --dump-menu mode can read the spec back.
final class MenuItemInfo: NSObject {
    let spec: MenuItemSpec
    init(spec: MenuItemSpec) { self.spec = spec }
}

enum MenuRenderer {
    /// Fills `menu` with items for `specs`. If the structure (kinds, actions, submenus) matches what
    /// is already there the items are updated in place, which keeps an open menu steady (no lost
    /// highlight) while a refresh arrives.
    static func render(_ specs: [MenuItemSpec], into menu: NSMenu, target: AnyObject?, action: Selector) {
        if canUpdateInPlace(specs, menu: menu) {
            for (spec, item) in zip(specs, menu.items) {
                configure(item, with: spec, target: target, action: action)
                if let sub = spec.submenu, let submenu = item.submenu {
                    render(sub, into: submenu, target: target, action: action)
                }
            }
            return
        }
        menu.removeAllItems()
        for spec in specs { menu.addItem(makeItem(spec, target: target, action: action)) }
    }

    private static func structureMatches(_ spec: MenuItemSpec, _ item: NSMenuItem) -> Bool {
        if spec.isSeparator != item.isSeparatorItem { return false }
        if spec.isSeparator { return true }
        guard let info = item.representedObject as? MenuItemInfo else { return false }
        if info.spec.action != spec.action || info.spec.style != spec.style { return false }
        if (info.spec.submenu == nil) != (spec.submenu == nil) { return false }
        if let sub = spec.submenu, let existing = item.submenu {
            return sub.count == existing.items.count && zip(sub, existing.items).allSatisfy(structureMatches)
        }
        return true
    }

    private static func canUpdateInPlace(_ specs: [MenuItemSpec], menu: NSMenu) -> Bool {
        guard specs.count == menu.items.count else { return false }
        return zip(specs, menu.items).allSatisfy(structureMatches)
    }

    static func makeItem(_ spec: MenuItemSpec, target: AnyObject?, action: Selector) -> NSMenuItem {
        if spec.isSeparator { return NSMenuItem.separator() }
        let item: NSMenuItem
        if spec.style == .sectionHeader, #available(macOS 14.0, *) {
            item = NSMenuItem.sectionHeader(title: spec.title)
        } else {
            item = NSMenuItem(title: spec.title, action: nil, keyEquivalent: "")
        }
        if spec.action == .quit { item.keyEquivalent = "q" }
        if let sub = spec.submenu {
            let submenu = NSMenu(title: spec.title)
            submenu.autoenablesItems = false
            for subSpec in sub { submenu.addItem(makeItem(subSpec, target: target, action: action)) }
            item.submenu = submenu
        }
        configure(item, with: spec, target: target, action: action)
        return item
    }

    static func configure(_ item: NSMenuItem, with spec: MenuItemSpec, target: AnyObject?, action: Selector) {
        item.representedObject = MenuItemInfo(spec: spec)
        item.isEnabled = spec.enabled
        item.state = spec.checked ? .on : .off
        item.toolTip = spec.tooltip
        item.target = target
        item.action = (spec.action != nil && spec.enabled) ? action : nil

        let plain = spec.title
        switch spec.style {
        case .header:
            item.attributedTitle = NSAttributedString(string: plain, attributes: [
                .font: NSFont.systemFont(ofSize: 13, weight: .semibold),
                .foregroundColor: NSColor.labelColor,
            ])
        case .detail:
            item.attributedTitle = NSAttributedString(string: plain, attributes: [
                .font: NSFont.menuFont(ofSize: 11),
                .foregroundColor: NSColor.secondaryLabelColor,
            ])
        case .sectionHeader:
            // macOS 14 and later have real section headers; earlier versions get a styled disabled item.
            if #unavailable(macOS 14.0) {
                item.attributedTitle = NSAttributedString(string: plain, attributes: [
                    .font: NSFont.systemFont(ofSize: 11, weight: .semibold),
                    .foregroundColor: NSColor.secondaryLabelColor,
                ])
            }
        case .normal:
            if spec.saved {
                let text = NSMutableAttributedString(string: plain, attributes: [.font: NSFont.menuFont(ofSize: 0)])
                text.append(NSAttributedString(string: "   Saved", attributes: [
                    .font: NSFont.menuFont(ofSize: 11),
                    .foregroundColor: NSColor.secondaryLabelColor,
                ]))
                item.attributedTitle = text
                item.title = plain
            } else {
                item.attributedTitle = nil
                item.title = plain
            }
        }

        if let bars = spec.signalBars {
            item.image = Icons.networkImage(bars: bars, secured: spec.secured)
        } else {
            item.image = nil
        }
    }
}

enum Icons {
    /// Variable value for the "wifi" symbol per bar count.
    static func variableValue(forBars bars: Int) -> Double {
        switch bars {
        case ..<1: return 0.0
        case 1: return 0.34
        case 2: return 0.67
        default: return 1.0
        }
    }

    static func symbol(_ name: String, variableValue: Double? = nil, description: String?) -> NSImage? {
        if let value = variableValue {
            return NSImage(systemSymbolName: name, variableValue: value, accessibilityDescription: description)
        }
        return NSImage(systemSymbolName: name, accessibilityDescription: description)
    }

    /// The menu bar image for a status icon. Returns nil when neither the symbol nor its fallback
    /// exists (the caller then uses a text title).
    static func statusImage(_ icon: StatusIcon, frame: Int = 0) -> NSImage? {
        var image: NSImage?
        if icon.animated {
            let steps: [Double] = [0.0, 0.34, 0.67, 1.0]
            image = symbol("wifi", variableValue: steps[((frame % steps.count) + steps.count) % steps.count], description: "Wi-Fi connecting")
        } else {
            image = symbol(icon.symbol, variableValue: icon.variableValue, description: "Wi-Fi status")
        }
        if image == nil { image = symbol(icon.fallbackSymbol, description: "Wi-Fi status") }
        image?.isTemplate = true
        return image
    }

    /// Signal bars with an optional lock to their left, drawn as one template image so the menu
    /// tints it correctly and the titles of secured and open rows stay aligned.
    static func networkImage(bars: Int, secured: Bool) -> NSImage {
        let size = NSSize(width: 34, height: 16)
        let wifi = symbol("wifi", variableValue: variableValue(forBars: bars), description: "Signal strength")
        let lock = secured ? symbol("lock.fill", description: "Secured") : nil
        let image = NSImage(size: size, flipped: false) { _ in
            NSColor.black.set()
            if let lock = lock {
                let rect = aspectFit(lock.size, in: NSRect(x: 1, y: 2, width: 10, height: 12))
                lock.draw(in: rect)
            }
            if let wifi = wifi {
                let rect = aspectFit(wifi.size, in: NSRect(x: 15, y: 0, width: 19, height: 16))
                wifi.draw(in: rect)
            }
            return true
        }
        image.isTemplate = true
        image.accessibilityDescription = secured ? "Secured network, signal \(bars) of 3" : "Open network, signal \(bars) of 3"
        return image
    }

    private static func aspectFit(_ source: NSSize, in box: NSRect) -> NSRect {
        guard source.width > 0, source.height > 0 else { return box }
        let scale = min(box.width / source.width, box.height / source.height)
        let width = source.width * scale
        let height = source.height * scale
        return NSRect(x: box.minX + (box.width - width) / 2, y: box.minY + (box.height - height) / 2, width: width, height: height)
    }

    /// Icon for alerts, so they do not show a generic application icon.
    static func alertIcon() -> NSImage? {
        guard let base = NSImage(systemSymbolName: "wifi", accessibilityDescription: "Wi-Fi") else { return nil }
        let configuration = NSImage.SymbolConfiguration(pointSize: 40, weight: .regular)
            .applying(NSImage.SymbolConfiguration(paletteColors: [NSColor.controlAccentColor]))
        return base.withSymbolConfiguration(configuration)
    }

    /// Debug helper: renders an image to PNG data (used by --render-images).
    static func pngData(_ image: NSImage, scale: CGFloat = 4) -> Data? {
        let width = Int(image.size.width * scale)
        let height = Int(image.size.height * scale)
        guard width > 0, height > 0,
              let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: width, pixelsHigh: height, bitsPerSample: 8,
                                         samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                         colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0),
              let context = NSGraphicsContext(bitmapImageRep: rep) else { return nil }
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = context
        let bounds = NSRect(x: 0, y: 0, width: width, height: height)
        NSColor.white.setFill()
        bounds.fill()
        image.draw(in: bounds)
        NSGraphicsContext.restoreGraphicsState()
        return rep.representation(using: .png, properties: [:])
    }
}
