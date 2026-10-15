// DonglePresence.swift: is the USB dongle plugged in? Asked directly from the USB registry, so the app can tell
// "dongle unplugged" (the service exits by itself then) from "service broken".
import Foundation
import IOKit

enum DonglePresence {
    static let vendorID = 0x2357      // TP-Link
    static let productID = 0x0120     // Archer T2U Plus (RTL8821AU)

    static func isPluggedIn() -> Bool {
        guard let matching = IOServiceMatching("IOUSBHostDevice") as NSMutableDictionary? else { return false }
        matching["idVendor"] = vendorID
        matching["idProduct"] = productID
        // IOServiceGetMatchingService consumes the dictionary reference.
        let service = IOServiceGetMatchingService(kIOMainPortDefault, matching)
        if service != 0 { IOObjectRelease(service); return true }
        return false
    }
}
