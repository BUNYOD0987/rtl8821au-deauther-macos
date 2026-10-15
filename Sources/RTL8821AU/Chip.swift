// RTL8821AU bring-up: register access, power on/off, 8051 firmware download.
// Sequences ported from FreeBSD sys/dev/rtwn (r21a_init.c, r21a_fw.c, r12a_fw.c, if_rtwn_fw.c).
import Foundation
import IOKit
import IOUSBHost

public enum ChipError: Error, CustomStringConvertible {
    case timeout(String)
    case badFirmware(String)
    case usb(USBError)

    public var description: String {
        switch self {
        case let .timeout(m): return "timeout: \(m)"
        case let .badFirmware(m): return "bad firmware: \(m)"
        case let .usb(e): return "\(e)"
        }
    }
}

public struct FirmwareInfo: CustomStringConvertible {
    public let version: UInt16, subversion: UInt16
    public let month: UInt8, date: UInt8, hour: UInt8, minute: UInt8
    public var description: String {
        String(format: "V%u.%u %02x-%02x %02x:%02x", version, subversion, month, date, hour, minute)
    }
}

public final class RTL8821AU {
    public static let vendorID = 0x2357
    public static let productID = 0x0120

    public let usb: USBDevice
    public var log: (String) -> Void = { _ in }
    public internal(set) var board = BoardConfig()
    var rcr: UInt32 = 0
    var currentChannel: Int = 0
    var currentBand: Band?
    public internal(set) var currentWidth: ChannelWidth = .w20
    var usbInterface: USBInterface?
    var fwBox: UInt32 = 0
    var txPipes: [UInt8: USBPipe] = [:]

    public init() throws {
        usb = try USBDevice(vendorID: Self.vendorID, productID: Self.productID)
    }

    // MARK: Register access (Realtek vendor request 0x05, value = register address)

    private static let regRequest: UInt8 = 0x05

    /// FreeBSD retries each control request up to 10 times, 10 ms apart.
    private func retrying<T>(_ op: () throws -> T) throws -> T {
        var last: Error?
        for _ in 0..<10 {
            do { return try op() } catch {
                last = error
                usleep(10_000)
            }
        }
        if let e = last as? USBError { throw ChipError.usb(e) }
        throw last!
    }

    public func readBytes(_ addr: UInt32, _ n: Int) throws -> [UInt8] {
        try retrying { try usb.vendorRead(request: Self.regRequest, value: UInt16(addr), length: n) }
    }

    public func writeBytes(_ addr: UInt32, _ bytes: [UInt8]) throws {
        try retrying { try usb.vendorWrite(request: Self.regRequest, value: UInt16(addr), data: bytes) }
    }

    public func read8(_ a: UInt32) throws -> UInt8 { try readBytes(a, 1)[0] }
    public func read16(_ a: UInt32) throws -> UInt16 {
        let b = try readBytes(a, 2); return UInt16(b[0]) | UInt16(b[1]) << 8
    }
    public func read32(_ a: UInt32) throws -> UInt32 {
        let b = try readBytes(a, 4)
        return UInt32(b[0]) | UInt32(b[1]) << 8 | UInt32(b[2]) << 16 | UInt32(b[3]) << 24
    }
    public func write8(_ a: UInt32, _ v: UInt8) throws { try writeBytes(a, [v]) }
    public func write16(_ a: UInt32, _ v: UInt16) throws { try writeBytes(a, [UInt8(v & 0xff), UInt8(v >> 8)]) }
    public func write32(_ a: UInt32, _ v: UInt32) throws {
        try writeBytes(a, [UInt8(v & 0xff), UInt8((v >> 8) & 0xff), UInt8((v >> 16) & 0xff), UInt8(v >> 24)])
    }

    func setBits8(_ a: UInt32, clear: UInt8, set: UInt8) throws {
        try write8(a, (try read8(a) & ~clear) | set)
    }
    func setBits16(_ a: UInt32, clear: UInt32, set: UInt32) throws {
        try write16(a, (try read16(a) & ~UInt16(truncatingIfNeeded: clear)) | UInt16(truncatingIfNeeded: set))
    }
    func setBits32(_ a: UInt32, clear: UInt32, set: UInt32) throws {
        try write32(a, (try read32(a) & ~clear) | set)
    }
    /// Operate on one byte of a wider register: byte index `shift` (FreeBSD rtwn_setbits_1_shift).
    func setBits8Shift(_ a: UInt32, clear: UInt32, set: UInt32, shift: Int) throws {
        try setBits8(a + UInt32(shift), clear: UInt8(truncatingIfNeeded: clear >> UInt32(shift * 8)),
                     set: UInt8(truncatingIfNeeded: set >> UInt32(shift * 8)))
    }

    func delay(us: UInt32) { usleep(us) }

    // MARK: Power

    /// r21a_power_on. Software crypto (no ENSEC).
    public func powerOn() throws {
        let fsmco = Reg.apsFsmco
        // Clear suspend and power down bits.
        try setBits8Shift(fsmco, clear: Bit.fsmco_afsmHsus | Bit.fsmco_apdmHpdn, set: 0, shift: 1)
        // Disable GPIO9 as EXT WAKEUP.
        try setBits8(Reg.gpioIntm + 2, clear: 0x01, set: 0)
        // Enable WL suspend.
        try setBits8Shift(fsmco, clear: Bit.fsmco_afsmHsus | Bit.fsmco_afsmPcie, set: 0, shift: 1)
        // Enable LDOA12 MACRO block for all interfaces.
        try setBits8(Reg.ldoa15Ctrl, clear: 0, set: Bit.ldoa15_en)
        // Disable BT_GPS_SEL pins.
        try setBits8(0x067, clear: 0x10, set: 0)
        delay(us: 1000)
        // Release analog IPs to digital isolation.
        try setBits8(Reg.sysIsoCtrl, clear: Bit.iso_ip2mac, set: 0)
        // Disable SW LPS and WL suspend.
        try setBits8Shift(fsmco, clear: Bit.fsmco_apfmRsm | Bit.fsmco_afsmHsus | Bit.fsmco_afsmPcie, set: 0, shift: 1)
        // Wait for the power ready bit.
        try wait("chip power up", tries: 5000, us: 10) { try read32(fsmco) & Bit.fsmco_susHost != 0 }
        // Release WLON reset.
        try setBits8Shift(fsmco, clear: 0, set: Bit.fsmco_rdyMacon, shift: 2)
        // Disable HWPDN.
        try setBits8Shift(fsmco, clear: Bit.fsmco_apdmHpdn, set: 0, shift: 1)
        // Disable WL suspend.
        try setBits8Shift(fsmco, clear: Bit.fsmco_afsmHsus | Bit.fsmco_afsmPcie, set: 0, shift: 1)
        // Power on the MAC.
        try setBits8Shift(fsmco, clear: 0, set: Bit.fsmco_apfmOnmac, shift: 1)
        try wait("MAC power on", tries: 5000, us: 10) { UInt32(try read16(fsmco)) & Bit.fsmco_apfmOnmac == 0 }
        // Switch DPDT_SEL_P output from WL BB; PAPE_G/PAPE_A and LNAON from WL BB.
        try setBits8(Reg.ledCfg3, clear: 0, set: 0x01)
        try setBits8(0x067, clear: 0, set: 0x30)
        try setBits8(0x025, clear: 0x40, set: 0)
        // GPIO9 interrupt setup (falling edge, interrupt mode, input mode, HSISR enables).
        try setBits8(Reg.gpioIntm + 1, clear: 0, set: 0x02)
        try setBits8(0x063, clear: 0, set: 0x02)
        try setBits8(0x062, clear: 0x02, set: 0)
        try setBits8(Reg.hsimr, clear: 0, set: 0x01)
        try setBits8(Reg.hsimr + 2, clear: 0, set: 0x02)
        // XTAL trim.
        try setBits8(Reg.apePllCtrlExt + 2, clear: 0xff, set: 0x82)
        try setBits8(Reg.afeMisc, clear: 0, set: 0x40)
        // Enable MAC DMA / WMAC / SCHEDULE blocks (no hardware security engine).
        try write16(Reg.cr, 0x0000)
        try setBits16(Reg.cr, clear: 0, set: Bit.cr_hciTxdmaEn | Bit.cr_txdmaEn | Bit.cr_hciRxdmaEn
            | Bit.cr_rxdmaEn | Bit.cr_protocolEn | Bit.cr_scheduleEn | Bit.cr_caltmrEn)
        if try read32(Reg.sysCfg) & Bit.sysCfg_trpBtEn != 0 {
            try setBits8(Reg.ldoSwrCtrl, clear: 0, set: 0x40)
        }
    }

    private func wait(_ what: String, tries: Int, us: UInt32, _ cond: () throws -> Bool) throws {
        for _ in 0..<tries {
            if try cond() { return }
            delay(us: us)
        }
        throw ChipError.timeout(what)
    }

    // MARK: Firmware

    /// r21a_fw_reset: reset and re-enable the MCU IO wrapper and the 8051.
    func firmwareReset() throws {
        try setBits8(Reg.rsvCtrl, clear: Bit.rsv_wlock00, set: 0)
        try setBits8(Reg.rsvCtrl + 1, clear: 0x01, set: 0)
        try setBits8Shift(Reg.sysFuncEn, clear: Bit.funcEn_cpuen, set: 0, shift: 1)
        try setBits8(Reg.rsvCtrl, clear: Bit.rsv_wlock00, set: 0)
        try setBits8(Reg.rsvCtrl + 1, clear: 0, set: 0x01)
        try setBits8Shift(Reg.sysFuncEn, clear: 0, set: Bit.funcEn_cpuen, shift: 1)
    }

    /// r12a_fw_download_enable.
    func firmwareDownloadEnable(_ on: Bool) throws {
        if on {
            try setBits8(Reg.mcuFwdl, clear: 0, set: UInt8(Bit.fwdl_en))
            try setBits8Shift(Reg.mcuFwdl, clear: Bit.fwdl_romDlen, set: 0, shift: 2)
        } else {
            try setBits8(Reg.mcuFwdl, clear: UInt8(Bit.fwdl_en), set: 0)
        }
    }

    private func firmwareLoadPage(_ page: Int, _ bytes: ArraySlice<UInt8>) throws {
        var reg = try read32(Reg.mcuFwdl)
        reg = (reg & ~Bit.fwdl_pageMask) | ((UInt32(page) << Bit.fwdl_pageShift) & Bit.fwdl_pageMask)
        try write32(Reg.mcuFwdl, reg)

        var off = FW.startAddr
        var i = bytes.startIndex
        while i < bytes.endIndex {
            let remaining = bytes.endIndex - i
            let n = remaining > FW.maxBlockSize ? FW.maxBlockSize : (remaining > 4 ? 4 : 1)
            try writeBytes(off, Array(bytes[i..<(i + n)]))
            off += UInt32(n)
            i += n
        }
    }

    /// rtwn_load_firmware: download to the 8051 and wait until it reports ready.
    @discardableResult
    public func loadFirmware(_ image: [UInt8]) throws -> FirmwareInfo? {
        guard image.count >= FW.headerSize, image.count <= FW.maxSize else {
            throw ChipError.badFirmware("size \(image.count)")
        }
        var body = image[...]
        var info: FirmwareInfo?
        let sig = UInt16(image[0]) | UInt16(image[1]) << 8
        if sig >> 4 == FW.signature {
            info = FirmwareInfo(version: UInt16(image[4]) | UInt16(image[5]) << 8,
                                subversion: UInt16(image[6]) | UInt16(image[7]) << 8,
                                month: image[8], date: image[9], hour: image[10], minute: image[11])
            body = image[FW.headerSize...]
        }

        if try read32(Reg.mcuFwdl) & Bit.fwdl_ramDlSel != 0 {
            try write8(Reg.mcuFwdl, 0)
            try firmwareReset()
        }
        try firmwareDownloadEnable(true)

        var uploaded = false
        for attempt in 0..<3 {
            log("firmware upload attempt \(attempt + 1)")
            // Reset the FWDL checksum.
            try setBits8(Reg.mcuFwdl, clear: 0, set: UInt8(Bit.fwdl_chksumRpt))
            var pos = body.startIndex
            var page = 0
            while pos < body.endIndex {
                let end = min(pos + FW.pageSize, body.endIndex)
                try firmwareLoadPage(page, body[pos..<end])
                pos = end
                page += 1
            }
            var ok = false
            for _ in 0..<25 {
                if try read32(Reg.mcuFwdl) & Bit.fwdl_chksumRpt != 0 { ok = true; break }
                delay(us: 10_000)
            }
            if ok { uploaded = true; break }
        }
        guard uploaded else { throw ChipError.timeout("firmware checksum report") }

        try firmwareDownloadEnable(false)
        try setBits32(Reg.mcuFwdl, clear: Bit.fwdl_wintiniRdy, set: Bit.fwdl_rdy)
        try firmwareReset()
        try wait("firmware readiness", tries: 20, us: 10_000) { try read32(Reg.mcuFwdl) & Bit.fwdl_wintiniRdy != 0 }
        fwBox = 0
        return info
    }
}

extension RTL8821AU {
    /// The vendor specific interface 0, opened once and shared by the RX and TX pipes.
    func interface() throws -> USBInterface {
        if let i = usbInterface { return i }
        let i = try usb.openInterface(0)
        usbInterface = i
        return i
    }

    func txPipe(address: UInt8) throws -> USBPipe {
        if let p = txPipes[address] { return p }
        let p = try interface().pipe(address: address)
        txPipes[address] = p
        return p
    }
}

extension RTL8821AU {
    /// True if the dongle is currently plugged in (it appears on the USB bus).
    public static func isPresent() -> Bool {
        let matching = IOUSBHostDevice.__createMatchingDictionary(
            withVendorID: NSNumber(value: vendorID), productID: NSNumber(value: productID),
            bcdDevice: nil, deviceClass: nil, deviceSubclass: nil,
            deviceProtocol: nil, speed: nil, productIDArray: nil).takeUnretainedValue()
        let service = IOServiceGetMatchingService(kIOMainPortDefault, matching)
        if service != 0 { IOObjectRelease(service); return true }
        return false
    }
}

extension RTL8821AU {
    /// Stop all USB activity and release the dongle. Call `Station.close()` first so the RX thread has stopped.
    /// The chip object cannot be used afterwards; create a new one (the init sequence runs from scratch).
    public func close() {
        flushTX(timeout: 0.5)
        for p in txPipes.values { p.abort() }
        txPipes = [:]
        usbInterface?.close()
        usbInterface = nil
        usb.close()
    }
}
