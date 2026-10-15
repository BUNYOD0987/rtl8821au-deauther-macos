// EFUSE (factory configuration ROM) readout and parsing for the RTL8821AU.
// Ported from FreeBSD if_rtwn_efuse.c, r12a_rom_image.h, r21a_rom.c.
import Foundation

extension Reg {
    static let sysClkr: UInt32 = 0x008
    static let efuseCtrl: UInt32 = 0x030
    static let multiFuncCtrl: UInt32 = 0x068
    static let efuseAccess: UInt32 = 0x0cf
}

enum EFuseConst {
    static let accessOn: UInt8 = 0x69
    static let accessOff: UInt8 = 0x00
    static let funcEnEldr: UInt16 = 0x1000
    static let clkrLoaderEn: UInt16 = 0x0020
    static let clkrAna8m: UInt16 = 0x0002
    static let ctrlValid: UInt32 = 0x8000_0000
    static let maxLen = 512
    static let mapLen = 512
    static let multiBtFuncEn: UInt32 = 0x0004_0000
}

/// Parsed view of the 512 byte ROM image (struct r12a_rom).
public struct ROMImage {
    public let raw: [UInt8]

    // Offsets from struct r12a_rom layout (see reference/freebsd-rtwn r12a_rom_image.h).
    static let channelPlan = 184, crystalCap = 185, thermalMeter = 186, paType = 188
    static let lnaType2g = 189, lnaType5g = 191, rfBoardOpt = 193, rfBtOpt = 195
    static let rfeOption = 202, macAddr8821 = 263

    func v(_ off: Int, default def: UInt8 = 0) -> UInt8 { raw[off] == 0xff ? def : raw[off] }

    public var macAddress: [UInt8] { Array(raw[Self.macAddr8821..<(Self.macAddr8821 + 6)]) }
    public var crystalCapValue: UInt8 { v(Self.crystalCap, default: 0x20) }
    public var thermalMeter: UInt8 { raw[Self.thermalMeter] }
    public var channelPlan: UInt8 { raw[Self.channelPlan] }
    public var rfeOption: UInt8 { raw[Self.rfeOption] }

    // RTL8821A variants of the PA/LNA presence tests.
    public var extPA2G: Bool { v(Self.paType) & 0x10 == 0x10 }
    public var extPA5G: Bool { v(Self.paType) & 0x01 == 0x01 }
    public var extLNA2G: Bool { v(Self.lnaType2g) & 0x08 == 0x08 }
    public var extLNA5G: Bool { v(Self.lnaType5g) & 0x08 == 0x08 }
    public var btAntNum: UInt8 { raw[Self.rfBtOpt] & 0x01 }
    public var rfBoardOpt: UInt8 { raw[Self.rfBoardOpt] }

    public var macAddressString: String { macAddress.map { String(format: "%02x", $0) }.joined(separator: ":") }
}

extension RTL8821AU {
    private func efuseSwitchPower() throws {
        try write8(Reg.efuseAccess, EFuseConst.accessOn)
        let fe = try read16(Reg.sysFuncEn)
        if fe & EFuseConst.funcEnEldr == 0 { try write16(Reg.sysFuncEn, fe | EFuseConst.funcEnEldr) }
        let clk = try read16(Reg.sysClkr)
        let need = EFuseConst.clkrLoaderEn | EFuseConst.clkrAna8m
        if clk & need != need { try write16(Reg.sysClkr, clk | need) }
    }

    private func efuseReadByte(at addr: Int) throws -> UInt8 {
        guard addr < EFuseConst.maxLen else { throw ChipError.badFirmware("efuse address \(addr) out of range") }
        var reg = try read32(Reg.efuseCtrl)
        reg = (reg & ~0x0003_ff00) | (UInt32(addr) << 8)
        reg &= ~EFuseConst.ctrlValid
        try write32(Reg.efuseCtrl, reg)
        for _ in 0..<100 {
            reg = try read32(Reg.efuseCtrl)
            if reg & EFuseConst.ctrlValid != 0 { return UInt8(reg & 0xff) }
            delay(us: 10)
        }
        throw ChipError.timeout("efuse byte \(addr)")
    }

    /// Read and unpack the logical 512 byte map. Requires the chip to be powered on.
    /// The physical efuse is a list of (header, up to 4 word pairs) records; 8821AU uses extended headers.
    public func readROM() throws -> ROMImage {
        defer { try? write8(Reg.efuseAccess, EFuseConst.accessOff) }
        try efuseSwitchPower()

        var rom = [UInt8](repeating: 0xff, count: EFuseConst.mapLen)
        var next = 0
        func nextByte() throws -> UInt8 {
            let b = try efuseReadByte(at: next); next += 1; return b
        }

        var hdr = try nextByte()
        while hdr != 0xff {
            var off: Int
            if hdr & 0x1f == 0x0f {                       // extended header
                off = Int(hdr >> 5)
                hdr = try nextByte()
                if hdr & 0x0f != 0x0f { off = Int((hdr & 0xf0) >> 1) | off } else { continue }
            } else {
                off = Int(hdr >> 4)
            }
            let mask = hdr & 0x0f
            for i in 0..<4 where mask & (1 << i) == 0 {
                let addr = off * 8 + i * 2
                guard addr + 1 < EFuseConst.mapLen else { throw ChipError.badFirmware("efuse map overflow") }
                rom[addr] = try nextByte()
                rom[addr + 1] = try nextByte()
            }
            hdr = try nextByte()
        }
        return ROMImage(raw: rom)
    }
}
