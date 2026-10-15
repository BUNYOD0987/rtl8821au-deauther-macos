// Band and channel switching (20 MHz, 1x1), ported from FreeBSD r12a_set_chan, r21a_set_band_{2,5}ghz.
import Foundation

public enum Band { case ghz2, ghz5 }

extension RTL8821AU {
    public static func band(ofChannel ch: Int) -> Band { ch <= 14 ? .ghz2 : .ghz5 }

    /// Common-channel list we can scan. DFS channels (52-144) must only be used passively.
    public static let channels5GHz: [Int] = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165]
    public static let channels2GHz: [Int] = Array(1...13)

    func bypassExtLNA2G() throws {
        try setBits32(C.R12A_RFE_INV(0), clear: 0x00100000, set: 0)
        try setBits32(C.R12A_RFE_INV(0), clear: 0x00400000, set: 0)
        try setBits32(C.R12A_RFE_PINMUX(0), clear: 0, set: 0x07)
        try setBits32(C.R12A_RFE_PINMUX(0), clear: 0, set: 0x0700)
    }

    /// r21a_set_band_2ghz / r21a_set_band_5ghz plus the TX swing scaling from r12a_set_band.
    func setBand(_ band: Band) throws {
        let swing: UInt8
        switch band {
        case .ghz2:
            try setBits32(C.R12A_OFDMCCK_EN, clear: 0, set: C.R12A_OFDMCCK_EN_CCK | C.R12A_OFDMCCK_EN_OFDM)
            try setBits32(C.R12A_RFE_PINMUX(0), clear: C.R12A_RFE_PINMUX_LNA_MASK, set: 0x7000)
            try setBits32(C.R12A_RFE_PINMUX(0), clear: C.R12A_RFE_PINMUX_PA_A_MASK, set: 0x70)
            if board.extLNA2G {
                try setBits32(C.R12A_RFE_INV(0), clear: 0, set: 0x00100000)
                try setBits32(C.R12A_RFE_INV(0), clear: 0x00400000, set: 0)
                try setBits32(C.R12A_RFE_PINMUX(0), clear: 0x05, set: 0x02)
                try setBits32(C.R12A_RFE_PINMUX(0), clear: 0x0500, set: 0x0200)
            } else {
                try bypassExtLNA2G()
            }
            try setBits32(C.R12A_TX_SCALE(0), clear: 0x0f00, set: 0)
            try setBits32(C.R12A_TX_PATH, clear: 0xf0, set: 0x10)
            try setBits32(C.R12A_CCK_RX_PATH, clear: 0x0f000000, set: 0x01000000)
            try setBits32(C.R92C_RRSR, clear: C.R92C_RRSR_RATE_BITMAP_M, set: C.R92C_RRSR_RATE_MASK_2GHZ)
            try write8(C.R12A_CCK_CHECK, 0)
            swing = board.txBBSwing2G
        case .ghz5:
            try setBits32(C.R12A_RFE_PINMUX(0), clear: C.R12A_RFE_PINMUX_LNA_MASK, set: 0x5000)
            try setBits32(C.R12A_RFE_PINMUX(0), clear: C.R12A_RFE_PINMUX_PA_A_MASK, set: 0x40)
            if board.extLNA2G { try bypassExtLNA2G() }
            try write8(C.R12A_CCK_CHECK, UInt8(C.R12A_CCK_CHECK_5GHZ))
            var ok = false
            for _ in 0..<100 {
                if try read16(C.R12A_TXPKT_EMPTY) & 0x30 == 0x30 { ok = true; break }
                delay(us: 25)
            }
            if !ok { log("warning: TXPKT_EMPTY check failed after 5 GHz switch") }
            try setBits32(C.R12A_OFDMCCK_EN, clear: C.R12A_OFDMCCK_EN_CCK, set: C.R12A_OFDMCCK_EN_OFDM)
            try setBits32(C.R12A_TX_SCALE(0), clear: 0x0f00, set: 0x0100)
            try setBits32(C.R12A_TX_PATH, clear: 0xf0, set: 0)
            try setBits32(C.R12A_CCK_RX_PATH, clear: 0, set: 0x0f000000)
            try setBits32(C.R92C_RRSR, clear: C.R92C_RRSR_RATE_BITMAP_M, set: C.R92C_RRSR_RATE_MASK_5GHZ)
            swing = board.txBBSwing5G
        }
        for i in 0..<2 {
            let val: UInt32
            switch (swing >> UInt8(i * 2)) & 0x3 {
            case 0: val = 0x200      // 0 dB
            case 1: val = 0x16a      // -3 dB
            case 2: val = 0x101      // -6 dB
            default: val = 0xb6      // -9 dB
            }
            try setBits32(C.R12A_TX_SCALE(UInt32(i)), clear: C.R12A_TX_SCALE_SWING_M, set: val << C.R12A_TX_SCALE_SWING_S)
        }
        currentBand = band
    }

    /// Debug aid: forget the current band so the next channel set runs the full band setup again.
    public func forceBandReapply() { currentBand = nil }

    /// r12a_set_chan for a 20 MHz channel. TX power is set for the channel as well.
    public func setChannel(_ chan: Int) throws {
        try setChannel(primary: chan, width: .w20)
    }

    /// r12a_set_chan: tune to `primary` with the given width (20, 40 or 80 MHz).
    public func setChannel(primary: Int, width: ChannelWidth) throws {
        // The radio is tuned to the center of the whole channel.
        let center: Int
        switch width {
        case .w20: center = primary
        case let .w40(above): center = primary + (above ? 2 : -2)
        case let .w80(c): center = c
        }
        let band = Self.band(ofChannel: primary)
        if currentBand != band { try setBand(band) }

        let val: UInt32
        switch center {
        case 36...48: val = 0x09280000
        case 50...64: val = 0x08a60000
        case 100...116: val = 0x08a40000
        case 118...: val = 0x08240000
        default: val = 0x12d40000
        }
        try setBits32(C.R12A_FC_AREA, clear: 0x1ffe0000, set: val)

        let bw: UInt32
        switch center {
        case 36...64: bw = 0x10100
        case 100...140: bw = 0x30100
        case 141...: bw = 0x50100
        default: bw = 0
        }
        try rfSetBits(chain: 0, reg: C.R92C_RF_CHNLBW, clear: 0x70300, set: bw)
        try rfSetBits(chain: 0, reg: C.R92C_RF_CHNLBW, clear: 0xff, set: UInt32(center))

        let rfBandwidthBits: UInt32
        switch width {
        case let .w80(c):
            // Where the primary 20 MHz sits inside the 80 MHz block decides the secondary channel codes.
            let ext20: UInt32, ext40: UInt32
            if primary > c {
                ext20 = primary - c == 2 ? C.R12A_DATA_SEC_PRIM_UP_20 : C.R12A_DATA_SEC_PRIM_UPPER_20
                ext40 = C.R12A_DATA_SEC_PRIM_UP_40
            } else {
                ext20 = c - primary == 2 ? C.R12A_DATA_SEC_PRIM_DOWN_20 : C.R12A_DATA_SEC_PRIM_LOWER_20
                ext40 = C.R12A_DATA_SEC_PRIM_DOWN_40
            }
            let txsc = ((ext20 << C.R12A_DATA_SEC_TXSC_20M_S) & C.R12A_DATA_SEC_TXSC_20M_M)
                | ((ext40 << C.R12A_DATA_SEC_TXSC_40M_S) & C.R12A_DATA_SEC_TXSC_40M_M)
            try setBits16(C.R92C_WMAC_TRXPTCL_CTL, clear: 0x180, set: 0x100)
            try write8(C.R12A_DATA_SEC, UInt8(txsc))
            try setBits32(C.R12A_RFMOD, clear: 0x003003c3, set: 0x00300202)      // ADC clock
            try setBits32(C.R12A_ADC_BUF_CLK, clear: 0, set: 0x40000000)          // ADC 160 MHz
            var v = try read32(C.R12A_RFMOD)
            v = (v & ~C.R12A_RFMOD_EXT_CHAN_M) | ((ext20 << C.R12A_RFMOD_EXT_CHAN_S) & C.R12A_RFMOD_EXT_CHAN_M)
            try write32(C.R12A_RFMOD, v)
            var cca = try read32(C.R12A_CCA_ON_SEC)
            cca = (cca & ~C.R12A_CCA_ON_SEC_EXT_CHAN_M) | ((ext20 << C.R12A_CCA_ON_SEC_EXT_CHAN_S) & C.R12A_CCA_ON_SEC_EXT_CHAN_M)
            try write32(C.R12A_CCA_ON_SEC, cca)
            let peak: UInt32 = try read8(0x837) & 0x04 != 0 ? 0x01400000 : 0x01c00000
            try setBits32(C.R12A_L1_PEAK_TH, clear: 0x03c00000, set: peak)
            rfBandwidthBits = 0x0
        case let .w40(above):
            let ext: UInt32 = above ? C.R12A_DATA_SEC_PRIM_DOWN_20 : C.R12A_DATA_SEC_PRIM_UP_20
            try setBits16(C.R92C_WMAC_TRXPTCL_CTL, clear: 0x100, set: 0x80)
            try write8(C.R12A_DATA_SEC, UInt8(ext))
            try setBits32(C.R12A_RFMOD, clear: 0x003003c3, set: 0x00300201)
            try setBits32(C.R12A_ADC_BUF_CLK, clear: 0x40000000, set: 0)
            var v = try read32(C.R12A_RFMOD)
            v = (v & ~C.R12A_RFMOD_EXT_CHAN_M) | ((ext << C.R12A_RFMOD_EXT_CHAN_S) & C.R12A_RFMOD_EXT_CHAN_M)
            try write32(C.R12A_RFMOD, v)
            var cca = try read32(C.R12A_CCA_ON_SEC)
            cca = (cca & ~C.R12A_CCA_ON_SEC_EXT_CHAN_M) | ((ext << C.R12A_CCA_ON_SEC_EXT_CHAN_S) & C.R12A_CCA_ON_SEC_EXT_CHAN_M)
            try write32(C.R12A_CCA_ON_SEC, cca)
            let peak: UInt32 = try read8(0x837) & 0x04 != 0 ? 0x01800000 : 0x02000000
            try setBits32(C.R12A_L1_PEAK_TH, clear: 0x03c00000, set: peak)
            if above { try setBits32(C.R92C_CCK0_SYSTEM, clear: 0x10, set: 0) } else { try setBits32(C.R92C_CCK0_SYSTEM, clear: 0, set: 0x10) }
            rfBandwidthBits = 0x400
        case .w20:
            try setBits16(C.R92C_WMAC_TRXPTCL_CTL, clear: 0x180, set: 0)
            try write8(C.R12A_DATA_SEC, UInt8(C.R12A_DATA_SEC_NO_EXT))
            try setBits32(C.R12A_RFMOD, clear: 0x003003c3, set: 0x00300200)
            try setBits32(C.R12A_ADC_BUF_CLK, clear: 0x40000000, set: 0)
            try setBits32(C.R12A_L1_PEAK_TH, clear: 0x03c00000, set: 0x02000000)   // 1T1R
            rfBandwidthBits = 0xc00
        }
        try rfSetBits(chain: 0, reg: C.R92C_RF_CHNLBW, clear: 0xc00, set: rfBandwidthBits)
        currentWidth = width
        try setTxPower(channel: center, width: width)
        currentChannel = primary
    }
}
