// Minimal 802.11 management frame parsing (enough for scanning).
import Foundation

public struct BeaconInfo {
    public var bssid: [UInt8]
    public var ssid: String
    public var channel: Int?
    public var isProbeResponse: Bool
    public var rsn: Bool                  // WPA2/WPA3 (RSN element present)
    public var wpa1: Bool                 // legacy WPA vendor element
    public var privacy: Bool
    public var akms: [UInt8]              // RSN AKM suite types (2 = PSK, 8 = SAE, 1 = 802.1X)
    public var ht: Bool, vht: Bool
    public var rsnIE: [UInt8] = []        // raw RSN element including id and length
    public var rates: [UInt8] = []        // Supported Rates element body (basic rates have bit 7 set)
    public var extRates: [UInt8] = []     // Extended Supported Rates element body
    public var beaconInterval: UInt16 = 100
    public var capability: UInt16 = 0
    // Operating channel from the HT Operation and VHT Operation elements.
    public var htPrimaryChannel: Int?
    public var htSecondaryOffset = 0          // 0 none, 1 secondary above, 3 secondary below
    public var htWidth40 = false              // STA channel width bit of HT Operation
    public var vhtWidth = 0                   // VHT Operation channel width: 0 = 20/40, 1 = 80
    public var vhtCenter0: Int?               // channel center frequency segment 0
    // Capabilities the AP advertises, used to choose transmit rates.
    public var htCapInfo: UInt16 = 0          // bit 5 short GI at 20 MHz, bit 6 short GI at 40 MHz
    public var htAmpduParams: UInt8 = 0       // bits 0-1 max A-MPDU length exponent, bits 2-4 minimum MPDU start spacing
    public var htRxMCS0: UInt8 = 0xff         // supported MCS 0 to 7 (bit n set = MCS n)
    public var vhtCapInfo: UInt32 = 0         // bit 5 short GI at 80 MHz
    public var vhtRxMCSMap: UInt16 = 0xfffe   // 2 bits per spatial stream: 0 up to MCS7, 1 up to MCS8, 2 up to MCS9, 3 none

    public var bssidString: String { bssid.map { String(format: "%02x", $0) }.joined(separator: ":") }

    public var security: String {
        if rsn {
            let hasPSK = akms.contains(2) || akms.contains(6)
            let hasSAE = akms.contains(8)
            let hasEAP = akms.contains(1) || akms.contains(5)
            var parts: [String] = []
            if hasSAE && hasPSK { parts.append("WPA2/WPA3-PSK") }
            else if hasSAE { parts.append("WPA3-SAE") }
            else if hasPSK { parts.append("WPA2-PSK") }
            if hasEAP { parts.append("802.1X") }
            return parts.isEmpty ? "RSN" : parts.joined(separator: "+")
        }
        if wpa1 { return "WPA" }
        return privacy ? "WEP" : "open"
    }
}

public enum Dot11 {
    /// Parse a beacon (subtype 8) or probe response (subtype 5). Returns nil for anything else.
    public static func parseBeacon(_ f: [UInt8]) -> BeaconInfo? {
        guard f.count >= 36 else { return nil }
        let type = (f[0] >> 2) & 0x3, subtype = f[0] >> 4
        guard type == 0, subtype == 8 || subtype == 5 else { return nil }
        let bssid = Array(f[16..<22])
        let capab = UInt16(f[34]) | UInt16(f[35]) << 8
        let interval = UInt16(f[32]) | UInt16(f[33]) << 8
        var info = BeaconInfo(bssid: bssid, ssid: "", channel: nil, isProbeResponse: subtype == 5,
                              rsn: false, wpa1: false, privacy: capab & 0x10 != 0, akms: [], ht: false, vht: false,
                              rsnIE: [], beaconInterval: interval, capability: capab)
        var i = 36
        while i + 2 <= f.count {
            let id = f[i], len = Int(f[i + 1])
            guard i + 2 + len <= f.count else { break }
            let body = Array(f[(i + 2)..<(i + 2 + len)])
            switch id {
            case 0: info.ssid = String(decoding: body, as: UTF8.self)
            case 1: info.rates = body
            case 50: info.extRates = body
            case 3: if let c = body.first { info.channel = Int(c) }
            case 45:
                info.ht = true
                if body.count >= 4 { info.htCapInfo = UInt16(body[0]) | UInt16(body[1]) << 8; info.htAmpduParams = body[2] }
                if body.count >= 4 + 1 { info.htRxMCS0 = body[3] }
            case 61:
                if info.channel == nil, let c = body.first { info.channel = Int(c) }
                if body.count >= 2 {
                    info.htPrimaryChannel = Int(body[0])
                    info.htSecondaryOffset = Int(body[1] & 0x03)
                    info.htWidth40 = body[1] & 0x04 != 0
                }
            case 191:
                info.vht = true
                if body.count >= 8 {
                    info.vhtCapInfo = UInt32(body[0]) | UInt32(body[1]) << 8 | UInt32(body[2]) << 16 | UInt32(body[3]) << 24
                    info.vhtRxMCSMap = UInt16(body[4]) | UInt16(body[5]) << 8
                }
            case 192:                                 // VHT Operation: width, center segment 0, center segment 1, basic MCS
                if body.count >= 3 { info.vhtWidth = Int(body[0]); info.vhtCenter0 = body[1] == 0 ? nil : Int(body[1]) }
            case 48:
                info.rsn = true
                info.akms = parseRSNAKMs(body)
                info.rsnIE = [48, UInt8(body.count)] + body
            case 221:
                if body.count >= 4, body[0] == 0x00, body[1] == 0x50, body[2] == 0xf2, body[3] == 0x01 { info.wpa1 = true }
            default: break
            }
            i += 2 + len
        }
        return info
    }

    /// RSN element: version(2) group cipher(4) pairwise count(2) pairwise list akm count(2) akm list.
    static func parseRSNAKMs(_ b: [UInt8]) -> [UInt8] {
        guard b.count >= 8 else { return [] }
        var o = 2 + 4
        let pc = Int(b[o]) | Int(b[o + 1]) << 8; o += 2 + pc * 4
        guard o + 2 <= b.count else { return [] }
        let ac = Int(b[o]) | Int(b[o + 1]) << 8; o += 2
        var out: [UInt8] = []
        for k in 0..<ac where o + k * 4 + 3 < b.count {
            // OUI 00-0F-AC, suite type is the 4th byte.
            if b[o + k * 4] == 0x00, b[o + k * 4 + 1] == 0x0f, b[o + k * 4 + 2] == 0xac { out.append(b[o + k * 4 + 3]) }
        }
        return out
    }
}

extension Dot11 {
    /// Group cipher suite type from an RSN element body (4 = CCMP, 2 = TKIP), if present.
    static func rsnGroupCipher(_ rsnIE: [UInt8]) -> [UInt8]? {
        // element: id len version(2) group(4) ...
        guard rsnIE.count >= 8 else { return nil }
        return Array(rsnIE[4..<8])
    }

    /// Our RSN element for association: CCMP pairwise, PSK, same group cipher as the AP, no PMF.
    static func ownRSNElement(ap rsnIE: [UInt8]) -> [UInt8] {
        let group = rsnGroupCipher(rsnIE) ?? [0x00, 0x0f, 0xac, 0x04]
        let body: [UInt8] = [0x01, 0x00] + group
            + [0x01, 0x00, 0x00, 0x0f, 0xac, 0x04]      // pairwise: CCMP
            + [0x01, 0x00, 0x00, 0x0f, 0xac, 0x02]      // AKM: PSK
            + [0x00, 0x00]                               // capabilities
        return [48, UInt8(body.count)] + body
    }

    /// Authentication frame body: algorithm, sequence, status. Header is 24 bytes.
    static func parseAuth(_ f: [UInt8]) -> (algo: UInt16, seq: UInt16, status: UInt16)? {
        guard f.count >= 30, (f[0] >> 2) & 3 == 0, f[0] >> 4 == 11 else { return nil }
        return (UInt16(f[24]) | UInt16(f[25]) << 8, UInt16(f[26]) | UInt16(f[27]) << 8, UInt16(f[28]) | UInt16(f[29]) << 8)
    }

    /// Association response: status and association id.
    static func parseAssocResponse(_ f: [UInt8]) -> (status: UInt16, aid: UInt16)? {
        guard f.count >= 30, (f[0] >> 2) & 3 == 0, f[0] >> 4 == 1 else { return nil }
        return (UInt16(f[26]) | UInt16(f[27]) << 8, (UInt16(f[28]) | UInt16(f[29]) << 8) & 0x3fff)
    }
}

/// Channel width the radio can be asked to operate at.
public enum ChannelWidth: Equatable {
    case w20
    case w40(secondaryAbove: Bool)
    case w80(center: Int)

    public var label: String {
        switch self { case .w20: return "20 MHz"; case .w40: return "40 MHz"; case .w80: return "80 MHz" }
    }
    /// Bandwidth code used in TX descriptors (0 = 20, 1 = 40, 2 = 80).
    var descriptorCode: UInt32 {
        switch self { case .w20: return 0; case .w40: return 1; case .w80: return 2 }
    }
}

extension BeaconInfo {
    /// Highest one-stream VHT MCS the AP can receive (-1 if it takes none).
    public var maxVHTMCS1SS: Int {
        switch vhtRxMCSMap & 0x3 { case 0: return 7; case 1: return 8; case 2: return 9; default: return -1 }
    }
    /// Minimum MPDU start spacing code (0 to 7) the AP asks for between aggregated frames.
    public var ampduDensity: UInt8 { (htAmpduParams >> 2) & 0x7 }
    /// Largest A-MPDU the AP accepts, in bytes (8191 to 65535 for HT).
    public var maxAmpduBytes: Int { (1 << (13 + Int(htAmpduParams & 0x3))) - 1 }

    /// Human readable cipher and key management summary of the RSN element, for diagnostics.
    public var rsnDescription: String {
        let b = rsnIE
        guard b.count >= 10 else { return "no RSN element" }
        func cipher(_ o: Int) -> String {
            guard o + 3 < b.count, b[o] == 0, b[o + 1] == 0x0f, b[o + 2] == 0xac else { return "vendor" }
            return ["?", "WEP40", "TKIP", "?", "CCMP", "WEP104", "BIP", "?", "GCMP"][min(Int(b[o + 3]), 8)]
        }
        var o = 4
        let group = cipher(o); o += 4
        guard o + 2 <= b.count else { return "group \(group)" }
        let pc = Int(b[o]) | Int(b[o + 1]) << 8; o += 2
        var pairwise: [String] = []
        for _ in 0..<pc where o + 4 <= b.count { pairwise.append(cipher(o)); o += 4 }
        var akms: [String] = []
        if o + 2 <= b.count {
            let ac = Int(b[o]) | Int(b[o + 1]) << 8; o += 2
            for _ in 0..<ac where o + 4 <= b.count { akms.append(b[o + 3] == 2 ? "PSK" : b[o + 3] == 1 ? "802.1X" : b[o + 3] == 8 ? "SAE" : "akm\(b[o + 3])"); o += 4 }
        }
        var caps = ""
        if o + 2 <= b.count { caps = String(format: " caps 0x%04x", Int(b[o]) | Int(b[o + 1]) << 8) }
        return "group \(group), pairwise \(pairwise.joined(separator: "+")), key mgmt \(akms.joined(separator: "+"))\(caps)"
    }

    /// The widest width we can use with this AP, limited to `limit` (nil means no limit).
    public func operatingWidth(limit: Int) -> ChannelWidth {
        let primary = htPrimaryChannel ?? channel ?? 0
        if limit >= 80, vht, vhtWidth == 1, let c = vhtCenter0, abs(c - primary) <= 6 { return .w80(center: c) }
        if limit >= 40, ht, htWidth40, htSecondaryOffset == 1 || htSecondaryOffset == 3 { return .w40(secondaryAbove: htSecondaryOffset == 1) }
        return .w20
    }
}
