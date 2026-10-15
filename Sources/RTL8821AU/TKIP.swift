// Software TKIP (Temporal Key Integrity Protocol) for protected 802.11 data frames: per packet key
// mixing, RC4 with a CRC32 ICV, and the Michael MIC. Receive is the main use (group frames from an
// access point whose group cipher is TKIP), encrypt exists for tests and a future pairwise TKIP.
//
// Written from the public algorithm descriptions, not copied from any implementation:
//  - IEEE Std 802.11i-2004 clause 8.3.2 (TKIP), numbering as in that amendment: 8.3.2.3 Michael,
//    8.3.2.5 and 8.3.2.6 key mixing (phase 1 and phase 2), and Annex H (test vectors). The same text
//    is in IEEE Std 802.11-2020 clause 12.5.2, test vectors in Annex M (M.6.3 for TKIP).
//  - Cross reference only: Linux net/mac80211/tkip.c and net/mac80211/michael.c, FreeBSD
//    sys/net80211/ieee80211_crypto_tkip.c, hostap wlantest/rx_data.c.
//
// Frame layout of a TKIP MPDU (no FCS here):
//   MAC header | TSC1 (TSC1 | 0x20) & 0x7F TSC0 | ExtIV (0x20) and key id << 6 | TSC2 TSC3 TSC4 TSC5 |
//   RC4( payload | Michael MIC (8) | ICV (4) )
// The 48 bit TSC is TSC5 ... TSC0 with TSC0 least significant. The first three header bytes are also
// the first three bytes of the RC4 key (the WEP IV), the remaining 13 come from the mixing function.
//
// Michael verifies the MSDU, so only unfragmented frames are handled: a frame with the More Fragments
// bit or a nonzero fragment number is rejected. Replay checking (TSC must increase per key and
// priority) and the Michael countermeasures (60 second blackout after two failures) are left to the caller.
// Everything is stateless and thread safe. This file has no dependency on CCMP.swift or WPA2.swift.
//
// Which key a station uses to verify frames from the AP: the temporal key is 32 bytes, 16 bytes TK
// then 8 bytes Michael key for frames sent by the authenticator (the AP) then 8 bytes Michael key for
// frames sent by the supplicant. For both the PTK and the GTK a station therefore passes
// tk[0..<16] as `tk` and tk[16..<24] as `micKey` when it receives from the AP (802.11i 8.5.1.2, 8.5.2).
import Foundation

enum TKIP {
    /// Length of the TKIP header (IV and ExtIV) inserted after the MAC header.
    static let headerLength = 8
    /// Length of the Michael MIC appended to the payload before encryption.
    static let micLength = 8
    /// Length of the ICV (CRC32) appended after the MIC before encryption.
    static let icvLength = 4

    // MARK: Failure reasons

    /// Why a frame was not accepted. `badMIC` is the only one that a real station counts towards the
    /// TKIP countermeasures (the ICV is valid at that point, so the frame came from a holder of the key).
    enum Failure: Error, Equatable {
        case malformed      // bad key sizes, truncated, not a protected unfragmented data frame
        case badHeader      // ExtIV bit clear or the WEP seed byte does not match TSC1
        case badICV         // CRC32 mismatch: wrong key, wrong TSC or corrupted frame
        case badMIC         // ICV fine but Michael does not verify
    }

    struct Decrypted {
        var header: [UInt8]
        var payload: [UInt8]
        var tsc: UInt64
        var keyID: UInt8
    }

    // MARK: Constant time compare

    /// Compare two byte arrays without an early exit on the first difference.
    private static func constantTimeEqual(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }

    // MARK: CRC32 (IEEE 802.3, reflected, polynomial 0x04C11DB7)

    private static let crcTable: [UInt32] = (0..<256).map { index -> UInt32 in
        var c = UInt32(index)
        for _ in 0..<8 { c = (c & 1) != 0 ? (c >> 1) ^ 0xEDB8_8320 : c >> 1 }
        return c
    }

    /// Standard CRC32 as used for the WEP and TKIP ICV (the same function zlib calls crc32).
    static func crc32(_ data: [UInt8]) -> UInt32 {
        var c: UInt32 = 0xFFFF_FFFF
        for byte in data { c = crcTable[Int((c ^ UInt32(byte)) & 0xFF)] ^ (c >> 8) }
        return ~c
    }

    // MARK: RC4

    /// ARC4 (key scheduling and PRGA, no keystream bytes discarded, as in WEP and TKIP).
    struct RC4 {
        private var s = [UInt8](repeating: 0, count: 256)
        private var i = 0
        private var j = 0

        /// Key scheduling (KSA). `key` must not be empty.
        init(key: [UInt8]) {
            for n in 0..<256 { s[n] = UInt8(n) }
            var jj = 0
            for n in 0..<256 {
                jj = (jj + Int(s[n]) + Int(key[n % key.count])) & 0xFF
                s.swapAt(n, jj)
            }
        }

        /// XOR the keystream (PRGA) into `data`.
        mutating func apply(_ data: inout [UInt8]) {
            for n in 0..<data.count {
                i = (i + 1) & 0xFF
                j = (j + Int(s[i])) & 0xFF
                s.swapAt(i, j)
                data[n] ^= s[(Int(s[i]) + Int(s[j])) & 0xFF]
            }
        }
    }

    // MARK: Michael (802.11i 8.3.2.3)

    private static func rotl(_ x: UInt32, _ n: UInt32) -> UInt32 { (x << n) | (x >> (32 - n)) }
    private static func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 { (x >> n) | (x << (32 - n)) }
    /// Swap the two bytes inside each 16 bit half: 0xAABBCCDD becomes 0xBBAADDCC.
    private static func xswap(_ x: UInt32) -> UInt32 { ((x & 0xFF00_FF00) >> 8) | ((x & 0x00FF_00FF) << 8) }

    private static func michaelBlock(_ l: inout UInt32, _ r: inout UInt32) {
        r ^= rotl(l, 17); l = l &+ r
        r ^= xswap(l);    l = l &+ r
        r ^= rotl(l, 3);  l = l &+ r
        r ^= rotr(l, 2);  l = l &+ r
    }

    private static func le32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset]) | UInt32(bytes[offset + 1]) << 8
            | UInt32(bytes[offset + 2]) << 16 | UInt32(bytes[offset + 3]) << 24
    }

    /// Michael MIC: 64 bit MIC over `data` with an 8 byte key. `data` is the whole Michael input,
    /// for an MSDU that is DA | SA | priority | 0 0 0 | payload (see `michaelInput`, which builds it).
    /// The message is padded with 0x5A and then zeros to a multiple of 4 bytes with at least 4 zeros
    /// in total. Returns an empty array if the key is not 8 bytes.
    static func michael(key: [UInt8], data: [UInt8]) -> [UInt8] {
        guard key.count == 8 else { return [] }
        var l = le32(key, 0)
        var r = le32(key, 4)
        let fullWords = data.count / 4
        for w in 0..<fullWords {
            l ^= le32(data, w * 4)
            michaelBlock(&l, &r)
        }
        // Final word: the 0 to 3 leftover bytes, 0x5A, then zeros. Then one more all zero word.
        var last = [UInt8](repeating: 0, count: 4)
        let leftover = data.count - fullWords * 4
        for n in 0..<leftover { last[n] = data[fullWords * 4 + n] }
        last[leftover] = 0x5A
        l ^= le32(last, 0)
        michaelBlock(&l, &r)
        michaelBlock(&l, &r)    // l ^= 0 for the all zero word
        var out = [UInt8]()
        out.reserveCapacity(8)
        for shift in stride(from: 0, to: 32, by: 8) { out.append(UInt8((l >> UInt32(shift)) & 0xFF)) }
        for shift in stride(from: 0, to: 32, by: 8) { out.append(UInt8((r >> UInt32(shift)) & 0xFF)) }
        return out
    }

    /// Michael input for an MSDU: DA | SA | priority | three zero bytes | payload.
    static func michaelInput(da: [UInt8], sa: [UInt8], priority: UInt8, payload: [UInt8]) -> [UInt8] {
        var input = [UInt8]()
        input.reserveCapacity(16 + payload.count)
        input += da
        input += sa
        input += [priority, 0, 0, 0]
        input += payload
        return input
    }

    // MARK: Key mixing (802.11i 8.3.2.5 and 8.3.2.6)

    /// The 16 bit TKIP S-box, 256 entries. The standard prints it as a table; it is the AES S-box S
    /// packed as ({02} * S(x)) << 8 | ({03} * S(x)) with the multiplications in GF(2^8) (the T-table
    /// of AES). It is derived here instead of typed in: first AES S(x) = affine(inverse(x)), then the
    /// packing. Known entries: sbox[0] = 0xC6A5, sbox[1] = 0xF884, sbox[2] = 0xEE99, sbox[255] = 0x2C3A.
    /// The standard's second 256 entry table (high and low byte swapped) is built on the fly in `s16`.
    static let sbox: [UInt16] = {
        func gmul(_ x: UInt8, _ y: UInt8) -> UInt8 {
            var a = x, b = y, product: UInt8 = 0
            for _ in 0..<8 {
                if b & 1 != 0 { product ^= a }
                let carry = a & 0x80
                a <<= 1
                if carry != 0 { a ^= 0x1B }     // reduce by x^8 + x^4 + x^3 + x + 1
                b >>= 1
            }
            return product
        }
        func rotl8(_ x: UInt8, _ n: UInt8) -> UInt8 { (x << n) | (x >> (8 - n)) }
        var table = [UInt16](repeating: 0, count: 256)
        for x in 0..<256 {
            var inverse: UInt8 = 0
            if x != 0 {
                for y in 1..<256 where gmul(UInt8(x), UInt8(y)) == 1 { inverse = UInt8(y); break }
            }
            let s = inverse ^ rotl8(inverse, 1) ^ rotl8(inverse, 2) ^ rotl8(inverse, 3) ^ rotl8(inverse, 4) ^ 0x63
            let twice = gmul(s, 2)
            table[x] = UInt16(twice) << 8 | UInt16(twice ^ s)
        }
        return table
    }()

    /// _S_(v) = Sbox[Lo8(v)] ^ Swap16(Sbox[Hi8(v)]).
    private static func s16(_ v: UInt16) -> UInt16 {
        let lo = sbox[Int(v & 0xFF)]
        let hi = sbox[Int(v >> 8)]
        return lo ^ (hi << 8 | hi >> 8)
    }

    private static func mk16(_ hi: UInt8, _ lo: UInt8) -> UInt16 { UInt16(hi) << 8 | UInt16(lo) }
    private static func rotr1(_ v: UInt16) -> UInt16 { (v >> 1) | (v << 15) }

    /// Phase 1: TTAK (five 16 bit words) from the temporal key, the transmitter address and the upper
    /// 32 bits of the TSC. Returns an empty array if `tk` is not 16 bytes or `ta` not 6 bytes.
    static func phase1(tk: [UInt8], ta: [UInt8], iv32: UInt32) -> [UInt16] {
        guard tk.count == 16, ta.count == 6 else { return [] }
        var p: [UInt16] = [
            UInt16(truncatingIfNeeded: iv32), UInt16(truncatingIfNeeded: iv32 >> 16),
            mk16(ta[1], ta[0]), mk16(ta[3], ta[2]), mk16(ta[5], ta[4]),
        ]
        for i in 0..<8 {
            let j = 2 * (i & 1)
            p[0] = p[0] &+ s16(p[4] ^ mk16(tk[1 + j], tk[0 + j]))
            p[1] = p[1] &+ s16(p[0] ^ mk16(tk[5 + j], tk[4 + j]))
            p[2] = p[2] &+ s16(p[1] ^ mk16(tk[9 + j], tk[8 + j]))
            p[3] = p[3] &+ s16(p[2] ^ mk16(tk[13 + j], tk[12 + j]))
            p[4] = p[4] &+ s16(p[3] ^ mk16(tk[1 + j], tk[0 + j])) &+ UInt16(i)
        }
        return p
    }

    /// Phase 2: the 16 byte RC4 key (WEP seed) from TTAK, the temporal key and the lower 16 bits of the
    /// TSC. Returns an empty array if `tk` is not 16 bytes or `ttak` not 5 words.
    static func phase2(tk: [UInt8], ttak: [UInt16], iv16: UInt16) -> [UInt8] {
        guard tk.count == 16, ttak.count == 5 else { return [] }
        var p = ttak
        p.append(ttak[4] &+ iv16)
        p[0] = p[0] &+ s16(p[5] ^ mk16(tk[1], tk[0]))
        p[1] = p[1] &+ s16(p[0] ^ mk16(tk[3], tk[2]))
        p[2] = p[2] &+ s16(p[1] ^ mk16(tk[5], tk[4]))
        p[3] = p[3] &+ s16(p[2] ^ mk16(tk[7], tk[6]))
        p[4] = p[4] &+ s16(p[3] ^ mk16(tk[9], tk[8]))
        p[5] = p[5] &+ s16(p[4] ^ mk16(tk[11], tk[10]))
        p[0] = p[0] &+ rotr1(p[5] ^ mk16(tk[13], tk[12]))
        p[1] = p[1] &+ rotr1(p[0] ^ mk16(tk[15], tk[14]))
        p[2] = p[2] &+ rotr1(p[1])
        p[3] = p[3] &+ rotr1(p[2])
        p[4] = p[4] &+ rotr1(p[3])
        p[5] = p[5] &+ rotr1(p[4])
        let hi = UInt8(iv16 >> 8), lo = UInt8(iv16 & 0xFF)
        var key: [UInt8] = [hi, (hi | 0x20) & 0x7F, lo, UInt8(truncatingIfNeeded: (p[5] ^ mk16(tk[1], tk[0])) >> 1)]
        for word in p {
            key.append(UInt8(word & 0xFF))
            key.append(UInt8(word >> 8))
        }
        return key
    }

    /// Phase 1 and phase 2: the 16 byte RC4 key for the packet with 48 bit sequence counter `tsc`
    /// sent by transmitter address `ta`. Returns an empty array if `tk` is not 16 bytes, `ta` not
    /// 6 bytes or `tsc` does not fit in 48 bits.
    static func mixKey(tk: [UInt8], ta: [UInt8], tsc: UInt64) -> [UInt8] {
        guard tk.count == 16, ta.count == 6, tsc < (1 << 48) else { return [] }
        let ttak = phase1(tk: tk, ta: ta, iv32: UInt32(truncatingIfNeeded: tsc >> 16))
        return phase2(tk: tk, ttak: ttak, iv16: UInt16(truncatingIfNeeded: tsc))
    }

    // MARK: 802.11 framing

    /// What TKIP needs from the MAC header: its length, the transmitter address and the Michael prefix.
    private struct FrameContext {
        var headerLength: Int
        var ta: [UInt8]
        var michaelPrefix: [UInt8]      // DA | SA | priority | 0 0 0
    }

    /// Parse the MAC header of a data frame. `header` may be longer than the MAC header (it is a whole
    /// frame when called from decrypt), only the real header is read. Returns nil if the bytes are not
    /// a header of an unfragmented data frame that has a body. The MAC header is 24 bytes, +6 with
    /// Address4 (ToDS and FromDS), +2 for QoS (subtype bit 3), +4 for HT Control (QoS with Order set).
    private static func frameContext(_ header: [UInt8]) -> FrameContext? {
        guard header.count >= 24 else { return nil }
        let fc0 = header[0], fc1 = header[1]
        guard fc0 & 0x03 == 0, (fc0 >> 2) & 0x3 == 2 else { return nil }   // protocol version 0, data frames only
        let subtype = fc0 >> 4
        guard subtype & 0x4 == 0 else { return nil }                // Null and other no data subtypes have no body
        let qos = subtype & 0x8 != 0
        let toDS = fc1 & 0x01 != 0
        let fromDS = fc1 & 0x02 != 0
        let hasHTControl = qos && fc1 & 0x80 != 0
        let length = 24 + (toDS && fromDS ? 6 : 0) + (qos ? 2 : 0) + (hasHTControl ? 4 : 0)
        guard header.count >= length else { return nil }
        // Michael covers the whole MSDU, a single fragment cannot be verified on its own.
        guard fc1 & 0x04 == 0, header[22] & 0x0F == 0 else { return nil }

        let a1 = Array(header[4..<10]), a2 = Array(header[10..<16]), a3 = Array(header[16..<22])
        let da: [UInt8], sa: [UInt8]
        switch (toDS, fromDS) {
        case (false, true): da = a1; sa = a3                        // AP to STA
        case (true, false): da = a3; sa = a2                        // STA to AP
        case (true, true): da = a3; sa = Array(header[24..<30])     // WDS, A4 is the source
        case (false, false): da = a1; sa = a2                       // IBSS
        }
        var priority: UInt8 = 0
        if qos { priority = header[toDS && fromDS ? 30 : 24] & 0x0F }   // QoS control TID
        return FrameContext(headerLength: length, ta: a2, michaelPrefix: da + sa + [priority, 0, 0, 0])
    }

    /// Encrypt a data frame. `header` is the plain MAC header (24 bytes, +6 for Address4, +2 for QoS,
    /// +4 for HT Control), `payload` the MSDU. Returns the header with the Protected bit set, the TKIP
    /// header, the encrypted payload and Michael MIC, and the encrypted ICV. Returns an empty array if
    /// `tk` is not 16 bytes, `micKey` not 8 bytes, `tsc` does not fit in 48 bits, or the header is not
    /// exactly the MAC header of an unfragmented data frame that has a body.
    static func encrypt(tk: [UInt8], micKey: [UInt8], header: [UInt8], tsc: UInt64, keyID: UInt8,
                        payload: [UInt8]) -> [UInt8] {
        guard tk.count == 16, micKey.count == 8, tsc < (1 << 48),
              let context = frameContext(header), header.count == context.headerLength
        else { return [] }
        let rc4Key = mixKey(tk: tk, ta: context.ta, tsc: tsc)
        guard rc4Key.count == 16 else { return [] }

        let mic = michael(key: micKey, data: context.michaelPrefix + payload)
        var body = payload + mic
        body += crc32(body).littleEndianBytes
        var rc4 = RC4(key: rc4Key)
        rc4.apply(&body)

        var out = header
        out[1] |= 0x40                                              // Protected
        out += [
            UInt8((tsc >> 8) & 0xFF), (UInt8((tsc >> 8) & 0xFF) | 0x20) & 0x7F, UInt8(tsc & 0xFF),
            0x20 | ((keyID & 0x03) << 6),                           // ExtIV and key id
            UInt8((tsc >> 16) & 0xFF), UInt8((tsc >> 24) & 0xFF),
            UInt8((tsc >> 32) & 0xFF), UInt8((tsc >> 40) & 0xFF),
        ]
        out += body
        return out
    }

    /// Verify and decrypt a TKIP protected data frame and report why it failed. Checks, in this order:
    /// the frame is a long enough unfragmented protected data frame, the ExtIV bit is set and the WEP
    /// seed byte equals (TSC1 | 0x20) & 0x7F, the CRC32 ICV, then the Michael MIC. The reserved bits of
    /// the key id byte and the key id itself are not authenticated and are not checked. The TSC is not
    /// checked against any replay window, that is up to the caller.
    static func decryptChecked(tk: [UInt8], micKey: [UInt8], frame: [UInt8]) -> Result<Decrypted, Failure> {
        guard tk.count == 16, micKey.count == 8, frame.count >= 24, frame[1] & 0x40 != 0,
              let context = frameContext(frame),
              frame.count >= context.headerLength + headerLength + micLength + icvLength
        else { return .failure(.malformed) }
        let c = context.headerLength
        guard frame[c + 3] & 0x20 != 0, frame[c + 1] == (frame[c] | 0x20) & 0x7F
        else { return .failure(.badHeader) }
        let keyID = (frame[c + 3] >> 6) & 0x03
        let tsc = UInt64(frame[c + 2]) | UInt64(frame[c]) << 8
            | UInt64(frame[c + 4]) << 16 | UInt64(frame[c + 5]) << 24
            | UInt64(frame[c + 6]) << 32 | UInt64(frame[c + 7]) << 40

        let rc4Key = mixKey(tk: tk, ta: context.ta, tsc: tsc)
        guard rc4Key.count == 16 else { return .failure(.malformed) }
        var body = Array(frame[(c + headerLength)...])
        var rc4 = RC4(key: rc4Key)
        rc4.apply(&body)

        let signedLength = body.count - icvLength                   // payload and MIC
        let icvOK = constantTimeEqual(Array(body[signedLength...]), crc32(Array(body[..<signedLength])).littleEndianBytes)
        guard icvOK else { return .failure(.badICV) }
        let payload = Array(body[..<(signedLength - micLength)])
        let expectedMIC = michael(key: micKey, data: context.michaelPrefix + payload)
        guard constantTimeEqual(Array(body[(signedLength - micLength)..<signedLength]), expectedMIC)
        else { return .failure(.badMIC) }
        return .success(Decrypted(header: Array(frame[0..<c]), payload: payload, tsc: tsc, keyID: keyID))
    }

    /// Decrypt a TKIP protected 802.11 data frame given as the complete frame (MAC header, 8 byte TKIP
    /// header, ciphertext with the trailing 8 byte MIC and 4 byte ICV, no FCS). Returns the MAC header
    /// (Protected bit left set), the plaintext payload (MIC and ICV removed), the 48 bit TSC and the key
    /// id, or nil if the frame is malformed or any check fails. `tk` is the 16 byte temporal key,
    /// `micKey` the 8 byte Michael key to verify with. See `decryptChecked` for the checks and for
    /// telling a MIC failure from other failures.
    static func decrypt(tk: [UInt8], micKey: [UInt8], frame: [UInt8]) -> (header: [UInt8], payload: [UInt8], tsc: UInt64, keyID: UInt8)? {
        switch decryptChecked(tk: tk, micKey: micKey, frame: frame) {
        case .success(let d): return (d.header, d.payload, d.tsc, d.keyID)
        case .failure: return nil
        }
    }
}

private extension UInt32 {
    /// The four bytes of the value, least significant first (the ICV is stored little endian).
    var littleEndianBytes: [UInt8] {
        [UInt8(self & 0xFF), UInt8((self >> 8) & 0xFF), UInt8((self >> 16) & 0xFF), UInt8((self >> 24) & 0xFF)]
    }
}
