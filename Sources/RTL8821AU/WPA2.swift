// WPA2-Personal (WPA2-PSK, CCMP) supplicant crypto and the 4-way handshake state machine.
//
// References: IEEE 802.11-2020 12.7 (key management), 12.7.6 (4-way handshake), 12.7.2 (EAPOL-Key
// frames), RFC 3394 (AES key wrap). Only RSN with key descriptor version 2 (HMAC-SHA1-128 MIC, AES
// key wrap) and AKM PSK is handled, which is what WPA2-PSK with CCMP uses.
//
// This file has no I/O. Feed it EAPOL frames, act on the returned actions. It depends on `AESECB`
// from CCMP.swift for AES key wrap.
import Foundation
import CommonCrypto

// MARK: - Keys

enum WPA2 {
    /// HMAC-SHA1 (20 byte output).
    static func hmacSHA1(key: [UInt8], data: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA1), key, key.count, data, data.count, &out)
        return out
    }

    /// IEEE 802.11 PRF (12.7.1.2): the first `bits / 8` bytes of
    /// HMAC-SHA1(key, label | 0x00 | data | counter) for counter = 0, 1, 2, ...
    static func prf(key: [UInt8], label: String, data: [UInt8], bits: Int) -> [UInt8] {
        let wanted = max(0, bits) / 8
        var input = Array(label.utf8)
        input.append(0x00)
        input += data
        input.append(0x00)                       // counter, rewritten for every round
        var out = [UInt8]()
        for counter in 0..<256 {
            if out.count >= wanted { break }
            input[input.count - 1] = UInt8(counter)
            out += hmacSHA1(key: key, data: input)
        }
        return Array(out.prefix(wanted))
    }

    /// WPA2 passphrases are 8 to 63 printable ASCII characters (0x20 to 0x7E).
    static func isValidPassphrase(_ passphrase: String) -> Bool {
        let bytes = Array(passphrase.utf8)
        return bytes.count >= 8 && bytes.count <= 63 && bytes.allSatisfy { $0 >= 0x20 && $0 <= 0x7E }
    }

    /// PBKDF2-HMAC-SHA1(passphrase, ssid, 4096 iterations, 32 bytes). Does not validate the passphrase
    /// length (see `isValidPassphrase`). Returns an empty array only if CommonCrypto reports an error.
    static func pmk(passphrase: String, ssid: [UInt8]) -> [UInt8] {
        pmk(passphraseBytes: Array(passphrase.utf8), ssid: ssid)
    }

    /// Same, from raw bytes, so a caller that holds the passphrase in a wipeable buffer never builds a String.
    static func pmk(passphraseBytes: [UInt8], ssid: [UInt8]) -> [UInt8] {
        let password = passphraseBytes.map { CChar(bitPattern: $0) }
        var derived = [UInt8](repeating: 0, count: 32)
        // Keep both pointers non-nil even for an empty passphrase or SSID.
        let salt = ssid + [0]
        let status = CCKeyDerivationPBKDF(
            CCPBKDFAlgorithm(kCCPBKDF2),
            password + [0], password.count,
            salt, ssid.count,
            CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1),
            4096, &derived, derived.count)
        return status == Int32(kCCSuccess) ? derived : []
    }

    struct PTK {
        let kck: [UInt8]   // 16 bytes, EAPOL-Key confirmation key (MIC)
        let kek: [UInt8]   // 16 bytes, EAPOL-Key encryption key (AES key wrap)
        let tk: [UInt8]    // 16 bytes, CCMP temporal key
    }

    /// PTK = PRF-384(PMK, "Pairwise key expansion", Min(AA, SPA) | Max(AA, SPA) | Min(ANonce, SNonce) | Max(ANonce, SNonce)).
    /// Comparison is bytewise, lowest address or nonce first. Either argument order of the pairs gives
    /// the same result.
    static func derivePTK(pmk: [UInt8], aa: [UInt8], spa: [UInt8], anonce: [UInt8], snonce: [UInt8]) -> PTK {
        func ordered(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
            return a.lexicographicallyPrecedes(b) ? a + b : b + a
        }
        let data = ordered(aa, spa) + ordered(anonce, snonce)
        let bytes = prf(key: pmk, label: "Pairwise key expansion", data: data, bits: 384)
        return PTK(kck: Array(bytes[0..<16]), kek: Array(bytes[16..<32]), tk: Array(bytes[32..<48]))
    }

    /// RSN information element as sent in the (re)association request: WPA2-PSK with CCMP.
    /// With `groupCipherCCMP` false the group cipher is advertised as TKIP.
    static func makeRSNElement(groupCipherCCMP: Bool = true) -> [UInt8] {
        let oui: [UInt8] = [0x00, 0x0F, 0xAC]
        var body: [UInt8] = [0x01, 0x00]                          // version 1
        body += oui + [groupCipherCCMP ? 4 : 2]                   // group cipher suite
        body += [0x01, 0x00] + oui + [4]                          // one pairwise suite: CCMP
        body += [0x01, 0x00] + oui + [2]                          // one AKM suite: PSK
        body += [0x00, 0x00]                                      // RSN capabilities
        return [0x30, UInt8(body.count)] + body
    }

    // MARK: AES key wrap (RFC 3394)

    private static let keyWrapIV = [UInt8](repeating: 0xA6, count: 8)

    /// Wrap `plaintext` (a multiple of 8 bytes, at least 16) with `kek` (16, 24 or 32 bytes).
    static func aesKeyWrap(kek: [UInt8], plaintext: [UInt8]) -> [UInt8]? {
        let n = plaintext.count / 8
        guard plaintext.count % 8 == 0, n >= 2, let aes = AESECB(key: kek, encrypt: true) else { return nil }
        var a = keyWrapIV
        var r = plaintext
        var block = [UInt8](repeating: 0, count: 16)
        var out = [UInt8](repeating: 0, count: 16)
        for j in 0..<6 {
            for i in 0..<n {
                block.replaceSubrange(0..<8, with: a)
                block.replaceSubrange(8..<16, with: r[(i * 8)..<(i * 8 + 8)])
                guard aes.process(block, &out, count: 16) else { return nil }
                a = Array(out[0..<8])
                xorCounter(&a, UInt64(n * j + i + 1))
                r.replaceSubrange((i * 8)..<(i * 8 + 8), with: out[8..<16])
            }
        }
        return a + r
    }

    /// Unwrap `wrapped` (a multiple of 8 bytes, at least 24). Returns nil if the integrity check fails.
    static func aesKeyUnwrap(kek: [UInt8], wrapped: [UInt8]) -> [UInt8]? {
        let n = wrapped.count / 8 - 1
        guard wrapped.count % 8 == 0, n >= 2, let aes = AESECB(key: kek, encrypt: false) else { return nil }
        var a = Array(wrapped[0..<8])
        var r = Array(wrapped[8...])
        var block = [UInt8](repeating: 0, count: 16)
        var out = [UInt8](repeating: 0, count: 16)
        for j in stride(from: 5, through: 0, by: -1) {
            for i in stride(from: n - 1, through: 0, by: -1) {
                var t = a
                xorCounter(&t, UInt64(n * j + i + 1))
                block.replaceSubrange(0..<8, with: t)
                block.replaceSubrange(8..<16, with: r[(i * 8)..<(i * 8 + 8)])
                guard aes.process(block, &out, count: 16) else { return nil }
                a = Array(out[0..<8])
                r.replaceSubrange((i * 8)..<(i * 8 + 8), with: out[8..<16])
            }
        }
        return CCMP.constantTimeEqual(a, keyWrapIV) ? r : nil
    }

    /// XOR a 64 bit big endian counter into an 8 byte value.
    private static func xorCounter(_ value: inout [UInt8], _ t: UInt64) {
        for k in 0..<8 { value[7 - k] ^= UInt8((t >> UInt64(8 * k)) & 0xFF) }
    }
}

// MARK: - EAPOL-Key frames

/// An EAPOL-Key frame (802.1X header followed by the key descriptor).
///
/// Layout, offsets from the 802.1X version byte:
///   0 version, 1 packet type, 2..3 body length, 4 descriptor type, 5..6 key info, 7..8 key length,
///   9..16 replay counter, 17..48 nonce, 49..64 IV, 65..72 RSC, 73..80 reserved,
///   81..96 MIC, 97..98 key data length, 99.. key data.
struct EAPOLKey {
    var version: UInt8
    var packetType: UInt8        // 3 = EAPOL-Key
    var descriptorType: UInt8    // 2 = RSN
    var keyInfo: UInt16
    var keyLength: UInt16
    var replayCounter: UInt64
    var nonce: [UInt8]           // 32 bytes
    var iv: [UInt8]              // 16 bytes
    var rsc: [UInt8]             // 8 bytes
    var reserved: [UInt8] = [UInt8](repeating: 0, count: 8)   // 8 bytes, zero in practice
    var mic: [UInt8]             // 16 bytes
    var keyData: [UInt8]

    /// Key Information bits.
    enum KeyInfo {
        static let versionMask: UInt16 = 0x0007
        static let versionHMACSHA1AES: UInt16 = 2
        static let pairwise: UInt16 = 0x0008
        static let install: UInt16 = 0x0040
        static let ack: UInt16 = 0x0080
        static let mic: UInt16 = 0x0100
        static let secure: UInt16 = 0x0200
        static let error: UInt16 = 0x0400
        static let request: UInt16 = 0x0800
        static let encryptedKeyData: UInt16 = 0x1000
    }

    static let packetTypeKey: UInt8 = 3
    static let descriptorTypeRSN: UInt8 = 2
    /// Bytes from the descriptor type to the end of the key data length field.
    private static let fixedBodyLength = 95
    private static let headerLength = 4
    private static let micOffset = 81

    /// Parse a frame that starts at the 802.1X version byte. Returns nil unless the frame is a complete
    /// EAPOL-Key whose body length matches its key data length exactly. Bytes after the body are ignored.
    static func parse(_ bytes: [UInt8]) -> EAPOLKey? {
        guard bytes.count >= headerLength + fixedBodyLength, bytes[1] == packetTypeKey else { return nil }
        let bodyLength = Int(bytes[2]) << 8 | Int(bytes[3])
        guard bodyLength >= fixedBodyLength, bytes.count >= headerLength + bodyLength else { return nil }
        let keyDataLength = Int(bytes[97]) << 8 | Int(bytes[98])
        guard bodyLength == fixedBodyLength + keyDataLength else { return nil }
        var replay: UInt64 = 0
        for i in 9..<17 { replay = replay << 8 | UInt64(bytes[i]) }
        return EAPOLKey(
            version: bytes[0],
            packetType: bytes[1],
            descriptorType: bytes[4],
            keyInfo: UInt16(bytes[5]) << 8 | UInt16(bytes[6]),
            keyLength: UInt16(bytes[7]) << 8 | UInt16(bytes[8]),
            replayCounter: replay,
            nonce: Array(bytes[17..<49]),
            iv: Array(bytes[49..<65]),
            rsc: Array(bytes[65..<73]),
            reserved: Array(bytes[73..<81]),
            mic: Array(bytes[81..<97]),
            keyData: Array(bytes[99..<(99 + keyDataLength)]))
    }

    /// Serialize to a frame starting at the 802.1X version byte. The MIC field is `mic` if given,
    /// otherwise zeros. Fixed size fields are padded or truncated to their size.
    func serialize(mic: [UInt8]?) -> [UInt8] {
        func fixed(_ bytes: [UInt8], _ count: Int) -> [UInt8] {
            return bytes.count >= count ? Array(bytes.prefix(count)) : bytes + [UInt8](repeating: 0, count: count - bytes.count)
        }
        let data = Array(keyData.prefix(0xFF00))
        var out = [UInt8]()
        out.reserveCapacity(EAPOLKey.headerLength + EAPOLKey.fixedBodyLength + data.count)
        out.append(version)
        out.append(packetType)
        let bodyLength = EAPOLKey.fixedBodyLength + data.count
        out += [UInt8(bodyLength >> 8), UInt8(bodyLength & 0xFF)]
        out.append(descriptorType)
        out += [UInt8(keyInfo >> 8), UInt8(keyInfo & 0xFF)]
        out += [UInt8(keyLength >> 8), UInt8(keyLength & 0xFF)]
        for i in 0..<8 { out.append(UInt8((replayCounter >> UInt64(8 * (7 - i))) & 0xFF)) }
        out += fixed(nonce, 32)
        out += fixed(iv, 16)
        out += fixed(rsc, 8)
        out += fixed(reserved, 8)
        out += fixed(mic ?? [], 16)
        out += [UInt8(data.count >> 8), UInt8(data.count & 0xFF)]
        out += data
        return out
    }

    /// HMAC-SHA1 over the frame with a zeroed MIC field, truncated to 16 bytes (key descriptor version 2).
    func computeMIC(kck: [UInt8]) -> [UInt8] {
        return Array(WPA2.hmacSHA1(key: kck, data: serialize(mic: nil)).prefix(16))
    }

    func verifyMIC(kck: [UInt8]) -> Bool {
        return mic.count == 16 && CCMP.constantTimeEqual(computeMIC(kck: kck), mic)
    }

    /// Serialize with the MIC computed from `kck`.
    func serializeSigned(kck: [UInt8]) -> [UInt8] {
        return serialize(mic: computeMIC(kck: kck))
    }
}

// MARK: - Supplicant

/// The supplicant side of the WPA2-PSK handshakes. One instance per association.
///
/// Feed every received EAPOL frame to `handle(eapol:)` and perform the returned actions in order.
/// `.failure` reports a frame that was rejected (bad MIC, replayed counter, malformed data, ...).
/// It does not latch: the supplicant keeps its state, so a correct retransmission from the AP is still
/// accepted. The caller decides whether to abort, for example on a timeout or after a few failures.
/// A bad MIC in Message 3 is the usual symptom of a wrong passphrase.
///
/// Key reinstallation safety: an installed PTK is never installed again. A retransmitted Message 3 for
/// an installed PTK only makes the supplicant resend Message 4. A new ANonce starts a new handshake,
/// the new PTK only replaces the old one after its Message 3 verified.
final class Supplicant {
    enum Action: Equatable {
        /// An EAPOL frame (from the 802.1X version byte on) to send to the AP as a data frame.
        case send([UInt8])
        /// Install the pairwise key (CCMP, 16 bytes). The PN counter starts again at 1.
        case installPTK(tk: [UInt8])
        /// Install a group key. `rsc` is the 8 byte receive sequence counter from the frame, PN0 first.
        case installGTK(gtk: [UInt8], keyID: UInt8, rsc: [UInt8])
        /// The 4-way handshake finished (Message 4 was sent before this action).
        case complete
        case failure(String)
    }

    /// If set, the RSN element in Message 3 must be byte for byte equal to this (the full element,
    /// id and length included, as seen in the AP's beacon or probe response). This detects a
    /// downgrade of the advertised cipher suites.
    var expectedAPRSN: [UInt8]?

    /// True once a PTK has been installed.
    var isEstablished: Bool { return active != nil }

    private struct KeyContext {
        var anonce: [UInt8]
        var snonce: [UInt8]
        var ptk: WPA2.PTK
    }

    private let pmk: [UInt8]
    private let aa: [UInt8]
    private let spa: [UInt8]
    private let ownRSN: [UInt8]
    private let randomBytes: (Int) -> [UInt8]
    private let configurationError: String?

    private var pending: KeyContext?       // derived from the latest Message 1, waiting for Message 3
    private var active: KeyContext?        // installed PTK
    private var authenticatedReplay: UInt64?   // highest counter seen in a frame whose MIC verified
    private var message1Replay: UInt64?        // highest counter seen in an (unauthenticated) Message 1
    private var installedGTKKeyID: UInt8?
    private var installedGTK: [UInt8]?

    /// - Parameters:
    ///   - pmk: 32 byte pairwise master key (see `WPA2.pmk`).
    ///   - aa: authenticator address (the BSSID), 6 bytes.
    ///   - spa: supplicant address (our MAC), 6 bytes.
    ///   - ownRSN: the RSN element that was sent in the association request, echoed in Message 2.
    ///   - randomBytes: source of the SNonce, replaceable for tests.
    init(pmk: [UInt8], aa: [UInt8], spa: [UInt8], ownRSN: [UInt8],
         randomBytes: @escaping (Int) -> [UInt8] = { n in (0..<n).map { _ in UInt8.random(in: 0...255) } }) {
        self.pmk = pmk
        self.aa = aa
        self.spa = spa
        self.ownRSN = ownRSN
        self.randomBytes = randomBytes
        if pmk.count != 32 {
            configurationError = "PMK must be 32 bytes"
        } else if aa.count != 6 || spa.count != 6 {
            configurationError = "addresses must be 6 bytes"
        } else {
            configurationError = nil
        }
    }

    /// Feed a received EAPOL frame (starting at the 802.1X version byte). Returns the actions to
    /// perform, in order. Frames that are not EAPOL-Key (EAP packets, EAPOL-Start, ...) return no actions.
    func handle(eapol: [UInt8]) -> [Action] {
        if let error = configurationError { return [.failure(error)] }
        guard eapol.count >= 4 else { return [.failure("EAPOL frame too short")] }
        guard eapol[1] == EAPOLKey.packetTypeKey else { return [] }
        guard let key = EAPOLKey.parse(eapol) else { return [.failure("malformed EAPOL-Key frame")] }
        guard key.descriptorType == EAPOLKey.descriptorTypeRSN else {
            return [.failure("unsupported key descriptor type \(key.descriptorType)")]
        }
        let info = key.keyInfo
        guard info & EAPOLKey.KeyInfo.versionMask == EAPOLKey.KeyInfo.versionHMACSHA1AES else {
            return [.failure("unsupported key descriptor version \(info & EAPOLKey.KeyInfo.versionMask)")]
        }
        let pairwise = info & EAPOLKey.KeyInfo.pairwise != 0
        let ack = info & EAPOLKey.KeyInfo.ack != 0
        let hasMIC = info & EAPOLKey.KeyInfo.mic != 0
        let install = info & EAPOLKey.KeyInfo.install != 0
        let secure = info & EAPOLKey.KeyInfo.secure != 0

        if pairwise && ack && !hasMIC {
            return handleMessage1(key)
        }
        if pairwise && ack && hasMIC && install && secure {
            return handleMessage3(key)
        }
        if !pairwise && ack && hasMIC && secure {
            return handleGroupMessage1(key)
        }
        return [.failure(String(format: "unexpected EAPOL-Key frame, key info 0x%04x", info))]
    }

    // MARK: Message 1 / Message 2

    private func handleMessage1(_ key: EAPOLKey) -> [Action] {
        if let last = authenticatedReplay, key.replayCounter <= last {
            return [.failure("Message 1 replay counter did not increase")]
        }
        if let last = message1Replay, key.replayCounter <= last {
            return [.failure("Message 1 replay counter did not increase")]
        }
        if let current = pending, current.anonce == key.nonce {
            // Retransmitted Message 1 with the same ANonce: answer again with the same SNonce.
            message1Replay = key.replayCounter
            return [.send(makeMessage2(key, current))]
        }
        if pending == nil, let current = active, current.anonce == key.nonce {
            return [.failure("Message 1 reuses the ANonce of the installed PTK")]
        }
        let snonce = randomBytes(32)
        guard snonce.count == 32 else { return [.failure("random source returned a wrong length")] }
        let ptk = WPA2.derivePTK(pmk: pmk, aa: aa, spa: spa, anonce: key.nonce, snonce: snonce)
        let context = KeyContext(anonce: key.nonce, snonce: snonce, ptk: ptk)
        pending = context
        message1Replay = key.replayCounter
        return [.send(makeMessage2(key, context))]
    }

    /// Message 2: pairwise, MIC set. Key data is our RSN element. Replay counter echoes Message 1.
    private func makeMessage2(_ message1: EAPOLKey, _ context: KeyContext) -> [UInt8] {
        let frame = EAPOLKey(
            version: message1.version, packetType: EAPOLKey.packetTypeKey,
            descriptorType: EAPOLKey.descriptorTypeRSN,
            keyInfo: EAPOLKey.KeyInfo.versionHMACSHA1AES | EAPOLKey.KeyInfo.pairwise | EAPOLKey.KeyInfo.mic,
            keyLength: 0, replayCounter: message1.replayCounter,
            nonce: context.snonce,
            iv: [UInt8](repeating: 0, count: 16), rsc: [UInt8](repeating: 0, count: 8),
            mic: [], keyData: ownRSN)
        return frame.serializeSigned(kck: context.ptk.kck)
    }

    // MARK: Message 3 / Message 4

    private func handleMessage3(_ key: EAPOLKey) -> [Action] {
        let context: KeyContext
        let isNewKey: Bool
        if let current = pending, current.anonce == key.nonce {
            context = current
            isNewKey = true
        } else if let current = active, current.anonce == key.nonce {
            context = current
            isNewKey = false
        } else {
            return [.failure("Message 3 ANonce does not match the ANonce of Message 1")]
        }
        guard key.verifyMIC(kck: context.ptk.kck) else {
            return [.failure("Message 3 MIC check failed (wrong passphrase?)")]
        }

        if !isNewKey {
            // Retransmission for the installed PTK (our Message 4 was probably lost). Equal counters
            // are accepted here because answering is harmless: nothing is installed again.
            guard let last = authenticatedReplay, key.replayCounter >= last else {
                return [.failure("Message 3 replay counter is lower than the last accepted one")]
            }
            authenticatedReplay = key.replayCounter
            return [.send(makeMessage4(key, context))]
        }

        var floor = authenticatedReplay
        if let m1 = message1Replay { floor = max(floor ?? m1, m1) }
        if let floor = floor, key.replayCounter <= floor {
            return [.failure("Message 3 replay counter did not increase")]
        }
        authenticatedReplay = key.replayCounter   // an authentic frame consumes its counter

        guard let elements = decryptKeyData(key, kek: context.ptk.kek) else {
            return [.failure("Message 3 key data could not be decrypted or parsed")]
        }
        if let expected = expectedAPRSN, elements.rsn != expected {
            return [.failure("RSN element in Message 3 differs from the AP's beacon (possible downgrade)")]
        }
        guard let gtk = elements.gtk else {
            return [.failure("Message 3 carries no GTK")]
        }

        active = context
        pending = nil
        message1Replay = nil
        installedGTKKeyID = gtk.keyID
        installedGTK = gtk.key
        return [
            .send(makeMessage4(key, context)),
            .installPTK(tk: context.ptk.tk),
            .installGTK(gtk: gtk.key, keyID: gtk.keyID, rsc: key.rsc),
            .complete,
        ]
    }

    /// Message 4: pairwise, MIC, secure. Empty key data. Replay counter echoes Message 3.
    private func makeMessage4(_ message3: EAPOLKey, _ context: KeyContext) -> [UInt8] {
        let frame = EAPOLKey(
            version: message3.version, packetType: EAPOLKey.packetTypeKey,
            descriptorType: EAPOLKey.descriptorTypeRSN,
            keyInfo: EAPOLKey.KeyInfo.versionHMACSHA1AES | EAPOLKey.KeyInfo.pairwise
                | EAPOLKey.KeyInfo.mic | EAPOLKey.KeyInfo.secure,
            keyLength: 0, replayCounter: message3.replayCounter,
            nonce: [UInt8](repeating: 0, count: 32),
            iv: [UInt8](repeating: 0, count: 16), rsc: [UInt8](repeating: 0, count: 8),
            mic: [], keyData: [])
        return frame.serializeSigned(kck: context.ptk.kck)
    }

    // MARK: Group key handshake

    private func handleGroupMessage1(_ key: EAPOLKey) -> [Action] {
        guard let context = active, let last = authenticatedReplay else {
            return [.failure("group key message received before the 4-way handshake finished")]
        }
        guard key.verifyMIC(kck: context.ptk.kck) else {
            return [.failure("group key message MIC check failed")]
        }
        guard key.replayCounter > last else {
            return [.failure("group key message replay counter did not increase")]
        }
        authenticatedReplay = key.replayCounter
        guard let elements = decryptKeyData(key, kek: context.ptk.kek), let gtk = elements.gtk else {
            return [.failure("group key message has no usable GTK")]
        }
        let reply = makeGroupMessage2(key, context)
        if installedGTKKeyID == gtk.keyID && installedGTK == gtk.key {
            // Retransmission of a GTK we already have: acknowledge, do not install again.
            return [.send(reply)]
        }
        installedGTKKeyID = gtk.keyID
        installedGTK = gtk.key
        return [.send(reply), .installGTK(gtk: gtk.key, keyID: gtk.keyID, rsc: key.rsc)]
    }

    /// Group Message 2: group (pairwise bit clear), MIC, secure. Empty key data.
    private func makeGroupMessage2(_ message1: EAPOLKey, _ context: KeyContext) -> [UInt8] {
        let frame = EAPOLKey(
            version: message1.version, packetType: EAPOLKey.packetTypeKey,
            descriptorType: EAPOLKey.descriptorTypeRSN,
            keyInfo: EAPOLKey.KeyInfo.versionHMACSHA1AES | EAPOLKey.KeyInfo.mic | EAPOLKey.KeyInfo.secure,
            keyLength: 0, replayCounter: message1.replayCounter,
            nonce: [UInt8](repeating: 0, count: 32),
            iv: [UInt8](repeating: 0, count: 16), rsc: [UInt8](repeating: 0, count: 8),
            mic: [], keyData: [])
        return frame.serializeSigned(kck: context.ptk.kck)
    }

    // MARK: Key data

    private struct KeyDataElements {
        var rsn: [UInt8]?                                   // whole RSN element including id and length
        var gtk: (keyID: UInt8, key: [UInt8])?
    }

    /// Unwrap the key data of Message 3 or a group Message 1 and parse its elements.
    /// With descriptor version 2 these messages always carry AES-key-wrapped key data, so the data is
    /// unwrapped whether or not the Encrypted Key Data bit is set.
    private func decryptKeyData(_ key: EAPOLKey, kek: [UInt8]) -> KeyDataElements? {
        guard let plain = WPA2.aesKeyUnwrap(kek: kek, wrapped: key.keyData) else { return nil }
        return Supplicant.parseKeyData(plain)
    }

    /// Parse the element list: RSN element (id 0x30) and the GTK KDE (id 0xDD, OUI 00-0F-AC, type 1).
    /// The list may end with padding, a 0xDD byte followed by zeros. Returns nil for truncated elements.
    private static func parseKeyData(_ data: [UInt8]) -> KeyDataElements? {
        var result = KeyDataElements()
        var i = 0
        while i < data.count {
            if data.count - i < 2 {
                // A lone trailing byte can only be padding.
                return (data[i] == 0xDD || data[i] == 0x00) ? result : nil
            }
            let id = data[i]
            let length = Int(data[i + 1])
            if id == 0xDD && length == 0 { break }          // padding
            guard i + 2 + length <= data.count else { return nil }
            let body = Array(data[(i + 2)..<(i + 2 + length)])
            if id == 0x30 {
                if result.rsn == nil { result.rsn = Array(data[i..<(i + 2 + length)]) }
            } else if id == 0xDD, length >= 4, Array(body[0..<3]) == [0x00, 0x0F, 0xAC], body[3] == 0x01 {
                // GTK KDE: key id in the low 2 bits of the first byte, one reserved byte, then the GTK.
                guard length >= 6 + 16 else { return nil }
                let gtk = Array(body[6...])
                guard gtk.count == 16 || gtk.count == 32 else { return nil }
                if result.gtk == nil { result.gtk = (keyID: body[4] & 0x03, key: gtk) }
            }
            i += 2 + length
        }
        return result
    }
}
