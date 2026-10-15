// Standalone tests for Sources/RTL8821AU/TKIP.swift. No test framework needed, and no dependency on
// CCMP.swift or WPA2.swift.
//
// This file uses top-level code, so swiftc needs it to be named main.swift when it is compiled
// together with other files. Build and run from the package root:
//
//   S=<scratch dir>
//   cp tools/tests/tkip_tests.swift $S/main.swift
//   swiftc -O -swift-version 5 -o $S/tkiptest Sources/RTL8821AU/TKIP.swift $S/main.swift
//   $S/tkiptest
//
// Prints PASS or FAIL per test and exits with status 1 if anything failed.
//
// Sources of the known-answer vectors (each is also cited next to its test):
//  - Michael: the six chained vectors of IEEE Std 802.11i-2004 Annex H.2 (key 0000000000000000 and
//    the empty message, then the "M", "Mi", "Mic", "Mich", "Michael" chain). The values were read from
//    the copy in Linux crypto/tcrypt.h (michael_mic_tv_template, kernel v2.6.12, headed "Michael MIC
//    test vectors from IEEE 802.11i").
//  - IEEE Std 802.11-2012 Annex M.6.3 (TKIP test vector): TK, PN, plaintext MPDU and the Michael MIC
//    68 81 a3 f3 d6 48 d0 3c and TKIP header 00 20 01 20 00 00 00 00 are the ones in hostap
//    wlantest/test_vectors.c (test_vector_tkip, BSD license). hostap does not print the encrypted MPDU
//    in its source, the encrypted MPDU below is "independent reference" (see next point).
//  - RC4: RFC 6229 (40 bit key 0102030405, offset 0) and the widely quoted Key / Plaintext pair.
//  - CRC32: the standard check value for "123456789".
//  - Key mixing: the 802.11i Annex H.1 style vector (TK 000102...0F, TA 10 22 33 44 55 66, TSC 0).
//    This one is recalled from the 802.11i test vector tables (IEEE 802.11-02/362 "Proposed test
//    vectors for IEEE 802.11 TGi" has the same data), not read from a fetched copy: the IEEE servers
//    were not reachable from the build machine. The implementation reproduces the recalled TTAK and
//    RC4 key exactly, which is not something a misremembered value would do.
//  - Values marked "independent reference" were computed with a separate Python implementation
//    (zlib crc32, its own RC4, Michael, S-box construction and mixing code, written separately from
//    the Swift code, source reproduced in the comment at the end of this file). They are not
//    published vectors. They guard against bugs in the Swift code (and against mistakes that the
//    two implementations do not share), not against a misreading of the standard.
import Foundation

// MARK: - Harness

// The tests run single threaded, so the shared counters need no isolation (this also builds in Swift 6 mode).
nonisolated(unsafe) var passedTests = 0
nonisolated(unsafe) var failedTests = 0
nonisolated(unsafe) var currentFailures: [String] = []

func expect(_ condition: @autoclosure () -> Bool, _ message: String = "", line: Int = #line) {
    if !condition() {
        currentFailures.append("line \(line)" + (message.isEmpty ? "" : ": " + message))
    }
}

func test(_ name: String, _ body: () -> Void) {
    currentFailures = []
    body()
    if currentFailures.isEmpty {
        passedTests += 1
        print("PASS  \(name)")
    } else {
        failedTests += 1
        print("FAIL  \(name)")
        for failure in currentFailures.prefix(12) { print("        \(failure)") }
        if currentFailures.count > 12 { print("        ... \(currentFailures.count - 12) more") }
    }
}

// MARK: - Helpers

func hex(_ s: String) -> [UInt8] {
    var out = [UInt8]()
    var high: UInt8?
    for c in s.utf8 {
        let v: UInt8
        switch c {
        case 48...57: v = c - 48
        case 97...102: v = c - 87
        case 65...70: v = c - 55
        default: continue
        }
        if let h = high { out.append(h << 4 | v); high = nil } else { high = v }
    }
    return out
}

func hexString(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }
func zeros(_ n: Int) -> [UInt8] { [UInt8](repeating: 0, count: n) }
func bytes(_ s: String) -> [UInt8] { Array(s.utf8) }
/// The payload pattern the Python reference used: byte i is (7 i + 3) mod 256.
func pattern(_ n: Int) -> [UInt8] { (0..<n).map { UInt8(($0 &* 7 &+ 3) & 0xFF) } }
func words(_ s: String) -> [UInt16] {
    let b = hex(s)
    return stride(from: 0, to: b.count - 1, by: 2).map { UInt16(b[$0]) << 8 | UInt16(b[$0 + 1]) }
}
func le32(_ v: UInt32) -> [UInt8] { [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8(v >> 24)] }

/// Deterministic generator so that fuzz style tests are repeatable.
struct SplitMix64: RandomNumberGenerator {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}
nonisolated(unsafe) var seededRNG = SplitMix64(state: 0x8821_0A01_2026_1011)
func seededBytes(_ n: Int) -> [UInt8] { (0..<n).map { _ in UInt8.random(in: 0...255, using: &seededRNG) } }
func seededInt(_ range: ClosedRange<Int>) -> Int { Int.random(in: range, using: &seededRNG) }

struct MixVector { let tk: String; let ta: String; let tsc: UInt64; let ttak: String; let key: String }
struct FrameVector {
    let name: String
    let header: String          // plain MAC header (Protected bit clear)
    let tsc: UInt64
    let keyID: UInt8
    let payloadLength: Int      // payload is pattern(payloadLength)
    let frame: String           // expected encrypted frame
}

// MARK: - Generated vectors (independent reference)

// GENERATED by the independent Python reference (see the comment at the end of this file)
let mixVectors: [MixVector] = [
    MixVector(tk: "846be1b0b18aedc99efba4ef6aa404b6", ta: "cb3256c5800a", tsc: 0x000000000000,
              ttak: "fd1e330d48bcd42ca320", key: "002000cdbb62cdb62fed5b9a5a491ef2"),
    MixVector(tk: "bc226304b0ac9d99ab348ccf5010b8dd", ta: "b92e52238b21", tsc: 0x000000000001,
              ttak: "b0a14de4040ca78d1ddd", key: "002001a4a8fd008b8dee7b6ba9e0f4d9"),
    MixVector(tk: "5f1c106760a01fda4744c658d0f6f3f2", ta: "5c36a6dbd98e", tsc: 0x00000000FFFF,
              ttak: "2e5ae05077d0cc9a9f58", key: "ff7fff68d53f869c3ea3c2171c5f8fa4"),
    MixVector(tk: "b6da6b014454f9b04028dac60c6adcca", ta: "3dd328d74e21", tsc: 0x000000010000,
              ttak: "d2f145eb8796644a8ec0", key: "0020001538dc50ffa996199655e09d88"),
    MixVector(tk: "157c858c3e5bfccb0d7a97318954fec2", ta: "207c479258cd", tsc: 0x0000FFFFFFFF,
              ttak: "d776ebdba507c3dd9137", key: "ff7fff6e9e1c31e91d90520ee0e8c8ea"),
    MixVector(tk: "0edaf556f0fe42d0b58d9082f48fdc3f", ta: "b70948110f6f", tsc: 0x123456789ABC,
              ttak: "fd34e74f3225b7a29c3d", key: "9a3abc30a6bb2f8726df1768bb796f82"),
    MixVector(tk: "3dc24566a1b74173db7ae84472bfe52e", ta: "640cb8d1ab3a", tsc: 0xFFFFFFFFFFFF,
              ttak: "17298eab9a019ec02a68", key: "ff7fff90733c4ed907e761747f861ddd"),
    MixVector(tk: "2d6a67a534613363a599da8fa7fae705", ta: "b7c9a96c31e9", tsc: 0x0000FFFF0000,
              ttak: "cb10074b83cbe569d29e", key: "0020000b94004fc2f001a45a5cd73ae0"),
]
let michaelLongKey = "7b0b0fa8d8b7d1a5"
let michaelLongVectors: [(length: Int, mic: String)] = [
    (8, "5175191047e04a4b"),
    (9, "c480aa67a8b61889"),
    (10, "0baee55c62d027b6"),
    (11, "d09f2ee13430f600"),
    (12, "fbc357f5b4e7dcf5"),
    (15, "dfac5f69f5311901"),
    (16, "d666fd1c352f9adb"),
    (17, "476072ea5880c9a6"),
    (255, "b9906cc26fd6d3de"),
    (1500, "8db6df2f1cc1cd4f"),
]
let vecTK = "d19d9dd264db2deeea2620af2fe8a5eb"
let vecMIC = "2a5d56f81e3f606c"
let frameVectors: [FrameVector] = [
    FrameVector(name: "fromDS data, len 41", header: "08023a0100112233445566778899aabb0203040506073012",
                tsc: 0x000000000001, keyID: 0, payloadLength: 41,
                frame: "08423a0100112233445566778899aabb02030405060730120020012000000000869f1f8f031ac0c716b990aeef14b413058561305ddf2e991c2f502afa5f95562ea742446ee5c6681c433421ec37d3cdfcd87e030e"),
    FrameVector(name: "fromDS QoS TID 0, len 64", header: "88023a0100112233445566778899aabb02030405060730120000",
                tsc: 0x00000000ABCD, keyID: 1, payloadLength: 64,
                frame: "88423a0100112233445566778899aabb02030405060730120000ab2bcd60000000006bdf52d3998847d67c5649d17495fe00497a7de01084cc080636d4a2e832fe0976820f47434cd2a3515bb5040b38070b8a360047abc4b47165c6cc59907e3a70d606336603f1aa269b659b49"),
    FrameVector(name: "fromDS QoS TID 5, len 50", header: "88023a0100112233445566778899aabb02030405060730122501",
                tsc: 0x000100000000, keyID: 2, payloadLength: 50,
                frame: "88423a0100112233445566778899aabb02030405060730122501002000a000000100167fb795e8d173a214c3a34166f472b4e41a26253475cc9ab8993b2c80628d7ffcfeae0811a52c4308a278eb4643d2e64de9d8dcd51943bd5ea75070822e"),
    FrameVector(name: "toDS data, len 55", header: "08013a0166778899aabb0203040506070a0b0c0d0e0f3012",
                tsc: 0x123456789ABC, keyID: 3, payloadLength: 55,
                frame: "08413a0166778899aabb0203040506070a0b0c0d0e0f30129a3abce0785634123ff65e954e447f394e93da4566e0c393d3e77daeb3f75f540c55440191a57aaddc1c62850368185400179d3a6907f742fedf7ea024282128709191ea4dc64c156483ae"),
    FrameVector(name: "WDS data (Address4), len 33", header: "08033a0100112233445566778899aabb0a0b0c0d0e0f3012020304050607",
                tsc: 0x0000FFFFFFFF, keyID: 0, payloadLength: 33,
                frame: "08433a0100112233445566778899aabb0a0b0c0d0e0f3012020304050607ff7fff20ffff0000dc14d34c94266f160bef69a0a1981c456d66869c161ae47a06c83ece572748c6a73917cb78b0bbc9d3d20995dd"),
    FrameVector(name: "WDS QoS TID 5 (Address4), len 70", header: "88033a0100112233445566778899aabb0a0b0c0d0e0f30120203040506070500",
                tsc: 0xFFFFFFFFFFFF, keyID: 1, payloadLength: 70,
                frame: "88433a0100112233445566778899aabb0a0b0c0d0e0f30120203040506070500ff7fff60ffffffffad8183007782d1523a022668473625dbc2b87f51a5ab864b106007ec9f4b87e8cb550b0f697c00128f07b13eeebf5fae6ccb32a598be800b8d1eed1c54970b711bc4c155876b9ad42e226debbf4d6c7712a8"),
    FrameVector(name: "IBSS data, len 20", header: "08003a010a0b0c0d0e0f02030405060766778899aabb3012",
                tsc: 0x0000000000FF, keyID: 2, payloadLength: 20,
                frame: "08403a010a0b0c0d0e0f02030405060766778899aabb30120020ffa00000000092dbe53d31fce41af07c74b4eb027b25614c0cee87e7336a4670df01f5fbf459"),
    FrameVector(name: "fromDS QoS TID 3 with HT Control, len 45", header: "88823a0100112233445566778899aabb0203040506073012030011223344",
                tsc: 0x000000010001, keyID: 3, payloadLength: 45,
                frame: "88c23a0100112233445566778899aabb0203040506073012030011223344002001e00100000099da2d1218d8d584447c08ff0fdd0f8d3d2ff1023503f43070654f4c1e37370c4ecaeb5f922cf8c178de4edaa0f232523ffe6253dbb21f4f14"),
    FrameVector(name: "fromDS data, empty payload", header: "08023a0100112233445566778899aabb0203040506073012",
                tsc: 0x000000000000, keyID: 0, payloadLength: 0,
                frame: "08423a0100112233445566778899aabb02030405060730120020002000000000c25ffab9064acded86af126f"),
    FrameVector(name: "fromDS data, len 1", header: "08023a0100112233445566778899aabb0203040506073012",
                tsc: 0x00000000FFFF, keyID: 0, payloadLength: 1,
                frame: "08423a0100112233445566778899aabb0203040506073012ff7fff2000000000c6dc44cbf1aeb125f7855fc99c"),
    FrameVector(name: "fromDS QoS CF-Ack subtype 9, len 7", header: "98023a0100112233445566778899aabb02030405060730120700",
                tsc: 0x000000000100, keyID: 1, payloadLength: 7,
                frame: "98423a0100112233445566778899aabb020304050607301207000121006000000000a95392d145534be5f5ca136ca5ba1150809cd6"),
    FrameVector(name: "fromDS QoS TID 12 with ack policy bits, len 29", header: "88023a0100112233445566778899aabb02030405060730126c00",
                tsc: 0x000000000200, keyID: 2, payloadLength: 29,
                frame: "88423a0100112233445566778899aabb02030405060730126c00022200a000000000c6f4ea526ace1d96bd796fa5db2e25b28fd44a792c741809abfdd7074b32646560945e88c6d2997701"),
    FrameVector(name: "toDS QoS TID 15, len 12", header: "88013a0166778899aabb0203040506070a0b0c0d0e0f30120f00",
                tsc: 0x000000000300, keyID: 3, payloadLength: 12,
                frame: "88413a0166778899aabb0203040506070a0b0c0d0e0f30120f00032300e00000000046ce031e09872a46984b62b93239fb406bcffa8d08085447"),
]
let m63Plain = "08422c00020304050608020304050607020304050607d002aaaa03000000080045000054000040004001a555c0a80a02c0a80a0108003ab000000000cd4c05000000000008090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637"
let m63Encrypted = "08422c00020304050608020304050607020304050607d0020020012000000000c00e14fce7cfabc77547e666e57c0dac704a1e358a88c11c8e2e282e3801027a4656055ee93e9c254702e9735805ddb5769ba73f1ebb56e844ef912285d3dd6e541e823873558adba079068abd7f7f50959675acc4b4de9aa99c05f289a7c52fee5bfc14f6f8e5f8"

let vecTKb = hex(vecTK)
let vecMICb = hex(vecMIC)

typealias Outcome = Result<TKIP.Decrypted, TKIP.Failure>

func decryptVec(_ frame: [UInt8]) -> Outcome { TKIP.decryptChecked(tk: vecTKb, micKey: vecMICb, frame: frame) }

/// Describes what a test expects from `decryptChecked`.
enum Expected {
    case success(keyID: UInt8)
    case failure(TKIP.Failure)
    case anyFailure
}

func check(_ outcome: Outcome, _ expected: Expected, _ label: String, payload: [UInt8], tsc: UInt64, line: Int = #line) {
    switch (outcome, expected) {
    case (.success(let d), .success(let keyID)):
        expect(d.payload == payload && d.tsc == tsc && d.keyID == keyID, "\(label): decrypted to something else", line: line)
    case (.success, _):
        expect(false, "\(label): accepted", line: line)
    case (.failure(let f), .failure(let want)):
        expect(f == want, "\(label): failed with \(f), wanted \(want)", line: line)
    case (.failure(let f), .success):
        expect(false, "\(label): rejected with \(f)", line: line)
    case (.failure, .anyFailure):
        break
    }
}

func flipBit(_ bytes: [UInt8], _ bit: Int) -> [UInt8] {
    var b = bytes
    b[bit / 8] ^= UInt8(1 << (bit % 8))
    return b
}

// MARK: - Primitives

test("CRC32 known answers") {
    expect(TKIP.crc32([]) == 0)
    expect(TKIP.crc32(bytes("123456789")) == 0xCBF4_3926, "standard check value")
    expect(TKIP.crc32(zeros(4)) == 0x2144_DF1C, "four zero bytes")
}

test("RC4 known answers (RFC 6229 offset 0, Key/Plaintext)") {
    var rc4 = TKIP.RC4(key: [1, 2, 3, 4, 5])
    var stream = zeros(16)
    rc4.apply(&stream)
    expect(hexString(stream) == "b2396305f03dc027ccc3524a0a1118a8", hexString(stream))
    var data = bytes("Plaintext")
    var rc4b = TKIP.RC4(key: bytes("Key"))
    rc4b.apply(&data)
    expect(hexString(data) == "bbf316e8d940af0ad3", hexString(data))
}

test("TKIP S-box is the AES S-box packed as (2 S, 3 S)") {
    expect(TKIP.sbox.count == 256)
    // First entries of the table printed in IEEE 802.11i 8.3.2.5.
    expect(Array(TKIP.sbox[0..<8]) == [0xC6A5, 0xF884, 0xEE99, 0xF68D, 0xFF0D, 0xD6BD, 0xDEB1, 0x9154],
           TKIP.sbox[0..<8].map { String(format: "%04X", $0) }.joined(separator: " "))
    expect(TKIP.sbox[255] == 0x2C3A, "last entry")
    // lo ^ hi is S(x) = 3 S ^ 2 S, so over all x it must be a permutation of 0...255.
    var seen = Set<UInt16>()
    for entry in TKIP.sbox { seen.insert((entry >> 8) ^ (entry & 0xFF)) }
    expect(seen.count == 256, "AES S-box is a permutation")
}

// MARK: - Michael

test("Michael, IEEE 802.11i Annex H.2 vectors (published)") {
    let table: [(key: String, message: String, mic: String)] = [
        ("0000000000000000", "", "82925c1ca1d130b8"),
        ("82925c1ca1d130b8", "M", "434721ca40639b3f"),
        ("434721ca40639b3f", "Mi", "e8f9becae97e5d29"),
        ("e8f9becae97e5d29", "Mic", "90038fc6cf13c1db"),
        ("90038fc6cf13c1db", "Mich", "d55e100510128986"),
        ("d55e100510128986", "Michael", "0a942b124ecaa546"),
    ]
    for row in table {
        let mic = TKIP.michael(key: hex(row.key), data: bytes(row.message))
        expect(hexString(mic) == row.mic, "message \"\(row.message)\": \(hexString(mic)), wanted \(row.mic)")
    }
}

test("Michael rejects keys that are not 8 bytes") {
    for n in [0, 1, 7, 9, 16] { expect(TKIP.michael(key: zeros(n), data: bytes("Michael")).isEmpty, "key length \(n)") }
}

test("Michael, long messages (independent reference)") {
    let key = hex(michaelLongKey)
    for row in michaelLongVectors {
        let mic = TKIP.michael(key: key, data: pattern(row.length))
        expect(hexString(mic) == row.mic, "length \(row.length): \(hexString(mic)), wanted \(row.mic)")
    }
}

// MARK: - Key mixing

test("Key mixing, 802.11i Annex H.1 style vector (TK 00..0F, TA 10 22 33 44 55 66, TSC 0)") {
    let tk = [UInt8](0..<16)
    let ta = hex("102233445566")
    expect(TKIP.phase1(tk: tk, ta: ta, iv32: 0) == [0x3DD2, 0x016E, 0x76F4, 0x8697, 0xB2E8], "TTAK")
    expect(hexString(TKIP.mixKey(tk: tk, ta: ta, tsc: 0)) == "00200033ea8d2f60ca6d1374234a660b", "RC4 key")
    expect(hexString(TKIP.mixKey(tk: tk, ta: ta, tsc: 1)) == "00200190ffdc314389a9d9d074fd20aa", "RC4 key for TSC 1 (independent reference)")
}

test("Key mixing, random keys and TSC edge cases (independent reference)") {
    for v in mixVectors {
        let tk = hex(v.tk), ta = hex(v.ta)
        let tsc = v.tsc
        let ttak = TKIP.phase1(tk: tk, ta: ta, iv32: UInt32(tsc >> 16))
        expect(ttak == words(v.ttak), "TTAK for TSC \(String(tsc, radix: 16))")
        let key = TKIP.mixKey(tk: tk, ta: ta, tsc: tsc)
        expect(hexString(key) == v.key, "RC4 key for TSC \(String(tsc, radix: 16)): \(hexString(key))")
        expect(key.count == 16 && key[0] == UInt8((tsc >> 8) & 0xFF) && key[1] == (key[0] | 0x20) & 0x7F
               && key[2] == UInt8(tsc & 0xFF), "WEP IV bytes of the seed")
    }
}

test("Key mixing refuses bad parameters") {
    let tk = [UInt8](0..<16), ta = hex("102233445566")
    expect(TKIP.mixKey(tk: Array(tk.dropLast()), ta: ta, tsc: 0).isEmpty, "short TK")
    expect(TKIP.mixKey(tk: tk + [0], ta: ta, tsc: 0).isEmpty, "long TK")
    expect(TKIP.mixKey(tk: tk, ta: Array(ta.dropLast()), tsc: 0).isEmpty, "short TA")
    expect(TKIP.mixKey(tk: tk, ta: ta + [0], tsc: 0).isEmpty, "long TA")
    expect(TKIP.mixKey(tk: tk, ta: ta, tsc: 1 << 48).isEmpty, "TSC above 48 bits")
    expect(TKIP.mixKey(tk: tk, ta: ta, tsc: UInt64.max).isEmpty, "TSC of all ones")
    expect(TKIP.mixKey(tk: tk, ta: ta, tsc: (1 << 48) - 1).count == 16, "largest TSC")
    expect(TKIP.phase1(tk: tk, ta: ta, iv32: 0).count == 5)
    expect(TKIP.phase2(tk: tk, ttak: [1, 2, 3, 4], iv16: 0).isEmpty, "short TTAK")
}

// MARK: - Complete frames

test("IEEE 802.11-2012 M.6.3 TKIP vector: MIC, TKIP header, encrypt and decrypt") {
    // TK as in hostap test_vector_tkip: the 32 byte key is 12 34 56 78 90 repeated. The first 16
    // bytes are the temporal key, bytes 16 to 23 the Michael key.
    let tk32 = (0..<32).map { [UInt8(0x12), 0x34, 0x56, 0x78, 0x90][$0 % 5] }
    let tk = Array(tk32[0..<16]), micKey = Array(tk32[16..<24])
    let plain = hex(m63Plain)
    expect(plain.count == 116)
    let header = Array(plain[0..<24]), payload = Array(plain[24...])
    // From DS frame to 02:03:04:05:06:08 from 02:03:04:05:06:07, not QoS, so priority 0.
    let input = TKIP.michaelInput(da: Array(plain[4..<10]), sa: Array(plain[16..<22]), priority: 0, payload: payload)
    expect(hexString(TKIP.michael(key: micKey, data: input)) == "6881a3f3d648d03c", "published Michael MIC")
    expect(hexString(TKIP.michael(key: Array(tk32[24..<32]), data: input)) != "6881a3f3d648d03c", "other key half")

    let encrypted = TKIP.encrypt(tk: tk, micKey: micKey, header: header, tsc: 1, keyID: 0, payload: payload)
    expect(encrypted.count == 24 + 8 + payload.count + 8 + 4, "length \(encrypted.count)")
    expect(Array(encrypted[0..<24]) == header, "MAC header, the vector already has the Protected bit")
    expect(hexString(Array(encrypted[24..<32])) == "0020012000000000", "published TKIP header")
    expect(hexString(encrypted) == m63Encrypted, "encrypted MPDU (independent reference)")
    let decrypted = TKIP.decrypt(tk: tk, micKey: micKey, frame: hex(m63Encrypted))
    expect(decrypted?.payload == payload, "decrypt payload")
    expect(decrypted?.header == header)
    expect(decrypted?.tsc == 1 && decrypted?.keyID == 0)
    expect(TKIP.decrypt(tk: tk, micKey: Array(tk32[24..<32]), frame: hex(m63Encrypted)) == nil, "wrong Michael key half")
}

test("Frame vectors: encrypt matches and decrypt recovers (independent reference)") {
    for v in frameVectors {
        let header = hex(v.header)
        let payload = pattern(v.payloadLength)
        let encrypted = TKIP.encrypt(tk: vecTKb, micKey: vecMICb, header: header, tsc: v.tsc, keyID: v.keyID, payload: payload)
        expect(hexString(encrypted) == v.frame, "\(v.name): encrypt gives \(hexString(encrypted))")
        let frame = hex(v.frame)
        var protectedHeader = header
        protectedHeader[1] |= 0x40
        switch decryptVec(frame) {
        case .success(let d):
            expect(d.header == protectedHeader, "\(v.name): header")
            expect(d.payload == payload, "\(v.name): payload")
            expect(d.tsc == v.tsc, "\(v.name): TSC \(d.tsc)")
            expect(d.keyID == v.keyID, "\(v.name): key id \(d.keyID)")
        case .failure(let f):
            expect(false, "\(v.name): decrypt failed with \(f)")
        }
    }
}

test("Round trips: all header kinds, TIDs, payload sizes") {
    func randomHeader(fc0: UInt8, fc1: UInt8, tid: UInt8) -> [UInt8] {
        let qos = fc0 & 0x80 != 0
        let both = fc1 & 3 == 3
        let htc = qos && fc1 & 0x80 != 0
        var h: [UInt8] = [fc0, fc1] + seededBytes(2) + seededBytes(18)
        var seq = seededBytes(2)
        seq[0] &= 0xF0                                  // fragment number 0
        h += seq
        if both { h += seededBytes(6) }
        if qos { var q = seededBytes(2); q[0] = (q[0] & 0x70) | tid; h += q }
        if htc { h += seededBytes(4) }
        return h
    }
    var kinds: [(fc0: UInt8, fc1: UInt8, tid: UInt8)] = []
    for fc0: UInt8 in [0x08, 0x18, 0x28, 0x38] {        // data, +CF-Ack, +CF-Poll, +both
        for ds: UInt8 in 0...3 { kinds.append((fc0, ds, 0)); kinds.append((fc0, ds | 0x08, 0)) }
    }
    for fc0: UInt8 in [0x88, 0x98, 0xA8, 0xB8] {        // the QoS versions
        for ds: UInt8 in 0...3 {
            for tid: UInt8 in [0, 5, 15] {
                kinds.append((fc0, ds, tid))
                kinds.append((fc0, ds | 0x80, tid))     // Order bit: 4 byte HT Control present
                kinds.append((fc0, ds | 0x38, tid))     // Retry, Power Management, More Data
            }
        }
    }
    let sizes = Array(0...40) + [63, 64, 65, 100, 255, 256, 1000, 1500, 2304]
    var count = 0
    for kind in kinds {
        for size in sizes {
            let header = randomHeader(fc0: kind.fc0, fc1: kind.fc1, tid: kind.tid)
            let tk = seededBytes(16), micKey = seededBytes(8)
            let tsc = UInt64.random(in: 0..<(1 << 48), using: &seededRNG)
            let keyID = UInt8(seededInt(0...3))
            let payload = seededBytes(size)
            let label = "fc \(String(kind.fc0, radix: 16)) \(String(kind.fc1, radix: 16)) tid \(kind.tid) size \(size)"
            let frame = TKIP.encrypt(tk: tk, micKey: micKey, header: header, tsc: tsc, keyID: keyID, payload: payload)
            expect(frame.count == header.count + 8 + size + 12, "\(label): length \(frame.count)")
            var protectedHeader = header
            protectedHeader[1] |= 0x40
            expect(Array(frame.prefix(header.count)) == protectedHeader, "\(label): header")
            if size >= 8 && frame.count > header.count + 8 + size {
                expect(Array(frame[(header.count + 8)..<(header.count + 8 + size)]) != payload, "\(label): not encrypted")
            }
            let result = TKIP.decrypt(tk: tk, micKey: micKey, frame: frame)
            expect(result?.header == protectedHeader, "\(label): decrypt header")
            expect(result?.payload == payload, "\(label): decrypt payload")
            expect(result?.tsc == tsc && result?.keyID == keyID, "\(label): decrypt tsc and key id")
            var otherMIC = micKey
            otherMIC[seededInt(0...7)] ^= 0x10
            expect(TKIP.decrypt(tk: tk, micKey: otherMIC, frame: frame) == nil, "\(label): other Michael key")
            count += 1
        }
    }
    expect(count == kinds.count * sizes.count)
}

// MARK: - Tamper tests

/// Which bits of a frame header are covered by what. Bit index is byte * 8 + bit, bit 0 least significant.
struct HeaderModel {
    var length = 24
    var free = Set<Int>()   // not authenticated: flipping the bit still decrypts to the same payload
    var mic = Set<Int>()    // covered by Michael through DA, SA or priority: flipping gives a MIC failure
    var ta = Set<Int>()     // transmitter address: flipping changes the RC4 key, so the ICV fails
}

func headerModel(_ frame: [UInt8]) -> HeaderModel {
    let fc0 = frame[0], fc1 = frame[1]
    let toDS = fc1 & 1 != 0, fromDS = fc1 & 2 != 0, both = toDS && fromDS
    let qos = fc0 & 0x80 != 0
    let htc = qos && fc1 & 0x80 != 0
    var m = HeaderModel()
    m.length = 24 + (both ? 6 : 0) + (qos ? 2 : 0) + (htc ? 4 : 0)
    func bits(_ byte: Int, _ range: ClosedRange<Int> = 0...7) -> [Int] { range.map { byte * 8 + $0 } }
    func allBits(_ bytes: Range<Int>) -> [Int] { bytes.flatMap { bits($0) } }
    m.free.formUnion(bits(0, 4...5))                    // subtype bits for CF-Ack and CF-Poll
    m.free.formUnion(bits(1, 3...5))                    // Retry, Power Management, More Data
    if !qos { m.free.formUnion(bits(1, 7...7)) }        // Order means HT Control only for QoS frames
    m.free.formUnion(allBits(2..<4))                    // duration
    if toDS { m.free.formUnion(allBits(4..<10)) } else { m.mic.formUnion(allBits(4..<10)) }     // A1 is DA unless To DS
    if !toDS && !fromDS { m.free.formUnion(allBits(16..<22)) } else { m.mic.formUnion(allBits(16..<22)) }  // A3 is BSSID in IBSS
    m.ta.formUnion(allBits(10..<16))
    m.free.formUnion(bits(22, 4...7))                   // sequence number low bits, fragment number is not free
    m.free.formUnion(bits(23))
    if both { m.mic.formUnion(allBits(24..<30)) }       // A4 is SA
    let q = both ? 30 : 24
    if qos {
        m.mic.formUnion(bits(q, 0...3))                 // TID is the Michael priority
        m.free.formUnion(bits(q, 4...7))
        m.free.formUnion(bits(q + 1))
    }
    if htc { m.free.formUnion(allBits((q + 2)..<(q + 6))) }
    return m
}

test("Tamper: every bit of every vector frame") {
    var flips = 0, accepted = 0
    for v in frameVectors {
        let frame = hex(v.frame)
        let payload = pattern(v.payloadLength)
        let model = headerModel(frame)
        let c = model.length
        for bit in 0..<(frame.count * 8) {
            let byte = bit / 8, b = bit % 8
            let result = decryptVec(flipBit(frame, bit))
            let label = "\(v.name), byte \(byte) bit \(b)"
            let expected: Expected
            if byte < c {
                if model.free.contains(bit) { expected = .success(keyID: v.keyID) }
                else if model.mic.contains(bit) { expected = .failure(.badMIC) }
                else if model.ta.contains(bit) { expected = .failure(.badICV) }
                else { expected = .anyFailure }
            } else if byte < c + 8 {
                switch byte - c {
                // TSC1 and the WEP seed byte (TSC1 | 0x20) & 0x7F must agree. Bits 5 and 7 of TSC1 do not show
                // in the seed byte, so a flip there passes the header rule and the ICV rejects it instead.
                case 0 where b == 5 || b == 7: expected = .failure(.badICV)
                case 0, 1: expected = .failure(.badHeader)
                case 3 where b == 5: expected = .failure(.badHeader)   // ExtIV
                case 3 where b < 5: expected = .success(keyID: v.keyID)    // reserved bits are ignored
                case 3: expected = .success(keyID: v.keyID ^ UInt8(1 << (b - 6)))   // key id is not authenticated
                default: expected = .failure(.badICV)               // TSC0, TSC2 ... TSC5 select the RC4 key
                }
            } else {
                expected = .failure(.badICV)                        // ciphertext, MIC and ICV
            }
            check(result, expected, label, payload: payload, tsc: v.tsc)
            flips += 1
            if case .success = result { accepted += 1 }
        }
    }
    expect(flips > 7000, "flipped \(flips) bits")
    expect(accepted > 100 && accepted < flips / 4, "\(accepted) of \(flips) flips were accepted")
}

test("Tamper: forged ICV does not get past Michael") {
    // Classic WEP style attack: the attacker flips payload bits and fixes the CRC32, which it can do
    // without the key because the ICV is linear. Michael must still reject. The test knows the
    // keystream (ciphertext xor plaintext) to play the attacker.
    let frame = hex(frameVectors[0].frame)          // From DS, not QoS, 41 byte payload
    let c = 24
    let payload = pattern(41)
    let input = TKIP.michaelInput(da: Array(frame[4..<10]), sa: Array(frame[16..<22]), priority: 0, payload: payload)
    let mic = TKIP.michael(key: vecMICb, data: input)
    var plain = payload + mic
    plain += le32(TKIP.crc32(plain))
    let keystream = zip(Array(frame[(c + 8)...]), plain).map { $0 ^ $1 }
    expect(keystream.count == 41 + 12)
    func forge(payload p: [UInt8], mic m: [UInt8], icvXor: UInt32 = 0) -> [UInt8] {
        var body = p + m
        body += le32(TKIP.crc32(body) ^ icvXor)
        return Array(frame[0..<(c + 8)]) + zip(body, keystream).map { $0 ^ $1 }
    }
    expect(forge(payload: payload, mic: mic) == frame, "attacker model reproduces the real frame")
    for bit in 0..<(41 * 8) {
        var forged = payload
        forged[bit / 8] ^= UInt8(1 << (bit % 8))
        check(decryptVec(forge(payload: forged, mic: mic)), .failure(.badMIC), "payload bit \(bit) flipped, ICV fixed",
              payload: payload, tsc: 1)
    }
    for i in 0..<8 {
        var wrongMIC = mic
        wrongMIC[i] ^= 0x01
        check(decryptVec(forge(payload: payload, mic: wrongMIC)), .failure(.badMIC), "MIC byte \(i) flipped, ICV fixed",
              payload: payload, tsc: 1)
    }
    // And the other way round: a correct MIC does not help when the ICV is wrong.
    check(decryptVec(forge(payload: payload, mic: mic, icvXor: 1)), .failure(.badICV), "valid MIC, wrong ICV",
          payload: payload, tsc: 1)
    // Replaying the body under another TSC (as in a header only change) must fail the ICV.
    var otherTSC = frame
    otherTSC[c + 2] ^= 0x01
    check(decryptVec(otherTSC), .failure(.badICV), "TSC0 changed", payload: payload, tsc: 1)
    // Swapping DA and SA changes the Michael input, so the MIC fails.
    var swapped = frame
    swapped.replaceSubrange(4..<10, with: frame[16..<22])
    swapped.replaceSubrange(16..<22, with: frame[4..<10])
    check(decryptVec(swapped), .failure(.badMIC), "DA and SA swapped", payload: payload, tsc: 1)
}

// MARK: - Keys, replay, classification

test("Wrong keys are rejected") {
    for v in frameVectors {
        let frame = hex(v.frame)
        for i in 0..<16 {
            var tk = vecTKb
            tk[i] ^= 0x01
            check(TKIP.decryptChecked(tk: tk, micKey: vecMICb, frame: frame), .failure(.badICV), "\(v.name): TK byte \(i)",
                  payload: [], tsc: 0)
        }
        for i in 0..<8 {
            for bit in 0..<8 {
                var micKey = vecMICb
                micKey[i] ^= UInt8(1 << bit)
                check(TKIP.decryptChecked(tk: vecTKb, micKey: micKey, frame: frame), .failure(.badMIC),
                      "\(v.name): Michael key byte \(i) bit \(bit)", payload: [], tsc: 0)
            }
        }
        // The Michael key and the temporal key are not interchangeable.
        expect(TKIP.decrypt(tk: vecTKb, micKey: Array(vecTKb[0..<8]), frame: frame) == nil, "\(v.name): TK as Michael key")
    }
    let frame = hex(frameVectors[0].frame)
    for n in [0, 8, 15, 17, 32] {
        check(TKIP.decryptChecked(tk: zeros(n), micKey: vecMICb, frame: frame), .failure(.malformed), "TK length \(n)", payload: [], tsc: 0)
    }
    for n in [0, 7, 9, 16] {
        check(TKIP.decryptChecked(tk: vecTKb, micKey: zeros(n), frame: frame), .failure(.malformed), "Michael key length \(n)", payload: [], tsc: 0)
    }
}

test("Decrypt does not check the TSC (replay is the caller's job)") {
    var header = hex(frameVectors[0].header)
    header[1] = 0x02
    let tscs: [UInt64] = [10, 3, 10, 0xFFFF_FFFF_FFFF, 0, 0x1_0000, 0xFFFF, 3, 0x1234_5678_9ABC]
    let frames = tscs.map { TKIP.encrypt(tk: vecTKb, micKey: vecMICb, header: header, tsc: $0, keyID: 1, payload: pattern(30)) }
    // In order, in reverse, and the same frame twice in a row: always accepted, with the TSC reported as is.
    for round in 0..<3 {
        var order = Array(frames.indices)
        if round == 1 { order.reverse() }
        if round == 2 { order = order.flatMap { [$0, $0] } }
        for i in order {
            let result = TKIP.decrypt(tk: vecTKb, micKey: vecMICb, frame: frames[i])
            expect(result?.tsc == tscs[i] && result?.payload == pattern(30), "round \(round) frame \(i)")
        }
    }
}

test("Failure classification") {
    let frame = hex(frameVectors[0].frame)      // From DS, not QoS
    let c = 24
    let payload = pattern(41)
    check(decryptVec(frame), .success(keyID: 0), "good frame", payload: payload, tsc: 1)
    // ExtIV clear.
    var f = frame
    f[c + 3] &= ~0x20
    check(decryptVec(f), .failure(.badHeader), "ExtIV clear", payload: payload, tsc: 1)
    // WEP seed byte wrong in each bit.
    for bit in 0..<8 {
        f = frame
        f[c + 1] ^= UInt8(1 << bit)
        check(decryptVec(f), .failure(.badHeader), "WEP seed byte bit \(bit)", payload: payload, tsc: 1)
    }
    // A header that satisfies the seed rule but the other TSC1: the ICV catches it.
    f = frame
    f[c] ^= 0x01
    f[c + 1] = (f[c] | 0x20) & 0x7F
    check(decryptVec(f), .failure(.badICV), "TSC1 changed consistently", payload: payload, tsc: 1)
    // ICV failure.
    f = frame
    f[frame.count - 1] ^= 0x80
    check(decryptVec(f), .failure(.badICV), "last ICV bit", payload: payload, tsc: 1)
    // MIC failure with a valid ICV: wrong Michael key.
    check(TKIP.decryptChecked(tk: vecTKb, micKey: zeros(8), frame: frame), .failure(.badMIC), "wrong Michael key",
          payload: payload, tsc: 1)
    // Key id is reported, the frame stays valid.
    for id: UInt8 in 0...3 {
        f = frame
        f[c + 3] = (f[c + 3] & 0x3F) | (id << 6)
        check(decryptVec(f), .success(keyID: id), "key id \(id)", payload: payload, tsc: 1)
    }
    // The wrapper agrees with the detailed API.
    expect(TKIP.decrypt(tk: vecTKb, micKey: vecMICb, frame: frame) != nil)
    expect(TKIP.decrypt(tk: vecTKb, micKey: zeros(8), frame: frame) == nil)
}

// MARK: - Malformed input

test("Malformed frames are rejected as malformed") {
    func malformed(_ frame: [UInt8], _ label: String, line: Int = #line) {
        check(decryptVec(frame), .failure(.malformed), label, payload: [], tsc: 0, line: line)
    }
    let good = hex(frameVectors[0].frame)       // From DS, not QoS, 41 byte payload
    malformed([], "empty")
    malformed(Array(good[0..<1]), "one byte")
    malformed(Array(good[0..<23]), "short header")
    var f = good
    f[1] &= ~0x40
    malformed(f, "Protected bit clear")
    f = good; f[1] |= 0x04
    malformed(f, "More Fragments")
    f = good; f[22] = (f[22] & 0xF0) | 0x01
    malformed(f, "fragment number 1")
    f = good; f[22] = (f[22] & 0xF0) | 0x0F
    malformed(f, "fragment number 15")
    for fc0: UInt8 in [0x00, 0x04, 0x0C, 0xB0, 0xC4, 0xD0, 0x01, 0x09, 0x0A, 0x0B, 0x0D, 0x0E, 0x0F] {
        f = good; f[0] = fc0
        // Management (type 0), control (type 1), extension (type 3) and nonzero versions.
        if (fc0 >> 2) & 3 != 2 || fc0 & 3 != 0 { malformed(f, "frame control \(String(fc0, radix: 16))") }
    }
    for fc0: UInt8 in [0x48, 0x58, 0x68, 0x78, 0xC8, 0xD8, 0xE8, 0xF8] {
        f = good; f[0] = fc0
        malformed(f, "no data subtype, frame control \(String(fc0, radix: 16))")
    }
    // Minimum sizes: a frame with an empty payload is header + 8 + 8 + 4 and must be accepted, one byte
    // less must not, for every header layout.
    let layouts: [(String, [UInt8])] = [
        ("plain", hex(frameVectors[0].header)),
        ("QoS", hex(frameVectors[1].header)),
        ("Address4", hex(frameVectors[4].header)),
        ("Address4 and QoS", hex(frameVectors[5].header)),
        ("QoS with HT Control", hex(frameVectors[7].header)),
    ]
    for (name, header) in layouts {
        let minimal = TKIP.encrypt(tk: vecTKb, micKey: vecMICb, header: header, tsc: 7, keyID: 0, payload: [])
        expect(minimal.count == header.count + 20, "\(name): minimal frame size \(minimal.count)")
        expect(TKIP.decrypt(tk: vecTKb, micKey: vecMICb, frame: minimal)?.payload == [], "\(name): empty payload accepted")
        for cut in 1...minimal.count {
            malformed(Array(minimal.dropLast(cut)), "\(name): \(cut) bytes short")
        }
    }
    // The header of a QoS frame read as a non QoS frame (and the reverse) must not decrypt.
    let qosFrame = hex(frameVectors[1].frame)
    f = qosFrame; f[0] &= 0x7F
    expect(TKIP.decrypt(tk: vecTKb, micKey: vecMICb, frame: f) == nil, "QoS bit cleared")
    f = good; f[0] |= 0x80
    expect(TKIP.decrypt(tk: vecTKb, micKey: vecMICb, frame: f) == nil, "QoS bit set")
}

test("Encrypt refuses bad parameters") {
    let header = hex(frameVectors[0].header)
    let payload = pattern(10)
    func encrypt(tk: [UInt8] = vecTKb, micKey: [UInt8] = vecMICb, header: [UInt8] = header, tsc: UInt64 = 1,
                 payload: [UInt8] = payload) -> [UInt8] {
        TKIP.encrypt(tk: tk, micKey: micKey, header: header, tsc: tsc, keyID: 0, payload: payload)
    }
    expect(!encrypt().isEmpty, "baseline")
    expect(encrypt(tk: Array(vecTKb.dropLast())).isEmpty, "short TK")
    expect(encrypt(tk: vecTKb + [0]).isEmpty, "long TK")
    expect(encrypt(micKey: Array(vecMICb.dropLast())).isEmpty, "short Michael key")
    expect(encrypt(micKey: vecMICb + [0]).isEmpty, "long Michael key")
    expect(encrypt(tsc: 1 << 48).isEmpty, "TSC above 48 bits")
    expect(!encrypt(tsc: (1 << 48) - 1).isEmpty, "largest TSC")
    expect(encrypt(header: Array(header.dropLast())).isEmpty, "short header")
    expect(encrypt(header: header + [0, 0]).isEmpty, "header too long (QoS bytes that the frame control does not announce)")
    expect(encrypt(header: Array(hex(frameVectors[4].header).prefix(24))).isEmpty, "Address4 announced but missing")
    expect(encrypt(header: Array(hex(frameVectors[1].header).prefix(24))).isEmpty, "QoS announced but control missing")
    var h = header
    h[0] = 0x00                                     // management
    expect(encrypt(header: h).isEmpty, "management frame")
    h = header; h[0] = 0x48                         // Null data
    expect(encrypt(header: h).isEmpty, "Null data frame")
    h = header; h[1] |= 0x04                        // More Fragments
    expect(encrypt(header: h).isEmpty, "More Fragments")
    h = header; h[22] |= 0x01                       // fragment number 1
    expect(encrypt(header: h).isEmpty, "fragment number")
    h = header; h[0] |= 0x01                        // protocol version 1
    expect(encrypt(header: h).isEmpty, "protocol version")
    // The Protected bit may already be set in the header that is passed in.
    h = header; h[1] |= 0x40
    expect(encrypt(header: h) == encrypt(), "Protected bit already set")
    // Key ids above 3 only use the two low bits.
    let a = TKIP.encrypt(tk: vecTKb, micKey: vecMICb, header: header, tsc: 1, keyID: 0xFE, payload: payload)
    expect(TKIP.decrypt(tk: vecTKb, micKey: vecMICb, frame: a)?.keyID == 2, "key id 0xFE keeps the two low bits")
}

// MARK: - Fuzz

test("Fuzz: truncation, extension, mutation and random frames never crash and never decrypt") {
    // Every truncation and a few extensions of every vector frame.
    for v in frameVectors {
        let frame = hex(v.frame)
        for n in 0..<frame.count {
            expect(TKIP.decrypt(tk: vecTKb, micKey: vecMICb, frame: Array(frame[0..<n])) == nil, "\(v.name): truncated to \(n)")
        }
        for extra in 1...8 {
            expect(TKIP.decrypt(tk: vecTKb, micKey: vecMICb, frame: frame + seededBytes(extra)) == nil, "\(v.name): \(extra) extra bytes")
        }
        // One to four random byte changes after the MAC header.
        let c = headerModel(frame).length
        for _ in 0..<200 {
            var f = frame
            for _ in 0..<seededInt(1...4) {
                let i = seededInt(c...(f.count - 1))
                f[i] ^= UInt8(seededInt(1...255))
            }
            // The key id and the reserved bits of the key id byte are not authenticated, so a change that
            // only touches those is legitimately accepted. Everything else must be rejected.
            var normalized = f
            normalized[c + 3] = (frame[c + 3] & 0xDF) | (f[c + 3] & 0x20)
            if normalized != frame { expect(TKIP.decrypt(tk: vecTKb, micKey: vecMICb, frame: f) == nil, "\(v.name): mutated body") }
        }
    }
    // Random frames: plain garbage, and garbage behind a plausible protected data header and TKIP header.
    var accepted = 0
    for i in 0..<40000 {
        var f = seededBytes(seededInt(0...400))
        if i % 2 == 0 && f.count >= 2 {
            let subtypes: [UInt8] = [0x08, 0x88, 0x18, 0x98, 0x28, 0xA8]
            f[0] = subtypes[seededInt(0...5)]
            f[1] = (f[1] & 0xBB) | 0x40                 // Protected, no More Fragments
            if f.count > 22 { f[22] &= 0xF0 }
            let c = headerModel(f).length
            if f.count > c + 3 {
                f[c + 1] = (f[c] | 0x20) & 0x7F
                f[c + 3] |= 0x20
            }
        }
        if TKIP.decrypt(tk: vecTKb, micKey: vecMICb, frame: f) != nil { accepted += 1 }
    }
    expect(accepted == 0, "\(accepted) random frames were accepted")
    // Crash test only: every frame control value in front of random bytes of every small length.
    for fc0 in 0..<256 {
        for fc1 in 0..<256 {
            let n = seededInt(0...80)
            var f = seededBytes(n)
            if n >= 2 { f[0] = UInt8(fc0); f[1] = UInt8(fc1) }
            _ = TKIP.decryptChecked(tk: vecTKb, micKey: vecMICb, frame: f)
            _ = TKIP.encrypt(tk: vecTKb, micKey: vecMICb, header: f, tsc: 5, keyID: 1, payload: [1, 2, 3])
        }
    }
    // Large payload round trip, near the 802.11 maximum MSDU size.
    let big = seededBytes(7951)
    let header = hex(frameVectors[0].header)
    let encrypted = TKIP.encrypt(tk: vecTKb, micKey: vecMICb, header: header, tsc: 99, keyID: 0, payload: big)
    expect(TKIP.decrypt(tk: vecTKb, micKey: vecMICb, frame: encrypted)?.payload == big, "7951 byte payload")
}

// MARK: - Summary

print("")
print("\(passedTests) passed, \(failedTests) failed")
exit(failedTests == 0 ? 0 : 1)

// MARK: - Independent reference (Python 3, standard library only)
//
// The vectors above marked "independent reference" come from the two scripts below. Save the first as
// ref.py and the second as gen.py in one directory and run `python3 gen.py`: it prints the Swift tables.
// ref.py is a separate implementation of TKIP (not a translation of TKIP.swift).
//
// ---- ref.py ----
// #!/usr/bin/env python3
// """Independent reference TKIP implementation for cross checking TKIP.swift.
//
// Written separately from the Swift code: different S-box construction (the log/antilog walk from the
// AES literature), integers instead of fixed width types, zlib for the CRC32, an explicit per DS-case
// table for DA/SA. Only the standard algorithm (802.11i 8.3.2) is shared with the Swift code.
// """
// import sys, zlib
//
// # ---- S-box: AES S-box by the p/q walk, then TKIP packing (2*S, 3*S) ------------------------------
// def aes_sbox():
//     sbox = [0] * 256
//     p = q = 1
//     while True:
//         # p *= 3
//         p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
//         # q /= 3
//         q ^= (q << 1) & 0xFF
//         q ^= (q << 2) & 0xFF
//         q ^= (q << 4) & 0xFF
//         if q & 0x80:
//             q ^= 0x09
//         rot = lambda v, n: ((v << n) | (v >> (8 - n))) & 0xFF
//         sbox[p] = q ^ rot(q, 1) ^ rot(q, 2) ^ rot(q, 3) ^ rot(q, 4) ^ 0x63
//         if p == 1:
//             break
//     sbox[0] = 0x63
//     return sbox
//
// AES = aes_sbox()
// assert AES[0] == 0x63 and AES[1] == 0x7C and AES[0x53] == 0xED
// def xtime(v): return ((v << 1) ^ (0x1B if v & 0x80 else 0)) & 0xFF
// SB = [(xtime(s) << 8) | (xtime(s) ^ s) for s in AES]
// assert SB[0] == 0xC6A5 and SB[1] == 0xF884 and SB[255] == 0x2C3A
//
// def S(v):
//     v &= 0xFFFF
//     lo, hi = SB[v & 0xFF], SB[v >> 8]
//     return lo ^ (((hi & 0xFF) << 8) | (hi >> 8))
//
// def rotr1(v): return ((v >> 1) | (v << 15)) & 0xFFFF
//
// def phase1(tk, ta, iv32):
//     w = lambda i: tk[i] | (tk[i + 1] << 8)       # little endian 16 bit word starting at byte i
//     ttak = [iv32 & 0xFFFF, iv32 >> 16, ta[0] | ta[1] << 8, ta[2] | ta[3] << 8, ta[4] | ta[5] << 8]
//     for i in range(8):
//         j = (i & 1) * 2
//         ttak[0] = (ttak[0] + S(ttak[4] ^ w(0 + j))) & 0xFFFF
//         ttak[1] = (ttak[1] + S(ttak[0] ^ w(4 + j))) & 0xFFFF
//         ttak[2] = (ttak[2] + S(ttak[1] ^ w(8 + j))) & 0xFFFF
//         ttak[3] = (ttak[3] + S(ttak[2] ^ w(12 + j))) & 0xFFFF
//         ttak[4] = (ttak[4] + S(ttak[3] ^ w(0 + j)) + i) & 0xFFFF
//     return ttak
//
// def phase2(tk, ttak, iv16):
//     w = lambda i: tk[i] | (tk[i + 1] << 8)
//     ppk = list(ttak) + [(ttak[4] + iv16) & 0xFFFF]
//     for n in range(6):                              # S-box rounds, key words 0..5
//         ppk[n] = (ppk[n] + S(ppk[(n - 1) % 6] ^ w(2 * n))) & 0xFFFF
//     ppk[0] = (ppk[0] + rotr1(ppk[5] ^ w(12))) & 0xFFFF
//     ppk[1] = (ppk[1] + rotr1(ppk[0] ^ w(14))) & 0xFFFF
//     for n in range(2, 6):
//         ppk[n] = (ppk[n] + rotr1(ppk[n - 1])) & 0xFFFF
//     key = [iv16 >> 8, ((iv16 >> 8) | 0x20) & 0x7F, iv16 & 0xFF, ((ppk[5] ^ w(0)) >> 1) & 0xFF]
//     for n in range(6):
//         key += [ppk[n] & 0xFF, ppk[n] >> 8]
//     return bytes(key)
//
// def mix(tk, ta, tsc):
//     return phase2(tk, phase1(tk, ta, tsc >> 16), tsc & 0xFFFF)
//
// # ---- Michael ---------------------------------------------------------------------------------------
// M32 = 0xFFFFFFFF
// def rol(v, n): return ((v << n) | (v >> (32 - n))) & M32
// def ror(v, n): return ((v >> n) | (v << (32 - n))) & M32
// def michael(key, msg):
//     L = int.from_bytes(key[:4], 'little'); R = int.from_bytes(key[4:], 'little')
//     msg = bytes(msg) + b'\x5a'
//     msg += b'\x00' * ((-len(msg)) % 4)
//     msg += b'\x00' * 4
//     def blk(L, R):
//         R ^= rol(L, 17); L = (L + R) & M32
//         R ^= ((L & 0xFF00FF00) >> 8) | ((L & 0x00FF00FF) << 8); L = (L + R) & M32
//         R ^= rol(L, 3); L = (L + R) & M32
//         R ^= ror(L, 2); L = (L + R) & M32
//         return L, R
//     for i in range(0, len(msg), 4):
//         L ^= int.from_bytes(msg[i:i + 4], 'little')
//         L, R = blk(L, R)
//     return L.to_bytes(4, 'little') + R.to_bytes(4, 'little')
//
// # ---- RC4 and CRC32 -----------------------------------------------------------------------------------
// def rc4(key, data):
//     s = list(range(256)); j = 0
//     for i in range(256):
//         j = (j + s[i] + key[i % len(key)]) & 0xFF
//         s[i], s[j] = s[j], s[i]
//     out = bytearray(); i = j = 0
//     for b in data:
//         i = (i + 1) & 0xFF; j = (j + s[i]) & 0xFF
//         s[i], s[j] = s[j], s[i]
//         out.append(b ^ s[(s[i] + s[j]) & 0xFF])
//     return bytes(out)
//
// # ---- frame ---------------------------------------------------------------------------------------------
// def build(tk, mickey, hdr, tsc, keyid, payload):
//     """hdr: plain MAC header bytes. Returns the TKIP encrypted frame."""
//     hdr = bytearray(hdr)
//     fc0, fc1 = hdr[0], hdr[1]
//     to_ds, from_ds = bool(fc1 & 1), bool(fc1 & 2)
//     qos = bool(fc0 & 0x80)
//     a1, a2, a3 = bytes(hdr[4:10]), bytes(hdr[10:16]), bytes(hdr[16:22])
//     a4 = bytes(hdr[24:30]) if (to_ds and from_ds) else b''
//     da_sa = {(0, 0): (a1, a2), (0, 1): (a1, a3), (1, 0): (a3, a2), (1, 1): (a3, a4)}[(int(to_ds), int(from_ds))]
//     qos_off = 30 if (to_ds and from_ds) else 24
//     prio = (hdr[qos_off] & 0x0F) if qos else 0
//     mic_in = da_sa[0] + da_sa[1] + bytes([prio, 0, 0, 0]) + bytes(payload)
//     plain = bytes(payload) + michael(mickey, mic_in)
//     plain += zlib.crc32(plain).to_bytes(4, 'little')
//     seed = mix(tk, a2, tsc)
//     hdr[1] |= 0x40
//     tsc_b = tsc.to_bytes(6, 'little')                # TSC0 .. TSC5
//     tkip_hdr = bytes([tsc_b[1], (tsc_b[1] | 0x20) & 0x7F, tsc_b[0], 0x20 | (keyid << 6), tsc_b[2], tsc_b[3], tsc_b[4], tsc_b[5]])
//     assert seed[:3] == tkip_hdr[:3]
//     return bytes(hdr) + tkip_hdr + rc4(seed, plain)
//
// if __name__ == '__main__':
//     # self check against the published Michael vectors (Linux tcrypt.h, from 802.11i)
//     k = bytes(8)
//     for m, exp in [(b'', '82925c1ca1d130b8'), (b'M', '434721ca40639b3f'), (b'Mi', 'e8f9becae97e5d29'),
//                    (b'Mic', '90038fc6cf13c1db'), (b'Mich', 'd55e100510128986'), (b'Michael', '0a942b124ecaa546')]:
//         k = michael(k, m); assert k.hex() == exp, (m, k.hex())
//     assert zlib.crc32(b'123456789') == 0xCBF43926
//     print('python reference self checks ok')
//
// ---- gen.py ----
// import ref, random
// rnd = random.Random(8821)
// def rb(n): return bytes(rnd.randrange(256) for _ in range(n))
// def pat(n): return bytes((i * 7 + 3) & 0xFF for i in range(n))
// out = []
// P = out.append
//
// # RC4 published vectors check (RFC 6229 offset 0 for key 0102030405, and the well known Key/Plaintext pair)
// ks = ref.rc4(bytes([1,2,3,4,5]), bytes(16)).hex()
// assert ks == "b2396305f03dc027ccc3524a0a1118a8", ks
// assert ref.rc4(b"Key", b"Plaintext").hex() == "bbf316e8d940af0ad3"
//
// P("// GENERATED by the independent Python reference (see the comment at the end of this file)")
// P("let mixVectors: [MixVector] = [")
// for tsc in [0, 1, 0xFFFF, 0x10000, 0xFFFFFFFF, 0x123456789ABC, 0xFFFFFFFFFFFF, 0x0000FFFF0000]:
//     tk, ta = rb(16), rb(6)
//     P('    MixVector(tk: "%s", ta: "%s", tsc: 0x%012X,\n              ttak: "%s", key: "%s"),' % (
//         tk.hex(), ta.hex(), tsc, "".join("%04x" % w for w in ref.phase1(tk, ta, tsc >> 16)), ref.mix(tk, ta, tsc).hex()))
// P("]")
// k = rb(8)
// P('let michaelLongKey = "%s"' % k.hex())
// P("let michaelLongVectors: [(length: Int, mic: String)] = [")
// for n in [8, 9, 10, 11, 12, 15, 16, 17, 255, 1500]:
//     P('    (%d, "%s"),' % (n, ref.michael(k, pat(n)).hex()))
// P("]")
// TK = rb(16); MK = rb(8)
// P('let vecTK = "%s"' % TK.hex())
// P('let vecMIC = "%s"' % MK.hex())
// BSS = bytes.fromhex("66778899aabb"); STA = bytes.fromhex("001122334455"); SRC = bytes.fromhex("020304050607"); DST = bytes.fromhex("0a0b0c0d0e0f")
// def mk(fc0, fc1, a1, a2, a3, seq, a4=b'', qos=b'', htc=b''):
//     return bytes([fc0, fc1, 0x3a, 0x01]) + a1 + a2 + a3 + seq + a4 + qos + htc
// seq = bytes([0x30, 0x12])
// cases = [
//  ("fromDS data, len 41",            mk(0x08, 0x02, STA, BSS, SRC, seq),                                 0x000000000001, 0, 41),
//  ("fromDS QoS TID 0, len 64",       mk(0x88, 0x02, STA, BSS, SRC, seq, qos=bytes([0x00, 0x00])),         0x00000000ABCD, 1, 64),
//  ("fromDS QoS TID 5, len 50",       mk(0x88, 0x02, STA, BSS, SRC, seq, qos=bytes([0x25, 0x01])),         0x000100000000, 2, 50),
//  ("toDS data, len 55",              mk(0x08, 0x01, BSS, SRC, DST, seq),                                  0x123456789ABC, 3, 55),
//  ("WDS data (Address4), len 33",    mk(0x08, 0x03, STA, BSS, DST, seq, a4=SRC),                          0x0000FFFFFFFF, 0, 33),
//  ("WDS QoS TID 5 (Address4), len 70", mk(0x88, 0x03, STA, BSS, DST, seq, a4=SRC, qos=bytes([0x05, 0x00])), 0xFFFFFFFFFFFF, 1, 70),
//  ("IBSS data, len 20",              mk(0x08, 0x00, DST, SRC, BSS, seq),                                  0x0000000000FF, 2, 20),
//  ("fromDS QoS TID 3 with HT Control, len 45", mk(0x88, 0x82, STA, BSS, SRC, seq, qos=bytes([0x03, 0x00]), htc=bytes([0x11, 0x22, 0x33, 0x44])), 0x000000010001, 3, 45),
//  ("fromDS data, empty payload",     mk(0x08, 0x02, STA, BSS, SRC, seq),                                  0x000000000000, 0, 0),
//  ("fromDS data, len 1",             mk(0x08, 0x02, STA, BSS, SRC, seq),                                  0x00000000FFFF, 0, 1),
//  ("fromDS QoS CF-Ack subtype 9, len 7", mk(0x98, 0x02, STA, BSS, SRC, seq, qos=bytes([0x07, 0x00])),      0x000000000100, 1, 7),
//  ("fromDS QoS TID 12 with ack policy bits, len 29", mk(0x88, 0x02, STA, BSS, SRC, seq, qos=bytes([0x6C, 0x00])), 0x000000000200, 2, 29),
//  ("toDS QoS TID 15, len 12",        mk(0x88, 0x01, BSS, SRC, DST, seq, qos=bytes([0x0F, 0x00])),         0x000000000300, 3, 12),
// ]
// P("let frameVectors: [FrameVector] = [")
// for name, hdr, tsc, kid, n in cases:
//     f = ref.build(TK, MK, hdr, tsc, kid, pat(n))
//     P('    FrameVector(name: "%s", header: "%s",\n                tsc: 0x%012X, keyID: %d, payloadLength: %d,\n                frame: "%s"),' % (name, hdr.hex(), tsc, kid, n, f.hex()))
// P("]")
//
// tk32 = bytes([0x12,0x34,0x56,0x78,0x90]*7)[:32]
// plain = bytes.fromhex(
//  "08422c00" "020304050608" "020304050607" "020304050607" "d002"
//  "aaaa03000000" "0800" "45000054" "00004000" "4001a555" "c0a80a02" "c0a80a01" "08003ab0" "00000000" "cd4c0500" "00000000"
//  "08090a0b0c0d0e0f" "1011121314151617" "18191a1b1c1d1e1f" "2021222324252627" "28292a2b2c2d2e2f" "3031323334353637")
// enc = ref.build(tk32[:16], tk32[16:24], plain[:24], 1, 0, plain[24:])
// P('let m63Plain = "%s"' % plain.hex())
// P('let m63Encrypted = "%s"' % enc.hex())
// print("\n".join(out))

