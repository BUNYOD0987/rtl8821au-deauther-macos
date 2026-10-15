// PMK.swift: WPA2-PSK key derivation done locally, so the passphrase never leaves this process.
//
// PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096 iterations, 32 bytes). The app sends only the
// lowercase hex of the PMK to the service (join with "pmkHex"). The passphrase is never logged,
// stored or transmitted.
//
// About wiping: Swift Strings cannot be zeroed, and AppKit text fields keep their own copies while
// they exist. Everything here is best effort: callers copy the text into a [UInt8] buffer as late
// as possible, derive from the bytes, zero the buffer with memset_s, and drop every reference
// quickly. That narrows the window but cannot guarantee the secret is gone from memory.

import Foundation
import CommonCrypto

enum PassphraseProblem: Equatable {
    case tooShort(Int)
    case tooLong(Int)
    case notPrintableASCII

    var message: String {
        switch self {
        case .tooShort(let count): return "\(count) of at least 8 characters"
        case .tooLong(let count): return "\(count) characters is too long (63 at most)"
        case .notPrintableASCII: return "Use printable ASCII characters only"
        }
    }
}

enum PMK {
    static let iterations: UInt32 = 4096
    static let keyLength = 32

    /// A WPA2 passphrase is 8 to 63 printable ASCII bytes (0x20 to 0x7E).
    static func validate(passphrase: [UInt8]) -> PassphraseProblem? {
        if passphrase.contains(where: { $0 < 0x20 || $0 > 0x7E }) { return .notPrintableASCII }
        if passphrase.count < 8 { return .tooShort(passphrase.count) }
        if passphrase.count > 63 { return .tooLong(passphrase.count) }
        return nil
    }

    /// An SSID is 1 to 32 bytes.
    static func validate(ssid: String) -> Bool {
        let count = ssid.utf8.count
        return count >= 1 && count <= 32
    }

    /// PBKDF2-HMAC-SHA1 with CommonCrypto. Returns nil only if CommonCrypto reports an error.
    /// Does not validate lengths (the known answer test passes "password"); use `validate` first.
    static func derive(passphrase: [UInt8], ssid: [UInt8]) -> [UInt8]? {
        guard !passphrase.isEmpty, !ssid.isEmpty else { return nil }
        var output = [UInt8](repeating: 0, count: keyLength)
        let status: Int32 = passphrase.withUnsafeBufferPointer { password in
            ssid.withUnsafeBufferPointer { salt in
                output.withUnsafeMutableBufferPointer { derived in
                    password.baseAddress!.withMemoryRebound(to: Int8.self, capacity: password.count) { passwordPointer in
                        CCKeyDerivationPBKDF(
                            CCPBKDFAlgorithm(kCCPBKDF2),
                            passwordPointer, password.count,
                            salt.baseAddress!, salt.count,
                            CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1),
                            iterations,
                            derived.baseAddress!, derived.count)
                    }
                }
            }
        }
        return status == Int32(kCCSuccess) ? output : nil
    }

    static func hex(_ bytes: [UInt8]) -> String {
        let digits = Array("0123456789abcdef")
        var text = ""
        text.reserveCapacity(bytes.count * 2)
        for byte in bytes {
            text.append(digits[Int(byte >> 4)])
            text.append(digits[Int(byte & 0x0F)])
        }
        return text
    }

    /// Convenience for tests and the known answer check.
    static func deriveHex(passphrase: String, ssid: String) -> String? {
        derive(passphrase: Array(passphrase.utf8), ssid: Array(ssid.utf8)).map(hex)
    }

    enum Failure: Error, Equatable {
        case badSSID
        case badPassphrase(PassphraseProblem)
        case cryptoFailure

        var message: String {
            switch self {
            case .badSSID: return "The network name must be 1 to 32 bytes long."
            case .badPassphrase(let problem):
                switch problem {
                case .notPrintableASCII: return "WPA2 passwords may contain printable ASCII characters only."
                default: return "WPA2 passwords must be 8 to 63 characters long."
                }
            case .cryptoFailure: return "The key could not be derived."
            }
        }
    }

    /// Validates, derives, and then zeroes the passphrase buffer (best effort, see the file header).
    static func deriveAndWipe(passphrase: inout [UInt8], ssid: String) throws -> String {
        defer { wipe(&passphrase) }
        guard validate(ssid: ssid) else { throw Failure.badSSID }
        if let problem = validate(passphrase: passphrase) { throw Failure.badPassphrase(problem) }
        guard let key = derive(passphrase: passphrase, ssid: Array(ssid.utf8)) else { throw Failure.cryptoFailure }
        return hex(key)
    }

    static func wipe(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress, raw.count > 0 { _ = memset_s(base, raw.count, 0, raw.count) }
        }
        bytes.removeAll(keepingCapacity: false)
    }
}
