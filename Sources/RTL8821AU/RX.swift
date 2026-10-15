// USB bulk-in receive path: stream reassembly and RX descriptor parsing.
// Descriptor layout from FreeBSD r92c_rx_desc.h / r12a_rx_desc.h; unpacking follows rtwn_usb_rx.c.
import Foundation

public struct RxFrame {
    public let frame: [UInt8]          // 802.11 frame, FCS removed
    public let rateIndex: UInt8        // 0-3 CCK, 4-11 OFDM, 12+ HT/VHT
    public let rssi: Int               // dBm estimate (OFDM formula), 0 if no PHY status
    public let tsfLow: UInt32
    public let crcError: Bool
    public let channelHint: Int?       // channel reported in the PHY status, if present
}

public final class RXStream {
    let pipe: USBPipe
    private var pending: [UInt8] = []
    public private(set) var framesSeen = 0
    public private(set) var bytesRead = 0
    /// Frames the chip flagged as having a bad FCS or ICV, and USB transfers read.
    public private(set) var crcErrors = 0
    public private(set) var transfers = 0
    /// Called on the reader thread with the payload of each firmware-to-host (C2H) report: command id, sequence
    /// number, then the report body. Keep it short; it runs between USB reads.
    public var c2hHandler: (([UInt8]) -> Void)?
    public var trace: ((String) -> Void)?

    // A reader thread keeps one long-lived bulk read going, so USB requests are never aborted by a
    // timeout (an aborted read can lose a transfer). Parsed frames are queued for `poll`.
    private let cond = NSCondition()
    private var queue: [RxFrame] = []
    private var thread: Thread?
    private var stopping = false
    private var readerError: Error?

    /// Several bulk reads are kept queued at once, so the host is never without a buffer for the chip while a
    /// completed one is parsed. Set RTL_RX_SYNC=1 to use the older single blocking read on a thread instead.
    static let readsInFlight = 6
    static let readSize = 32768
    private let asyncReads = ProcessInfo.processInfo.environment["RTL_RX_SYNC"] == nil

    public init(pipe: USBPipe) {
        self.pipe = pipe
        if asyncReads {
            for _ in 0..<Self.readsInFlight { submit(NSMutableData(length: Self.readSize)!) }
        } else {
            let t = Thread { [weak self] in self?.readLoop() }
            t.name = "rtl8821au-rx"
            t.qualityOfService = .userInteractive
            thread = t
            t.start()
        }
    }

    deinit { stop() }

    public func stop() {
        cond.lock(); stopping = true; cond.unlock()
        pipe.abort()
    }

    private func submit(_ buffer: NSMutableData) {
        cond.lock(); let done = stopping; cond.unlock()
        if done { return }
        do {
            try pipe.readAsync(into: buffer, timeout: 0) { [weak self] status, count in
                self?.completed(buffer, status: status, count: count)
            }
        } catch {
            cond.lock(); if !stopping { readerError = error }; cond.broadcast(); cond.unlock()
        }
    }

    /// Runs on the USB completion queue, one completion at a time and in order, so `pending` needs no further locking.
    private func completed(_ buffer: NSMutableData, status: IOReturn, count: Int) {
        let code = UInt32(bitPattern: status)
        if status == 0 {
            if count > 0 { consume(Array(UnsafeBufferPointer(start: buffer.bytes.assumingMemoryBound(to: UInt8.self), count: count))) }
        } else if code != 0xe00002d6 && code != 0xe0004051 {         // not a timeout: abort or a real failure
            cond.lock()
            if !stopping { readerError = USBError.transfer("bulk read 0x84: IOReturn 0x\(String(code, radix: 16))") }
            cond.broadcast(); cond.unlock()
            return
        }
        submit(buffer)
    }

    private func consume(_ chunk: [UInt8]) {
        bytesRead += chunk.count; transfers += 1
        if let t = trace { t("chunk \(chunk.count)B: " + chunk.prefix(80).map { String(format: "%02x", $0) }.joined(separator: " ")) }
        pending += chunk
        let frames = parse()
        if !frames.isEmpty {
            cond.lock(); queue += frames; cond.broadcast(); cond.unlock()
        }
    }

    private func readLoop() {
        while true {
            cond.lock(); let done = stopping; cond.unlock()
            if done { return }
            do {
                let chunk = try pipe.read(maxLength: 32768, timeout: 0)     // 0 = no timeout
                if chunk.isEmpty { continue }
                consume(chunk)
            } catch {
                cond.lock()
                if !stopping { readerError = error }
                cond.broadcast(); cond.unlock()
                return
            }
        }
    }

    /// Frames received since the last call; waits up to `timeout` seconds if none are queued.
    public func poll(timeout: TimeInterval = 0.1) throws -> [RxFrame] {
        cond.lock(); defer { cond.unlock() }
        if queue.isEmpty && readerError == nil { _ = cond.wait(until: Date().addingTimeInterval(timeout)) }
        if let e = readerError, queue.isEmpty { throw e }
        let out = queue
        queue.removeAll(keepingCapacity: true)
        return out
    }

    /// Drop everything received so far (for example after changing channel).
    public func flush() {
        cond.lock(); queue.removeAll(); cond.unlock()
    }

    private func parse() -> [RxFrame] {
        var out: [RxFrame] = []
        var pos = 0
        while pending.count - pos >= 24 {
            let dw0 = le32(pending, pos)
            let pktLen = Int(dw0 & 0x3fff)
            if let t = trace {
                let dw1 = le32(pending, pos + 4), dw2 = le32(pending, pos + 8), dw3 = le32(pending, pos + 12)
                t(String(format: "desc@%d dw0=%08x dw1=%08x dw2=%08x dw3=%08x pktlen=%d info=%d shift=%d crc=%d icv=%d physt=%d c2h=%d avail=%d",
                         pos, dw0, dw1, dw2, dw3, pktLen, Int((dw0 >> 16) & 0xf) * 8, Int((dw0 >> 24) & 3),
                         Int((dw0 >> 14) & 1), Int((dw0 >> 15) & 1), Int((dw0 >> 26) & 1), Int((dw2 >> 28) & 1), pending.count - pos))
            }
            if pktLen == 0 { pending.removeAll(); return out }       // lost sync, resync on next transfer
            let infoSize = Int((dw0 >> 16) & 0xf) * 8
            let shift = Int((dw0 >> 24) & 0x3)
            let total = 24 + infoSize + pktLen
            if pending.count - pos < total { break }                 // frame continues in the next transfer
            if le32(pending, pos + 8) & 0x1000_0000 != 0 {            // RPT_C2H: a report from the firmware, not a frame
                if let h = c2hHandler { h(Array(pending[(pos + 24)..<(pos + total)])) }
                let rest = pending.count - pos - total
                pos += total + min(((total + 7) & ~7) - total, max(rest, 0))
                continue
            }

            let dw3 = le32(pending, pos + 12)
            let crcErr = dw0 & 0x4000 != 0 || dw0 & 0x8000 != 0
            if crcErr { crcErrors += 1 }
            let hasPhy = dw0 & 0x0400_0000 != 0 && infoSize > 0
            var rssi = 0
            var chan: Int?
            if hasPhy {
                let phy = pos + 24
                if dw3 & 0x7f <= 3 {
                    // CCK frame (1, 2, 5.5, 11 Mb/s): r21a_get_rssi_cck, from the LNA index and VGA index byte.
                    let b = pending[phy + 5]
                    let lna = Int((b & 0xe0) >> 5)
                    var r = -6 - 2 * Int(b & 0x1f)
                    switch lna { case 5: r -= 32; case 4: r -= 24; case 2: r -= 11; case 1: r += 5; case 0: r += 21; default: break }
                    rssi = r
                } else {
                    rssi = Int((pending[phy + 4] >> 1) & 0x7f) - 110
                }
                let w1 = Int(pending[phy + 2]) | Int(pending[phy + 3]) << 8
                let c = w1 & 0x03ff
                if c != 0 { chan = c }
            }
            let start = pos + 24 + infoSize + shift
            let end = pos + 24 + infoSize + pktLen
            if start + 4 <= end {
                // pktLen includes the appended FCS (RCR_APPFCS), drop it.
                let body = Array(pending[start..<(end - 4)])
                out.append(RxFrame(frame: body, rateIndex: UInt8(dw3 & 0x7f), rssi: rssi,
                                   tsfLow: le32(pending, pos + 20), crcError: crcErr, channelHint: chan))
                framesSeen += 1
            }
            // Frames inside one USB transfer are padded to 8 bytes, but only when another frame follows
            // in the same transfer (r12au_align_rx). The last frame of a transfer has no padding.
            let remaining = pending.count - pos - total
            pos += total + min(((total + 7) & ~7) - total, max(remaining, 0))
        }
        pending.removeFirst(pos)
        return out
    }

    private func le32(_ b: [UInt8], _ o: Int) -> UInt32 {
        UInt32(b[o]) | UInt32(b[o + 1]) << 8 | UInt32(b[o + 2]) << 16 | UInt32(b[o + 3]) << 24
    }
}

extension RTL8821AU {
    /// Open the bulk IN endpoint (0x84) and apply the listen-all RX filter.
    public func openRX() throws -> RXStream {
        return RXStream(pipe: try interface().pipe(address: 0x84))
    }
}
