// A deliberately tiny TCP receiver used only to measure downlink throughput without root or a tunnel.
// It performs the handshake, sends an HTTP GET, ACKs in-order data and counts the body bytes. It does not
// buffer out-of-order data (the server retransmits), so it under-reports on a lossy link, never over-reports.
import Foundation

extension Session {
    public struct DownloadResult {
        public let bytes: Int, seconds: Double, retransmissions: Int, status: String
        /// Out of order segments split by kind: already received (old) versus ahead of the next expected byte (a gap).
        public var oldSegments = 0, gapSegments = 0
        public var mbitPerSecond: Double { seconds > 0 ? Double(bytes * 8) / seconds / 1e6 : 0 }
    }

    /// Download `path` from `host` (dotted quad `server`) over plain HTTP on port 80 for up to `maxSeconds`.
    public func tcpDownload(server: String, host: String, path: String, maxSeconds: TimeInterval = 10, port: UInt16 = 80, raw: Bool = false) throws -> DownloadResult {
        guard let dst = IPv4Address(string: server), let lease = net.lease else { throw SessionError.timeout("no lease") }
        let localPort = UInt16.random(in: 40000...60000)
        let mss: UInt16 = 1360
        let wscale: UInt8 = 6
        var seqNext = UInt32.random(in: 1...0x7fff_ffff)        // our next sequence number
        var rcvNext: UInt32 = 0                                   // next byte expected from the server
        var established = false, synAcked = false
        var headerDone = raw, headerBuf: [UInt8] = []
        var bodyBytes = 0, segmentsSinceAck = 0, dupSegments = 0, oldSegs = 0, gapSegs = 0
        var finished = false
        var dbgCount = 0
        var sackOK = false
        var ranges: [(start: UInt32, end: UInt32)] = []          // received out of order data, sorted, [start, end)
        var lastRange: (start: UInt32, end: UInt32)?
        var startTime: Date?
        let request = Array("GET \(path) HTTP/1.1\r\nHost: \(host)\r\nUser-Agent: curl/8.7.1\r\nAccept: */*\r\nConnection: close\r\n\r\n".utf8)

        func tcpPacket(flags: UInt8, seq: UInt32, ack: UInt32, payload: [UInt8] = [], options: [UInt8] = []) -> [UInt8] {
            var tcp: [UInt8] = []
            func p16(_ v: UInt16) { tcp += [UInt8(v >> 8), UInt8(v & 0xff)] }
            func p32(_ v: UInt32) { tcp += [UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)] }
            p16(localPort); p16(port); p32(seq); p32(ack)
            tcp += [UInt8((5 + options.count / 4) << 4), flags]
            p16(0xffff)                                           // window (scaled by 2^wscale after the handshake)
            p16(0); p16(0)                                        // checksum placeholder, urgent pointer
            tcp += options + payload
            // checksum over the pseudo header
            var pseudo = lease.address.bytes + dst.bytes + [0, 6, UInt8(tcp.count >> 8), UInt8(tcp.count & 0xff)]
            pseudo += tcp
            let ck = internetChecksum(pseudo)
            tcp[16] = UInt8(ck >> 8); tcp[17] = UInt8(ck & 0xff)
            let total = 20 + tcp.count
            var ip: [UInt8] = [0x45, 0, UInt8(total >> 8), UInt8(total & 0xff), UInt8.random(in: 0...255), UInt8.random(in: 0...255),
                               0x40, 0, 64, 6, 0, 0] + lease.address.bytes + dst.bytes
            let ick = internetChecksum(Array(ip[0..<20]))
            ip[10] = UInt8(ick >> 8); ip[11] = UInt8(ick & 0xff)
            return ip + tcp
        }

        /// ACK for everything up to rcvNext, with SACK blocks for the data held out of order (most recent first).
        func ackPacket() -> [UInt8] {
            guard sackOK, !ranges.isEmpty else { return tcpPacket(flags: 0x10, seq: seqNext, ack: rcvNext) }
            var blocks = ranges
            if let l = lastRange, let i = blocks.firstIndex(where: { $0.start <= l.start && l.start < $0.end }) { blocks.insert(blocks.remove(at: i), at: 0) }
            blocks = Array(blocks.prefix(3))
            var opt: [UInt8] = [1, 1, 5, UInt8(2 + 8 * blocks.count)]
            for b in blocks {
                for v in [b.start, b.end] { opt += [UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)] }
            }
            return tcpPacket(flags: 0x10, seq: seqNext, ack: rcvNext, options: opt)
        }

        func send(flags: UInt8, payload: [UInt8] = [], options: [UInt8] = []) throws {
            try sendIP(tcpPacket(flags: flags, seq: seqNext, ack: rcvNext, payload: payload, options: options))
        }

        let synOptions: [UInt8] = [2, 4, UInt8(mss >> 8), UInt8(mss & 0xff), 4, 2, 1, 3, 3, wscale, 1, 1]   // MSS, SACK permitted, NOP, window scale, padding
        lock.lock()
        net.onIPPacket = { pkt in
            guard pkt.count >= 40, pkt[0] >> 4 == 4, pkt[9] == 6 else { return }
            let ihl = Int(pkt[0] & 0x0f) * 4
            guard pkt.count >= ihl + 20, Array(pkt[12..<16]) == dst.bytes else { return }
            let t = Array(pkt[ihl...])
            guard (UInt16(t[0]) << 8 | UInt16(t[1])) == port, (UInt16(t[2]) << 8 | UInt16(t[3])) == localPort else { return }
            let seq = UInt32(t[4]) << 24 | UInt32(t[5]) << 16 | UInt32(t[6]) << 8 | UInt32(t[7])
            let flags = t[13]
            let dataOffset = Int(t[12] >> 4) * 4
            let totalLen = Int(UInt16(pkt[2]) << 8 | UInt16(pkt[3]))
            let payloadLen = max(0, min(totalLen, pkt.count) - ihl - dataOffset)
            if self.verbose && dbgCount < 12 { dbgCount += 1; self.log(String(format: "tcp rx flags=%02x seq-rel=%d payload=%d rcvNext-rel=%d", flags, Int(Int32(bitPattern: seq &- rcvNext)), payloadLen, 0)) }
            if flags & 0x04 != 0 { finished = true; return }                   // RST
            if flags & 0x12 == 0x12 && !synAcked {                             // SYN+ACK
                synAcked = true; rcvNext = seq &+ 1; seqNext &+= 1
                var o = 20
                while o + 1 < dataOffset {                                      // walk the options: kind 4 is SACK permitted
                    let kind = t[o]
                    if kind == 0 { break }
                    if kind == 1 { o += 1; continue }
                    let len = Int(t[o + 1]); if len < 2 { break }
                    if kind == 4 { sackOK = true }
                    o += len
                }
                return
            }
            guard synAcked else { return }
            if payloadLen > 0 {
                let end = seq &+ UInt32(payloadLen)
                if Int32(bitPattern: end &- rcvNext) <= 0 {
                    oldSegs += 1; dupSegments += 1                              // already have it
                    try? self.sendIPUnlocked(ackPacket())
                } else if seq == rcvNext {
                    var chunk = Array(t[dataOffset..<(dataOffset + payloadLen)])
                    rcvNext &+= UInt32(payloadLen)
                    if !headerDone {
                        headerBuf += chunk
                        // Find the blank line that ends the HTTP headers.
                        var hend: Int?
                        if headerBuf.count >= 4 {
                            for i in 0...(headerBuf.count - 4) where headerBuf[i] == 13 && headerBuf[i + 1] == 10 && headerBuf[i + 2] == 13 && headerBuf[i + 3] == 10 { hend = i + 4; break }
                        }
                        if let e = hend { headerDone = true; chunk = Array(headerBuf[e...]) } else { chunk = [] }
                    }
                    bodyBytes += chunk.count
                    // Absorb buffered ranges that are now contiguous.
                    var advanced = false
                    while let first = ranges.first, Int32(bitPattern: first.start &- rcvNext) <= 0 {
                        if Int32(bitPattern: first.end &- rcvNext) > 0 {
                            bodyBytes += Int(first.end &- rcvNext); rcvNext = first.end; advanced = true
                        }
                        ranges.removeFirst()
                    }
                    segmentsSinceAck += 1
                    // Acknowledge at once while recovering from a loss (the sender needs it), otherwise every second segment.
                    if segmentsSinceAck >= 2 || advanced || !ranges.isEmpty { try? self.sendIPUnlocked(ackPacket()); segmentsSinceAck = 0 }
                } else {
                    // Ahead of the next expected byte: a gap. Keep the data, tell the sender what we have (SACK).
                    dupSegments += 1; gapSegs += 1
                    if sackOK {
                        var merged = (start: seq, end: end)
                        var kept: [(start: UInt32, end: UInt32)] = []
                        for r in ranges {
                            if Int32(bitPattern: r.end &- merged.start) < 0 || Int32(bitPattern: merged.end &- r.start) < 0 { kept.append(r) }
                            else {
                                if Int32(bitPattern: r.start &- merged.start) < 0 { merged.start = r.start }
                                if Int32(bitPattern: r.end &- merged.end) > 0 { merged.end = r.end }
                            }
                        }
                        kept.append(merged)
                        ranges = kept.sorted { Int32(bitPattern: $0.start &- $1.start) < 0 }
                        lastRange = merged
                    }
                    try? self.sendIPUnlocked(ackPacket())
                }
            }
            if flags & 0x01 != 0 && seq == rcvNext &+ UInt32(0) { rcvNext &+= 1; finished = true; try? self.sendIPUnlocked(tcpPacket(flags: 0x10, seq: seqNext, ack: rcvNext)) }
        }
        lock.unlock()

        // Handshake.
        let deadline = Date().addingTimeInterval(maxSeconds + 4)
        try sendIP(tcpPacket(flags: 0x02, seq: seqNext, ack: 0, options: synOptions))
        var lastSyn = Date()
        while !synAcked && Date() < deadline {
            for f in try sta.rx.poll(timeout: 0.01) { try handle(f) }
            try tickLocked()
            if !synAcked && Date().timeIntervalSince(lastSyn) > 1 { try sendIP(tcpPacket(flags: 0x02, seq: seqNext &- 0, ack: 0, options: synOptions)); lastSyn = Date() }
        }
        guard synAcked else { lock.lock(); net.onIPPacket = nil; lock.unlock(); throw SessionError.timeout("TCP connect to \(server)") }
        // ACK the SYN and send the request in one go.
        if raw { try sendIP(tcpPacket(flags: 0x10, seq: seqNext, ack: rcvNext)) }
        else {
            try sendIP(tcpPacket(flags: 0x18, seq: seqNext, ack: rcvNext, payload: request))
            seqNext &+= UInt32(request.count)
        }
        established = true
        startTime = Date()
        var lastAck = Date()
        while !finished, let t0 = startTime, Date().timeIntervalSince(t0) < maxSeconds {
            for f in try sta.rx.poll(timeout: 0.005) { try handle(f) }
            try tickLocked()
            if segmentsSinceAck > 0 && Date().timeIntervalSince(lastAck) > 0.01 {
                lock.lock(); segmentsSinceAck = 0; try sendIPUnlocked(ackPacket()); lock.unlock()
                lastAck = Date()
            }
        }
        let elapsed = Date().timeIntervalSince(startTime ?? Date())
        _ = established
        lock.lock()
        try? sendIPUnlocked(tcpPacket(flags: 0x14, seq: seqNext, ack: rcvNext))          // RST: we are done
        net.onIPPacket = nil
        lock.unlock()
        let status = String(decoding: headerBuf.prefix(while: { $0 != 13 }), as: UTF8.self)
        var result = DownloadResult(bytes: bodyBytes, seconds: elapsed, retransmissions: dupSegments, status: status)
        result.oldSegments = oldSegs; result.gapSegments = gapSegs
        return result
    }

    /// Like `sendIP` but for callers that already hold the lock (the IP packet handler runs under it).
    func sendIPUnlocked(_ packet: [UInt8]) throws {
        try sendAll(net.send(ipPacket: packet, now: Self.now()))
    }
}

// MARK: - Downlink flood with DNS (UDP) for measuring the radio without TCP effects

public struct DownlinkResult {
    public let queries: Int, answers: Int, answerBytes: Int, seconds: Double
    public var mbitPerSecond: Double { seconds > 0 ? Double(answerBytes * 8) / seconds / 1e6 : 0 }
    public var lossPercent: Double { queries > 0 ? 100 * Double(queries - answers) / Double(queries) : 0 }
}

extension Session {
    /// Send small DNS TXT queries to `server` with a sliding window and count the large answers. The uplink
    /// is a few dozen bytes per query, so this loads the downlink, which is what a download does.
    public func dnsDownlinkTest(server: String, name: String = "microsoft.com", window: Int = 48,
                                seconds: TimeInterval = 5, ednsSize: UInt16 = 4096) throws -> DownlinkResult {
        guard let dst = IPv4Address(string: server), let lease = net.lease else { throw SessionError.timeout("no lease") }
        let localPort = UInt16.random(in: 40000...60000)
        var answers = 0, answerBytes = 0, nextID = 0, lost = 0

        func query(id: UInt16) -> [UInt8] {
            var dns: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xff), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]
            for label in name.split(separator: ".") { dns.append(UInt8(label.utf8.count)); dns += Array(label.utf8) }
            dns += [0, 0, 16, 0, 1]                          // end of name, TXT, IN
            dns += [0, 0, 41, UInt8(ednsSize >> 8), UInt8(ednsSize & 0xff), 0, 0, 0, 0, 0, 0]  // EDNS0 OPT with our UDP payload size
            let udpLen = 8 + dns.count
            var udp: [UInt8] = [UInt8(localPort >> 8), UInt8(localPort & 0xff), 0, 53, UInt8(udpLen >> 8), UInt8(udpLen & 0xff), 0, 0]
            udp += dns
            let total = 20 + udp.count
            var ip: [UInt8] = [0x45, 0, UInt8(total >> 8), UInt8(total & 0xff), UInt8(id >> 8), UInt8(id & 0xff),
                               0x40, 0, 64, 17, 0, 0] + lease.address.bytes + dst.bytes
            let ck = internetChecksum(Array(ip[0..<20]))
            ip[10] = UInt8(ck >> 8); ip[11] = UInt8(ck & 0xff)
            return ip + udp
        }

        lock.lock()
        net.onIPPacket = { pkt in
            guard pkt.count >= 28, pkt[0] >> 4 == 4, pkt[9] == 17, Array(pkt[12..<16]) == dst.bytes else { return }
            let ihl = Int(pkt[0] & 0x0f) * 4
            // Large answers arrive as IP fragments: the first has the UDP header, the rest carry only data.
            let offset = (UInt16(pkt[6]) << 8 | UInt16(pkt[7])) & 0x1fff
            if offset > 0 { answerBytes += pkt.count - ihl; return }
            guard pkt.count >= ihl + 8, (UInt16(pkt[ihl]) << 8 | UInt16(pkt[ihl + 1])) == 53,
                  (UInt16(pkt[ihl + 2]) << 8 | UInt16(pkt[ihl + 3])) == localPort else { return }
            answers += 1
            answerBytes += pkt.count - ihl - 8
        }
        lock.unlock()

        let start = Date()
        var lastProgress = start, lastAnswers = 0
        while Date().timeIntervalSince(start) < seconds {
            while nextID - answers - lost < window {
                try sendIP(query(id: UInt16(truncatingIfNeeded: nextID))); nextID += 1
            }
            for f in try sta.rx.poll(timeout: 0.002) { try handle(f) }
            try tickLocked()
            if answers != lastAnswers { lastAnswers = answers; lastProgress = Date() }
            else if Date().timeIntervalSince(lastProgress) > 0.25 { lost += nextID - answers - lost; lastProgress = Date() }
        }
        let elapsed = Date().timeIntervalSince(start)
        lock.lock(); net.onIPPacket = nil; lock.unlock()
        return DownlinkResult(queries: nextID, answers: answers, answerBytes: answerBytes, seconds: elapsed)
    }
}
