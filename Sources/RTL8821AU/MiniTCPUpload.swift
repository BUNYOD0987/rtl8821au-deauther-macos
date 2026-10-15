// A bare-bones TCP sender, used only to measure uplink throughput against a sink server on the local network.
// Fixed window, cumulative ACKs, go-back-N on three duplicate ACKs or a timeout. Not a real TCP stack.
import Foundation

extension Session {
    public struct UploadResult {
        public let bytesAcked: Int, seconds: Double, retransmissions: Int, timeouts: Int
        public var mbitPerSecond: Double { seconds > 0 ? Double(bytesAcked * 8) / seconds / 1e6 : 0 }
    }

    /// Send data to `server:port` for `seconds`, keeping at most `window` bytes unacknowledged.
    public func tcpUpload(server: String, port: UInt16, seconds: TimeInterval = 8, window: Int = 65535, mss: Int = 1360) throws -> UploadResult {
        guard let dst = IPv4Address(string: server), let lease = net.lease else { throw SessionError.timeout("no lease") }
        let localPort = UInt16.random(in: 40000...60000)
        let iss = UInt32.random(in: 1...0x7fff_ffff)
        var sndUna = iss &+ 1, sndNxt = iss &+ 1, rcvNext: UInt32 = 0
        var synAcked = false, finished = false
        var dupAcks = 0, retransmissions = 0, timeouts = 0
        var lastProgress = Date()
        var peerWindow = 65535
        let payload = [UInt8](repeating: 0x5a, count: mss)

        func packet(flags: UInt8, seq: UInt32, ack: UInt32, payload: [UInt8] = [], options: [UInt8] = []) -> [UInt8] {
            var tcp: [UInt8] = []
            func p16(_ v: UInt16) { tcp += [UInt8(v >> 8), UInt8(v & 0xff)] }
            func p32(_ v: UInt32) { tcp += [UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)] }
            p16(localPort); p16(port); p32(seq); p32(ack)
            tcp += [UInt8((5 + options.count / 4) << 4), flags]
            p16(0xffff); p16(0); p16(0)
            tcp += options + payload
            let ck = internetChecksum(lease.address.bytes + dst.bytes + [0, 6, UInt8(tcp.count >> 8), UInt8(tcp.count & 0xff)] + tcp)
            tcp[16] = UInt8(ck >> 8); tcp[17] = UInt8(ck & 0xff)
            let total = 20 + tcp.count
            var ip: [UInt8] = [0x45, 0, UInt8(total >> 8), UInt8(total & 0xff), UInt8.random(in: 0...255), UInt8.random(in: 0...255),
                               0x40, 0, 64, 6, 0, 0] + lease.address.bytes + dst.bytes
            let ick = internetChecksum(Array(ip[0..<20]))
            ip[10] = UInt8(ick >> 8); ip[11] = UInt8(ick & 0xff)
            return ip + tcp
        }

        lock.lock()
        net.onIPPacket = { pkt in
            guard pkt.count >= 40, pkt[0] >> 4 == 4, pkt[9] == 6, Array(pkt[12..<16]) == dst.bytes else { return }
            let ihl = Int(pkt[0] & 0x0f) * 4
            guard pkt.count >= ihl + 20 else { return }
            let t = Array(pkt[ihl...])
            guard (UInt16(t[0]) << 8 | UInt16(t[1])) == port, (UInt16(t[2]) << 8 | UInt16(t[3])) == localPort else { return }
            let seq = UInt32(t[4]) << 24 | UInt32(t[5]) << 16 | UInt32(t[6]) << 8 | UInt32(t[7])
            let ack = UInt32(t[8]) << 24 | UInt32(t[9]) << 16 | UInt32(t[10]) << 8 | UInt32(t[11])
            let flags = t[13]
            if flags & 0x04 != 0 { finished = true; return }
            if flags & 0x12 == 0x12 && !synAcked { synAcked = true; rcvNext = seq &+ 1; return }
            guard synAcked, flags & 0x10 != 0 else { return }
            peerWindow = Int(UInt16(t[14]) << 8 | UInt16(t[15]))
            let advance = Int32(bitPattern: ack &- sndUna)
            if advance > 0 && Int32(bitPattern: ack &- sndNxt) <= 0 { sndUna = ack; dupAcks = 0; lastProgress = Date() }
            else if advance == 0 && sndNxt != sndUna { dupAcks += 1 }
        }
        lock.unlock()

        let deadline = Date().addingTimeInterval(8)
        try sendIP(packet(flags: 0x02, seq: iss, ack: 0, options: [2, 4, UInt8(mss >> 8), UInt8(mss & 0xff)]))
        var lastSyn = Date()
        while !synAcked && Date() < deadline {
            for f in try sta.rx.poll(timeout: 0.01) { try handle(f) }
            try tickLocked()
            if !synAcked && Date().timeIntervalSince(lastSyn) > 1 { try sendIP(packet(flags: 0x02, seq: iss, ack: 0, options: [2, 4, UInt8(mss >> 8), UInt8(mss & 0xff)])); lastSyn = Date() }
        }
        guard synAcked else { lock.lock(); net.onIPPacket = nil; lock.unlock(); throw SessionError.timeout("TCP connect to \(server):\(port)") }
        try sendIP(packet(flags: 0x10, seq: sndNxt, ack: rcvNext))

        let start = Date()
        lastProgress = start
        let baseline = sndUna
        while !finished && Date().timeIntervalSince(start) < seconds {
            let limit = min(window, peerWindow)
            while Int(sndNxt &- sndUna) + mss <= limit {
                try sendIP(packet(flags: 0x10, seq: sndNxt, ack: rcvNext, payload: payload))
                sndNxt &+= UInt32(mss)
            }
            for f in try sta.rx.poll(timeout: 0.002) { try handle(f) }
            try tickLocked()
            if dupAcks >= 3 { dupAcks = 0; retransmissions += 1; sndNxt = sndUna; lastProgress = Date() }
            else if sndNxt != sndUna && Date().timeIntervalSince(lastProgress) > 0.25 { timeouts += 1; sndNxt = sndUna; lastProgress = Date() }
        }
        let elapsed = Date().timeIntervalSince(start)
        let acked = Int(sndUna &- baseline)
        lock.lock()
        try? sendIPUnlocked(packet(flags: 0x14, seq: sndNxt, ack: rcvNext))
        net.onIPPacket = nil
        lock.unlock()
        return UploadResult(bytesAcked: acked, seconds: elapsed, retransmissions: retransmissions, timeouts: timeouts)
    }
}
