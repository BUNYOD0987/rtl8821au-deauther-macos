// IQ calibration, run by the chip's own firmware. The transmit chain's I and Q paths are never perfectly matched;
// calibration measures the error and corrects it, which is what lets the higher modulation rates (64 and 256 QAM)
// get through. FreeBSD only implements this for the 8821A through the firmware command (r12a_iq_calib_fw), the
// software route in rtwn is an empty stub, so the firmware does the work here too (firmware version 22 / 0x16).
import Foundation

extension RTL8821AU {
    /// H2C command 0x45: calibrate for the channel the radio is tuned to. The firmware answers with a C2H report
    /// (id 0x11) when it is done, normally within a few tens of milliseconds.
    func startIQCalibration(center: Int, width: ChannelWidth) throws {
        var bandBW: UInt8 = center <= 14 ? 0x10 : 0x20
        switch width { case .w20: bandBW |= 0x01; case .w40: bandBW |= 0x02; case .w80: bandBW |= 0x04 }
        let ext: UInt8 = (board.extPA5G ? 1 : 0) | (board.extLNA5G ? 2 : 0)
        try fwCommand(id: 0x45, payload: [UInt8(center), bandBW, ext])
    }

    /// The center channel for a primary channel and width.
    static func centerChannel(primary: Int, width: ChannelWidth) -> Int {
        switch width {
        case .w20: return primary
        case let .w40(above): return primary + (above ? 2 : -2)
        case let .w80(c): return c
        }
    }
}
