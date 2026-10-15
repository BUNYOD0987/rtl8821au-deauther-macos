// Register map for the RTL8821AU (Realtek 11ac, 1T1R, USB 2.0).
// Names and values follow FreeBSD sys/dev/rtwn (BSD licensed, see reference/freebsd-rtwn/COMMIT).
import Foundation

enum Reg {
    static let sysIsoCtrl: UInt32 = 0x000
    static let sysFuncEn: UInt32 = 0x002
    static let apsFsmco: UInt32 = 0x004
    static let afeMisc: UInt32 = 0x010
    static let rsvCtrl: UInt32 = 0x01c
    static let ldoa15Ctrl: UInt32 = 0x020
    static let apePllCtrlExt: UInt32 = 0x02c
    static let gpioIntm: UInt32 = 0x048
    static let ledCfg3: UInt32 = 0x04f
    static let hsimr: UInt32 = 0x058
    static let ldoSwrCtrl: UInt32 = 0x07c
    static let mcuFwdl: UInt32 = 0x080
    static let sysCfg: UInt32 = 0x0f0
    static let cr: UInt32 = 0x100
    static let txPause: UInt32 = 0x522
}

enum Bit {
    // SYS_ISO_CTRL
    static let iso_ip2mac: UInt8 = 0x20
    // SYS_FUNC_EN
    static let funcEn_cpuen: UInt32 = 0x0400
    // APS_FSMCO
    static let fsmco_apfmOnmac: UInt32 = 0x00000100
    static let fsmco_apfmRsm: UInt32 = 0x00000400
    static let fsmco_afsmHsus: UInt32 = 0x00000800
    static let fsmco_afsmPcie: UInt32 = 0x00001000
    static let fsmco_apdmHpdn: UInt32 = 0x00008000
    static let fsmco_rdyMacon: UInt32 = 0x00010000
    static let fsmco_susHost: UInt32 = 0x00020000
    // LDOA15_CTRL
    static let ldoa15_en: UInt8 = 0x01
    // CR
    static let cr_hciTxdmaEn: UInt32 = 0x0001
    static let cr_hciRxdmaEn: UInt32 = 0x0002
    static let cr_txdmaEn: UInt32 = 0x0004
    static let cr_rxdmaEn: UInt32 = 0x0008
    static let cr_protocolEn: UInt32 = 0x0010
    static let cr_scheduleEn: UInt32 = 0x0020
    static let cr_ensec: UInt32 = 0x0200
    static let cr_caltmrEn: UInt32 = 0x0400
    // SYS_CFG
    static let sysCfg_trpBtEn: UInt32 = 0x01000000
    // MCUFWDL
    static let fwdl_en: UInt32 = 0x00000001
    static let fwdl_rdy: UInt32 = 0x00000002
    static let fwdl_chksumRpt: UInt32 = 0x00000004
    static let fwdl_wintiniRdy: UInt32 = 0x00000040
    static let fwdl_ramDlSel: UInt32 = 0x00000080
    static let fwdl_pageMask: UInt32 = 0x00070000
    static let fwdl_pageShift: UInt32 = 16
    static let fwdl_romDlen: UInt32 = 0x00080000
    // RSV_CTRL
    static let rsv_wlock00: UInt8 = 0x02
}

enum FW {
    static let startAddr: UInt32 = 0x1000
    static let pageSize = 4096
    static let maxBlockSize = 196
    static let maxSize = 0x8000       // R12A_MAX_FW_SIZE
    static let signature: UInt32 = 0x210  // RTL8821AU, compared against header signature >> 4
    static let headerSize = 32
}
