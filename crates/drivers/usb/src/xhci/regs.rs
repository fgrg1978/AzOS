// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! xHCI register layout (xHCI 1.2, section 5). Capability offsets are from the window; operational, runtime and port offsets are from their own bases.

pub const CAPLENGTH: usize = 0x00; // 8 bits; HCIVERSION is bits 31:16 of the same word
pub const HCSPARAMS1: usize = 0x04;
pub const HCSPARAMS2: usize = 0x08;
pub const HCCPARAMS1: usize = 0x10;
pub const DBOFF: usize = 0x14;
pub const RTSOFF: usize = 0x18;
/// Smallest CAPLENGTH, and so the smallest window: the capability registers up to RTSOFF.
pub const CAP_MIN_LEN: usize = 0x20;

pub const USBCMD: usize = 0x00;
pub const USBSTS: usize = 0x04;
pub const PAGESIZE: usize = 0x08;
pub const CRCR: usize = 0x18;
pub const DCBAAP: usize = 0x30;
pub const CONFIG: usize = 0x38;
/// Port register set `n` (1-based) starts here from the operational base.
pub const PORT_BASE: usize = 0x400;
pub const PORT_STRIDE: usize = 0x10;
pub const PORTSC: usize = 0x00;

pub const CMD_RS: u32 = 1 << 0;
pub const CMD_HCRST: u32 = 1 << 1;
pub const CMD_INTE: u32 = 1 << 2;
pub const CMD_HSEE: u32 = 1 << 3;

pub const STS_HCH: u32 = 1 << 0;
pub const STS_HSE: u32 = 1 << 2;
pub const STS_EINT: u32 = 1 << 3;
pub const STS_PCD: u32 = 1 << 4;
pub const STS_CNR: u32 = 1 << 11;
pub const STS_HCE: u32 = 1 << 12;

pub const CRCR_RCS: u64 = 1 << 0;
pub const CRCR_CS: u64 = 1 << 1;
pub const CRCR_CA: u64 = 1 << 2;
pub const CRCR_CRR: u64 = 1 << 3;

/// Byte offset of interrupter `n` inside the runtime registers.
pub const fn ir(n: usize) -> usize {
    0x20 + 0x20 * n
}
pub const IMAN: usize = 0x00;
pub const IMOD: usize = 0x04;
pub const ERSTSZ: usize = 0x08;
pub const ERSTBA: usize = 0x10;
pub const ERDP: usize = 0x18;

pub const IMAN_IP: u32 = 1 << 0;
pub const IMAN_IE: u32 = 1 << 1;
/// IMOD for one interrupt in `ns` at most: the interval counts 250 ns (xHCI 1.2, 5.5.2.2).
pub const fn imod(ns: u32) -> u32 {
    let n = ns / 250;
    if n > 0xffff { 0xffff } else { n }
}
/// ERDP bit 3: Event Handler Busy, write 1 to clear.
pub const ERDP_EHB: u64 = 1 << 3;

pub const PORTSC_CCS: u32 = 1 << 0;
pub const PORTSC_PED: u32 = 1 << 1;
pub const PORTSC_OCA: u32 = 1 << 3;
pub const PORTSC_PR: u32 = 1 << 4;
pub const PORTSC_PLS_SHIFT: u32 = 5;
pub const PORTSC_PLS_MASK: u32 = 0xf << PORTSC_PLS_SHIFT;
pub const PORTSC_PP: u32 = 1 << 9;
pub const PORTSC_SPEED_SHIFT: u32 = 10;
pub const PORTSC_SPEED_MASK: u32 = 0xf << PORTSC_SPEED_SHIFT;
pub const PORTSC_PIC_MASK: u32 = 3 << 14;
pub const PORTSC_LWS: u32 = 1 << 16;
pub const PORTSC_CSC: u32 = 1 << 17;
pub const PORTSC_PEC: u32 = 1 << 18;
pub const PORTSC_WRC: u32 = 1 << 19;
pub const PORTSC_OCC: u32 = 1 << 20;
pub const PORTSC_PRC: u32 = 1 << 21;
pub const PORTSC_PLC: u32 = 1 << 22;
pub const PORTSC_CEC: u32 = 1 << 23;
pub const PORTSC_WAKE: u32 = 7 << 25;
pub const PORTSC_DR: u32 = 1 << 30;
pub const PORTSC_WPR: u32 = 1 << 31;
/// RW1C bits: the change bits, and PED (a 1 disables the port).
pub const PORTSC_W1C: u32 =
    PORTSC_PED | PORTSC_CSC | PORTSC_PEC | PORTSC_WRC | PORTSC_OCC | PORTSC_PRC | PORTSC_PLC | PORTSC_CEC;
pub const PORTSC_CHANGES: u32 = PORTSC_CSC | PORTSC_PEC | PORTSC_WRC | PORTSC_OCC | PORTSC_PRC | PORTSC_PLC | PORTSC_CEC;
/// Bits a PORTSC read-modify-write may write back. Never a RW1C bit: that would disable the port or ack a change nobody has seen.
/// Link state is RWS and applies only with LWS, so writing it back does nothing on its own.
pub const PORTSC_NEUTRAL: u32 = PORTSC_CCS | PORTSC_OCA | PORTSC_PLS_MASK | PORTSC_PP | PORTSC_SPEED_MASK
    | PORTSC_PIC_MASK | PORTSC_WAKE | PORTSC_DR;

/// U0. RxDetect, just below, is a USB 3 port with nothing attached.
pub const PLS_U0: u32 = 0;
pub const PLS_U3: u32 = 3;
pub const PLS_RXDETECT: u32 = 5;
pub const PLS_POLLING: u32 = 7;
pub const PLS_RESUME: u32 = 15;

/// Extended capability id: USB Legacy Support (the BIOS/OS ownership handoff).
pub const XCAP_LEGACY: u32 = 1;
/// Extended capability id: USB Debug Capability.
pub const XCAP_DEBUG: u32 = 10;
/// USBLEGSUP ownership semaphores, BIOS then OS.
pub const LEGSUP_BIOS_OWNED: u32 = 1 << 16;
pub const LEGSUP_OS_OWNED: u32 = 1 << 24;
/// USBLEGCTLSTS (the dword after USBLEGSUP). SMI enables the OS clears, plus the RW1C status bits.
pub const LEGCTL_SMI_ENABLES: u32 = 1 << 0 | 1 << 4 | 1 << 13 | 1 << 14 | 1 << 15;
pub const LEGCTL_SMI_STATUS: u32 = 7 << 29;

/// `len` bytes at `off` end inside a window of `window` bytes.
pub fn within(window: usize, off: usize, len: usize) -> bool {
    cfg!(feature = "canary-xhci-window-unbounded") || off.checked_add(len).is_some_and(|e| e <= window)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// Length of the capability registers: where the operational ones start.
    pub caplength: usize,
    pub hciversion: u16,
    pub max_slots: u32,
    pub max_intrs: u32,
    pub max_ports: u32,
    pub scratchpads: u32,
    /// 64-bit addressing capability (HCCPARAMS1.AC64).
    pub ac64: bool,
    /// 64-byte contexts (HCCPARAMS1.CSZ); 32 bytes otherwise.
    pub csz64: bool,
    /// Port power control (HCCPARAMS1.PPC).
    pub ppc: bool,
    pub dboff: usize,
    pub rtsoff: usize,
    /// Byte offset of the first extended capability (HCCPARAMS1.xECP, in dwords). 0: none.
    pub xecp: usize,
    /// HCCPARAMS1.MaxPSASize: an endpoint's stream array has `2^(n + 1)` entries at most. 0: no streams.
    pub max_psa: u8,
}

impl Caps {
    pub fn decode(cap0: u32, hcs1: u32, hcs2: u32, hcc1: u32, dboff: u32, rtsoff: u32) -> Caps {
        // Scratchpad count is split: bits 25:21 are the high five, bits 31:27 the low five.
        let hi = (hcs2 >> 21) & 0x1f;
        let lo = (hcs2 >> 27) & 0x1f;
        #[cfg(feature = "canary-scratchpad")]
        let scratchpads = lo;
        #[cfg(not(feature = "canary-scratchpad"))]
        let scratchpads = (hi << 5) | lo;
        #[cfg(feature = "canary-ac64")]
        let ac64 = true;
        #[cfg(not(feature = "canary-ac64"))]
        let ac64 = hcc1 & 1 != 0;
        #[cfg(feature = "canary-csz")]
        let csz64 = false;
        #[cfg(not(feature = "canary-csz"))]
        let csz64 = hcc1 & (1 << 2) != 0;
        Caps {
            caplength: (cap0 & 0xff) as usize,
            hciversion: (cap0 >> 16) as u16,
            max_slots: hcs1 & 0xff,
            max_intrs: (hcs1 >> 8) & 0x7ff,
            max_ports: hcs1 >> 24,
            scratchpads,
            ac64,
            csz64,
            ppc: hcc1 & (1 << 3) != 0,
            dboff: (dboff & !3) as usize,
            rtsoff: (rtsoff & !0x1f) as usize,
            xecp: (hcc1 >> 16) as usize * 4,
            max_psa: (hcc1 >> 12 & 0xf) as u8,
        }
    }

    /// Whether the operational and port registers, the doorbell and runtime arrays and the first extended capability lie inside a window of `window` bytes.
    /// The offsets come from the device, so a controller that points past its BAR is refused.
    pub fn fits(&self, window: usize) -> bool {
        within(window, self.caplength, PORT_BASE + PORT_STRIDE * self.max_ports as usize)
            && within(window, self.rtsoff, ir(self.max_intrs as usize))
            && within(window, self.dboff, 4 * (self.max_slots as usize + 1))
            && (self.xecp == 0 || within(window, self.xecp, 4))
    }

    /// Width of one context entry, 32 or 64 bytes.
    pub fn ctx_size(&self) -> usize {
        if self.csz64 { 64 } else { 32 }
    }

    pub fn op_base(&self) -> usize {
        self.caplength
    }
}

/// Default protocol speed ID (PORTSC bits 13:10 and the slot context). A PSI table maps onto the nearest of these (xHCI 1.2 table 7-13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Speed {
    Low,
    Full,
    High,
    Super,
    SuperPlus,
}

impl Speed {
    pub fn from_psiv(v: u32) -> Option<Speed> {
        Some(match v {
            1 => Speed::Full,
            2 => Speed::Low,
            3 => Speed::High,
            4 => Speed::Super,
            5 => Speed::SuperPlus,
            _ => return None,
        })
    }
    pub fn psiv(self) -> u32 {
        match self {
            Speed::Full => 1,
            Speed::Low => 2,
            Speed::High => 3,
            Speed::Super => 4,
            Speed::SuperPlus => 5,
        }
    }
    /// Endpoint 0 max packet until the device descriptor names one.
    pub fn default_ep0_mps(self) -> u16 {
        match self {
            Speed::Low | Speed::Full => 8,
            Speed::High => 64,
            Speed::Super | Speed::SuperPlus => 512,
        }
    }
    pub fn is_super(self) -> bool {
        self >= Speed::Super
    }
    pub fn name(self) -> &'static str {
        match self {
            Speed::Low => "1.5M",
            Speed::Full => "12M",
            Speed::High => "480M",
            Speed::Super => "5G",
            Speed::SuperPlus => "10G",
        }
    }
}
