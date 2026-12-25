// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The 82576's time stamps (Kconfig `NET_HW_TIMESTAMP`): it latches its clock when a PTP event frame arrives, and when a frame that
//! asked leaves. One latch each way: it keeps the first stamp until it is read and takes no other meanwhile. A received stamp is matched
//! to its frame by the PTP sequence number; a departure has nothing to match, so [`crate::pci_nic::Nic`] lets one frame ask at a time.
//! A stamp is handed up in ns of the monotonic clock: both clocks are read together and the stamp's age is taken off.

use crate::pci_nic::{now, Regs, Wire};
use azos_arch_api::mmio::mb;

pub const REG_SYSTIML: usize = 0xb600;
pub const REG_SYSTIMH: usize = 0xb604;
pub const REG_TIMINCA: usize = 0xb608;
pub const REG_TSYNCTXCTL: usize = 0xb614;
pub const REG_TXSTMPL: usize = 0xb618;
pub const REG_TXSTMPH: usize = 0xb61c;
pub const REG_TSYNCRXCTL: usize = 0xb620;
pub const REG_RXSTMPL: usize = 0xb624;
pub const REG_RXSTMPH: usize = 0xb628;
/// The end of the sender's identity and, above it, the sequence number, as the bytes lie in the frame. Its read lets the receive latch go.
pub const REG_RXSATRH: usize = 0xb630;
pub const REG_TSYNCRXCFG: usize = 0x5f50;
/// EtherType filter 3, the one Linux keeps for IEEE 1588.
pub const REG_ETQF3: usize = 0x5cbc;

/// Both `TSYNC*CTL`: the latch holds a stamp.
pub const TSYNC_VALID: u32 = 1 << 0;
pub const TSYNC_ENABLED: u32 = 1 << 4;
/// `TSYNCRXCTL.TYPE`: every version 2 event message, over Ethernet or UDP.
const RX_EVENT_V2: u32 = 0x0a;
/// `ETQF`: the filter is on, and what it matches is IEEE 1588.
const ETQF_1588: u32 = 1 << 26 | 1 << 30 | 0x88f7;

/// `SYSTIM` counts 2^-19 ns: 16 ns are added every 16 ns.
pub const NS_SHIFT: u32 = 19;
const TIMINCA_NS: u32 = 1 << 24 | 16 << NS_SHIFT;

/// A stamp older than this was not latched for the frame at hand.
const AGE_MAX_NS: u64 = 1_000_000_000;
/// Readings of both clocks for one stamp. The tightest pair counts.
const READINGS: usize = 3;

/// The canary leaves what the controller latched unread (host row only).
const UNREAD_CANARY: bool = cfg!(all(test, feature = "nic-stamp-unread-canary"));
/// The canary gives a received stamp to the frame at hand, whosever it is (host row only).
const UNMATCHED_CANARY: bool = cfg!(all(test, feature = "nic-stamp-unmatched-canary"));

/// After a reset: run the clock and stamp both ways.
pub fn start<W: Wire>(r: &Regs<W>) {
    r.wr(REG_TIMINCA, TIMINCA_NS);
    r.wr(REG_ETQF3, ETQF_1588);
    r.wr(REG_TSYNCRXCFG, 0);
    r.wr(REG_TSYNCRXCTL, TSYNC_ENABLED | RX_EVENT_V2);
    r.wr(REG_TSYNCTXCTL, TSYNC_ENABLED);
    let _ = r.rd(REG_RXSATRH);
    forget_tx(r);
}

/// Whether this NIC stamps.
pub fn on<W: Wire>(r: &Regs<W>) -> bool {
    (azos_limits::NET_HW_TIMESTAMP || cfg!(test)) && r.rd(REG_TSYNCTXCTL) & TSYNC_ENABLED != 0
}

fn read64<W: Wire>(r: &Regs<W>, low: usize) -> u64 {
    let lo = r.rd(low);
    lo as u64 | (r.rd(low + 4) as u64) << 32
}

/// Where a PTP frame over Ethernet has its message type and its sequence number.
const PTP_TYPE: usize = 14;
const PTP_SEQUENCE: usize = 44;

/// The message type and the sequence number of a PTP frame over Ethernet, the number as [`REG_RXSATRH`] has it.
fn ptp(frame: &[u8]) -> Option<(u8, u16)> {
    if frame.get(12..14)? != [0x88, 0xf7] {
        return None;
    }
    let sequence = frame.get(PTP_SEQUENCE..PTP_SEQUENCE + 2)?;
    Some((frame[PTP_TYPE] & 0xf, u16::from_le_bytes([sequence[0], sequence[1]])))
}

/// When `frame` came. `stamped`: its descriptor says the clock was latched for it. A stamp whose sequence number is another frame's is
/// not its. The latch is let go in any case, and also at an event message with no stamp: the latch was full, maybe for a frame the ring
/// had no room for, which nobody would come to read.
pub fn rx<W: Wire>(r: &Regs<W>, stamped: bool, frame: &[u8]) -> Option<u64> {
    if UNREAD_CANARY {
        return None;
    }
    let ptp = ptp(frame);
    if !stamped {
        if ptp.is_some_and(|(kind, _)| kind < 4) && on(r) {
            let _ = r.rd(REG_RXSATRH);
        }
        return None;
    }
    // The descriptor was read from memory; the latch must not be read before it.
    mb();
    let at = (r.rd(REG_TSYNCRXCTL) & TSYNC_VALID != 0).then(|| read64(r, REG_RXSTMPL));
    let of = (r.rd(REG_RXSATRH) >> 16) as u16;
    if ptp.map(|(_, sequence)| sequence) != Some(of) && !UNMATCHED_CANARY {
        return None;
    }
    mono_ns(r, at?)
}

/// The departure latch holds a stamp.
pub fn tx_latched<W: Wire>(r: &Regs<W>) -> bool {
    r.rd(REG_TSYNCTXCTL) & TSYNC_VALID != 0
}

/// Let the departure latch go.
pub fn forget_tx<W: Wire>(r: &Regs<W>) {
    let _ = r.rd(REG_TXSTMPH);
}

/// The latched departure. Lets the latch go.
pub fn tx<W: Wire>(r: &Regs<W>) -> Option<u64> {
    mono_ns(r, read64(r, REG_TXSTMPL))
}

fn mono_ns<W: Wire>(r: &Regs<W>, at: u64) -> Option<u64> {
    let (mut clock, mut mono, mut window) = (0, 0, u64::MAX);
    for _ in 0..READINGS {
        let before = now();
        mb();
        let c = read64(r, REG_SYSTIML);
        mb();
        let after = now();
        if after - before < window {
            window = after - before;
            clock = c;
            mono = (azos_time::vdso_ns(before) + azos_time::vdso_ns(after)) / 2;
        }
    }
    let age = clock.wrapping_sub(at) >> NS_SHIFT;
    (age < AGE_MAX_NS).then(|| mono.saturating_sub(age))
}
