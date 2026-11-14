// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Microchip MCP2515: a stand-alone CAN 2.0B controller on a SPI chip select.
//!
//! Source: Microchip, "MCP2515 Stand-Alone CAN Controller with SPI Interface"
//! data sheet (DS20001801): section 12 and Table 12-1 (the SPI instruction
//! set), section 11 and Tables 11-1/11-2 (the register map and the control
//! registers), section 5 (bit timing, the CNF1-CNF3 fields and the segment
//! rules of 5.3), section 4 (RXB0/RXB1, masks, filters, rollover), section 3
//! (TXB0-TXB2 and their TXP priority), section 6 (error counters and states),
//! section 7 (CANINTE/CANINTF) and section 10 (modes). Every constant below
//! was written from that text; none has been checked against a chip.
//!
//! The driver is the chip's logic only: it talks to the part through a
//! [`SpiCall`] (one instruction is one `transfer`, so the chip select drops at
//! the end of each, which is what completes an MCP2515 instruction) and reads
//! time from a [`Clock`] for its bounded waits. Which bus and chip select, the
//! oscillator and the interrupt line come from the device tree ([`Binding`],
//! the Linux `microchip,mcp2515` binding).
//!
//! Filters: the `Can` contract's filters are any number of `(id, mask)` pairs
//! that apply to both frame formats; the chip has two masks and six filters,
//! each for one format. The chip is programmed with a superset of what the
//! contract's filters accept ([`hw_filters`]) and the caller keeps the exact
//! match, so the chip drops most of the traffic and never a frame the contract
//! accepts. RXB0 takes standard frames, RXB1 extended ones; a full RXB0 rolls
//! over into RXB1.
//!
//! Transmit order: the chip sends the pending buffer with the highest TXP, and
//! of equal TXP the higher-numbered buffer. A frame's TXP comes from the top
//! bits of its arbitration field ([`tx_priority`]), so the chip's own queue
//! follows the bus's arbitration order, and a frame goes only into a buffer
//! numbered below every pending one of its TXP, so two frames of one
//! identifier never overtake each other.
//!
//! Joining the bus: the chip comes up listen-only at the configured rate. It
//! neither acknowledges nor transmits, so a wrong rate costs nothing on a bus
//! other nodes use. It goes to normal mode once it has received a frame
//! without error at that rate, or when a client sets the bitrate or asks it
//! to recover; until then a send answers `Listening`. While it listens every
//! frame is let through, so the first one proves the rate whatever the
//! filters keep.
//!
//! Bus-off: the chip rejoins the bus by itself after 128 sequences of 11
//! recessive bits. The contract says only `recover` rejoins, so on bus-off
//! the driver takes the chip to configuration mode, keeps it there and drops
//! the frames still queued in it.

use azos_devif::can::{Frame, FLAG_EXTENDED, FLAG_RTR};
use azos_devif::i2c::Bytes;
use azos_devif::{outcome, SpiCall};

/// The register map, the instruction encodings and the bit fields: the one
/// table every access below goes through.
pub mod map {
    // Instructions (Table 12-1).
    pub const INS_RESET: u8 = 0xC0;
    pub const INS_READ: u8 = 0x03;
    pub const INS_WRITE: u8 = 0x02;
    pub const INS_BIT_MODIFY: u8 = 0x05;
    pub const INS_READ_STATUS: u8 = 0xA0;
    pub const INS_RX_STATUS: u8 = 0xB0;
    /// `0x90 | n << 2`: read RXBn from SIDH; the RXnIF flag clears when the
    /// chip select rises.
    pub const INS_READ_RX: u8 = 0x90;
    /// `0x40 | n << 1`: load TXBn from SIDH.
    pub const INS_LOAD_TX: u8 = 0x40;
    /// `0x80 | 1 << n`: request to send TXBn.
    pub const INS_RTS: u8 = 0x80;

    // READ STATUS answer bits.
    pub const ST_RX0IF: u8 = 1 << 0;
    pub const ST_RX1IF: u8 = 1 << 1;
    /// TXBn's TXREQ is bit `2 + 2n`.
    pub const ST_TXREQ0: u8 = 1 << 2;

    // RX STATUS answer fields.
    pub const RXS_MSG_SHIFT: u8 = 6;
    pub const RXS_TYPE_SHIFT: u8 = 3;
    pub const RXS_FILTER_MASK: u8 = 0x07;

    // Registers (Table 11-1). The filters and masks are four bytes each:
    // SIDH, SIDL, EID8, EID0.
    pub const RXF0: u8 = 0x00;
    pub const RXF1: u8 = 0x04;
    pub const RXF2: u8 = 0x08;
    pub const RXF3: u8 = 0x10;
    pub const RXF4: u8 = 0x14;
    pub const RXF5: u8 = 0x18;
    pub const CANSTAT: u8 = 0x0E;
    pub const CANCTRL: u8 = 0x0F;
    pub const TEC: u8 = 0x1C;
    pub const REC: u8 = 0x1D;
    pub const RXM0: u8 = 0x20;
    pub const RXM1: u8 = 0x24;
    pub const CNF3: u8 = 0x28;
    pub const CNF2: u8 = 0x29;
    pub const CNF1: u8 = 0x2A;
    pub const CANINTE: u8 = 0x2B;
    pub const CANINTF: u8 = 0x2C;
    pub const EFLG: u8 = 0x2D;
    /// TXBnCTRL is `0x30 + 0x10 * n`, its SIDH one above.
    pub const TXB0CTRL: u8 = 0x30;
    pub const TXB_STRIDE: u8 = 0x10;
    pub const RXB0CTRL: u8 = 0x60;
    pub const RXB1CTRL: u8 = 0x70;

    // CANCTRL / CANSTAT: REQOP and OPMOD in bits 7:5.
    pub const MODE_SHIFT: u8 = 5;
    pub const MODE_MASK: u8 = 0xE0;
    pub const MODE_NORMAL: u8 = 0b000;
    pub const MODE_SLEEP: u8 = 0b001;
    pub const MODE_LOOPBACK: u8 = 0b010;
    pub const MODE_LISTEN: u8 = 0b011;
    pub const MODE_CONFIG: u8 = 0b100;
    /// CANCTRL after a reset: configuration mode, CLKOUT on, divide by 8.
    pub const CANCTRL_RESET: u8 = 0x87;

    // CNF1: SJW in 7:6, BRP in 5:0. CNF2: BTLMODE, SAM, PHSEG1 in 5:3,
    // PRSEG in 2:0. CNF3: SOF, WAKFIL, PHSEG2 in 2:0. Each field holds the
    // length minus one.
    pub const CNF1_SJW_SHIFT: u8 = 6;
    pub const CNF2_BTLMODE: u8 = 1 << 7;
    pub const CNF2_PHSEG1_SHIFT: u8 = 3;

    // CANINTE / CANINTF.
    pub const INT_RX0: u8 = 1 << 0;
    pub const INT_RX1: u8 = 1 << 1;
    pub const INT_TX0: u8 = 1 << 2;
    pub const INT_TX1: u8 = 1 << 3;
    pub const INT_TX2: u8 = 1 << 4;
    pub const INT_ERR: u8 = 1 << 5;
    pub const INT_WAK: u8 = 1 << 6;
    pub const INT_MERR: u8 = 1 << 7;

    // EFLG.
    pub const EFLG_EWARN: u8 = 1 << 0;
    pub const EFLG_RXWAR: u8 = 1 << 1;
    pub const EFLG_TXWAR: u8 = 1 << 2;
    pub const EFLG_RXEP: u8 = 1 << 3;
    pub const EFLG_TXEP: u8 = 1 << 4;
    pub const EFLG_TXBO: u8 = 1 << 5;
    pub const EFLG_RX0OVR: u8 = 1 << 6;
    pub const EFLG_RX1OVR: u8 = 1 << 7;

    // TXBnCTRL: TXREQ, TXP in 1:0.
    pub const TXB_TXREQ: u8 = 1 << 3;
    pub const TXB_TXP_MASK: u8 = 0x03;

    // RXBnCTRL: RXM in 6:5 (0b11: masks and filters off, every frame), BUKT
    // (RXB0 rolls over into RXB1).
    pub const RXB_RXM_ANY: u8 = 0b11 << 5;
    pub const RXB_RXM_FILTERED: u8 = 0b00 << 5;
    pub const RXB0_BUKT: u8 = 1 << 2;

    // SIDL: SID2:0 in 7:5, SRR (a standard remote frame, received), IDE/EXIDE,
    // EID17:16 in 1:0. DLC: RTR in bit 6, the length in 3:0.
    pub const SIDL_SRR: u8 = 1 << 4;
    pub const SIDL_IDE: u8 = 1 << 3;
    pub const DLC_RTR: u8 = 1 << 6;
    pub const DLC_MASK: u8 = 0x0F;

    /// The oscillator range the part runs from, Hz.
    pub const OSC_MIN_HZ: u32 = 1_000_000;
    pub const OSC_MAX_HZ: u32 = 25_000_000;
    /// The fastest SPI clock the part takes, Hz.
    pub const SPI_MAX_HZ: u32 = 10_000_000;
    /// BRP: 1..=64. Bit-time segments (5.3): PropSeg 1..=8, PS1 1..=8,
    /// PropSeg + PS1 3..=16, PS2 2..=8; a bit is 6..=25 quanta.
    pub const BRP_MAX: u32 = 64;
    pub const SEG_MAX: u32 = 8;
    pub const TSEG1_MIN: u32 = 3;
    pub const TSEG1_MAX: u32 = 16;
    pub const PS2_MIN: u32 = 2;
    pub const TQ_MIN: u32 = 6;
    pub const TQ_MAX: u32 = 25;
    /// Bits a frame can take on the wire: 29-bit identifier, eight bytes,
    /// worst-case stuffing, the interframe space.
    pub const FRAME_BITS_MAX: u64 = 160;

    /// Hardware filters behind each mask: RXM0 has RXF0-1, RXM1 RXF2-5.
    pub const RXB0_FILTERS: usize = 2;
    pub const RXB1_FILTERS: usize = 4;
    pub const TX_BUFFERS: usize = 3;
    /// The bytes of a buffer from SIDH: four identifier bytes, DLC, data.
    pub const BUF_BYTES: usize = 13;
}

use map::*;

const STD_MAX: u32 = azos_devif::can::STD_ID_MAX;
const EXT_MAX: u32 = azos_devif::can::EXT_ID_MAX;

/// Microseconds since some fixed point, for the bounded waits.
pub trait Clock {
    fn now_us(&mut self) -> u64;
}

/// Why the chip did not do what was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A transfer failed: the bus, not the chip.
    Bus,
    /// What answers the chip select is not an MCP2515 out of reset.
    NotPresent,
    /// No oscillator rate, or one outside 1..=25 MHz.
    Oscillator,
    /// The bitrate cannot be made from the oscillator.
    Bitrate,
    /// The chip did not reach the requested mode in time.
    Mode,
    /// Every transmit buffer that may take the frame is pending.
    Busy,
    /// The chip is off the bus.
    BusOff,
    /// The chip listens for the bus's rate and has not joined yet.
    Listening,
}

/// The CNF1-CNF3 fields of one bit rate (5.3): `brp` 1..=64, the segments
/// in time quanta.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    pub brp: u32,
    pub prop: u32,
    pub ps1: u32,
    pub ps2: u32,
    pub sjw: u32,
}

impl Timing {
    /// Quanta per bit.
    pub fn quanta(&self) -> u32 {
        1 + self.prop + self.ps1 + self.ps2
    }

    /// Sample point, per mille of the bit.
    pub fn sample_permille(&self) -> u32 {
        (1 + self.prop + self.ps1) * 1000 / self.quanta()
    }

    /// CNF3, CNF2, CNF1: the order they sit in at 0x28..=0x2A.
    pub fn cnf(&self) -> [u8; 3] {
        let cnf1 = ((self.sjw - 1) as u8) << CNF1_SJW_SHIFT | (self.brp - 1) as u8;
        let cnf2 = CNF2_BTLMODE | ((self.ps1 - 1) as u8) << CNF2_PHSEG1_SHIFT | (self.prop - 1) as u8;
        #[cfg(not(feature = "mcp2515-timing-canary"))]
        let cnf3 = (self.ps2 - 1) as u8;
        #[cfg(feature = "mcp2515-timing-canary")]
        let cnf3 = self.ps2 as u8;
        [cnf3, cnf2, cnf1]
    }
}

/// The bit timing for `bitrate` from an `osc_hz` oscillator: an exact
/// divider (a quantum is `2 * brp / osc_hz`), the sample point nearest 87.5 %
/// (CiA 301), the most quanta among equals; `None` when no exact setting
/// exists.
pub fn timing(osc_hz: u32, bitrate: u32) -> Option<Timing> {
    if !(OSC_MIN_HZ..=OSC_MAX_HZ).contains(&osc_hz) || bitrate == 0 {
        return None;
    }
    let mut best: Option<(u32, Timing)> = None;
    for brp in 1..=BRP_MAX {
        let div = 2 * brp * bitrate;
        if osc_hz % div != 0 {
            continue;
        }
        let q = osc_hz / div;
        if !(TQ_MIN..=TQ_MAX).contains(&q) {
            continue;
        }
        let mut ps2 = ((q + 4) / 8).max(PS2_MIN);
        let mut tseg1 = q - 1 - ps2;
        if tseg1 > TSEG1_MAX {
            tseg1 = TSEG1_MAX;
            ps2 = q - 1 - tseg1;
        }
        if ps2 > SEG_MAX || tseg1 < TSEG1_MIN {
            continue;
        }
        let prop = tseg1.saturating_sub(SEG_MAX).max(1);
        let ps1 = tseg1 - prop;
        if !(1..=SEG_MAX).contains(&ps1) || ps1 + prop < ps2 {
            continue;
        }
        let t = Timing { brp, prop, ps1, ps2, sjw: 1 };
        let off = t.sample_permille().abs_diff(875);
        if best.map_or(true, |(o, b)| off < o || (off == o && q > b.quanta())) {
            best = Some((off, t));
        }
    }
    best.map(|(_, t)| t)
}

/// A frame's TXP: the top two bits of its 11-bit arbitration field
/// inverted, so a lower identifier is sent first.
pub fn tx_priority(f: &Frame) -> u8 {
    if cfg!(feature = "mcp2515-tx-priority-canary") {
        return 0;
    }
    let base = if f.flags & FLAG_EXTENDED != 0 { f.id >> 18 } else { f.id };
    3 - ((base >> 9) & 3) as u8
}

/// The four identifier bytes of a buffer, a filter or a mask.
fn id_bytes(id: u32, extended: bool) -> [u8; 4] {
    if extended {
        let sid = id >> 18;
        let eid = id & 0x3_FFFF;
        [(sid >> 3) as u8, ((sid & 7) as u8) << 5 | SIDL_IDE | (eid >> 16) as u8 & 3, (eid >> 8) as u8, eid as u8]
    } else {
        [(id >> 3) as u8, ((id & 7) as u8) << 5, 0, 0]
    }
}

/// A frame out of a buffer's 13 bytes from SIDH.
fn frame_of(b: &[u8; BUF_BYTES]) -> Frame {
    let sid = (b[0] as u32) << 3 | (b[1] >> 5) as u32;
    let extended = b[1] & SIDL_IDE != 0;
    let (id, rtr) = if extended {
        let eid = ((b[1] & 3) as u32) << 16 | (b[2] as u32) << 8 | b[3] as u32;
        (sid << 18 | eid, b[4] & DLC_RTR != 0)
    } else {
        (sid, b[1] & SIDL_SRR != 0)
    };
    let n = ((b[4] & DLC_MASK) as usize).min(8);
    let flags = if extended { FLAG_EXTENDED } else { 0 } | if rtr { FLAG_RTR } else { 0 };
    let mut f = Frame::new(id, flags, if rtr { &[] } else { &b[5..5 + n] });
    f.dlc = n as u32;
    f
}

/// One mask and up to `N` filters of one frame format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group<const N: usize> {
    pub mask: u32,
    pub ids: [u32; N],
}

/// What the chip's masks and filters are programmed with; `None` when the
/// contract has no filter and both buffers take every frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HwFilters {
    /// RXM0, RXF0-1: standard frames.
    pub std: Group<RXB0_FILTERS>,
    /// RXM1, RXF2-5: extended frames.
    pub ext: Group<RXB1_FILTERS>,
}

/// The widest `(mask, ids)` of one format whose filters accept every frame
/// one of `filters` accepts: the bits every mask keeps, the ids under that
/// mask, and while there are more distinct ids than filters, the highest bit
/// the ids differ in dropped from the mask. A format no filter can accept a
/// frame of still gets one exact filter: a hardware filter cannot refuse
/// everything, and the caller's match drops what it lets through.
fn group<const N: usize>(filters: &[(u32, u32)], width: u32) -> Group<N> {
    let usable = || filters.iter().filter(move |(id, mask)| id & mask & !width == 0);
    let mut mask = width;
    let mut any = false;
    for (_, m) in usable() {
        mask &= m;
        any = true;
    }
    if !any {
        return Group { mask: width, ids: [width; N] };
    }
    loop {
        let mut ids = [0u32; N];
        let mut n = 0usize;
        let mut differ = 0u32;
        for (id, _) in usable() {
            let v = id & mask;
            if ids[..n].contains(&v) {
                continue;
            }
            if n > 0 {
                differ |= v ^ ids[0];
            }
            if n < N {
                ids[n] = v;
            }
            n += 1;
        }
        if n <= N {
            for i in n..N {
                ids[i] = ids[0];
            }
            return Group { mask, ids };
        }
        let top = 31 - differ.leading_zeros();
        mask &= !(1 << top);
    }
}

/// The chip's filters for the contract's `filters` (each `(id, mask)`: an
/// identifier `x` passes when `x & mask == id & mask`).
pub fn hw_filters(filters: &[(u32, u32)]) -> Option<HwFilters> {
    if filters.is_empty() {
        return None;
    }
    Some(HwFilters { std: group(filters, STD_MAX), ext: group(filters, EXT_MAX) })
}

/// Counters the driver keeps and the chip's error state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Frames read out of the receive buffers.
    pub rx: u32,
    /// Frames handed to a transmit buffer.
    pub tx: u32,
    /// Frames the chip lost because both receive buffers were full.
    pub overflow: u32,
    /// Bus-off events.
    pub bus_off: u32,
    /// The transmit and receive error counters at the last error interrupt.
    pub tec: u8,
    pub rec: u8,
    /// EFLG at the last service.
    pub eflg: u8,
}

impl Stats {
    pub fn tx_passive(&self) -> bool {
        self.eflg & EFLG_TXEP != 0
    }
    pub fn rx_passive(&self) -> bool {
        self.eflg & EFLG_RXEP != 0
    }
}

/// The chip on the bus, or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Active,
    BusOff,
}

/// What one service pass found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Serviced {
    pub received: u32,
    pub overflowed: u32,
    pub bus_off: bool,
}

/// One MCP2515.
pub struct Mcp2515<S: SpiCall, C: Clock> {
    spi: S,
    clock: C,
    osc_hz: u32,
    bitrate: u32,
    state: State,
    /// The chip is on the bus in normal mode (not listen-only).
    joined: bool,
    /// `recover` has asked the chip back on the bus and the chip has not yet
    /// cleared its bus-off flag: its own recovery sequence is running.
    recovering: bool,
    /// The TXP each transmit buffer holds.
    txp: [u8; TX_BUFFERS],
    filters: Option<HwFilters>,
    stats: Stats,
}

impl<S: SpiCall, C: Clock> Mcp2515<S, C> {
    /// Reset the chip, check that it is one, program `bitrate` and take it to
    /// normal mode with every frame let through.
    pub fn probe(spi: S, clock: C, osc_hz: u32, bitrate: u32) -> Result<Self, Error> {
        if !(OSC_MIN_HZ..=OSC_MAX_HZ).contains(&osc_hz) {
            return Err(Error::Oscillator);
        }
        let t = timing(osc_hz, bitrate).ok_or(Error::Bitrate)?;
        let mut chip = Mcp2515 {
            spi,
            clock,
            osc_hz,
            bitrate,
            state: State::Active,
            joined: false,
            recovering: false,
            txp: [0; TX_BUFFERS],
            filters: None,
            stats: Stats::default(),
        };
        #[cfg(not(feature = "mcp2515-no-reset-canary"))]
        chip.xfer(&mut [INS_RESET])?;
        chip.wait_mode(MODE_CONFIG).map_err(|_| Error::NotPresent)?;
        #[cfg(not(feature = "mcp2515-identity-canary"))]
        if chip.read::<1>(CANCTRL)?[0] != CANCTRL_RESET {
            return Err(Error::NotPresent);
        }
        chip.configure(&t)?;
        if cfg!(feature = "mcp2515-join-blind-canary") {
            chip.join()?;
        } else {
            chip.set_mode(MODE_LISTEN)?;
        }
        Ok(chip)
    }

    pub fn into_parts(self) -> (S, C) {
        (self.spi, self.clock)
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// On the bus in normal mode; `false` while it listens for the rate.
    pub fn joined(&self) -> bool {
        self.joined
    }

    /// The mode the chip runs in outside a reconfiguration.
    fn run_mode(&self) -> u8 {
        if self.joined { MODE_NORMAL } else { MODE_LISTEN }
    }

    /// Leave listen-only mode: the filters take effect and the chip
    /// acknowledges and transmits.
    fn join(&mut self) -> Result<(), Error> {
        self.joined = true;
        let r = self.program_rx_mode().and_then(|()| self.set_mode(MODE_NORMAL));
        if r.is_err() {
            self.joined = false;
        }
        r
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    pub fn bitrate(&self) -> u32 {
        self.bitrate
    }

    pub fn osc_hz(&self) -> u32 {
        self.osc_hz
    }

    /// One instruction: `buf` goes out and is overwritten with what came in.
    fn xfer(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        let got = outcome::served(self.spi.transfer(Bytes::from_slice(buf))).map_err(|_| Error::Bus)?;
        if got.copy_to(buf) != buf.len() {
            return Err(Error::Bus);
        }
        Ok(())
    }

    fn read<const N: usize>(&mut self, addr: u8) -> Result<[u8; N], Error> {
        let mut b = [0u8; 34];
        b[0] = INS_READ;
        b[1] = addr;
        self.xfer(&mut b[..2 + N])?;
        let mut out = [0u8; N];
        out.copy_from_slice(&b[2..2 + N]);
        Ok(out)
    }

    fn write(&mut self, addr: u8, data: &[u8]) -> Result<(), Error> {
        let mut b = [0u8; 34];
        b[0] = INS_WRITE;
        b[1] = addr;
        b[2..2 + data.len()].copy_from_slice(data);
        self.xfer(&mut b[..2 + data.len()])
    }

    fn modify(&mut self, addr: u8, mask: u8, data: u8) -> Result<(), Error> {
        self.xfer(&mut [INS_BIT_MODIFY, addr, mask, data])
    }

    /// READ STATUS: the receive and transmit flags and the TXREQ bits.
    pub fn read_status(&mut self) -> Result<u8, Error> {
        let mut b = [INS_READ_STATUS, 0];
        self.xfer(&mut b)?;
        Ok(b[1])
    }

    /// RX STATUS: which buffers hold a frame (bits 7:6), its format (4:3)
    /// and the filter it matched (2:0).
    pub fn rx_status(&mut self) -> Result<u8, Error> {
        let mut b = [INS_RX_STATUS, 0];
        self.xfer(&mut b)?;
        Ok(b[1])
    }

    /// The longest a mode change waits: the chip finishes the frame on the
    /// wire first, so two frames at the bitrate and a millisecond.
    fn mode_wait_us(&self) -> u64 {
        2 * FRAME_BITS_MAX * 1_000_000 / self.bitrate.max(1) as u64 + 1000
    }

    fn wait_mode(&mut self, mode: u8) -> Result<(), Error> {
        let until = self.clock.now_us() + self.mode_wait_us();
        loop {
            if self.read::<1>(CANSTAT)?[0] >> MODE_SHIFT == mode {
                return Ok(());
            }
            if self.clock.now_us() > until {
                return Err(Error::Mode);
            }
        }
    }

    /// Request `mode` and wait for it. A request that does not land in
    /// time is taken back (REQOP set to the mode CANSTAT reports), so the chip
    /// does not change mode later behind the driver's back.
    fn set_mode(&mut self, mode: u8) -> Result<(), Error> {
        self.modify(CANCTRL, MODE_MASK, mode << MODE_SHIFT)?;
        let r = self.wait_mode(mode);
        if r.is_err() && !cfg!(feature = "mcp2515-mode-revert-canary") {
            let now = self.read::<1>(CANSTAT)?[0] & MODE_MASK;
            self.modify(CANCTRL, MODE_MASK, now)?;
        }
        r
    }

    /// Bit timing, interrupts, receive buffers and filters; the chip must be
    /// in configuration mode, the only mode CNF and the filters take writes in.
    fn configure(&mut self, t: &Timing) -> Result<(), Error> {
        let [c3, c2, c1] = t.cnf();
        self.write(CNF3, &[c3, c2, c1, INT_RX0 | INT_RX1 | INT_ERR])?;
        if !cfg!(feature = "mcp2515-identity-canary") && self.read::<3>(CNF3)? != [c3, c2, c1] {
            return Err(Error::NotPresent);
        }
        self.program_filters()
    }

    /// RXB0/RXB1's mode: every frame while listening or with no filter,
    /// else the masks and filters.
    fn program_rx_mode(&mut self) -> Result<(), Error> {
        let rxm = if self.filters.is_some() && self.joined { RXB_RXM_FILTERED } else { RXB_RXM_ANY };
        self.write(RXB0CTRL, &[rxm | RXB0_BUKT])?;
        self.write(RXB1CTRL, &[rxm])
    }

    fn program_filters(&mut self) -> Result<(), Error> {
        match self.filters {
            None => self.program_rx_mode(),
            Some(h) => {
                #[cfg(not(feature = "mcp2515-std-data-canary"))]
                let std_mask = id_bytes(h.std.mask, false);
                #[cfg(feature = "mcp2515-std-data-canary")]
                let std_mask = {
                    let mut m = id_bytes(h.std.mask, false);
                    m[2] = 0xFF;
                    m[3] = 0xFF;
                    m
                };
                let mut ext_mask = id_bytes(h.ext.mask, true);
                ext_mask[1] &= !SIDL_IDE;
                self.write(RXM0, &[std_mask, ext_mask].concat_8())?;
                let f0 = id_bytes(h.std.ids[0], false);
                let f1 = id_bytes(h.std.ids[1], false);
                self.write(RXF0, &[f0, f1].concat_8())?;
                self.write(RXF2, &id_bytes(h.ext.ids[0], true))?;
                let f3 = id_bytes(h.ext.ids[1], true);
                let f4 = id_bytes(h.ext.ids[2], true);
                let f5 = id_bytes(h.ext.ids[3], true);
                let mut b = [0u8; 12];
                b[..4].copy_from_slice(&f3);
                b[4..8].copy_from_slice(&f4);
                b[8..].copy_from_slice(&f5);
                self.write(RXF3, &b)?;
                self.program_rx_mode()
            }
        }
    }

    /// Run `f` in configuration mode and go back to the mode it ran in. The chip is
    /// off the bus meanwhile: frames on the wire are not received. The chip
    /// enters configuration mode only once its pending transmissions are
    /// done; `Mode` when they outlast the wait, and nothing was changed.
    fn in_config(&mut self, f: impl FnOnce(&mut Self) -> Result<(), Error>) -> Result<(), Error> {
        if self.state == State::BusOff {
            return f(self);
        }
        self.set_mode(MODE_CONFIG)?;
        let r = f(self);
        self.set_mode(self.run_mode())?;
        r
    }

    /// Program a new bitrate. A client that sets it says it is the bus's, so
    /// a chip still listening joins.
    pub fn set_bitrate(&mut self, bitrate: u32) -> Result<(), Error> {
        let t = timing(self.osc_hz, bitrate).ok_or(Error::Bitrate)?;
        self.in_config(|c| c.configure(&t))?;
        self.bitrate = bitrate;
        if !self.joined && self.state == State::Active {
            self.join()?;
        }
        Ok(())
    }

    /// Program the chip's filters for the contract's (empty: every frame).
    pub fn set_filters(&mut self, filters: &[(u32, u32)]) -> Result<(), Error> {
        let h = hw_filters(filters);
        if h == self.filters {
            return Ok(());
        }
        let kept = core::mem::replace(&mut self.filters, h);
        let r = self.in_config(|c| c.program_filters());
        if r.is_err() {
            self.filters = kept;
        }
        r
    }

    /// The transmit buffer `f` goes into: free, and below every pending
    /// buffer of its TXP (the chip sends the higher-numbered of two equal
    /// ones first); the highest such, so the next frame of that TXP has room.
    fn pick_buffer(&self, status: u8, txp: u8) -> Option<usize> {
        let pending = |n: usize| status & (ST_TXREQ0 << (2 * n)) != 0;
        if cfg!(feature = "mcp2515-tx-order-canary") {
            return (0..TX_BUFFERS).find(|&n| !pending(n));
        }
        let floor = (0..TX_BUFFERS).find(|&n| pending(n) && self.txp[n] == txp).unwrap_or(TX_BUFFERS);
        (0..floor).rev().find(|&n| !pending(n))
    }

    /// Put `f` in a transmit buffer and ask the chip to send it: READ STATUS,
    /// a BIT MODIFY of TXP when the buffer holds another, LOAD TX BUFFER, RTS.
    pub fn send(&mut self, f: &Frame) -> Result<(), Error> {
        if self.state == State::BusOff {
            return Err(Error::BusOff);
        }
        if !self.joined {
            return Err(Error::Listening);
        }
        let txp = tx_priority(f);
        let status = self.read_status()?;
        let n = self.pick_buffer(status, txp).ok_or(Error::Busy)?;
        if self.txp[n] != txp {
            self.modify(TXB0CTRL + TXB_STRIDE * n as u8, TXB_TXP_MASK, txp)?;
            self.txp[n] = txp;
        }
        let ext = f.flags & FLAG_EXTENDED != 0;
        let rtr = f.flags & FLAG_RTR != 0;
        let mut b = [0u8; 1 + BUF_BYTES];
        b[0] = INS_LOAD_TX | (n as u8) << 1;
        b[1..5].copy_from_slice(&id_bytes(f.id, ext));
        b[5] = if rtr { DLC_RTR } else { 0 } | f.dlc.min(8) as u8;
        let mut data = [0u8; 8];
        f.copy_to(&mut data);
        b[6..].copy_from_slice(&data);
        self.xfer(&mut b)?;
        self.xfer(&mut [INS_RTS | 1 << n])?;
        self.stats.tx = self.stats.tx.wrapping_add(1);
        Ok(())
    }

    fn read_rx(&mut self, n: u8) -> Result<Frame, Error> {
        let mut b = [0u8; 1 + BUF_BYTES];
        b[0] = INS_READ_RX | n << 2;
        self.xfer(&mut b)?;
        let mut body = [0u8; BUF_BYTES];
        body.copy_from_slice(&b[1..]);
        Ok(frame_of(&body))
    }

    /// One pass over the chip: read the flags, hand every received frame to
    /// `sink` (RXB0 first: with rollover it holds the older), clear what was
    /// handled, count overflows, read the error counters on an error, and
    /// take the chip off the bus at bus-off.
    pub fn service(&mut self, sink: &mut dyn FnMut(Frame)) -> Result<Serviced, Error> {
        let mut done = Serviced::default();
        let [intf, eflg] = self.read::<2>(CANINTF)?;
        let mut rx = intf & (INT_RX0 | INT_RX1);
        if rx & INT_RX0 != 0 {
            sink(self.read_rx(0)?);
            done.received += 1;
            // A frame that arrived while RXB0 was full rolled over into RXB1
            // and is older than anything RXB0 takes from now on: read it in
            // this pass, before RXB0 can be refilled and read first.
            if rx & INT_RX1 == 0 && !cfg!(feature = "mcp2515-rx-order-canary") {
                rx |= self.read::<1>(CANINTF)?[0] & INT_RX1;
            }
        }
        if rx & INT_RX1 != 0 {
            sink(self.read_rx(1)?);
            done.received += 1;
        }
        self.stats.rx = self.stats.rx.wrapping_add(done.received);
        let clear = intf & (INT_TX0 | INT_TX1 | INT_TX2 | INT_ERR | INT_WAK | INT_MERR);
        if clear != 0 {
            self.modify(CANINTF, clear, 0)?;
        }
        let ovr = eflg & (EFLG_RX0OVR | EFLG_RX1OVR);
        if ovr != 0 {
            done.overflowed = ovr.count_ones();
            self.stats.overflow = self.stats.overflow.wrapping_add(done.overflowed);
            #[cfg(not(feature = "mcp2515-overflow-canary"))]
            self.modify(EFLG, ovr, 0)?;
        }
        self.stats.eflg = eflg & !(EFLG_RX0OVR | EFLG_RX1OVR);
        #[cfg(not(feature = "mcp2515-error-count-canary"))]
        if intf & INT_ERR != 0 || eflg != 0 {
            let [tec, rec] = self.read::<2>(TEC)?;
            self.stats.tec = tec;
            self.stats.rec = rec;
        }
        if !self.joined && done.received > 0 && intf & INT_MERR == 0 {
            self.join()?;
        }
        if eflg & EFLG_TXBO == 0 {
            self.recovering = false;
        } else if !self.recovering && self.state == State::Active {
            #[cfg(not(feature = "mcp2515-bus-off-canary"))]
            {
                // A frame queued before bus-off is stale by the time the bus
                // is back: it is dropped, not sent after `recover`. First, as
                // the chip leaves normal mode only with nothing pending.
                for n in 0..TX_BUFFERS as u8 {
                    self.modify(TXB0CTRL + TXB_STRIDE * n, TXB_TXREQ, 0)?;
                }
                self.set_mode(MODE_CONFIG)?;
                self.state = State::BusOff;
                self.stats.bus_off = self.stats.bus_off.wrapping_add(1);
                done.bus_off = true;
            }
        }
        Ok(done)
    }

    /// Bring the chip back to normal mode after bus-off. It rejoins the bus
    /// once its own recovery sequence (128 times 11 recessive bits) is done.
    /// A chip still listening joins the bus: the client vouches for the rate.
    pub fn recover(&mut self) -> Result<(), Error> {
        if self.state == State::Active {
            return if self.joined { Ok(()) } else { self.join() };
        }
        self.joined = true;
        self.set_mode(MODE_NORMAL)?;
        self.state = State::Active;
        self.recovering = true;
        Ok(())
    }
}

/// Two 4-byte register groups as one 8-byte write.
trait Concat8 {
    fn concat_8(&self) -> [u8; 8];
}

impl Concat8 for [[u8; 4]; 2] {
    fn concat_8(&self) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&self[0]);
        b[4..].copy_from_slice(&self[1]);
        b
    }
}

/// The chip's interrupt output, active low, read through the `Gpio`
/// interface of the pin it is wired to.
pub struct IntLine<G: azos_devif::GpioCall> {
    pin: G,
}

impl<G: azos_devif::GpioCall> IntLine<G> {
    pub fn new(pin: G) -> Self {
        IntLine { pin }
    }

    /// Is the chip asking for service? `None` when the pin cannot be read
    /// (the caller then services anyway).
    pub fn asserted(&mut self) -> Option<bool> {
        let low = if cfg!(feature = "mcp2515-int-polarity-canary") { 1 } else { 0 };
        outcome::served(self.pin.read()).ok().map(|level| level == low)
    }
}

/// What the device tree says of one MCP2515 (the Linux binding,
/// `Documentation/devicetree/bindings/net/can/microchip,mcp251x.yaml`):
/// `reg` is the chip select, `clocks` (or a `clock-frequency` of its own) the
/// oscillator, `spi-max-frequency` the SPI clock, `interrupts` the INT line
/// on its `interrupt-parent`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Binding {
    pub cs: u32,
    /// The oscillator, Hz; 0 when the tree gives none (the chip is not
    /// started: a guessed rate puts error frames on a live bus).
    pub osc_hz: u32,
    /// The SPI clock: the node's `spi-max-frequency` capped at the part's
    /// 10 MHz.
    pub spi_hz: u32,
    /// The INT line: the interrupt parent and the specifier; `None` when
    /// the node names no parent of its own (the chip is then polled).
    pub int: Option<IntSpec>,
}

/// An interrupt specifier: the parent's phandle and up to three cells (as
/// many as the parent's `#interrupt-cells` says; the caller reads that).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IntSpec {
    pub parent: u32,
    pub cells: [u32; 3],
    pub n: usize,
}

impl IntSpec {
    fn of(parent: u32, v: &[u8]) -> Option<IntSpec> {
        let mut spec = IntSpec { parent, ..IntSpec::default() };
        for (i, c) in v.chunks_exact(4).take(3).enumerate() {
            spec.cells[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
            spec.n = i + 1;
        }
        (spec.n > 0).then_some(spec)
    }
}

impl Binding {
    /// Read the binding from the node's properties (`prop`) and a reader of
    /// another node's `clock-frequency` by phandle (`clock_rate`).
    pub fn decode<'a>(
        prop: impl Fn(&str) -> Option<&'a [u8]>, clock_rate: impl Fn(u32) -> Option<u32>,
    ) -> Option<Binding> {
        let cell = |v: &[u8], i: usize| -> Option<u32> {
            v.get(4 * i..4 * i + 4).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
        };
        let cs = cell(prop("reg")?, 0)?;
        let own = prop("clock-frequency").and_then(|v| cell(v, 0));
        let from_clock = prop("clocks").and_then(|v| cell(v, 0)).and_then(&clock_rate);
        #[cfg(feature = "mcp2515-osc-default-canary")]
        let osc_hz = from_clock.or(own).unwrap_or(16_000_000);
        #[cfg(not(feature = "mcp2515-osc-default-canary"))]
        let osc_hz = from_clock.or(own).unwrap_or(0);
        let spi_hz = prop("spi-max-frequency").and_then(|v| cell(v, 0)).unwrap_or(SPI_MAX_HZ).min(SPI_MAX_HZ);
        let int = match prop("interrupts-extended") {
            Some(v) => cell(v, 0).and_then(|p| IntSpec::of(p, v.get(4..)?)),
            None => prop("interrupt-parent")
                .and_then(|p| cell(p, 0))
                .and_then(|p| IntSpec::of(p, prop("interrupts")?)),
        };
        Some(Binding { cs, osc_hz, spi_hz, int })
    }
}

/// The compatibles the driver takes: the MCP2515 and the MCP25625 (the same
/// controller with a transceiver in the package).
pub const COMPATIBLES: [&str; 2] = ["microchip,mcp2515", "microchip,mcp25625"];
