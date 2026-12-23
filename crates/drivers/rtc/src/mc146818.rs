// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! MC146818 CMOS clock on x86_64.
//! `UIP` (status A, bit 7) rises 244 us before an update; reads use bounded, matching snapshots.
//! Status B selects binary or BCD (`DM`) and 24-hour or 12-hour (`24H`) format.
//! Without an FADT CENTURY register, reads assume 20xx and writes leave the byte at 0x32 alone.
//! Invalid centuries read as 20; years outside 2000..=2099 return [`Error::Range`].
//! The alarm matches seconds, minutes and hours every day; with the FADT date-alarm registers ([`Mc146818::with_date_alarm`]) it also matches the day, and the month when that register exists. Without them an alarm farther than a day ahead is [`Error::Range`] and with a day register only, farther than 28 days.
//! `AF` (status C, bit 5) is the alarm flag. A read of status C clears every flag in it, the periodic and update ones too.
//! `VRT` (status D, bit 7) signals [`Error::Lost`]; a floating bus returns [`Error::NoDevice`].

use crate::civil::{bcd_to_bin, bin_to_bcd, DateTime};
use crate::{Alarm, Error, Rtc};
use azos_drvkit::PortIo;

/// Index port. Bit 7 of the index disables NMI on a PC; this driver never sets it.
pub const PORT_INDEX: u16 = 0x70;
/// Data port.
pub const PORT_DATA: u16 = 0x71;

const SEC: u8 = 0x00;
const MIN: u8 = 0x02;
const HOUR: u8 = 0x04;
const WDAY: u8 = 0x06;
const DAY: u8 = 0x07;
const MON: u8 = 0x08;
const YEAR: u8 = 0x09;
const ALARM_SEC: u8 = 0x01;
const ALARM_MIN: u8 = 0x03;
const ALARM_HOUR: u8 = 0x05;
const STATUS_A: u8 = 0x0a;
const STATUS_B: u8 = 0x0b;
const STATUS_C: u8 = 0x0c;
const STATUS_D: u8 = 0x0d;

/// Status A: an update is under way.
const A_UIP: u8 = 0x80;
/// Status A: divider 010 (32.768 kHz time base), the running oscillator.
const A_DIVIDER_RUN: u8 = 0x20;
/// Status B: `SET` stops updates so the time can be written.
const B_SET: u8 = 0x80;
/// Status B: alarm interrupt enable.
const B_AIE: u8 = 0x20;
/// Status C: the alarm fired.
const C_AF: u8 = 0x20;
/// Status B: 24-hour mode.
const B_24H: u8 = 0x02;
/// Status B: binary numbers, not BCD.
const B_BINARY: u8 = 0x04;
/// Status D: the battery is good.
const D_VRT: u8 = 0x80;

/// Snapshots tried before giving up on two that agree.
const SNAPSHOTS: u32 = 4;

pub struct Mc146818<P: PortIo> {
    p: P,
    century: Option<u8>,
    /// FADT `DAY_ALRM` and `MON_ALRM`: the registers of the date alarm.
    day_alarm: Option<u8>,
    mon_alarm: Option<u8>,
    /// Reads of status A spent waiting for `UIP` (Kconfig `RTC_UIP_POLLS`).
    uip_polls: u32,
}

/// One reading of the time registers, raw.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Snapshot {
    sec: u8,
    min: u8,
    hour: u8,
    day: u8,
    mon: u8,
    year: u8,
    century: u8,
}

impl<P: PortIo> Mc146818<P> {
    /// `century` comes from FADT; `None` assumes 20xx and skips century writes.
    /// Poll status A at most `uip_polls` times for the 244 us UIP window.
    pub fn new(p: P, century: Option<u8>, uip_polls: u32) -> Self {
        Mc146818 { p, century, day_alarm: None, mon_alarm: None, uip_polls }
    }

    /// The CMOS registers of the date alarm (FADT `DAY_ALRM`, `MON_ALRM`; `None` where the FADT says 0, and a month register without a day register is unused).
    pub fn with_date_alarm(mut self, day: Option<u8>, month: Option<u8>) -> Self {
        self.day_alarm = day;
        self.mon_alarm = day.and(month);
        self
    }

    fn rd(&mut self, reg: u8) -> u8 {
        self.p.outb(PORT_INDEX, reg);
        self.p.inb(PORT_DATA)
    }

    fn wr(&mut self, reg: u8, v: u8) {
        self.p.outb(PORT_INDEX, reg);
        self.p.outb(PORT_DATA, v);
    }

    // A stuck UIP must return a bus error instead of hanging boot.
    fn wait_not_updating(&mut self) -> Result<(), Error> {
        for _ in 0..self.uip_polls {
            if self.rd(STATUS_A) & A_UIP == 0 {
                return Ok(());
            }
        }
        Err(Error::Bus)
    }

    fn snapshot(&mut self) -> Snapshot {
        Snapshot {
            sec: self.rd(SEC),
            min: self.rd(MIN),
            hour: self.rd(HOUR),
            day: self.rd(DAY),
            mon: self.rd(MON),
            year: self.rd(YEAR),
            century: self.century.map_or(0, |r| self.rd(r)),
        }
    }
}

impl<P: PortIo> Rtc for Mc146818<P> {
    fn name(&self) -> &'static str {
        "mc146818"
    }

    fn read(&mut self) -> Result<u64, Error> {
        let d = self.rd(STATUS_D);
        // A floating bus reads `0xff`; a chip cannot return it because bit 6 is reserved zero.
        // On PC chipsets bits 5..0 are the date alarm and do not signal a fault.
        if d == 0xff {
            return Err(Error::NoDevice);
        }
        if d & D_VRT == 0 {
            return Err(Error::Lost);
        }
        let b = self.rd(STATUS_B);
        let mut raw = None;
        // Require matching snapshots to reject a read spanning the chip's register update.
        for _ in 0..SNAPSHOTS {
            self.wait_not_updating()?;
            let first = self.snapshot();
            let second = self.snapshot();
            if first == second {
                raw = Some(first);
                break;
            }
        }
        let s = raw.ok_or(Error::Bus)?;

        let num = |v: u8| -> Result<u8, Error> {
            if b & B_BINARY != 0 { Ok(v) } else { bcd_to_bin(v).ok_or(Error::Lost) }
        };
        let hour = if b & B_24H != 0 {
            num(s.hour)?
        } else {
            // 12-hour: 1..=12 in the low bits, PM in bit 7.
            let h = num(s.hour & 0x7f)?;
            (h % 12) + if s.hour & 0x80 != 0 { 12 } else { 0 }
        };
        let century = match self.century {
            Some(_) => match num(s.century) {
                Ok(c @ 19..=21) => c,
                _ => 20,
            },
            None => 20,
        };
        let t = DateTime {
            year: century as u16 * 100 + num(s.year)? as u16,
            month: num(s.mon)?,
            day: num(s.day)?,
            hour,
            min: num(s.min)?,
            sec: num(s.sec)?,
        };
        t.to_epoch().ok_or(Error::Lost)
    }

    // Keep firmware's number format but write 24-hour time. Select divider 010
    // to start the oscillator if firmware left it stopped.
    fn set(&mut self, unix_secs: u64) -> Result<(), Error> {
        let t = DateTime::from_epoch(unix_secs).ok_or(Error::Range)?;
        if !(2000..=2099).contains(&t.year) {
            return Err(Error::Range);
        }
        let b = self.rd(STATUS_B);
        let enc = |v: u8| if b & B_BINARY != 0 { v } else { bin_to_bcd(v) };
        let a = self.rd(STATUS_A);
        self.wr(STATUS_A, (a & 0x0f) | A_DIVIDER_RUN);
        self.wr(STATUS_B, b | B_SET | B_24H);
        self.wr(SEC, enc(t.sec));
        self.wr(MIN, enc(t.min));
        self.wr(HOUR, enc(t.hour));
        // Sunday is 1 in this chip.
        self.wr(WDAY, t.weekday() + 1);
        self.wr(DAY, enc(t.day));
        self.wr(MON, enc(t.month));
        self.wr(YEAR, enc((t.year % 100) as u8));
        if let Some(r) = self.century {
            self.wr(r, enc((t.year / 100) as u8));
        }
        // Clearing `SET` restarts the divider chain; the new second starts within half a second.
        self.wr(STATUS_B, (b | B_24H) & !B_SET);
        Ok(())
    }
}

impl<P: PortIo> Alarm for Mc146818<P> {
    fn set_alarm(&mut self, unix_secs: u64) -> Result<(), Error> {
        let now = self.read()?;
        let horizon = match (self.day_alarm, self.mon_alarm) {
            (None, _) => 86_400,
            (Some(_), None) => 28 * 86_400,
            (Some(_), Some(_)) => 365 * 86_400,
        };
        if unix_secs <= now || (unix_secs - now >= horizon && !cfg!(feature = "rtc-alarm-wraps-canary")) {
            return Err(Error::Range);
        }
        let t = DateTime::from_epoch(unix_secs).ok_or(Error::Range)?;
        let b = self.rd(STATUS_B);
        let enc = |v: u8| if b & B_BINARY != 0 { v } else { bin_to_bcd(v) };
        let hour = if b & B_24H != 0 {
            enc(t.hour)
        } else {
            enc(if t.hour % 12 == 0 { 12 } else { t.hour % 12 }) | if t.hour >= 12 { 0x80 } else { 0 }
        };
        self.wr(STATUS_B, b & !B_AIE);
        self.wr(ALARM_SEC, enc(t.sec));
        self.wr(ALARM_MIN, enc(t.min));
        self.wr(ALARM_HOUR, hour);
        if let Some(r) = self.day_alarm {
            self.wr(r, enc(t.day));
        }
        if let Some(r) = self.mon_alarm {
            self.wr(r, enc(t.month));
        }
        if !cfg!(feature = "rtc-cmos-stale-flag-canary") {
            let _ = self.rd(STATUS_C);
        }
        self.wr(STATUS_B, b | B_AIE);
        Ok(())
    }

    fn clear_alarm(&mut self) -> Result<(), Error> {
        let b = self.rd(STATUS_B);
        self.wr(STATUS_B, b & !B_AIE);
        let _ = self.rd(STATUS_C);
        Ok(())
    }

    fn alarm_irq(&mut self) -> Result<bool, Error> {
        let c = self.rd(STATUS_C);
        if c == 0xff {
            return Err(Error::NoDevice);
        }
        // The flag rises at every match of the alarm registers, armed or not: only an enabled alarm counts.
        Ok(c & C_AF != 0 && self.rd(STATUS_B) & B_AIE != 0)
    }
}
