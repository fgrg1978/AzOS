// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The real-time clock of UEFI runtime services (`GetTime`, `SetTime`, `GetWakeupTime`, `SetWakeupTime`), for machines whose firmware
//! owns the chip and describes no RTC register block (ACPI arm64 and riscv64 servers).
//! The code that enters firmware is the host's ([`Firmware`]): it runs the call isolated, with a time bound, and says [`Fault::Timeout`]
//! when the bound ran out. Here a timeout, or [`Efi`]'s `max_faults` device errors in a row, stops every later call: firmware that
//! hung or failed is not entered again. A call the firmware's `RuntimeServicesSupported` mask does not list is not made.
//! `EFI_TIME` carries local time and the zone as minutes `TimeZone` with local = UTC - `TimeZone`; `0x07ff` is "unspecified" and is
//! read as UTC, which is how this driver writes. A time in daylight saving (`IN_DAYLIGHT`) with a zone is refused as [`Error::Lost`].

use crate::civil::DateTime;
use crate::{Alarm, Error, Rtc};

/// `EFI_UNSPECIFIED_TIMEZONE`.
pub const UNSPECIFIED_TIMEZONE: i16 = 0x07ff;
/// `EFI_TIME.Daylight`: the time has been moved for daylight saving.
pub const IN_DAYLIGHT: u8 = 0x02;

/// `EFI_RT_PROPERTIES_TABLE.RuntimeServicesSupported` bits of the four calls.
pub const SUPPORTED_GET_TIME: u32 = 0x1;
pub const SUPPORTED_SET_TIME: u32 = 0x2;
pub const SUPPORTED_GET_WAKEUP: u32 = 0x4;
pub const SUPPORTED_SET_WAKEUP: u32 = 0x8;

/// `EFI_TIME` without its padding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EfiTime {
    /// 1900..=9999.
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub nanosecond: u32,
    /// -1440..=1440, or [`UNSPECIFIED_TIMEZONE`].
    pub timezone: i16,
    pub daylight: u8,
}

/// What a runtime call came back with, as far as this driver tells them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// `EFI_UNSUPPORTED` or `EFI_NOT_FOUND`: the firmware has no such clock.
    Unsupported,
    /// `EFI_DEVICE_ERROR` (and any status not listed here).
    Device,
    /// `EFI_INVALID_PARAMETER`: a time the firmware does not take.
    Invalid,
    /// The host's bound ran out before the call returned.
    Timeout,
}

/// The answer of `GetWakeupTime`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wakeup {
    pub enabled: bool,
    pub pending: bool,
    pub time: EfiTime,
}

/// The four runtime calls, each run by the host isolated and bounded in time.
pub trait Firmware {
    fn get_time(&mut self) -> Result<EfiTime, Fault>;
    fn set_time(&mut self, t: &EfiTime) -> Result<(), Fault>;
    fn get_wakeup(&mut self) -> Result<Wakeup, Fault>;
    /// `Some` enables the wakeup at that time, `None` disables it.
    fn set_wakeup(&mut self, t: Option<&EfiTime>) -> Result<(), Fault>;
}

pub struct Efi<F: Firmware> {
    fw: F,
    supported: u32,
    faults: u8,
    max_faults: u8,
    armed: bool,
}

impl<F: Firmware> Efi<F> {
    /// `supported` is the firmware's `RuntimeServicesSupported`; `max_faults` device errors in a row (at least 1) stop every call.
    pub fn new(fw: F, supported: u32, max_faults: u8) -> Self {
        Efi { fw, supported, faults: 0, max_faults: max_faults.max(1), armed: false }
    }

    /// Firmware that hung or kept failing: no call is made any more.
    pub fn stopped(&self) -> bool {
        self.faults >= self.max_faults
    }

    fn call<T>(&mut self, bit: u32, f: impl FnOnce(&mut F) -> Result<T, Fault>) -> Result<T, Error> {
        if self.stopped() {
            return Err(Error::Bus);
        }
        if self.supported & bit == 0 {
            return Err(Error::NoDevice);
        }
        match f(&mut self.fw) {
            Ok(v) => {
                self.faults = 0;
                Ok(v)
            }
            Err(Fault::Timeout) => {
                self.faults = if cfg!(feature = "rtc-efi-no-latch-canary") { 0 } else { self.max_faults };
                Err(Error::Bus)
            }
            Err(Fault::Device) => {
                self.faults = self.faults.saturating_add(1);
                Err(Error::Bus)
            }
            Err(Fault::Unsupported) => Err(Error::NoDevice),
            Err(Fault::Invalid) => Err(Error::Range),
        }
    }
}

/// UTC seconds of an `EFI_TIME`; a field outside its range is a clock that lost its time.
fn to_unix(t: &EfiTime) -> Result<u64, Error> {
    if t.nanosecond > 999_999_999 || !(1900..=9999).contains(&t.year) {
        return Err(Error::Lost);
    }
    let local = DateTime { year: t.year, month: t.month, day: t.day, hour: t.hour, min: t.minute, sec: t.second }
        .to_epoch()
        .ok_or(Error::Lost)?;
    match t.timezone {
        UNSPECIFIED_TIMEZONE => Ok(local),
        -1440..=1440 if t.daylight & IN_DAYLIGHT == 0 => {
            let sign = if cfg!(feature = "rtc-efi-zone-sign-canary") { -60 } else { 60 };
            local.checked_add_signed(t.timezone as i64 * sign).ok_or(Error::Lost)
        }
        _ => Err(Error::Lost),
    }
}

fn from_unix(unix_secs: u64) -> Result<EfiTime, Error> {
    let t = DateTime::from_epoch(unix_secs).ok_or(Error::Range)?;
    if t.year > 9999 {
        return Err(Error::Range);
    }
    Ok(EfiTime {
        year: t.year,
        month: t.month,
        day: t.day,
        hour: t.hour,
        minute: t.min,
        second: t.sec,
        nanosecond: 0,
        timezone: UNSPECIFIED_TIMEZONE,
        daylight: 0,
    })
}

impl<F: Firmware> Rtc for Efi<F> {
    fn name(&self) -> &'static str {
        "efi-rtc"
    }

    fn read(&mut self) -> Result<u64, Error> {
        let t = self.call(SUPPORTED_GET_TIME, |f| f.get_time())?;
        to_unix(&t)
    }

    fn set(&mut self, unix_secs: u64) -> Result<(), Error> {
        let t = from_unix(unix_secs)?;
        self.call(SUPPORTED_SET_TIME, |f| f.set_time(&t))
    }
}

impl<F: Firmware> Alarm for Efi<F> {
    fn set_alarm(&mut self, unix_secs: u64) -> Result<(), Error> {
        if unix_secs <= self.read()? {
            return Err(Error::Range);
        }
        let t = from_unix(unix_secs)?;
        self.call(SUPPORTED_SET_WAKEUP, |f| f.set_wakeup(Some(&t)))?;
        self.armed = true;
        Ok(())
    }

    fn clear_alarm(&mut self) -> Result<(), Error> {
        self.armed = false;
        self.call(SUPPORTED_SET_WAKEUP, |f| f.set_wakeup(None))
    }

    fn alarm_irq(&mut self) -> Result<bool, Error> {
        if !self.armed {
            return Ok(false);
        }
        let w = self.call(SUPPORTED_GET_WAKEUP, |f| f.get_wakeup())?;
        if !w.pending {
            return Ok(false);
        }
        self.clear_alarm()?;
        Ok(true)
    }
}
