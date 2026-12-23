// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]
//! UTC seconds since 1970-01-01. A sub-second is dropped on read and written as zero.
//! Goldfish (`google,goldfish-rtc`, QEMU virt, riscv64) counts 64-bit nanoseconds.
//! PL031 (`arm,pl031`, QEMU virt, aarch64) counts 32-bit seconds.
//! MC146818 (PC, BCD or binary) and PCF8563 (I2C, BCD) go through [`civil`].
//! [`Error::Lost`] is a chip that knows its time is gone. A valid wrong time is returned as read.
//! `RTC_FLOOR_YEAR` is applied by the boot step, not here.
//! An [`Alarm`] fires once, at a whole second strictly after the chip's present time; a time in the past, or farther than the chip can express, is [`Error::Range`].
//! Both placements share one generated source (`DRV_RTC_PLACEMENT`); the ring-3 host carries [`SOURCE_MARKER`].

include!(concat!(env!("OUT_DIR"), "/chip_source.rs"));

pub mod civil;
pub mod efi;
pub mod goldfish;
pub mod mc146818;
pub mod pcf8563;
pub mod pl031;

/// Why a read or a set failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The chip says its time is gone (power lost, oscillator stopped, not a date), or has none.
    Lost,
    /// The transfer did not finish, or the chip never settled.
    Bus,
    /// Before 1970, past the chip's last year, or a calendar chip outside 2000..=2099.
    Range,
    /// The window answers, but not as this chip.
    NoDevice,
}

/// Read and set UTC seconds since 1970-01-01.
pub trait Rtc {
    /// Shown on the boot line.
    fn name(&self) -> &'static str;
    /// UTC seconds since 1970-01-01.
    fn read(&mut self) -> Result<u64, Error>;
    /// The chip counts on from the instant of the write.
    fn set(&mut self, unix_secs: u64) -> Result<(), Error>;
}

/// A one-shot wake alarm on the chip that holds the time.
pub trait Alarm: Rtc {
    /// Fire once at `unix_secs`, replacing an armed alarm.
    fn set_alarm(&mut self, unix_secs: u64) -> Result<(), Error>;
    /// Disarm and drop an interrupt not yet taken.
    fn clear_alarm(&mut self) -> Result<(), Error>;
    /// Whether the armed alarm fired; true once per alarm, and it acknowledges the chip's interrupt.
    fn alarm_irq(&mut self) -> Result<bool, Error>;
}

/// Nanoseconds in a second.
pub const NS_PER_SEC: u64 = 1_000_000_000;
