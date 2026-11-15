// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The drivers a safety decision reads, and the placement record of a driver
//! with a host on each side: the facts a ring-3 host is checked against at
//! compile time, with no other dependency, so a ring-3 driver links this and
//! nothing of the topology or its trust anchor. `azos_topology::placement`
//! re-exports it.
#![no_std]
#![forbid(unsafe_code)]

include!(concat!(env!("OUT_DIR"), "/safety_read.rs"));

/// Is `driver` (its `DRV_<NAME>` name) one a safety decision reads? Those run
/// in the kernel only: the list is the `# safety-read:` lines of
/// config/subsys/Kconfig.drivers, compiled in by build.rs, so no row can say
/// otherwise.
pub const fn safety_read(driver: &str) -> bool {
    let mut i = 0;
    while i < SAFETY_READ.len() {
        if bytes_eq(SAFETY_READ[i].as_bytes(), driver.as_bytes()) {
            return true;
        }
        i += 1;
    }
    false
}

const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// A driver with a host on each side, and the topology row the kernel reads
/// its placement from.
#[derive(Clone, Copy, Debug)]
pub struct DriverRow {
    /// The driver's `DRV_<NAME>` name (its Kconfig placement choice).
    pub driver: &'static str,
    /// The row: the name of its ring-3 host's image.
    pub row: &'static [u8],
}

/// The piezo buzzer (`DRV_BUZZER_PLACEMENT`).
pub const BUZZER: DriverRow = DriverRow { driver: "BUZZER", row: b"BUZZDRV.ELF" };

/// The real-time clock (`DRV_RTC_PLACEMENT`).
pub const RTC: DriverRow = DriverRow { driver: "RTC", row: b"RTCDRV.ELF" };

/// Where a driver runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Host {
    /// In the kernel: called directly, no message, no task switch.
    Kernel = 1,
    /// In a ring-3 program that serves the interface on an endpoint.
    Ring3 = 2,
}

impl Host {
    /// The row value: `"kernel"`, `"ring3"`.
    pub fn from_bytes(v: &[u8]) -> Option<Self> {
        match v {
            b"kernel" => Some(Host::Kernel),
            b"ring3" => Some(Host::Ring3),
            _ => None,
        }
    }

    /// The row value [`Host::from_bytes`] reads back.
    pub const fn as_str(self) -> &'static str {
        match self {
            Host::Kernel => "kernel",
            Host::Ring3 => "ring3",
        }
    }

    /// The host a record's `move` word names (1 = kernel, 2 = ring 3).
    pub const fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(Host::Kernel),
            2 => Some(Host::Ring3),
            _ => None,
        }
    }

    /// The other host.
    pub const fn other(self) -> Self {
        match self {
            Host::Kernel => Host::Ring3,
            Host::Ring3 => Host::Kernel,
        }
    }
}

/// A row's placement attributes (format 6): where it starts, whether it may
/// move, and the call budget a move to the kernel is admitted against.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PlaceSpec {
    /// `place = ...`: the host the driver starts in.
    pub host: Host,
    /// `stateless = true`: the driver can be restarted on the other host
    /// with no state transfer.
    pub stateless: bool,
    /// `call_budget_us = N`: 0 for none. What a call is admitted against and what a
    /// move into the kernel is judged by.
    pub call_budget_us: u32,
    /// `donate_budget_us = N`: 0 for none. The time one call may spend on the caller's
    /// reservation before the scheduler stops the donation (Kconfig
    /// `IPC_CALL_BUDGET_ENFORCE`); separate from `call_budget_us`, which drives
    /// placement.
    pub donate_budget_us: u32,
}

impl PlaceSpec {
    /// What every row that declares nothing has: ring 3, fixed there.
    pub const DEFAULT: PlaceSpec = PlaceSpec { host: Host::Ring3, stateless: false, call_budget_us: 0, donate_budget_us: 0 };

    /// Does the row declare anything (so the emitter writes it)?
    pub const fn is_default(&self) -> bool {
        matches!(self.host, Host::Ring3) && !self.stateless && self.call_budget_us == 0 && self.donate_budget_us == 0
    }

    /// May the driver of this row move between hosts at run time?
    pub const fn elastic(&self) -> bool {
        self.stateless
    }
}

