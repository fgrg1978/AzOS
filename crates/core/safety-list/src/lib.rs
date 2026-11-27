// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Facts a ring-3 host is checked against, with no dependency on the topology.
#![no_std]
#![forbid(unsafe_code)]

include!(concat!(env!("OUT_DIR"), "/safety_read.rs"));

/// Kernel only. The list is the `# safety-read:` lines, so no row can say otherwise.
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

#[derive(Clone, Copy, Debug)]
pub struct DriverRow {
    pub driver: &'static str,
    pub row: &'static [u8],
}

pub const BUZZER: DriverRow = DriverRow { driver: "BUZZER", row: b"BUZZDRV.ELF" };

pub const RTC: DriverRow = DriverRow { driver: "RTC", row: b"RTCDRV.ELF" };

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Host {
    Kernel = 1,
    Ring3 = 2,
}

impl Host {
    pub fn from_bytes(v: &[u8]) -> Option<Self> {
        match v {
            b"kernel" => Some(Host::Kernel),
            b"ring3" => Some(Host::Ring3),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Host::Kernel => "kernel",
            Host::Ring3 => "ring3",
        }
    }

    pub const fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(Host::Kernel),
            2 => Some(Host::Ring3),
            _ => None,
        }
    }

    pub const fn other(self) -> Self {
        match self {
            Host::Kernel => Host::Ring3,
            Host::Ring3 => Host::Kernel,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PlaceSpec {
    pub host: Host,
    /// Restart on the other host with no state transfer.
    pub stateless: bool,
    /// 0 for none. What a call is admitted against, and what a move into the kernel is judged by.
    pub call_budget_us: u32,
    /// 0 for none. Time one call may spend on the caller's reservation. Separate from `call_budget_us`, which drives placement.
    pub donate_budget_us: u32,
}

impl PlaceSpec {
    /// A row that declares nothing: ring 3, fixed there.
    pub const DEFAULT: PlaceSpec = PlaceSpec { host: Host::Ring3, stateless: false, call_budget_us: 0, donate_budget_us: 0 };

    pub const fn is_default(&self) -> bool {
        matches!(self.host, Host::Ring3) && !self.stateless && self.call_budget_us == 0 && self.donate_budget_us == 0
    }

    pub const fn elastic(&self) -> bool {
        self.stateless
    }
}

