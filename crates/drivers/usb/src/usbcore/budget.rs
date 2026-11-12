// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How many times a physical port may fail to bring a device up before it is
//! left alone for a while. Enumeration runs inside the host's service turn, so
//! a device or hub that never answers (or one that toggles its connection to
//! start the next attempt) must cost a bounded number of attempts, not every
//! turn.
//!
//! A port is named by its root port and the route string of the device below
//! it, which is the same whatever slot the device is given. Each failure
//! delays the next attempt ([`BACKOFF_US`], doubled per failure); the
//! [`BUDGET`]th failure in a row ignores the port for [`BAN_US`], after which
//! it gets a new budget. A device that comes up clears its port's failures.
//!
//! A device that comes up and then breaks its class driver's contract (a
//! keyboard that babbles until the driver gives up) is a strike against its
//! port ([`PortBudget::strike`]). Strikes survive the device coming up again:
//! the [`BUDGET`]th within [`STRIKE_MEMORY_US`] ignores the port for
//! [`BAN_US`], so unplugging and plugging back does not start over.

pub const BUDGET: u8 = 3;
/// The wait after the first failure; each further failure doubles it.
pub const BACKOFF_US: u64 = 1_000_000;
/// How long a port that used its budget or its strikes is ignored (Kconfig
/// `USB_FAULT_BAN_S`).
pub const BAN_US: u64 = if cfg!(feature = "canary-limits-fixed") { 30_000_000 } else { azos_limits::USB_FAULT_BAN_S as u64 * 1_000_000 };
/// How long a strike is remembered (Kconfig `USB_FAULT_WINDOW_S`).
pub const STRIKE_MEMORY_US: u64 =
    if cfg!(feature = "canary-limits-fixed") { 600_000_000 } else { azos_limits::USB_FAULT_WINDOW_S as u64 * 1_000_000 };
/// Strikes that ban a port (Kconfig `USB_FAULT_STRIKES`).
pub const STRIKES: u8 = if cfg!(feature = "canary-limits-fixed") { 3 } else { azos_limits::USB_FAULT_STRIKES as u8 };
const ENTRIES: usize = 16;

#[derive(Clone, Copy)]
struct Entry {
    key: u64,
    failures: u8,
    until_us: u64,
    strikes: u8,
    last_strike_us: u64,
    used: bool,
}

/// What a failure did to its port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    Retry,
    Ignored,
}

pub struct PortBudget {
    entries: [Entry; ENTRIES],
    /// Round-robin cursor of the canary victim choice.
    next: usize,
    /// Whether strikes count (Kconfig `USB_FAULT_BAN`).
    pub fault_ban: bool,
}

pub const fn key(root_port: u8, route: u32) -> u64 {
    (root_port as u64) << 32 | route as u64
}

impl PortBudget {
    pub const fn new() -> Self {
        Self { entries: [Entry { key: 0, failures: 0, until_us: 0, strikes: 0, last_strike_us: 0, used: false }; ENTRIES], next: 0, fault_ban: azos_limits::USB_FAULT_BAN }
    }

    fn find(&mut self, key: u64) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|e| e.used && e.key == key)
    }

    /// May the port be tried now?
    pub fn allowed(&mut self, key: u64, now_us: u64) -> bool {
        if cfg!(feature = "canary-port-no-budget") {
            return true;
        }
        let Some(e) = self.find(key) else { return true };
        if now_us < e.until_us {
            return false;
        }
        if e.failures >= BUDGET {
            e.failures = 0;
        }
        true
    }

    fn entry_for(&mut self, key: u64) -> usize {
        match self.entries.iter().position(|e| e.used && e.key == key) {
            Some(i) => i,
            None => {
                let i = self.entries.iter().position(|e| !e.used).unwrap_or_else(|| self.victim());
                self.entries[i] = Entry { key, failures: 0, until_us: 0, strikes: 0, last_strike_us: 0, used: true };
                i
            }
        }
    }

    pub fn failed(&mut self, key: u64, now_us: u64) -> Failed {
        let at = self.entry_for(key);
        let e = &mut self.entries[at];
        e.failures = e.failures.saturating_add(1);
        if e.failures >= BUDGET {
            e.until_us = now_us.saturating_add(BAN_US);
            Failed::Ignored
        } else {
            e.until_us = now_us.saturating_add(BACKOFF_US << (e.failures - 1));
            Failed::Retry
        }
    }

    /// The entry to replace when the table is full: the one whose delay ends
    /// first, so a port that is being ignored is never forgotten for a newer
    /// one. (Canary: round robin.)
    fn victim(&mut self) -> usize {
        if cfg!(feature = "canary-budget-round-robin") {
            let i = self.next;
            self.next = (self.next + 1) % ENTRIES;
            return i;
        }
        (0..ENTRIES).min_by_key(|&i| self.entries[i].until_us).unwrap_or(0)
    }

    /// The hub on root port `root_port` with route `hub_route`, `tier` hubs
    /// below the root, is gone: so are the failure records of the ports below it.
    pub fn clear_below(&mut self, root_port: u8, hub_route: u32, tier: u8) {
        if cfg!(feature = "canary-budget-keeps-children") {
            return;
        }
        let low = (1u64 << (4 * tier as u32)) - 1;
        for e in self.entries.iter_mut().filter(|e| e.used && (e.key >> 32) as u8 == root_port) {
            let route = e.key & 0xffff_ffff;
            if route & low == hub_route as u64 && route >> (4 * tier as u32) != 0 {
                e.used = false;
            }
        }
    }

    /// The device on the port came up and then broke its class driver's
    /// contract.
    pub fn strike(&mut self, key: u64, now_us: u64) -> Failed {
        if cfg!(feature = "canary-no-strike") {
            return Failed::Retry;
        }
        let at = self.entry_for(key);
        let e = &mut self.entries[at];
        if now_us.saturating_sub(e.last_strike_us) > STRIKE_MEMORY_US {
            e.strikes = 0;
        }
        e.strikes = e.strikes.saturating_add(1);
        e.last_strike_us = now_us;
        if e.strikes >= STRIKES {
            e.strikes = 0;
            e.failures = BUDGET;
            e.until_us = now_us.saturating_add(BAN_US);
            Failed::Ignored
        } else {
            Failed::Retry
        }
    }

    pub fn succeeded(&mut self, key: u64) {
        let keep_strikes = !cfg!(feature = "canary-strike-cleared-on-success");
        if let Some(e) = self.find(key) {
            if keep_strikes && e.strikes > 0 {
                e.failures = 0;
                e.until_us = 0;
            } else {
                e.used = false;
            }
        }
    }
}
