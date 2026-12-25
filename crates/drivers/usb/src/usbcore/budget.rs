// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A port is `(root port, route)`, independent of slot. Each failure backs off ([`BACKOFF_US`], doubled). The [`BUDGET`]th in a row ignores the port for [`BAN_US`].
//! A device that comes up clears its failures. One its driver gave up on is reset fewer than [`STRIKES`] times within [`STRIKE_MEMORY_US`] ([`PortBudget::may_renew`]).
//! A class-driver give-up ([`PortBudget::strike`]) survives replug: the [`STRIKES`]th within [`STRIKE_MEMORY_US`] bans the same way.

pub const BUDGET: u8 = 3;
/// Delay after the first failure. Each further failure doubles it.
pub const BACKOFF_US: u64 = 1_000_000;
/// How long a port that used its budget or its strikes is ignored (`USB_FAULT_BAN_S`).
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
    /// Resets of a device whose driver gave up on it.
    renewals: u8,
    last_renewal_us: u64,
    used: bool,
}

impl Entry {
    const fn new(key: u64, used: bool) -> Entry {
        Entry { key, failures: 0, until_us: 0, strikes: 0, last_strike_us: 0, renewals: 0, last_renewal_us: 0, used }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    Retry,
    Ignored,
}

pub struct PortBudget {
    entries: [Entry; ENTRIES],
    /// Round-robin index for the canary victim choice.
    next: usize,
    /// Whether strikes count (Kconfig `USB_FAULT_BAN`).
    pub fault_ban: bool,
}

pub const fn key(root_port: u8, route: u32) -> u64 {
    (root_port as u64) << 32 | route as u64
}

impl PortBudget {
    pub const fn new() -> Self {
        Self { entries: [Entry::new(0, false); ENTRIES], next: 0, fault_ban: azos_limits::USB_FAULT_BAN }
    }

    fn find(&mut self, key: u64) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|e| e.used && e.key == key)
    }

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
                self.entries[i] = Entry::new(key, true);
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

    /// Table full: evict the soonest delay so a ban is not forgotten. The canary build walks round robin.
    fn victim(&mut self) -> usize {
        if cfg!(feature = "canary-budget-round-robin") {
            let i = self.next;
            self.next = (self.next + 1) % ENTRIES;
            return i;
        }
        (0..ENTRIES).min_by_key(|&i| self.entries[i].until_us).unwrap_or(0)
    }

    /// Forget failures on ports below the hub at `root_port` / `hub_route`, `tier` hubs down.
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

    /// The device came up, then broke its class driver's contract.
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

    /// Whether a device whose driver gave up on it may be reset once more, which is counted.
    pub fn may_renew(&mut self, key: u64, now_us: u64) -> bool {
        let at = self.entry_for(key);
        let e = &mut self.entries[at];
        if now_us.saturating_sub(e.last_renewal_us) > STRIKE_MEMORY_US {
            e.renewals = 0;
        }
        if e.renewals.saturating_add(1) >= STRIKES {
            return false;
        }
        e.renewals += 1;
        e.last_renewal_us = now_us;
        true
    }

    pub fn succeeded(&mut self, key: u64) {
        let keep_strikes = !cfg!(feature = "canary-strike-cleared-on-success");
        if let Some(e) = self.find(key) {
            if keep_strikes && (e.strikes > 0 || e.renewals > 0) {
                e.failures = 0;
                e.until_us = 0;
            } else {
                e.used = false;
            }
        }
    }
}
