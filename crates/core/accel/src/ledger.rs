// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Admission: what a Domain may hold of a device.
//!
//! A reservation is device memory and a share of its time per period. The
//! Domain's cap is checked before the device's room. A refusal is an
//! `accel-admission` record in the packing the inference broker uses. What a
//! job costs afterwards is metered against the share by [`Slice`].

use crate::job::JobError;
use azos_decision::{ProvenanceRecord, Rule, Verdict};

/// Why a reservation was refused; 1, 2 and 5 are the broker's. The unit of
/// the need and the room follows the reason (KiB, or microseconds).
pub mod reason {
    pub const NO_BACKEND: u32 = 1;
    pub const DEVICE_MEMORY: u32 = 2;
    pub const CONTEXTS: u32 = 5;
    pub const DEVICE_TIME: u32 = 6;
    pub const DOMAIN_MEMORY: u32 = 7;
    pub const DOMAIN_TIME: u32 = 8;
    /// The arena is not the size the context reserved.
    pub const ARENA: u32 = 9;
}

/// The numbers a ledger is built with.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub device_mem_bytes: u64,
    pub period_us: u32,
    pub domain_mem_bytes: u64,
    pub domain_slice_us: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub domain: u32,
    pub mem_bytes: u64,
    pub slice_us: u32,
}

/// Not `Copy`: giving it back consumes it.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a lease that is dropped stays reserved until it is released"]
pub struct Lease {
    domain: u32,
    mem_bytes: u64,
    slice_us: u32,
}

impl Lease {
    pub fn mem_bytes(&self) -> u64 {
        self.mem_bytes
    }
    pub fn slice_us(&self) -> u32 {
        self.slice_us
    }
    pub fn domain(&self) -> u32 {
        self.domain
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub domain: u32,
    pub reason: u32,
    pub need: u64,
    pub free: u64,
}

fn kib_up(b: u64) -> u64 {
    b.div_ceil(1024)
}

impl Refusal {
    /// The room is rounded down and the need up: figures err towards refusing.
    pub fn record(&self, backend: u32) -> ProvenanceRecord {
        let memory = matches!(self.reason, reason::DEVICE_MEMORY | reason::DOMAIN_MEMORY);
        let (need, free) = if memory { (kib_up(self.need), self.free / 1024) } else { (self.need, self.free) };
        ProvenanceRecord::new(
            Rule::AccelAdmission as u8,
            Verdict::Refuse as u8,
            self.domain,
            [(backend as u64) << 32, need, free & 0xFFFF_FFFF | (self.reason as u64) << 32],
        )
    }
}

fn admit_record(backend: u32, r: &Request, free_mem: u64) -> ProvenanceRecord {
    ProvenanceRecord::new(
        Rule::AccelAdmission as u8,
        Verdict::Admit as u8,
        r.domain,
        [(backend as u64) << 32, kib_up(r.mem_bytes), free_mem / 1024 & 0xFFFF_FFFF],
    )
}

#[derive(Clone, Copy)]
struct Account {
    domain: u32,
    mem_bytes: u64,
    slice_us: u32,
}

/// The reservations of one device, `N` Domains at most.
pub struct Ledger<const N: usize> {
    backend: u32,
    lim: Limits,
    accounts: [Option<Account>; N],
}

impl<const N: usize> Ledger<N> {
    pub const fn new(backend: u32, lim: Limits) -> Self {
        Self { backend, lim, accounts: [None; N] }
    }

    fn totals(&self) -> (u64, u64) {
        self.accounts.iter().flatten().fold((0, 0), |(m, s), a| (m + a.mem_bytes, s + a.slice_us as u64))
    }

    pub fn free(&self) -> (u64, u64) {
        let (m, s) = self.totals();
        (self.lim.device_mem_bytes.saturating_sub(m), (self.lim.period_us as u64).saturating_sub(s))
    }

    pub fn admit(&mut self, r: &Request) -> Result<Lease, Refusal> {
        let held = self.accounts.iter().flatten().find(|a| a.domain == r.domain).map_or((0, 0), |a| (a.mem_bytes, a.slice_us as u64));
        let refuse = |reason, need, free| Err(Refusal { domain: r.domain, reason, need, free });
        if !cfg!(feature = "domain-canary") {
            if held.0 + r.mem_bytes > self.lim.domain_mem_bytes {
                return refuse(reason::DOMAIN_MEMORY, r.mem_bytes, self.lim.domain_mem_bytes.saturating_sub(held.0));
            }
            if held.1 + r.slice_us as u64 > self.lim.domain_slice_us as u64 {
                return refuse(reason::DOMAIN_TIME, r.slice_us as u64, (self.lim.domain_slice_us as u64).saturating_sub(held.1));
            }
        }
        let (free_mem, free_time) = self.free();
        if r.mem_bytes > free_mem {
            return refuse(reason::DEVICE_MEMORY, r.mem_bytes, free_mem);
        }
        if r.slice_us as u64 > free_time {
            return refuse(reason::DEVICE_TIME, r.slice_us as u64, free_time);
        }
        let slot = match self.accounts.iter().position(|a| a.is_some_and(|a| a.domain == r.domain)) {
            Some(i) => i,
            None => match self.accounts.iter().position(|a| a.is_none()) {
                Some(i) => {
                    self.accounts[i] = Some(Account { domain: r.domain, mem_bytes: 0, slice_us: 0 });
                    i
                }
                None => return refuse(reason::CONTEXTS, 1, 0),
            },
        };
        if let Some(a) = self.accounts[slot].as_mut() {
            a.mem_bytes += r.mem_bytes;
            a.slice_us += r.slice_us;
        }
        Ok(Lease { domain: r.domain, mem_bytes: r.mem_bytes, slice_us: r.slice_us })
    }

    /// [`admit`](Self::admit), the outcome's record handed to `sink`.
    pub fn admit_recorded(&mut self, r: &Request, mut sink: impl FnMut(ProvenanceRecord)) -> Result<Lease, Refusal> {
        let out = self.admit(r);
        match &out {
            Ok(_) => sink(admit_record(self.backend, r, self.free().0)),
            Err(f) if !cfg!(feature = "record-canary") => sink(f.record(self.backend)),
            Err(_) => {}
        }
        out
    }

    pub fn release(&mut self, lease: Lease) {
        if let Some(i) = self.accounts.iter().position(|a| a.is_some_and(|a| a.domain == lease.domain)) {
            if let Some(a) = self.accounts[i].as_mut() {
                a.mem_bytes = a.mem_bytes.saturating_sub(lease.mem_bytes);
                a.slice_us = a.slice_us.saturating_sub(lease.slice_us);
                if a.mem_bytes == 0 && a.slice_us == 0 {
                    self.accounts[i] = None;
                }
            }
        }
    }
}

/// A time share metered per period: a job's declared worst case is charged
/// before it runs.
#[derive(Clone, Copy, Debug)]
pub struct Slice {
    period_ns: u64,
    budget_us: u32,
    window_start_ns: u64,
    spent_us: u32,
}

impl Slice {
    pub const fn new(period_us: u32, budget_us: u32) -> Self {
        Self { period_ns: period_us as u64 * 1000, budget_us, window_start_ns: 0, spent_us: 0 }
    }

    pub fn charge(&mut self, now_ns: u64, wcet_us: u32) -> Result<u32, JobError> {
        if !cfg!(feature = "window-canary") && now_ns >= self.window_start_ns.saturating_add(self.period_ns) {
            self.window_start_ns = now_ns;
            self.spent_us = 0;
        }
        let spent = self.spent_us.checked_add(wcet_us).filter(|&s| s <= self.budget_us).ok_or(JobError::Refused)?;
        self.spent_us = spent;
        Ok(wcet_us)
    }

    pub fn refund(&mut self, unused_us: u32) {
        self.spent_us = self.spent_us.saturating_sub(unused_us);
    }
}
