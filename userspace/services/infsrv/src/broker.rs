// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::config::{CONTEXTS, CONTEXT_IDLE_NS, ENERGY_QUOTA_UJ, ENERGY_WINDOW_NS, JOURNAL_ENTRIES, MODELS, WORK_BYTES};
use crate::load::{Model, Slot};
use azos_decision::numbers::{accel_admission, Accel, AccelWhy};
use azos_decision::{ProvenanceRecord, Verdict as Decision};
use azos_decisions::{Filter, Source};
use azos_devif::outcome::{BUSY, REFUSED, UNSUPPORTED};
use azos_ml::bundle::Variant;

pub mod reason {
    use azos_decision::numbers::AccelWhy;
    pub const ADMITTED: AccelWhy = AccelWhy::Admitted;
    pub const NO_BACKEND: AccelWhy = AccelWhy::NoBackend;
    pub const NO_MEMORY: AccelWhy = AccelWhy::DeviceMemory;
    pub const DEADLINE: AccelWhy = AccelWhy::Deadline;
    pub const ENERGY: AccelWhy = AccelWhy::Energy;
    pub const CONTEXTS: AccelWhy = AccelWhy::NoContext;
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub work_bytes: u32,
    pub quota_uj: u64,
    pub window_ns: u64,
    /// How long a context is kept for a client that makes no call.
    pub idle_ns: u64,
}

impl Limits {
    pub const fn from_config() -> Limits {
        Limits { work_bytes: WORK_BYTES, quota_uj: ENERGY_QUOTA_UJ, window_ns: ENERGY_WINDOW_NS, idle_ns: CONTEXT_IDLE_NS }
    }

    /// Never less than a counted energy window, so a flood of new badges resets no account.
    const fn hold_ns(&self) -> u64 {
        if self.quota_uj != 0 && self.window_ns > self.idle_ns { self.window_ns } else { self.idle_ns }
    }
}


/// The journal's records. The owner keeps them in a static: their number is Kconfig's (`DECISION_JOURNAL_ENTRIES`), and the stack an
/// image asks for is not.
pub type Records = [ProvenanceRecord; JOURNAL_ENTRIES];
pub const NO_RECORDS: Records = [ProvenanceRecord::new(0, 0, 0, [0; 3]); JOURNAL_ENTRIES];

pub struct Journal {
    #[cfg(not(feature = "journal-on-stack-canary"))]
    recs: &'static mut Records,
    #[cfg(feature = "journal-on-stack-canary")]
    recs: Records,
    total: u64,
}

impl Journal {
    #[cfg(not(feature = "journal-on-stack-canary"))]
    pub const fn new(recs: &'static mut Records) -> Journal {
        Journal { recs, total: 0 }
    }

    #[cfg(feature = "journal-on-stack-canary")]
    pub const fn new(_: &'static mut Records) -> Journal {
        Journal { recs: NO_RECORDS, total: 0 }
    }

    fn push(&mut self, mut r: ProvenanceRecord) -> u64 {
        self.total += 1;
        r.seq = self.total;
        self.recs[(self.total - 1) as usize % JOURNAL_ENTRIES] = r;
        self.total
    }

    fn first(&self) -> u64 {
        (self.total + 1).saturating_sub(JOURNAL_ENTRIES as u64).max(1)
    }
}

impl Journal {
    /// Receipts for this badge only. With no badge, the view is empty.
    pub fn view(&self, badge: Option<u32>) -> View<'_> {
        View { journal: self, badge }
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    fn held(&self, id: u64) -> Option<ProvenanceRecord> {
        if id == 0 || id > self.total || id < self.first() {
            return None;
        }
        Some(self.recs[(id - 1) as usize % JOURNAL_ENTRIES])
    }
}

pub struct View<'a> {
    journal: &'a Journal,
    badge: Option<u32>,
}

impl View<'_> {
    fn own(&self, p: &ProvenanceRecord) -> bool {
        self.badge == Some(p.subject)
    }
}

impl Source for View<'_> {
    fn total(&self) -> u64 {
        let j = self.journal;
        (j.first()..=j.total).filter_map(|id| j.held(id)).filter(|p| self.own(p)).count() as u64
    }

    fn query(&self, f: &Filter, out: &mut [u64]) -> usize {
        let j = self.journal;
        let mut k = 0;
        let mut id = j.first().max(f.after.saturating_add(1));
        while id <= j.total && k < out.len() {
            if let Some(p) = j.held(id) {
                if self.own(&p) && f.matches(&p) {
                    out[k] = id;
                    k += 1;
                }
            }
            id += 1;
        }
        k
    }

    fn lookup(&self, id: u64) -> Option<ProvenanceRecord> {
        self.journal.held(id).filter(|p| self.own(p))
    }
}


#[derive(Clone, Copy)]
struct Account {
    badge: u32,
    live: bool,
    used_uj: u64,
    window_start_ns: u64,
    held_until_ns: u64,
}

struct Ledger {
    acct: [Account; CONTEXTS],
    /// The slot last taken from a lapsed account, until [`Broker::take_reused`] reads it.
    reused: Option<usize>,
}

impl Ledger {
    const fn new() -> Ledger {
        Ledger { acct: [Account { badge: 0, live: false, used_uj: 0, window_start_ns: 0, held_until_ns: 0 }; CONTEXTS], reused: None }
    }

    fn find(&self, badge: u32) -> Option<usize> {
        self.acct.iter().position(|a| a.live && a.badge == badge)
    }

    /// The account to give a new badge: a free one, else the one that lapsed first.
    fn vacant(&self, now_ns: u64) -> Option<usize> {
        self.acct.iter().position(|a| !a.live).or_else(|| {
            (0..CONTEXTS).filter(|&i| self.acct[i].held_until_ns <= now_ns).min_by_key(|&i| self.acct[i].held_until_ns)
        })
    }

    /// `None` when every slot is another badge's and none has lapsed. No event tells the service that a client
    /// ended, so an account no call has used for [`Limits::hold_ns`] is taken for a new badge.
    fn slot_of(&mut self, badge: u32, now_ns: u64, lim: &Limits) -> Option<usize> {
        let i = match self.find(badge) {
            Some(i) => i,
            None => {
                let i = self.vacant(now_ns)?;
                if self.acct[i].live {
                    self.reused = Some(i);
                }
                self.acct[i] = Account { badge, live: true, used_uj: 0, window_start_ns: 0, held_until_ns: 0 };
                i
            }
        };
        self.acct[i].held_until_ns = now_ns.saturating_add(lim.hold_ns());
        Some(i)
    }

    /// What the badge spent stays charged until its window ends: leaving and coming back is no new quota.
    fn release(&mut self, badge: u32, lim: &Limits) -> Option<usize> {
        let i = self.find(badge)?;
        let a = &mut self.acct[i];
        if a.used_uj == 0 {
            a.live = false;
        } else {
            a.held_until_ns = a.window_start_ns.saturating_add(lim.window_ns);
        }
        Some(i)
    }

    fn left(&mut self, slot: usize, now_ns: u64, lim: &Limits) -> Option<u64> {
        if lim.quota_uj == 0 {
            return None;
        }
        let a = &mut self.acct[slot];
        // The window opens on the first call after the previous one ended.
        if a.window_start_ns == 0 || now_ns.saturating_sub(a.window_start_ns) >= lim.window_ns {
            a.window_start_ns = now_ns.max(1);
            a.used_uj = 0;
        }
        Some(lim.quota_uj.saturating_sub(a.used_uj))
    }

    fn charge(&mut self, slot: usize, uj: u64, lim: &Limits) {
        if lim.quota_uj != 0 {
            self.acct[slot].used_uj = self.acct[slot].used_uj.saturating_add(uj);
        }
    }

    fn refund(&mut self, slot: usize, uj: u64) {
        self.acct[slot].used_uj = self.acct[slot].used_uj.saturating_sub(uj);
    }
}


#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub badge: u32,
    pub model_ref: u64,
    pub low_energy: bool,
    pub budget_us: Option<u32>,
    pub now_ns: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Admitted {
    pub model: usize,
    pub slot: Slot,
    pub ctx: usize,
    pub receipt: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: u32,
    pub reason: AccelWhy,
    pub receipt: u64,
    pub ctx: Option<usize>,
    pub candidate: Option<(u32, u32)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settled {
    pub latency_us: u32,
    pub energy_uj: u32,
    pub overrun_us: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddError {
    Full,
    Duplicate,
}

pub struct Broker {
    models: [Option<Model>; MODELS],
    last: [Option<u32>; MODELS],
    ledger: Ledger,
    pub journal: Journal,
    lim: Limits,
}

fn kib(bytes: u32) -> u64 {
    (bytes as u64).div_ceil(1024)
}

impl Broker {
    pub const fn new(lim: Limits, records: &'static mut Records) -> Broker {
        Broker { models: [None; MODELS], last: [None; MODELS], ledger: Ledger::new(), journal: Journal::new(records), lim }
    }

    pub fn add(&mut self, m: Model) -> Result<usize, AddError> {
        if self.models.iter().flatten().any(|h| h.model_ref == m.model_ref) {
            return Err(AddError::Duplicate);
        }
        let i = self.models.iter().position(|h| h.is_none()).ok_or(AddError::Full)?;
        self.models[i] = Some(m);
        Ok(i)
    }

    pub fn forget_models(&mut self) {
        self.models = [None; MODELS];
        self.last = [None; MODELS];
    }

    pub fn find(&self, model_ref: u64) -> Option<(usize, &Model)> {
        self.models.iter().enumerate().find_map(|(i, m)| m.as_ref().filter(|m| m.model_ref == model_ref).map(|m| (i, m)))
    }

    pub fn context(&mut self, badge: u32, now_ns: u64) -> Option<usize> {
        self.ledger.slot_of(badge, now_ns, &self.lim)
    }

    /// The slot that passed to another badge since the last ask: what it held of the old one must go.
    pub fn take_reused(&mut self) -> Option<usize> {
        self.ledger.reused.take()
    }

    /// The client is done with its context. The slot it had, if any.
    pub fn release(&mut self, badge: u32) -> Option<usize> {
        self.ledger.release(badge, &self.lim)
    }

    fn record(&mut self, verdict: Decision, r: &Request, model_ref: u64, cand: &Variant, why: AccelWhy) -> u64 {
        // Free room rounds down, the need rounds up, so the figures lean toward a refusal.
        let free_kib = self.lim.work_bytes as u64 / 1024;
        let accel = Accel::Bundle { backend: cand.backend, variant: cand.id };
        let mut rec = accel_admission(verdict, r.badge, accel, kib(cand.mem_bytes), free_kib, why);
        rec.image_hash_prefix = model_ref;
        rec.clock_ns = r.now_ns;
        self.journal.push(rec)
    }

    pub fn admit(&mut self, r: &Request) -> Result<Admitted, Option<Refusal>> {
        let Some((mi, model)) = self.find(r.model_ref) else { return Err(None) };
        let model = *model;
        let Some(ctx) = self.ledger.slot_of(r.badge, r.now_ns, &self.lim) else {
            let cand = model.variants()[0].v;
            let receipt = self.record(Decision::Refuse, r, model.model_ref, &cand, reason::CONTEXTS);
            return Err(Some(Refusal {
                code: BUSY,
                reason: reason::CONTEXTS,
                receipt,
                ctx: None,
                candidate: Some((cand.backend, cand.id)),
            }));
        };
        let left = self.ledger.left(ctx, r.now_ns, &self.lim);

        let (mut rank, mut furthest) = (-1i8, 0usize);
        let mut best: Option<usize> = None;
        for (i, s) in model.variants().iter().enumerate() {
            if s.span.is_none() {
                continue;
            }
            let mut reached = 0i8;
            if s.v.mem_bytes <= self.lim.work_bytes {
                reached = 1;
                if !r.budget_us.is_some_and(|b| s.v.wcet_us > b) {
                    reached = 2;
                    if !left.is_some_and(|l| s.v.energy_uj as u64 > l) {
                        reached = 3;
                    }
                }
            }
            if reached > rank {
                rank = reached;
                furthest = i;
            }
            if reached == 3 {
                match best {
                    None => best = Some(i),
                    Some(b) if r.low_energy && s.v.energy_uj < model.slots[b].v.energy_uj => best = Some(i),
                    Some(_) => {}
                }
                if !r.low_energy {
                    break;
                }
            }
        }

        let Some(bi) = best else {
            let (code, why) = match rank {
                -1 => (UNSUPPORTED, reason::NO_BACKEND),
                0 => (BUSY, reason::NO_MEMORY),
                1 => (REFUSED, reason::DEADLINE),
                _ => (REFUSED, reason::ENERGY),
            };
            let cand = model.slots[furthest].v;
            let receipt = self.record(Decision::Refuse, r, model.model_ref, &cand, why);
            return Err(Some(Refusal { code, reason: why, receipt, ctx: Some(ctx), candidate: Some((cand.backend, cand.id)) }));
        };

        let slot = model.slots[bi];
        self.ledger.charge(ctx, slot.v.energy_uj as u64, &self.lim);
        let receipt = if self.last[mi] != Some(slot.v.id) {
            self.last[mi] = Some(slot.v.id);
            self.record(Decision::Admit, r, model.model_ref, &slot.v, reason::ADMITTED)
        } else {
            0
        };
        Ok(Admitted { model: mi, slot, ctx, receipt })
    }

    pub fn settle(&mut self, a: &Admitted, ran: bool, elapsed_ns: u64) -> Settled {
        let v = &a.slot.v;
        if !ran {
            self.ledger.refund(a.ctx, v.energy_uj as u64);
            return Settled { latency_us: 0, energy_uj: 0, overrun_us: 0 };
        }
        let latency_us = u32::try_from(elapsed_ns.div_ceil(1000)).unwrap_or(u32::MAX);
        let overrun_us = latency_us.saturating_sub(v.wcet_us);
        let extra = v.energy_uj as u64 * overrun_us as u64 / v.wcet_us as u64;
        self.ledger.charge(a.ctx, extra, &self.lim);
        Settled { latency_us, energy_uj: u32::try_from(v.energy_uj as u64 + extra).unwrap_or(u32::MAX), overrun_us }
    }
}
