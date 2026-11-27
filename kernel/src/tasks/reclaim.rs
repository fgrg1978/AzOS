// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Poll (`MM_RECLAIM_POLL_MS`) sets no flag on the allocator hot path. A Domain told `warning` gets this pass before its storm. `critical`, or no Port, is not delayed.
//! Order is volatile, page cache, compression, then swap. `mem = "locked"` and real-time rows are never reclaimed. A restore is charged back without refusal, and a Domain at its limit backs off one poll.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

use azos_decision::{Rule, Verdict};
use azos_ipc::port::{self as ports, PortEvent};
use azos_mm::budget::{NoStorm, Pressure, StormOutcome};
use azos_mm::aspace::SpaceRef;
use azos_mm::pager::{self, Ages, DomainReclaim};
use azos_mm::zpool::{self, Round, Stages};
use azos_mm::{budget, pmm};
use azos_sched::domain;
use azos_sync::qsbr_core::cpu_in_mask;
use azos_sync::SpinLock;

use crate::kprintln;

static RT_CPUS: AtomicUsize = AtomicUsize::new(0);

const ROOTS_PER_DOMAIN: usize = 16;

static AGES: SpinLock<Ages> = SpinLock::new(Ages::new());

static OVERFLOWED: [AtomicBool; domain::DOMAINS_MAX] = [const { AtomicBool::new(false) }; domain::DOMAINS_MAX];

/// A Domain told `warning` this poll waits one poll for its storm.
static DEFER: [AtomicBool; domain::DOMAINS_MAX] = [const { AtomicBool::new(false) }; domain::DOMAINS_MAX];

/// Said once, or a locked Domain would push storms that did something out of the ring.
static TOLD_NOTHING: [AtomicBool; domain::DOMAINS_MAX] = [const { AtomicBool::new(false) }; domain::DOMAINS_MAX];

/// The mask is CPU indices. A hart id need not equal one.
fn on_rt_cpu() -> bool {
    cpu_in_mask(RT_CPUS.load(SeqCst), azos_sched::smp::current_cpu_id())
}

fn system_low() -> bool {
    budget::used_at_least(pmm::free_pages(), pmm::total_pages(), azos_limits::MM_RECLAIM_HIGH_PCT as u32)
}

fn frames_to_target() -> usize {
    let (total, free) = (pmm::total_pages(), pmm::free_pages());
    let want_free = total.saturating_sub(total * azos_limits::MM_RECLAIM_LOW_PCT as usize / 100) + 1;
    want_free.saturating_sub(free)
}

fn domain_of(idx: usize) -> Option<domain::Key> {
    azos_sched::tid_for_idx(idx)?;
    Some(azos_sched::task_domain(idx)).filter(|&k| k != domain::NONE)
}

/// Each Domain is visited once per pass, at its lowest live slot.
fn first_slot_of(idx: usize, key: domain::Key) -> bool {
    (0..idx).all(|i| domain_of(i) != Some(key))
}

fn each_domain(mut f: impl FnMut(domain::Key)) {
    for idx in 0..azos_sched::MAX_TASKS {
        if let Some(key) = domain_of(idx) {
            if first_slot_of(idx, key) {
                f(key);
            }
        }
    }
}

fn domain_over_high() -> bool {
    let mut over = false;
    each_domain(|key| over |= domain::budget(key).is_some_and(|b| b.over_high()));
    over
}

/// Tell `key`'s Port its Domain's pressure changed, if it did. Records the
/// change (`Rule::MemPressure`: new level, what is left of the limit, whether a
/// Port was told) and answers whether the Domain was just told `warning` and
/// should be given a poll before its storm.
fn announce_pressure(key: domain::Key) -> bool {
    let Some(b) = domain::budget(key) else { return false };
    let Some((from, to)) = b.pressure_change() else { return false };
    let told = domain::pressure_port(key).is_some_and(|bind| {
        let event = PortEvent { key: bind.key, source_type: ports::PORT_EVENT_PRESSURE, source_id: to as u32, code: 0, cpu: 0 };
        let live = ports::port_queue_event_bound(bind.port, bind.epoch, event);
        if !live {
            // The Port is gone (or its slot reused): nobody to tell any more.
            domain::clear_pressure_port(key, |now| *now == bind);
        }
        live
    });
    let left = u64::from(b.limit().saturating_sub(b.used()));
    azos_decision::record(Rule::MemPressure, Verdict::Admit, key, [to as u64, left, u64::from(told)]);
    told && from == Pressure::Normal && to == Pressure::Warning
}

/// [`announce_pressure`] for every live Domain, and the poll's list of the
/// ones whose storm waits.
fn announce_all() {
    for d in &DEFER {
        d.store(false, SeqCst);
    }
    if canary!("reclaim-pressure-skip") {
        return;
    }
    each_domain(|key| {
        if announce_pressure(key) {
            DEFER[domain::index(key)].store(true, SeqCst);
        }
    });
}

/// Fill `spaces` with the address spaces of the Domain's tasks, each once;
/// how many. Read from other tasks' slots: a space may end before it is used
/// (the pager's look at it then finds no records).
fn spaces_of(key: domain::Key, spaces: &mut [Option<SpaceRef>; ROOTS_PER_DOMAIN]) -> usize {
    let mut n = 0;
    for idx in 0..azos_sched::MAX_TASKS {
        if domain_of(idx) != Some(key) {
            continue;
        }
        let Some(r) = azos_sched::tid_for_idx(idx).and_then(azos_sched::task_aspace) else {
            continue;
        };
        if n < spaces.len() && !spaces[..n].contains(&Some(r)) {
            spaces[n] = Some(r);
            n += 1;
        }
    }
    n
}

/// Age the pages of the Domain `key` names (`pager::age_slots` over each of its
/// address spaces) and note when. A table that could not hold every chunk is
/// said once per Domain slot: the pages left out are never offered.
fn age_domain(key: domain::Key, now: u64) {
    let Some(b) = domain::budget(key) else { return };
    let owner = domain::index(key);
    let mut spaces = [None; ROOTS_PER_DOMAIN];
    let n = spaces_of(key, &mut spaces);
    let tally = {
        let mut ages = AGES.lock();
        ages.begin(owner);
        for r in spaces[..n].iter().flatten() {
            pager::age_slots(*r, owner, &mut ages);
        }
        pager::age_objects(key, owner, &mut ages);
        ages.end(owner)
    };
    b.note_aged(now);
    if tally.overflow != 0 && !OVERFLOWED[owner].swap(true, SeqCst) {
        azos_records::kwarn!(
            "[RECLAIM] domain slot {}: {} chunks of pages did not fit the age table ({} pages tracked, MM_AGING_CHUNKS {}): their pages are never reclaimed",
            owner,
            tally.overflow,
            tally.pages,
            azos_mm::aging::CHUNKS
        );
    }
}

/// [`age_domain`] for every live Domain whose pages are due (`aging_due`: a
/// frame limit, a charge above the low watermark, an interval since the last
/// pass). A Domain on a `mem = "locked"` row is never reclaimed, so never aged.
/// The table then drops the chunks of every slot that is not aged at all (gone,
/// locked, at or under its low watermark).
fn age_all(interval: u64) {
    each_domain(|key| {
        let now = azos_time::now();
        if !domain::mem_locked(key) && domain::budget(key).is_some_and(|b| b.aging_due(now, interval)) {
            age_domain(key, now);
        }
    });
    // The chunks of a slot no pass will close: its last member exited, or it is
    // locked, or it went back under its low watermark. Without this they hold
    // table entries until some new occupant of the slot is aged.
    AGES.lock().retain_owners(|slot| {
        !domain::slot_mem_locked(slot) && domain::slot_budget(slot).is_some_and(|b| b.wants_aging())
    });
}

/// One storm of the Domain `key` names, if it is due. The pages it stored and
/// whether it ended for want of room in the pool.
fn storm(key: domain::Key, rt_hart: bool) -> Round {
    let none = Round::default();
    let Some(b) = domain::budget(key) else { return none };
    if !b.over_high() {
        TOLD_NOTHING[domain::index(key)].store(false, SeqCst);
        return none;
    }
    if DEFER[domain::index(key)].load(SeqCst) {
        return none;
    }
    let pinned = domain::mem_locked(key) || canary!("reclaim-pin-storm");
    let mut spaces = [None; ROOTS_PER_DOMAIN];
    let n = spaces_of(key, &mut spaces);
    let owner = domain::index(key);
    // The storm stops at the low watermark; this only bounds a source that
    // keeps offering pages that do not come off (twice what it has to free).
    let max_steps = b.used().saturating_sub(b.low()).saturating_mul(2).max(1);
    let r = {
        let mut ages = AGES.lock();
        let mut source = DomainReclaim::new(&spaces[..n], key, owner, &mut ages);
        zpool::run_storm(b, &mut source, pinned, rt_hart, max_steps, azos_arch::PAGE_SIZE as u32)
    };
    let locked = canary!("storm-record-locked");
    let _ages = locked.then(|| AGES.lock());
    match r {
        Ok(rec) => {
            let verdict = match rec.outcome() {
                StormOutcome::Paid => Verdict::Admit,
                StormOutcome::Refused => Verdict::Refuse,
                StormOutcome::NoCandidate if locked => Verdict::Refuse,
                // In the ring with no pages, not on the medium: the Domain
                // sits at its watermark with nothing to compress, no refusal.
                StormOutcome::NoCandidate => Verdict::Admit,
            };
            let again = rec.outcome() == StormOutcome::NoCandidate && TOLD_NOTHING[domain::index(key)].swap(true, SeqCst);
            if !again {
                azos_decision::record(Rule::Compress, verdict, key, rec.fields());
            }
            Round { stored: rec.pages, full: rec.full }
        }
        Err(NoStorm::Locked) => {
            if !TOLD_NOTHING[domain::index(key)].swap(true, SeqCst) {
                azos_decision::record(Rule::Compress, Verdict::Refuse, key, [0; 3]);
            }
            none
        }
        // Below the watermark by now, or a storm of this Domain already
        // running: not a storm, and nothing to record.
        Err(_) => none,
    }
}

/// The stages of a pass, on the running CPU.
struct Pass {
    rt_hart: bool,
}

impl Stages for Pass {
    fn purge(&mut self) {
        if system_low() && !canary!("reclaim-purge-skip") {
            azos_ipc::memobj::memobj_purge_volatile(frames_to_target(), domain::mem_locked);
        }
    }

    fn page_cache(&mut self) {
        if system_low() {
            azos_ipc::memobj::memobj_paged_reclaim(frames_to_target());
        }
    }

    fn compress(&mut self) -> Round {
        let mut total = Round::default();
        each_domain(|key| {
            let r = storm(key, self.rt_hart);
            total.stored += r.stored;
            total.full |= r.full;
        });
        total
    }

    fn swap(&mut self) -> bool {
        pager::swap_segment(self.rt_hart)
    }

    fn still_low(&mut self) -> bool {
        system_low() || domain_over_high()
    }
}

/// One poll of the reclaim task, by the clock and not by a wake from it: the
/// fault may hold a lock the task is waiting for (a filesystem's, copying to a
/// user page), and this must end all the same.
fn restore_backoff() {
    let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
    let end = azos_time::now() + azos_limits::MM_RECLAIM_POLL_MS as u64 * per_ms;
    while azos_time::now() < end {
        azos_sched::task_block(azos_sched::WaitReason::Timer(end));
    }
}

/// The restore hook: the fault that brought a page back from the pool charges
/// the Domain slot the pool entry was stored for, the one whose storm gave the
/// charge back, and not whoever happens to be running (a kernel-side fault has
/// no task). Never refused: the page is already in memory and the access cannot
/// be undone.
fn charge_restore(owner: usize) {
    if let Some(b) = domain::slot_budget(owner) {
        b.charge_restore(1);
    }
    restore_wait(owner);
}

/// A Domain at its limit backs off for a poll after a restore (the charge is made
/// already, by [`charge_restore`] or by the shared object's hold).
fn restore_wait(owner: usize) {
    if let Some(b) = domain::slot_budget(owner) {
        if b.limit() != 0 && b.used() >= b.limit() && !canary!("reclaim-restore-no-wait") {
            restore_backoff();
        }
    }
}

fn reclaim_task(_: usize) {
    let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
    let poll = azos_limits::MM_RECLAIM_POLL_MS as u64 * per_ms;
    let aging = azos_limits::MM_AGING_INTERVAL_MS as u64 * per_ms;
    // Compression rounds a pass makes at most: one per swap slot it can fill,
    // and the first.
    let rounds = zpool::SWAP_SEGMENTS as u32 + 1;
    loop {
        let end = azos_time::now() + poll;
        while azos_time::now() < end {
            azos_sched::task_block(azos_sched::WaitReason::Timer(end));
        }
        announce_all();
        // A real-time CPU: the placement forbids it, the pass refuses it.
        if on_rt_cpu() {
            continue;
        }
        age_all(aging);
        if system_low() || domain_over_high() {
            zpool::reclaim_pass(&mut Pass { rt_hart: false }, rounds);
        } else {
            // Memory is fine: a swap file that has been idle gives back
            // the tail it grew for the last storm.
            pager::swap_trim();
        }
    }
}

/// Create the reclaim task (Kconfig `MM_RECLAIM_COMPRESS`, the module's
/// feature): on the lowest CPU outside the real-time ones. With no such CPU
/// there is no task, said once, and reclaim stays off for the boot.
pub(crate) fn create_reclaim_task() {
    let isolated = azos_topology::get().map_or(0, |t| t.sched_config().isolcpus as usize);
    let rt = azos_sync::qsbr::NOCBS_CPUS | isolated;
    let Some(cpu) = azos_sync::qsbr_core::callback_cpu(azos_percpu::nr_cpu_ids(), rt, azos_percpu::cpu_possible) else {
        azos_records::kwarn!("[RECLAIM] every CPU is real-time (RCU_NOCBS_CPUS {:#x}, isolcpus {:#x}): no reclaim task", azos_sync::qsbr::NOCBS_CPUS, isolated);
        return;
    };
    RT_CPUS.store(rt, SeqCst);
    pager::set_restore_hook(charge_restore);
    pager::set_restore_wait_hook(restore_wait);
    azos_sched::task_create_affinity("reclaim", reclaim_task, 0, azos_limits::MM_RECLAIM_PRIORITY as u32, cpu as i8);
    kprintln!(
        "[SCHED] Created reclaim task (prio {}, CPU {}, poll {} ms, watermarks {}%/{}%)",
        azos_limits::MM_RECLAIM_PRIORITY,
        cpu,
        azos_limits::MM_RECLAIM_POLL_MS,
        azos_limits::MM_RECLAIM_HIGH_PCT,
        azos_limits::MM_RECLAIM_LOW_PCT
    );
}
