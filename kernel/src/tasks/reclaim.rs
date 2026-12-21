// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The poll (`MM_RECLAIM_POLL_MS`) does not touch the allocator hot path. A Domain just told `warning` gets this pass before its storm. `critical`, and a Domain with no Port, are not held back.
//! Order is volatile, then page cache, compression, and swap. `mem = "locked"` rows and real-time rows are never reclaimed. A restored page is charged back and the charge is not refused. A Domain already at its limit waits out one poll.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

use azos_decision::{Rule, Verdict};
use azos_abi::syscall_nr::PORT_EVENT_PRESSURE;
use azos_caps_ipc_api::{BoundPortEvents, PortEvent};
use azos_mm::budget::{NoStorm, Pressure, StormOutcome};
use azos_mm::aspace::SpaceRef;
use azos_mm::pager::{self, Ages, DomainReclaim};
use azos_mm::zpool::{self, Round, Stages};
use azos_mm::{budget, pmm};
use azos_sched::domain;
use azos_sync::qsbr_core::cpu_in_mask;
use azos_sync::SpinLock;

use crate::boot::swap::{clear_pins, note_pins, pins_memory, slot_pinned};
use crate::kprintln;

static RT_CPUS: AtomicUsize = AtomicUsize::new(0);

const ROOTS_PER_DOMAIN: usize = 16;

static AGES: SpinLock<Ages> = SpinLock::new(Ages::new());

static OVERFLOWED: [AtomicBool; domain::DOMAINS_MAX] = [const { AtomicBool::new(false) }; domain::DOMAINS_MAX];

/// A Domain told `warning` on this poll waits one poll before its storm.
static DEFER: [AtomicBool; domain::DOMAINS_MAX] = [const { AtomicBool::new(false) }; domain::DOMAINS_MAX];

/// Recorded once. A locked Domain would otherwise fill the ring and push out storms that freed pages.
static TOLD_NOTHING: [AtomicBool; domain::DOMAINS_MAX] = [const { AtomicBool::new(false) }; domain::DOMAINS_MAX];

/// The mask holds CPU indices. A hart id is not necessarily one of them.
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

/// If `key`'s pressure changed, tell its Port. The record is `Rule::MemPressure`:
/// the new level, how much of the limit is left, and whether a Port heard it.
/// True when the Domain just moved to `warning` and should wait a poll.
fn announce_pressure(key: domain::Key) -> bool {
    let Some(b) = domain::budget(key) else { return false };
    let Some((from, to)) = b.pressure_change() else { return false };
    let told = domain::pressure_port(key).is_some_and(|bind| {
        let event = PortEvent { key: bind.key, source_type: PORT_EVENT_PRESSURE, source_id: to as u32, code: 0, cpu: 0 };
        let live = azos_ipc::port::BoundPort::queue_event_bound(bind.port, bind.epoch, event);
        if !live {
            // Port is gone, or the slot was reused. Nobody left to tell.
            domain::clear_pressure_port(key, |now| *now == bind);
        }
        live
    });
    let left = u64::from(b.limit().saturating_sub(b.used()));
    azos_decision::record(Rule::MemPressure, Verdict::Admit, key, [to as u64, left, u64::from(told)]);
    told && from == Pressure::Normal && to == Pressure::Warning
}

/// Run [`announce_pressure`] on every live Domain. Domains whose storm waits land in [`DEFER`].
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

/// Address spaces of the Domain's tasks, each once, and how many were stored.
/// Read from other tasks' slots, so a space can die before anyone uses it.
/// The pager then finds no records.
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

/// Age the pages of Domain `key` and note the time. If the table cannot hold
/// every chunk, say so once per Domain slot. Pages left out are never offered.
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

/// [`age_domain`] for every live Domain that is due: a frame limit, a charge
/// above the low watermark, or the interval since the last pass. A
/// `mem = "locked"` row is never reclaimed, so it is never aged. Chunks for a
/// slot that is not aged (gone, locked, or back under its low watermark) drop
/// out of the table.
fn age_all(interval: u64) {
    each_domain(|key| {
        let now = azos_time::now();
        if !pins_memory(key) && domain::budget(key).is_some_and(|b| b.aging_due(now, interval)) {
            age_domain(key, now);
        }
    });
    // A slot no pass will close (last task gone, locked, or back under the low
    // watermark) would keep table entries until some later occupant is aged.
    AGES.lock().retain_owners(|slot| {
        !slot_pinned(slot) && domain::slot_budget(slot).is_some_and(|b| b.wants_aging())
    });
}

/// One storm for Domain `key`, when one is due. How many pages it stored, and
/// whether it stopped because the pool had no room.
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
    let pinned = pins_memory(key) || canary!("reclaim-pin-storm");
    let mut spaces = [None; ROOTS_PER_DOMAIN];
    let n = spaces_of(key, &mut spaces);
    let owner = domain::index(key);
    // The storm already stops at the low watermark. This only caps a source
    // that keeps offering pages which do not come off: twice what it still has to free.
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
                // Record it in the ring, not on the log medium. The Domain sits at its
                // watermark with nothing to compress. No pages moved, and not a refusal.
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
        // Under the watermark by now, or a storm of this Domain is already
        // running. Not a storm, and nothing to record.
        Err(_) => none,
    }
}

fn note_pinned_domains() {
    clear_pins();
    each_domain(note_pins);
}

struct Pass {
    rt_hart: bool,
}

impl Stages for Pass {
    fn purge(&mut self) {
        if system_low() && !canary!("reclaim-purge-skip") {
            azos_ipc::memobj::memobj_purge_volatile(frames_to_target(), pins_memory);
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
        note_pinned_domains();
        pager::swap_segment(self.rt_hart)
    }

    fn still_low(&mut self) -> bool {
        system_low() || domain_over_high()
    }
}

/// Sleep one poll by the clock, not until the fault path wakes us. That fault
/// may hold a lock this task is waiting on (a filesystem lock, while copying
/// into a user page). The sleep still has to finish.
fn restore_backoff() {
    let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
    let end = azos_time::now() + azos_limits::MM_RECLAIM_POLL_MS as u64 * per_ms;
    while azos_time::now() < end {
        azos_sched::task_block(azos_sched::WaitReason::Timer(end));
    }
}

/// Charge the Domain slot the pool entry was stored for, the one whose storm
/// handed the charge back. Not whichever task is running: a kernel fault has
/// no task. The charge is not refused. The page is already back in memory.
fn charge_restore(owner: usize) {
    if let Some(b) = domain::slot_budget(owner) {
        b.charge_restore(1);
    }
    restore_wait(owner);
}

/// A Domain at its limit waits one poll after a restore. The charge is already
/// in, from [`charge_restore`] or from the shared object's hold.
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
        // Real-time CPU. Placement forbids the task here, and the pass will not run.
        if on_rt_cpu() {
            continue;
        }
        note_pinned_domains();
        age_all(aging);
        if system_low() || domain_over_high() {
            zpool::reclaim_pass(&mut Pass { rt_hart: false }, rounds);
        } else {
            // Free memory is fine. An idle swap file gives back the tail it grew for the last storm.
            pager::swap_trim();
        }
    }
}

/// Lowest CPU outside the real-time set (`MM_RECLAIM_COMPRESS`). If every CPU
/// is real-time, say so once and leave reclaim off for this boot.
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
