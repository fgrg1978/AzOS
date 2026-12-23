// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The poll (`MM_RECLAIM_POLL_MS`) does not touch the allocator hot path. A Domain just told `warning` gets this pass before its storm. `critical`, and a Domain with no Port, are not held back.
//! Order is volatile, then page cache, compression, and swap. `mem = "locked"` rows and real-time rows are never reclaimed. A restored page is charged back and the charge is not refused. A Domain already at its limit waits out one poll.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::SeqCst};

use azos_decision::{record, Rule, Verdict};
use azos_abi::syscall_nr::{PORT_EVENT_PRESSURE, PORT_EVENT_PRESSURE_FULL};
use azos_caps_ipc_api::{BoundPortEvents, PortEvent};
use azos_mm::budget::{NoStorm, Pressure, StormOutcome};
use azos_mm::last_resort::{self, Step, Victim, Watch};
use azos_mm::aspace::SpaceRef;
use azos_mm::pager::{self, Ages, DomainReclaim};
use azos_mm::zpool::{self, Round, Stages};
use azos_mm::{assist, budget, compact, pmm, resv};
use azos_sched::domain;
use azos_sync::qsbr_core::cpu_in_mask;
use azos_sync::SpinLock;

use crate::boot::swap::{clear_pins, note_pins, pins_memory, slot_pinned};
use crate::kprintln;

static RT_CPUS: AtomicUsize = AtomicUsize::new(0);
static RECLAIM_TID: AtomicU32 = AtomicU32::new(0);

const ROOTS_PER_DOMAIN: usize = 16;

static AGES: SpinLock<Ages> = SpinLock::new(Ages::new());

static OVERFLOWED: [AtomicBool; domain::DOMAINS_MAX] = [const { AtomicBool::new(false) }; domain::DOMAINS_MAX];

/// A Domain told `warning` on this poll waits one poll before its storm.
static DEFER: [AtomicBool; domain::DOMAINS_MAX] = [const { AtomicBool::new(false) }; domain::DOMAINS_MAX];

static LAST_RESORT: SpinLock<Watch> = SpinLock::new(Watch::new());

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

/// Queue one pressure event on the Domain's Port: `level` is its `source_id`, `code` the per-mille stall share. False when no Port is bound or it is gone.
fn post_pressure(key: domain::Key, kind: u8, level: Pressure, code: u16) -> bool {
    let told = domain::pressure_port(key).is_some_and(|bind| {
        let event = PortEvent { key: bind.key, source_type: kind, source_id: level as u64, code, cpu: 0 };
        let live = azos_ipc::port::BoundPort::queue_event_bound(bind.port, bind.epoch, event);
        if !live {
            // Port is gone, or the slot was reused. Nobody left to tell.
            domain::clear_pressure_port(key, |now| *now == bind);
        }
        live
    });
    super::pressure_observer::tell(key, kind, level as u64, code);
    told
}

/// The Domain's tasks other than the caller that are ready or running now.
fn others_of(key: domain::Key) -> u32 {
    let mine = azos_sched::scheduler::current_domain() == Some(key);
    azos_sched::domain_runnable(key).saturating_sub(u32::from(mine))
}

fn runnable_of_current() -> u32 {
    azos_sched::scheduler::current_domain().map_or(0, azos_sched::domain_runnable)
}

/// Ticks of the clock the stall times are kept in.
fn stall_ticks() -> u64 {
    azos_time::now()
}

/// Close the Domain's stall window when one is due, and tell its Port the shares if they moved. The "some" share is the code of the level's event kind, "full" the code of its own.
fn announce_stall(key: domain::Key) {
    let Some(b) = domain::budget(key) else { return };
    let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
    let (window, now) = (azos_limits::MM_STALL_WINDOW_MS as u64 * per_ms, stall_ticks());
    if !b.stall.due(now, window) {
        return;
    }
    let windows = (azos_limits::MM_STALL_AVG_MS / azos_limits::MM_STALL_WINDOW_MS).max(1) as u32;
    let min = azos_mm::stall::MIN_WINDOW_MS * per_ms;
    let Some(share) = b.stall.window(now, others_of(key), window, min, windows, azos_limits::MM_STALL_STEP_PERMILLE as u16) else { return };
    let level = b.reported();
    post_pressure(key, PORT_EVENT_PRESSURE, level, share.some);
    post_pressure(key, PORT_EVENT_PRESSURE_FULL, level, share.full);
}

/// If `key`'s pressure changed, tell its Port. The record is `Rule::MemPressure`:
/// the new level, how much of the limit is left, and whether a Port heard it.
/// True when the Domain just moved to `warning` and should wait a poll.
fn announce_pressure(key: domain::Key) -> bool {
    let Some(b) = domain::budget(key) else { return false };
    let Some((from, to)) = b.pressure_change() else { return false };
    let told = post_pressure(key, PORT_EVENT_PRESSURE, to, b.stall.share().some);
    let left = u64::from(b.limit().saturating_sub(b.used()));
    record(Rule::MemPressure, Verdict::Admit, key, [to as u64, left, u64::from(told)]);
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
        announce_stall(key);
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
            "[RECLAIM] domain slot {}: {} chunks of pages did not fit the age table ({} pages tracked, table of {} chunks, ceiling MM_AGING_CHUNKS {}): their pages are never reclaimed",
            owner,
            tally.overflow,
            tally.pages,
            AGES.lock().capacity(),
            azos_mm::aging::CEILING
        );
    }
}

/// [`age_domain`] for every live Domain that is due: a frame limit, a charge
/// above the low watermark, or the interval since the last pass. A
/// `mem = "locked"` row is never reclaimed, so it is never aged. Chunks for a
/// slot that is not aged (gone, locked, or back under its low watermark) drop
/// out of the table. While the system is short of frames every Domain with a
/// charge is aged, limit or not: the global storm picks from the table.
fn age_all(interval: u64) {
    let low = system_low();
    each_domain(|key| {
        let now = azos_time::now();
        let due = domain::budget(key).is_some_and(|b| b.aging_due(now, interval) || (low && b.aging_due_global(now, interval)));
        if !pins_memory(key) && due {
            age_domain(key, now);
        }
    });
    // A slot no pass will close (last task gone, locked, or back under the low
    // watermark) would keep table entries until some later occupant is aged.
    AGES.lock().retain_owners(|slot| {
        !slot_pinned(slot) && domain::slot_budget(slot).is_some_and(|b| b.wants_aging() || (low && b.used() != 0))
    });
}

/// One storm for Domain `key`, when one is due. How many pages it stored, and
/// whether it stopped because the pool had no room. `quota`: a storm for
/// system-wide pressure, which asks the Domain for at most that many pages
/// whatever its own charge; `None`: its own limit decides.
fn storm(key: domain::Key, rt_hart: bool, quota: Option<usize>) -> Round {
    let none = Round::default();
    let Some(b) = domain::budget(key) else { return none };
    if quota.is_none() {
        if !b.over_high() {
            TOLD_NOTHING[domain::index(key)].store(false, SeqCst);
            return none;
        }
        if DEFER[domain::index(key)].load(SeqCst) {
            return none;
        }
    }
    let pinned = pins_memory(key) || canary!("reclaim-pin-storm");
    let mut spaces = [None; ROOTS_PER_DOMAIN];
    let n = spaces_of(key, &mut spaces);
    let owner = domain::index(key);
    // The storm already stops at the low watermark or its quota. This only caps a source
    // that keeps offering pages which do not come off: twice what it still has to free.
    let still = match quota {
        None => b.used().saturating_sub(b.low()),
        Some(q) => u32::try_from(q).unwrap_or(u32::MAX).min(b.used()),
    };
    let max_steps = still.saturating_mul(2).max(1);
    let r = {
        let mut ages = AGES.lock();
        let mut source = DomainReclaim::new(&spaces[..n], key, owner, &mut ages);
        let page = azos_arch::PAGE_SIZE as u32;
        match quota {
            None => zpool::run_storm(b, &mut source, pinned, rt_hart, max_steps, page),
            Some(q) => {
                let q = u32::try_from(q).unwrap_or(u32::MAX);
                zpool::run_global_storm(b, &mut source, pinned, rt_hart, q, max_steps, page)
            }
        }
    };
    let locked = canary!("storm-record-locked");
    let _ages = locked.then(|| AGES.lock());
    match r {
        Ok(rec) => {
            if quota.is_some() && rec.outcome() == StormOutcome::NoCandidate {
                return none;
            }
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
                record(Rule::Compress, verdict, key, rec.fields());
            }
            Round { stored: rec.pages, full: rec.full }
        }
        Err(NoStorm::Locked) if quota.is_none() => {
            if !TOLD_NOTHING[domain::index(key)].swap(true, SeqCst) {
                record(Rule::Compress, Verdict::Refuse, key, [0; 3]);
            }
            none
        }
        // Under the watermark by now, or a storm of this Domain is already
        // running, or a locked Domain asked by system-wide pressure. Not a
        // storm, and nothing to record.
        Err(_) => none,
    }
}

fn note_pinned_domains() {
    clear_pins();
    each_domain(note_pins);
}

struct Pass {
    rt_hart: bool,
    /// Frames, cache pages and pool segments this pass gave back, whatever other CPUs allocated meanwhile.
    freed: usize,
}

impl Stages for Pass {
    fn purge(&mut self) {
        if system_low() && !canary!("reclaim-purge-skip") {
            self.freed += azos_ipc::memobj::memobj_purge_volatile(frames_to_target(), pins_memory);
        }
    }

    fn page_cache(&mut self) {
        if system_low() {
            let r = azos_ipc::memobj::memobj_paged_reclaim(frames_to_target());
            self.freed += r.dropped + r.written;
        }
    }

    fn compress(&mut self) -> Round {
        let mut total = Round::default();
        let mut cold: Vec<(domain::Key, u64)> = Vec::new();
        if system_low() {
            each_domain(|key| {
                let _ = cold.try_reserve(1);
                if cold.len() < cold.capacity() {
                    cold.push((key, 0));
                }
            });
            AGES.lock().coldest_first(&mut cold, domain::index);
        }
        let mut want = frames_to_target();
        let mut add = |r: Round, want: &mut usize| {
            total.stored += r.stored;
            total.full |= r.full;
            *want = want.saturating_sub(r.stored as usize);
        };
        if cold.is_empty() {
            each_domain(|key| add(storm(key, self.rt_hart, None), &mut want));
        } else {
            for &(key, _) in &cold {
                let own = domain::budget(key).is_some_and(|b| b.over_high());
                let r = match (own, want) {
                    (true, _) => storm(key, self.rt_hart, None),
                    (false, 0) => Round::default(),
                    (false, w) => storm(key, self.rt_hart, Some(w)),
                };
                add(r, &mut want);
            }
        }
        self.freed += total.stored as usize;
        total
    }

    fn swap(&mut self) -> bool {
        note_pinned_domains();
        let out = pager::swap_segment(self.rt_hart);
        self.freed += usize::from(out);
        out
    }

    fn still_low(&mut self) -> bool {
        system_low() || domain_over_high()
    }
}

/// Sleep one poll by the clock, not until the fault path wakes us. That fault
/// may hold a lock this task is waiting on (a filesystem lock, while copying
/// into a user page). The sleep still has to finish.
fn restore_backoff() {
    nap_ms(azos_limits::MM_RECLAIM_POLL_MS as u64);
}

fn nap_ms(ms: u64) {
    let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
    let end = azos_time::now() + ms * per_ms;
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
            let key = domain::key_at(owner);
            let seat = b.stall.enter(stall_ticks(), others_of(key));
            restore_backoff();
            b.stall.leave(stall_ticks(), azos_sched::domain_runnable(key), seat);
        }
    }
}

/// Sleep to `end`, or until an allocation raised the kick and `hold` has passed. Whether the kick ended it.
fn nap(end: u64, hold: u64) -> bool {
    loop {
        let now = azos_time::now();
        if now >= end {
            return false;
        }
        if (now >= hold || assist::waiting() != 0) && pmm::take_low_kick() {
            return true;
        }
        let wake = if hold > now && pmm::low_kick_pending() { hold.min(end) } else { end };
        azos_sched::task_block(azos_sched::WaitReason::Timer(wake));
    }
}

/// The timer tick: an allocation that found the free count low wakes the reclaim task early. Never from a real-time CPU, and no lock.
pub(crate) fn kick_reclaim() {
    let tid = RECLAIM_TID.load(SeqCst);
    if tid != 0 && pmm::low_kick_pending() && !on_rt_cpu() {
        azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    }
}

fn assist_caller() -> assist::Caller {
    let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
    assist::Caller {
        rt: azos_sched::thread_is_realtime(azos_sched::current_task_tid()),
        stop: azos_sched::scheduler::current_stop_request().is_some(),
        now_ms: azos_time::now() / per_ms,
        budget: azos_sched::scheduler::current_domain().and_then(domain::budget),
        now_ticks: stall_ticks,
        runnable: runnable_of_current,
    }
}

fn assist_drop(frames: usize) -> usize {
    azos_ipc::memobj::memobj_paged_drop_clean(frames)
}

fn compact_stage(budget: usize) {
    if !resv::ENABLED || budget == 0 {
        return;
    }
    let (pages, order) = (resv::BLOCK_PAGES, resv::BLOCK_PAGES.trailing_zeros() as usize);
    let mut spaces: Vec<SpaceRef> = Vec::new();
    let mut owners: Vec<(usize, azos_sched::domain::Key)> = Vec::new();
    each_domain(|key| {
        if pins_memory(key) {
            return;
        }
        let mut roots = [None; ROOTS_PER_DOMAIN];
        let n = spaces_of(key, &mut roots);
        for r in roots[..n].iter().flatten() {
            if spaces.try_reserve(1).is_ok() && owners.try_reserve(1).is_ok() {
                spaces.push(*r);
                owners.push((r.root(), key));
            }
        }
    });
    // A Domain that locks its memory after the list was made is not moved from then on.
    let pinned = |r: SpaceRef| owners.iter().any(|&(root, key)| root == r.root() && pins_memory(key));
    let moved = if compact::wanted(pmm::free_pages(), pmm::free_blocks_from(order), pages) {
        let r = pager::compact_pass(&spaces, &pinned, budget);
        static SAID: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        if r.blocks != 0 && !SAID.swap(true, core::sync::atomic::Ordering::Relaxed) {
            azos_records::kprintln!("[RECLAIM] compaction cleared {} block(s), {} page(s) moved", r.blocks, r.moved);
        }
        r.moved
    } else {
        0
    };
    let copies = if pmm::free_blocks_from(order) != 0 { budget.saturating_sub(moved) } else { 0 };
    pager::collapse_pass(&spaces, &pinned, copies);
}

/// The kernel ends a Domain of the pressure service's list itself when the service is late or dead (`azos_mm::last_resort`).
/// Without a `[pressure_service]` row nothing is listed as expendable, so nothing is ended.
fn last_resort_look(per_ms: u64) {
    use azos_topology::types::PRESSURE_TERMINATES_MAX;
    let Some(topo) = azos_topology::get() else { return };
    let Some(service) = topo.pressure_service() else { return };
    if azos_sched::scheduler::freezer::pending() {
        LAST_RESORT.lock().hold();
        return;
    }
    let mut names = [azos_topology::MaybeStr::from_bytes(&[]); PRESSURE_TERMINATES_MAX];
    let n = topo.pressure_victims(&mut names);
    let mut victims = [Victim::default(); PRESSURE_TERMINATES_MAX];
    let mut found = [(domain::NONE, 0usize); PRESSURE_TERMINATES_MAX];
    let mut m = 0;
    for (place, name) in names[..n].iter().enumerate() {
        let Some(key) = super::pressure_observer::live_domain_of(name.as_str(), None) else { continue };
        let Some(b) = domain::budget(key) else { continue };
        victims[m] = Victim { critical: b.pressure() == Pressure::Critical, stall: b.stall.share().some };
        found[m] = (key, place);
        m += 1;
    }
    let ms = last_resort::deadline_ms(azos_limits::PRESSURE_SERVICE_DEADLINE_MS as u32, service.trim_wait_ms, azos_limits::MM_RECLAIM_POLL_MS as u32);
    let step = LAST_RESORT.lock().look(azos_time::now(), ms.saturating_mul(per_ms), last_resort::last_service_act(), &victims[..m]);
    let Step::End(i) = step else { return };
    let (key, place) = found[i];
    let tasks = azos_sched::scheduler::domain_stop(key, false, true, azos_abi::ushell::StopReason::RESOURCE);
    azos_decision::record(Rule::LastResort, Verdict::Deny, key, [u64::from(victims[i].stall), place as u64, tasks as u64]);
    azos_records::kwarn!(
        "[RECLAIM] pressure service silent for {} ms while its list stayed critical: ended {} ({} tasks, stall {} per mille)",
        ms,
        names[place].as_str(),
        tasks,
        victims[i].stall
    );
}

fn reclaim_task(_: usize) {
    let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
    let poll = azos_limits::MM_RECLAIM_POLL_MS as u64 * per_ms;
    let aging = azos_limits::MM_AGING_INTERVAL_MS as u64 * per_ms;
    let compact_gap = azos_limits::MM_COMPACT_INTERVAL_MS as u64 * per_ms;
    let compact_budget = azos_limits::MM_COMPACT_BUDGET_PAGES as usize;
    let mut next_compact = 0;
    // Compression rounds a pass makes at most: one per swap slot it can fill,
    // and the first.
    let rounds = zpool::SWAP_SEGMENTS as u32 + 1;
    RECLAIM_TID.store(azos_sched::current_task_tid(), SeqCst);
    let capacity = AGES.lock().reserve();
    if azos_mm::aging::CEILING != 0 {
        azos_records::kinfo!("[RECLAIM] age table: {} chunks for {} pages of RAM (ceiling {})", capacity, pmm::total_pages(), azos_mm::aging::CEILING);
    }
    // A kick that found nothing to free holds the next ones off for a poll: a pass per tick would only burn the CPU.
    let mut hold = 0;
    loop {
        let kicked = nap(azos_time::now() + poll, hold);
        announce_all();
        // Real-time CPU. Placement forbids the task here, and the pass will not run.
        if on_rt_cpu() {
            continue;
        }
        assist::pass_begin();
        note_pinned_domains();
        let mut changed = 0usize;
        azos_mm::scrub::step(|_| changed += 1);
        if changed != 0 {
            azos_records::kwarn!("[MM] {} immutable frame(s) no longer match their hash and were retired", changed);
        }
        azos_mm::retire::retry_pending();
        age_all(aging);
        let before = pmm::free_pages();
        let mut freed = 0;
        if system_low() || domain_over_high() {
            let mut pass = Pass { rt_hart: false, freed: 0 };
            zpool::reclaim_pass(&mut pass, rounds);
            freed = pass.freed;
        } else {
            // Free memory is fine. An idle swap file gives back the tail it grew for the last storm.
            pager::swap_trim();
            if azos_time::now() >= next_compact {
                next_compact = azos_time::now() + compact_gap;
                compact_stage(compact_budget);
            }
        }
        if assist::hold_off(kicked, freed, before, pmm::free_pages(), assist::waiting()) {
            hold = azos_time::now() + poll;
        }
        last_resort_look(per_ms);
        assist::progress();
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
    let total = pmm::total_pages();
    pmm::set_low_mark(total - (total * azos_limits::MM_RECLAIM_HIGH_PCT as usize).div_ceil(100));
    assist::set_assist_hooks(assist_caller, assist_drop);
    assist::set_nap_hook(nap_ms);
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
