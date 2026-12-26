// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel supervises the component manager, the ML service, and kernel-hosted drivers. The identity that survives a restart is the image path.
//! No syscall reaches this table. A refused spawn counts like a crash, unless its reservation only waits for the last life's share. The first restart in a window is immediate. Later ones wait [`DRIVER_RESTART_COOLDOWN_MS`].
//! [`SupTable`] takes every time as an argument, in the caller's clock units.

use azos_sync::SpinLock;

pub use crate::driver::{DRIVER_MAX_RESTARTS, DRIVER_RESTART_COOLDOWN_MS};

/// An image that does not fit runs unsupervised.
pub const MAX_SUPERVISED: usize = 8;

/// Kconfig `SUP_RESTART_BURST`'s range.
pub const SUP_BURST_MAX: usize = 16;

/// Times are in the caller's clock units.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SupPolicy {
    /// Clamped to 1..=[`SUP_BURST_MAX`].
    pub burst: u8,
    /// `u64::MAX` retains grants for the entire boot.
    pub interval: u64,
    pub cooldown: u64,
}

impl SupPolicy {
    fn burst_limit(&self) -> usize {
        (self.burst as usize).clamp(1, SUP_BURST_MAX)
    }

    /// Charge one restart, retaining only earlier grants inside the window.
    pub(crate) fn charge_restart(
        &self, window: &mut [u64; SUP_BURST_MAX], window_n: &mut u8, now: u64,
    ) -> Option<u8> {
        azos_common::window::charge(window, window_n, self.burst_limit(), self.interval, now)
    }
}

pub const SUP_IMAGE_MAX: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SupOrigin {
    Spawned,
    /// Dies only through a contained kernel panic (exit status 134). The successor is a new kernel task on the same entry point.
    KernelHost,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SupState {
    Free,
    Serving,
    /// Budget left. The successor is due at `not_before`.
    Restarting,
    /// Budget spent, or the successor could not be created. Final.
    Down,
    /// Exited 0 under `on-failure`, or ended under `restart = no`. Final.
    Exited,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SupRestart {
    /// A clean exit (code 0) is final.
    OnFailure,
    Always,
    No,
}

#[derive(Clone, Copy, Debug)]
pub struct SupEntry {
    pub state: SupState,
    pub restart: SupRestart,
    pub origin: SupOrigin,
    pub image: [u8; SUP_IMAGE_MAX],
    pub image_len: u8,
    /// 0 is none.
    pub tid: u32,
    pub dead_tid: u32,
    /// The decision reads [`Self::window`], not this.
    pub restarts: u8,
    /// Oldest first. The first [`Self::window_n`] entries are still inside the interval.
    pub window: [u64; SUP_BURST_MAX],
    pub window_n: u8,
    pub died_at: u64,
    pub respawned_at: u64,
    pub not_before: u64,
    /// Since when its successor waits for a share of the CPU ([`SupTable::respawn_waits`]).
    pub waits_since: Option<u64>,
    /// Until the exit hook finishes, a successor would claim an endpoint its predecessor still serves.
    pub held: bool,
    pub recorded: bool,
    #[cfg(feature = "driver-swap")]
    pub swap_pending: bool,
    /// 0 is none. Not the entry's task until [`SupTable::swap_commit`], and a swap spends none of the restart budget.
    #[cfg(feature = "driver-swap")]
    pub successor: u32,
    /// The endpoints may be the successor's from here to the commit, so its death is the entry's ([`SupTable::swap_flip`]).
    #[cfg(feature = "driver-swap")]
    pub flipping: bool,
    /// The other task of a flip that a death ended, until the restart. 0 is none.
    #[cfg(feature = "driver-swap")]
    pub partner: u32,
    /// May go below 0 when a child's hook runs before the count is added. No successor is due while any remain.
    pub children: i16,
    /// The supervisor task is at its restart or its swap ([`SupTable::work_broken`]).
    pub at_work: bool,
}

impl SupEntry {
    pub const fn empty() -> Self {
        SupEntry {
            state: SupState::Free,
            restart: SupRestart::OnFailure,
            origin: SupOrigin::Spawned,
            image: [0; SUP_IMAGE_MAX],
            image_len: 0,
            tid: 0,
            dead_tid: 0,
            restarts: 0,
            window: [0; SUP_BURST_MAX],
            window_n: 0,
            died_at: 0,
            respawned_at: 0,
            not_before: 0,
            waits_since: None,
            held: false,
            recorded: false,
            #[cfg(feature = "driver-swap")]
            swap_pending: false,
            #[cfg(feature = "driver-swap")]
            successor: 0,
            #[cfg(feature = "driver-swap")]
            flipping: false,
            #[cfg(feature = "driver-swap")]
            partner: 0,
            children: 0,
            at_work: false,
        }
    }

    pub fn image(&self) -> &[u8] {
        &self.image[..self.image_len as usize]
    }

    /// `tid` is a task this entry's restart comes after.
    #[cfg(feature = "driver-swap")]
    fn follows(&self, tid: u32) -> bool {
        self.dead_tid == tid || self.partner == tid
    }

    #[cfg(not(feature = "driver-swap"))]
    fn follows(&self, tid: u32) -> bool {
        self.dead_tid == tid
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExitVerdict {
    NotSupervised,
    Restart { slot: usize, attempt: u8, not_before: u64 },
    /// `restarts` is the total granted before the image stays down.
    GiveUp { slot: usize, restarts: u8 },
    Exited { slot: usize, restarts: u8 },
    NoRestart { slot: usize, restarts: u8, code: i32 },
}

/// Flight recorder `SAFETY_DRIVER_SUPERVISOR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupFall {
    GaveUp,
    NoRestart,
}

fn fall_of(e: &SupEntry) -> Option<SupFall> {
    match e.state {
        SupState::Down => Some(SupFall::GaveUp),
        SupState::Exited if e.restart == SupRestart::No => Some(SupFall::NoRestart),
        _ => None,
    }
}

/// `managed` is the mark on the child, never the parent's row. That slot may be freed before the child's exit hook runs.
pub fn manager_child_holds(managed: bool, restart: SupRestart, code: i32) -> bool {
    managed
        && match restart {
            SupRestart::Always => true,
            SupRestart::No => false,
            SupRestart::OnFailure => code != 0,
        }
}

/// No clock, no lock, no scheduler.
pub struct SupTable {
    entries: [SupEntry; MAX_SUPERVISED],
}

impl SupTable {
    pub const fn new() -> Self {
        SupTable { entries: [SupEntry::empty(); MAX_SUPERVISED] }
    }

    fn slot_of_tid(&self, tid: u32) -> Option<usize> {
        if tid == 0 {
            return None; // 0 is no task, never a live TID
        }
        self.entries.iter().position(|e| e.state != SupState::Free && e.tid == tid)
    }

    /// `None` when the table is full or the path does not fit. The program then runs unsupervised.
    pub fn note_started(&mut self, tid: u32, image: &[u8]) -> Option<usize> {
        self.note_supervised(tid, image, SupOrigin::Spawned)
    }


    pub fn note_kernel_host(&mut self, tid: u32, name: &[u8]) -> Option<usize> {
        self.note_supervised(tid, name, SupOrigin::KernelHost)
    }

    fn note_supervised(&mut self, tid: u32, image: &[u8], origin: SupOrigin) -> Option<usize> {
        if tid == 0 || image.is_empty() || image.len() > SUP_IMAGE_MAX {
            return None;
        }
        if let Some(i) = self.slot_of_tid(tid) {
            return Some(i);
        }
        let i = self.entries.iter().position(|e| e.state == SupState::Free)?;
        let mut e = SupEntry::empty();
        e.state = SupState::Serving;
        e.origin = origin;
        e.image[..image.len()].copy_from_slice(image);
        e.image_len = image.len() as u8;
        e.tid = tid;
        self.entries[i] = e;
        Some(i)
    }

    /// `false` for a free slot. Set before the task can run.
    pub fn set_restart(&mut self, slot: usize, restart: SupRestart) -> bool {
        match self.entries.get_mut(slot) {
            Some(e) if e.state != SupState::Free => {
                e.restart = restart;
                true
            }
            _ => false,
        }
    }

    #[cfg(not(feature = "driver-swap"))]
    fn successor_ended(&mut self, _tid: u32, _now: u64) -> Option<usize> {
        None
    }

    /// `tid` was the successor of a swap under way. Before the flip the swap is over and the old task stays the entry's (`None`). Once it
    /// has begun the successor may serve already: it is the entry's task, and dies as one.
    ///
    /// Mutants `swap-flip-death-unseen`, `swap-early-death-kept`.
    #[cfg(feature = "driver-swap")]
    fn successor_ended(&mut self, tid: u32, now: u64) -> Option<usize> {
        if tid == 0 {
            return None;
        }
        let i = self.entries.iter().position(|e| e.state == SupState::Serving && e.successor == tid)?;
        let e = &mut self.entries[i];
        e.successor = 0;
        if !core::mem::take(&mut e.flipping) {
            return None;
        }
        e.partner = e.tid;
        e.tid = tid;
        e.respawned_at = now;
        Some(i)
    }

    #[cfg(not(feature = "driver-swap"))]
    fn partner_ended(&mut self, _tid: u32) -> Option<ExitVerdict> {
        None
    }

    /// Both tasks of a flip ended. The first was charged. This one may serve the endpoints, so it holds them for the same restart.
    ///
    /// Mutant `swap-second-death-frees-names`.
    #[cfg(feature = "driver-swap")]
    fn partner_ended(&mut self, tid: u32) -> Option<ExitVerdict> {
        if tid == 0 {
            return None;
        }
        let slot = self.entries.iter().position(|e| e.state == SupState::Restarting && e.tid == 0 && e.partner == tid)?;
        let e = &mut self.entries[slot];
        e.held = false;
        Some(ExitVerdict::Restart { slot, attempt: e.window_n, not_before: e.not_before })
    }

    /// `code` 0 is a clean exit. Anything else is a failure (`128 + signal` for a kill).
    pub fn on_exit(&mut self, tid: u32, now: u64, code: i32, policy: SupPolicy) -> ExitVerdict {
        if let Some(v) = self.partner_ended(tid) {
            return v;
        }
        let Some(i) = self.slot_of_tid(tid).or_else(|| self.successor_ended(tid, now)) else {
            return ExitVerdict::NotSupervised;
        };
        let e = &mut self.entries[i];
        match e.state {
            SupState::Serving | SupState::Restarting => {
                // A death during a swap ends it. The kernel's swap sees the task change and cancels what it started.
                #[cfg(feature = "driver-swap")]
                {
                    e.swap_pending = false;
                    if core::mem::take(&mut e.flipping) {
                        e.partner = e.successor;
                    }
                    e.successor = 0;
                }
                e.dead_tid = tid;
                e.tid = 0;
                e.died_at = now;
                e.recorded = false;
                e.children = 0;
                e.at_work = false;
                if e.restart == SupRestart::No {
                    // Left unrecorded so the flight recorder sees a driver that is gone for good.
                    e.state = SupState::Exited;
                    e.recorded = false;
                    return ExitVerdict::NoRestart { slot: i, restarts: e.restarts, code };
                }
                if code == 0 && e.restart == SupRestart::OnFailure {
                    e.state = SupState::Exited;
                    e.recorded = true; // nothing for the supervisor to record
                    return ExitVerdict::Exited { slot: i, restarts: e.restarts };
                }
                e.held = false;
                Self::failed(e, i, now, policy)
            }
            SupState::Free | SupState::Down | SupState::Exited => ExitVerdict::NotSupervised,
        }
    }

    fn failed(e: &mut SupEntry, i: usize, now: u64, policy: SupPolicy) -> ExitVerdict {
        e.waits_since = None;
        if let Some(attempt) = policy.charge_restart(&mut e.window, &mut e.window_n, now) {
            e.restarts = e.restarts.saturating_add(1);
            e.state = SupState::Restarting;
            e.not_before = if attempt == 1 {
                now
            } else {
                now.max(e.respawned_at.saturating_add(policy.cooldown))
            };
            ExitVerdict::Restart { slot: i, attempt, not_before: e.not_before }
        } else {
            e.state = SupState::Down;
            e.recorded = false;
            ExitVerdict::GiveUp { slot: i, restarts: e.restarts }
        }
    }

    /// The successor's reservation is refused only for what threads that are gone ran ahead of their rate. That is over within their
    /// period, so it spends no restart and no cooldown. When to ask again: after as long as it has waited already. `None` once it has
    /// waited for a cooldown: it is a refusal like another then ([`Self::respawn_refused`]).
    pub fn respawn_waits(&mut self, slot: usize, now: u64, policy: SupPolicy) -> Option<u64> {
        let e = self.entries.get_mut(slot).filter(|e| e.state == SupState::Restarting && e.tid == 0)?;
        let waited = now.saturating_sub(*e.waits_since.get_or_insert(now));
        if waited >= policy.cooldown {
            return None;
        }
        e.not_before = now + waited.max(policy.cooldown / 200).max(1).min(policy.cooldown - waited);
        Some(e.not_before)
    }

    /// `held` and `dead_tid` stay. `respawned_at` becomes `now`, so the next attempt keeps the cooldown.
    pub fn respawn_refused(&mut self, slot: usize, now: u64, policy: SupPolicy) -> ExitVerdict {
        match self.entries.get_mut(slot) {
            Some(e) if e.state == SupState::Restarting && e.tid == 0 => {
                e.respawned_at = now;
                Self::failed(e, slot, now, policy)
            }
            _ => ExitVerdict::NotSupervised,
        }
    }

    pub fn held(&mut self, slot: usize) -> bool {
        match self.entries.get_mut(slot) {
            Some(e) if e.state == SupState::Restarting && e.tid == 0 && !e.held => {
                e.held = true;
                true
            }
            _ => false,
        }
    }

    pub fn children_stopping(&mut self, slot: usize, n: usize) -> bool {
        match self.entries.get_mut(slot) {
            Some(e) if e.state == SupState::Restarting && e.tid == 0 => {
                e.children = e.children.saturating_add(n.min(i16::MAX as usize) as i16);
                true
            }
            _ => false,
        }
    }

    pub fn child_gone(&mut self, parent: u32) -> Option<usize> {
        if parent == 0 {
            return None;
        }
        let i = self.entries.iter().position(|e| e.state == SupState::Restarting && e.tid == 0 && e.follows(parent))?;
        self.entries[i].children = self.entries[i].children.saturating_sub(1);
        Some(i)
    }

    /// An entry whose exit hook has not finished, or whose children have not, is neither due nor a candidate for the earliest time.
    pub fn next_due(&self, now: u64) -> (Option<usize>, Option<u64>) {
        let mut earliest: Option<u64> = None;
        for (i, e) in self.entries.iter().enumerate() {
            if e.state == SupState::Restarting && e.tid == 0 && e.held && e.children <= 0 {
                if e.not_before <= now {
                    return (Some(i), None);
                }
                earliest = Some(earliest.map_or(e.not_before, |t| t.min(e.not_before)));
            }
        }
        (None, earliest)
    }

    pub fn respawned(&mut self, slot: usize, heir: u32, now: u64) -> bool {
        match self.entries.get_mut(slot) {
            Some(e) if e.state == SupState::Restarting && e.tid == 0 && heir != 0 => {
                e.state = SupState::Serving;
                e.tid = heir;
                e.respawned_at = now;
                e.waits_since = None;
                e.at_work = false;
                #[cfg(feature = "driver-swap")]
                {
                    e.partner = 0;
                }
                true
            }
            _ => false,
        }
    }

    pub fn respawn_failed(&mut self, slot: usize) -> bool {
        match self.entries.get_mut(slot) {
            Some(e) if e.state == SupState::Restarting && e.tid == 0 => {
                e.state = SupState::Down;
                e.recorded = false;
                true
            }
            _ => false,
        }
    }

    /// A restart and a clean exit under `on-failure` need no mark. They are recorded as they happen.
    pub fn next_unrecorded(&self) -> Option<usize> {
        self.entries.iter().position(|e| !e.recorded && fall_of(e).is_some())
    }

    pub fn fall(&self, slot: usize) -> Option<SupFall> {
        self.entries.get(slot).and_then(fall_of)
    }

    pub fn mark_recorded(&mut self, slot: usize) {
        if let Some(e) = self.entries.get_mut(slot) {
            e.recorded = true;
        }
    }

    pub fn entry(&self, slot: usize) -> Option<SupEntry> {
        self.entries.get(slot).copied().filter(|e| e.state != SupState::Free)
    }
}

/// What the supervisor task was at when it died ([`SupTable::work_broken`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Broken {
    /// A restart. It counts as one refused.
    Restart(ExitVerdict),
    /// A swap that had given nothing away. It is over: the old task serves on, `successor` (0 is none) is to be stopped.
    #[cfg(feature = "driver-swap")]
    Swap { old: u32, successor: u32 },
    /// A swap at its flip. Either task may serve: both are to be stopped, and their end is one death of the entry.
    #[cfg(feature = "driver-swap")]
    Flip { old: u32, successor: u32 },
}

impl SupTable {
    /// The supervisor task turns to `slot`, whose restart is due or whose swap was asked for.
    pub fn work_began(&mut self, slot: usize) {
        if let Some(e) = self.entries.get_mut(slot) {
            e.at_work = true;
        }
    }

    pub fn work_over(&mut self, slot: usize) {
        if let Some(e) = self.entries.get_mut(slot) {
            e.at_work = false;
        }
    }

    /// The supervisor task died, and the one made after it asks what the dead one left half done, until `None`. The rest of the table is
    /// as good as before. What ended it is not simply tried again: such a restart spends its own entry's budget, which is over before the
    /// supervisor's, and a swap is given up.
    ///
    /// Mutants `broken-restart-uncharged`, `broken-swap-tried-again`, `broken-flip-called-off`.
    pub fn work_broken(&mut self, now: u64, policy: SupPolicy) -> Option<Broken> {
        while let Some(slot) = self.entries.iter().position(|e| e.at_work) {
            let e = &mut self.entries[slot];
            e.at_work = false;
            if e.state == SupState::Restarting && e.tid == 0 {
                return Some(Broken::Restart(self.respawn_refused(slot, now, policy)));
            }
            #[cfg(feature = "driver-swap")]
            if e.state == SupState::Serving && (e.swap_pending || e.successor != 0) {
                let old = e.tid;
                if e.flipping {
                    return Some(Broken::Flip { old, successor: e.successor });
                }
                return Some(Broken::Swap { old, successor: self.swap_abort(slot) });
            }
        }
        None
    }
}

/// What follows the end of the supervisor task itself ([`OwnRestarts::ended`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OwnEnd {
    /// Another one goes on with the table.
    Again,
    /// Its restarts are spent. One more, which touches no driver and only ends the machine's work.
    Last,
    /// That one ended too.
    Over,
}

/// The restarts of the supervisor task itself, under the policy of what it supervises.
pub struct OwnRestarts {
    window: [u64; SUP_BURST_MAX],
    window_n: u8,
    last: bool,
}

impl OwnRestarts {
    pub const fn new() -> Self {
        OwnRestarts { window: [0; SUP_BURST_MAX], window_n: 0, last: false }
    }

    /// Mutant `supervisor-last-for-ever`.
    pub fn ended(&mut self, now: u64, policy: SupPolicy) -> OwnEnd {
        if self.last {
            return OwnEnd::Over;
        }
        if policy.charge_restart(&mut self.window, &mut self.window_n, now).is_some() {
            return OwnEnd::Again;
        }
        self.last = true;
        OwnEnd::Last
    }
}

impl Default for OwnRestarts {
    fn default() -> Self {
        Self::new()
    }
}

impl SupTable {
    /// The entry is freed, so the end is nobody's failure and nothing is restarted.
    pub fn retire(&mut self, tid: u32) -> bool {
        match self.slot_of_tid(tid) {
            Some(i) => {
                self.entries[i] = SupEntry::empty();
                true
            }
            None => false,
        }
    }

    pub fn find_image(&self, image: &[u8]) -> Option<(usize, SupEntry)> {
        self.entries
            .iter()
            .position(|e| e.state != SupState::Free && e.image() == image)
            .map(|i| (i, self.entries[i]))
    }
}

/// Endpoints are handed over. They are not drained, and the restart budget does not move.
#[cfg(feature = "driver-swap")]
impl SupTable {
    /// A kernel host cannot. It is not created again from a signed row.
    pub fn request_swap(&mut self, slot: usize) -> bool {
        match self.entries.get_mut(slot) {
            Some(e)
                if e.state == SupState::Serving
                    && e.origin == SupOrigin::Spawned
                    && e.tid != 0
                    && e.successor == 0
                    && !e.swap_pending =>
            {
                e.swap_pending = true;
                true
            }
            _ => false,
        }
    }

    pub fn next_swap(&self) -> Option<usize> {
        self.entries.iter().position(|e| e.state == SupState::Serving && e.swap_pending && e.successor == 0)
    }

    pub fn swap_refused(&mut self, slot: usize) {
        if let Some(e) = self.entries.get_mut(slot) {
            e.swap_pending = false;
        }
    }

    pub fn swap_begin(&mut self, slot: usize, successor: u32) -> bool {
        match self.entries.get_mut(slot) {
            Some(e)
                if e.state == SupState::Serving
                    && e.swap_pending
                    && e.successor == 0
                    && successor != 0
                    && successor != e.tid =>
            {
                e.swap_pending = false;
                e.successor = successor;
                true
            }
            _ => false,
        }
    }

    /// The endpoints go to the successor next. `false` when either task of the swap has ended.
    pub fn swap_flip(&mut self, slot: usize) -> bool {
        match self.entries.get_mut(slot) {
            Some(e) if e.state == SupState::Serving && e.tid != 0 && e.successor != 0 => {
                e.flipping = true;
                true
            }
            _ => false,
        }
    }

    /// The old task is no longer supervised, so its end starts no restart. The budget stays.
    pub fn swap_commit(&mut self, slot: usize, now: u64) -> Option<(u32, u32)> {
        let e = self.entries.get_mut(slot)?;
        if e.state != SupState::Serving || e.successor == 0 || e.tid == 0 || !core::mem::take(&mut e.flipping) {
            return None;
        }
        let (old, new) = (e.tid, e.successor);
        e.tid = new;
        e.successor = 0;
        e.respawned_at = now;
        Some((old, new))
    }

    /// 0 means there is no successor for the kernel to stop. The old task stays.
    pub fn swap_abort(&mut self, slot: usize) -> u32 {
        match self.entries.get_mut(slot) {
            Some(e) => {
                e.swap_pending = false;
                e.flipping = false;
                core::mem::take(&mut e.successor)
            }
            None => 0,
        }
    }
}

/// The one time limit of a swap, from its start: whatever it waits for waits against the same one, as other drivers' restarts wait
/// behind it.
///
/// Mutant `swap-waits-on`.
#[cfg(feature = "driver-swap")]
#[derive(Clone, Copy)]
pub struct SwapLimit {
    began: u64,
    limit: u64,
}

#[cfg(feature = "driver-swap")]
impl SwapLimit {
    pub const fn begin(now: u64, limit: u64) -> Self {
        Self { began: now, limit }
    }

    pub const fn half_gone(&self, now: u64) -> bool {
        now.saturating_sub(self.began) > self.limit / 2
    }

    /// Look until `look` answers, with a `nap` between looks. One look at least; `None` once the time is over.
    pub fn wait<T>(&self, now: impl Fn() -> u64, nap: impl Fn(), mut look: impl FnMut() -> Option<T>) -> Option<T> {
        loop {
            if let Some(found) = look() {
                return Some(found);
            }
            if now().saturating_sub(self.began) >= self.limit {
                return None;
            }
            nap();
        }
    }
}

impl Default for SupTable {
    fn default() -> Self {
        Self::new()
    }
}

static SUPERVISOR: SpinLock<SupTable> = SpinLock::new(SupTable::new());

static OWN_RESTARTS: SpinLock<OwnRestarts> = SpinLock::new(OwnRestarts::new());

/// The supervisor task has ended.
pub fn sup_own_end(now: u64, policy: SupPolicy) -> OwnEnd {
    OWN_RESTARTS.lock().ended(now, policy)
}

pub fn sup_work_began(slot: usize) {
    SUPERVISOR.lock().work_began(slot)
}

pub fn sup_work_over(slot: usize) {
    SUPERVISOR.lock().work_over(slot)
}

pub fn sup_work_broken(now: u64, policy: SupPolicy) -> Option<Broken> {
    SUPERVISOR.lock().work_broken(now, policy)
}

pub fn sup_note_started(tid: u32, image: &[u8]) -> Option<usize> {
    SUPERVISOR.lock().note_started(tid, image)
}

pub fn sup_note_kernel_host(tid: u32, name: &[u8]) -> Option<usize> {
    SUPERVISOR.lock().note_kernel_host(tid, name)
}

pub fn sup_retire(tid: u32) -> bool {
    SUPERVISOR.lock().retire(tid)
}

pub fn sup_respawn_refused(slot: usize, now: u64, policy: SupPolicy) -> ExitVerdict {
    SUPERVISOR.lock().respawn_refused(slot, now, policy)
}

pub fn sup_respawn_waits(slot: usize, now: u64, policy: SupPolicy) -> Option<u64> {
    SUPERVISOR.lock().respawn_waits(slot, now, policy)
}

pub fn sup_set_restart(slot: usize, restart: SupRestart) -> bool {
    SUPERVISOR.lock().set_restart(slot, restart)
}

pub fn sup_on_exit(tid: u32, now: u64, code: i32, policy: SupPolicy) -> ExitVerdict {
    SUPERVISOR.lock().on_exit(tid, now, code, policy)
}

pub fn sup_held(slot: usize) -> bool {
    SUPERVISOR.lock().held(slot)
}

pub fn sup_children_stopping(slot: usize, n: usize) -> bool {
    SUPERVISOR.lock().children_stopping(slot, n)
}

pub fn sup_child_gone(parent: u32) -> Option<usize> {
    SUPERVISOR.lock().child_gone(parent)
}

pub fn sup_next_due(now: u64) -> (Option<usize>, Option<u64>) {
    SUPERVISOR.lock().next_due(now)
}

pub fn sup_respawned(slot: usize, heir: u32, now: u64) -> bool {
    SUPERVISOR.lock().respawned(slot, heir, now)
}

pub fn sup_respawn_failed(slot: usize) -> bool {
    SUPERVISOR.lock().respawn_failed(slot)
}

/// One hold, so the entry and the fall match the slot.
pub fn sup_next_unrecorded() -> Option<(usize, SupEntry, SupFall)> {
    let t = SUPERVISOR.lock();
    let slot = t.next_unrecorded()?;
    Some((slot, t.entry(slot)?, t.fall(slot)?))
}

pub fn sup_mark_recorded(slot: usize) {
    SUPERVISOR.lock().mark_recorded(slot)
}

pub fn sup_entry(slot: usize) -> Option<SupEntry> {
    SUPERVISOR.lock().entry(slot)
}

/// 0 until the supervisor task runs.
#[cfg(feature = "driver-swap")]
static SUPERVISOR_TASK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[cfg(feature = "driver-swap")]
pub fn sup_set_task(tid: u32) {
    SUPERVISOR_TASK.store(tid, core::sync::atomic::Ordering::Release);
}

/// Wakes the supervisor task so it begins the swap.
#[cfg(feature = "driver-swap")]
pub fn sup_request_swap(slot: usize) -> bool {
    if !SUPERVISOR.lock().request_swap(slot) {
        return false;
    }
    let sup = SUPERVISOR_TASK.load(core::sync::atomic::Ordering::Acquire);
    if sup != 0 {
        crate::scheduler::wake_task_by_tid(sup, &|r| matches!(r, crate::WaitReason::Timer(_)));
    }
    true
}

#[cfg(feature = "driver-swap")]
pub fn sup_next_swap() -> Option<usize> {
    SUPERVISOR.lock().next_swap()
}

#[cfg(feature = "driver-swap")]
pub fn sup_swap_refused(slot: usize) {
    SUPERVISOR.lock().swap_refused(slot)
}

#[cfg(feature = "driver-swap")]
pub fn sup_swap_begin(slot: usize, successor: u32) -> bool {
    SUPERVISOR.lock().swap_begin(slot, successor)
}

/// How the flip of a swap ended ([`sup_swap_flip`]).
#[cfg(feature = "driver-swap")]
#[derive(Debug, PartialEq, Eq)]
pub enum Flip<E> {
    /// The successor is the entry's task and serves this many endpoints.
    Done(usize),
    /// The old task is still the entry's and serves on: `rebind` refused, or the successor had ended before it (`None`).
    Back(Option<E>),
    /// The entry's task ended and was charged as after any death. What the other one still serves has nobody behind it.
    Lost { restarts: bool },
}

/// The flip: `rebind` gives the successor the endpoints, then it is the entry's task. A death at any moment is seen here or by
/// [`SupTable::on_exit`], as both hold the table.
///
/// Mutant `swap-flip-unmarked`.
#[cfg(feature = "driver-swap")]
pub fn sup_swap_flip<E>(slot: usize, now: impl Fn() -> u64, rebind: impl FnOnce() -> Result<usize, E>) -> Flip<E> {
    let begun = SUPERVISOR.lock().swap_flip(slot);
    let back = if begun {
        match rebind() {
            Ok(n) => {
                let done = SUPERVISOR.lock().swap_commit(slot, now());
                if done.is_some() {
                    return Flip::Done(n);
                }
                None
            }
            Err(e) => {
                let stays = SUPERVISOR.lock().swap_abort(slot) != 0;
                stays.then_some(Flip::Back(Some(e)))
            }
        }
    } else {
        let serves = SUPERVISOR.lock().entry(slot).is_some_and(|e| e.state == SupState::Serving);
        serves.then_some(Flip::Back(None))
    };
    back.unwrap_or_else(|| Flip::Lost {
        restarts: SUPERVISOR.lock().entry(slot).is_some_and(|e| e.state == SupState::Restarting),
    })
}

#[cfg(feature = "driver-swap")]
pub fn sup_swap_abort(slot: usize) -> u32 {
    SUPERVISOR.lock().swap_abort(slot)
}

pub fn sup_find_image(image: &[u8]) -> Option<(usize, SupEntry)> {
    SUPERVISOR.lock().find_image(image)
}

pub const MANAGER_ROWS: usize = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagerRow {
    pub row: u16,
    /// A handle the manager holds names the Domain after the task ended.
    pub dead: u32,
    /// The one task that may give the row up.
    pub manager: u32,
    pub deaths: u8,
    pub restarts: u8,
    pub held: bool,
}

pub struct ManagerRows {
    rows: [Option<ManagerRow>; MANAGER_ROWS],
}

impl ManagerRows {
    pub const fn new() -> Self {
        ManagerRows { rows: [None; MANAGER_ROWS] }
    }

    /// `None` when the table is full.
    pub fn died(&mut self, row: u16, dead: u32, manager: u32) -> Option<u8> {
        let i = self.rows.iter().position(|r| r.is_some_and(|r| r.row == row))
            .or_else(|| self.rows.iter().position(Option::is_none))?;
        let r = self.rows[i].get_or_insert(ManagerRow { row, dead, manager, deaths: 0, restarts: 0, held: false });
        r.dead = dead;
        r.manager = manager;
        r.deaths = r.deaths.saturating_add(1);
        r.held = true;
        Some(r.deaths)
    }

    pub fn started(&mut self, row: u16) -> Option<u8> {
        let r = self.rows.iter_mut().flatten().find(|r| r.row == row && r.held)?;
        r.held = false;
        r.restarts = r.restarts.saturating_add(1);
        Some(r.restarts)
    }

    pub fn give_up(&mut self, caller: u32, dead: u32) -> Option<(u16, u8)> {
        if dead == 0 {
            return None;
        }
        let r = self.rows.iter_mut().flatten().find(|r| r.held && r.dead == dead && r.manager == caller)?;
        r.held = false;
        Some((r.row, r.restarts))
    }

    pub fn get(&self, row: u16) -> Option<ManagerRow> {
        self.rows.iter().flatten().find(|r| r.row == row).copied()
    }
}

impl Default for ManagerRows {
    fn default() -> Self {
        Self::new()
    }
}

static MANAGER_ROWS_TABLE: SpinLock<ManagerRows> = SpinLock::new(ManagerRows::new());

pub fn sup_manager_child_died(row: u16, dead: u32, manager: u32) -> Option<u8> {
    MANAGER_ROWS_TABLE.lock().died(row, dead, manager)
}

pub fn sup_manager_child_started(row: u16) -> Option<u8> {
    MANAGER_ROWS_TABLE.lock().started(row)
}

pub fn sup_manager_gives_up(caller: u32, dead: u32) -> Option<(u16, u8)> {
    MANAGER_ROWS_TABLE.lock().give_up(caller, dead)
}
