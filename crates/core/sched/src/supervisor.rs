// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's cold-restart supervisor: what it keeps up itself.
//!
//! Every ring-3 component of the topology is the component manager's
//! (`userspace/services/compmgr`), drivers included: the manager restarts them.
//! The kernel supervises only what nothing in ring 3 could keep up (see
//! *Origins*): the component manager itself and the ML service, which it
//! spawns because the system declares them, and the host task of a driver
//! placed in the kernel. When one dies (a fault, a seccomp kill, a kernel stop
//! request or a plain exit) the kernel keeps its named endpoints and its
//! service names, re-creates the task, and hands those to the new task.
//!
//! # When it restarts (systemd's model)
//!
//! * **Only on failure** (`Restart=on-failure`, the default): a task killed
//!   by a fault, a seccomp kill or a kernel stop request, or one that exits
//!   with a code other than 0. A driver that exits 0 finished on purpose: its
//!   entry goes [`SupState::Exited`] and everything is released as for any
//!   task.
//! * **Per row** (DRVPLACE): the signed topology's `restart` key
//!   ([`SupRestart`], set by the kernel with [`sup_set_restart`] before the
//!   task runs) may say `always` (a clean exit is restarted too, against the
//!   same window) or `no` (no end is restarted: the entry goes `Exited` at
//!   once, [`ExitVerdict::NoRestart`], and that end is recorded on the flight
//!   recorder as a give-up is, [`SupFall::NoRestart`]).
//! * **Within a window** (`StartLimitBurst` / `StartLimitIntervalSec`): at
//!   most [`SupPolicy::burst`] restarts within [`SupPolicy::interval`]. The
//!   failure after that is final ([`SupState::Down`]): everything is released
//!   and the image stays down until the machine restarts. A restart older than
//!   the interval no longer counts, so a driver that fails rarely is always
//!   restarted. The kernel takes both from Kconfig (`SUP_RESTART_BURST`,
//!   `SUP_RESTART_INTERVAL_S`; defaults 3 and 300 s).
//!
//! # Why a table of its own, and not the AQ2 registry in `driver.rs`
//!
//! The AQ2 table was reachable from ring 3 (a registration call let any task
//! fill its 16 entries by name; deleted in D6), and `sys_wdt` moves its
//! `Crashed` entries back to `Registered` every ~500 ms. A restart decision taken there could be exhausted, or steered, by
//! a program that is not the driver. No syscall reaches this table: it is
//! written only by the kernel's own spawn of a declared image
//! ([`sup_note_started`]) or of a kernel host ([`sup_note_kernel_host`]), by
//! the exit hook ([`sup_on_exit`]) and by the supervisor task. It shares the AQ2
//! cooldown constant; its budget is the window above.
//!
//! # Identity
//!
//! TIDs are never reused within an uptime, so a task that is re-created has a
//! new TID. The identity that survives is the **image path** the spawn read
//! (and re-reads, and re-hashes against its seccomp profile, on every
//! restart). The entry follows the task through `Serving` → `Restarting`
//! (died, a successor is due or starting) → `Serving` again, or → `Down`.
//!
//! # Origins
//!
//! * [`SupOrigin::Spawned`] — an image the kernel itself started through
//!   `SYS_SPAWN_EX`'s machinery because the system declares it: the component
//!   manager and the ML service ([`sup_note_started`]). It is supervised from
//!   its first instruction. Its successor is spawned again from the same path
//!   by the supervisor task.
//!
//! * [`SupOrigin::KernelHost`] — the host task of a driver placed
//!   in the kernel ([`sup_note_kernel_host`]). Supervised from the start like
//!   `Spawned`; it dies only through a contained kernel panic, and its
//!   successor is a new kernel task on the same entry point.
//!
//! All follow the same policy. Per row, the policy already separates the two
//! kinds of program a row can name: a server that must stay up never exits 0,
//! so every death is a failure and is restarted within the window; a one-shot
//! exits 0 when it is done and is not restarted ([`SupState::Exited`]).
//!
//! # What counts against the budget
//!
//! Every failed death of the entry's current task, and every successor whose
//! spawn is refused (its image no longer matches its profile, the file is
//! gone, the actuation gate is absent). So a restart that cannot succeed ends
//! in `Down` after the same number of attempts as a task that crashes, and
//! never loops. An image that has used its budget stays down until the
//! machine restarts.
//!
//! # Pacing
//!
//! A restart with none before it in the window is immediate, so its latency
//! is the mechanism's cost and nothing else. Each later one waits until
//! [`DRIVER_RESTART_COOLDOWN_MS`] has passed since the previous restart, so a
//! driver that dies at once cannot spend its whole budget in one burst of disk
//! reads.
//!
//! The pure table ([`SupTable`]) takes every time as an argument, in the
//! caller's clock units, so the host tests drive it without a clock.

use azos_sync::SpinLock;

pub use crate::driver::{DRIVER_MAX_RESTARTS, DRIVER_RESTART_COOLDOWN_MS};

/// Supervised images at once: the component manager, the ML service and the
/// kernel hosts of drivers. An image that does not fit runs unsupervised.
pub const MAX_SUPERVISED: usize = 8;

/// Largest restart burst a [`SupPolicy`] may name (Kconfig
/// `SUP_RESTART_BURST`'s range).
pub const SUP_BURST_MAX: usize = 16;

/// The restart limit, systemd's `StartLimitBurst` / `StartLimitIntervalSec`,
/// in the caller's clock units.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SupPolicy {
    /// Restarts allowed within `interval`, 1..=[`SUP_BURST_MAX`] (clamped).
    pub burst: u8,
    /// The window restarts are counted in.
    pub interval: u64,
    /// The pause between two restarts ([`DRIVER_RESTART_COOLDOWN_MS`]).
    pub cooldown: u64,
}

impl SupPolicy {
    fn burst_limit(&self) -> usize {
        (self.burst as usize).clamp(1, SUP_BURST_MAX)
    }
}

/// Longest image path kept.
pub const SUP_IMAGE_MAX: usize = 64;

/// How a supervised image was first started, and so how it is restarted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SupOrigin {
    /// A kernel spawn of a declared image ([`SupTable::note_started`]):
    /// supervised from the start; restarted by spawning the path again.
    Spawned,
    /// A driver placed in the kernel (Kconfig `DRV_*_PLACEMENT = kernel`),
    /// whose host is a kernel task ([`SupTable::note_kernel_host`]):
    /// supervised from the start, like `Spawned`. It can only die through a
    /// contained kernel panic (the panic policy's exit status 134); its
    /// successor is a new kernel task on the same entry point. The "image" is
    /// the host's name.
    KernelHost,
}

/// Where one supervised image is in its life.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SupState {
    /// Unused slot.
    Free,
    /// Its task is alive and supervised, from its start.
    Serving,
    /// Its task died with budget left; the successor is not created yet
    /// (due at `not_before`).
    Restarting,
    /// Budget spent (or the successor could not even be created). Final.
    Down,
    /// Its task exited 0 under `on-failure` (finished on purpose), or ended
    /// in any way under `restart = no`: not restarted. Final.
    Exited,
}

/// What ends of a supervised task are restarted: the topology row's
/// `restart` key (systemd's `Restart=`). The window applies to every
/// restart, whatever the policy.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SupRestart {
    /// A failure is restarted, a clean exit (code 0) is final. The default.
    OnFailure,
    /// Every end is restarted, a clean exit included.
    Always,
    /// No end is restarted.
    No,
}

/// One supervised image.
#[derive(Clone, Copy, Debug)]
pub struct SupEntry {
    pub state: SupState,
    /// Which ends are restarted ([`SupTable::set_restart`]).
    pub restart: SupRestart,
    /// How the image was first started; how its successors are created.
    pub origin: SupOrigin,
    /// The path the spawn opened, byte for byte.
    pub image: [u8; SUP_IMAGE_MAX],
    pub image_len: u8,
    /// The task currently standing for this image, 0 for none.
    pub tid: u32,
    /// The task that died last, for the report and the flight recorder.
    pub dead_tid: u32,
    /// Restarts granted so far, in total (for the report and the flight
    /// recorder). The decision reads [`Self::window`], not this.
    pub restarts: u8,
    /// When each restart still inside the policy's interval was granted, the
    /// first [`Self::window_n`] entries, oldest first.
    pub window: [u64; SUP_BURST_MAX],
    /// How many of [`Self::window`] are in use.
    pub window_n: u8,
    /// When the last death was seen (caller's clock).
    pub died_at: u64,
    /// When the last successor was created.
    pub respawned_at: u64,
    /// The earliest a pending successor may be created.
    pub not_before: u64,
    /// The exit hook has finished holding what the successor takes over (the
    /// named endpoints, service names). Until then no successor is due:
    /// created earlier, it would claim an endpoint its predecessor still
    /// serves. Cleared by every death, set by [`SupTable::held`].
    pub held: bool,
    /// The supervisor task has recorded the entry's fall to `Down`, or its
    /// end under `restart = no` ([`SupTable::fall`]). Cleared by every death,
    /// set by the supervisor once the record is written.
    pub recorded: bool,
    /// Live update: a swap of this image's task was asked for
    /// ([`SupTable::request_swap`]) and the supervisor has not begun it.
    #[cfg(feature = "driver-swap")]
    pub swap_pending: bool,
    /// Live update: the task created to replace [`Self::tid`] while the
    /// endpoints are being handed over (`endpoint_handover_*`), 0 for none.
    /// It is not the entry's task until [`SupTable::swap_commit`]; a swap is
    /// not a failure and spends none of the restart budget.
    #[cfg(feature = "driver-swap")]
    pub successor: u32,
    /// Children the dead task's exit stopped with it (`SPAWN_F_DIE_WITH_PARENT`)
    /// whose own exit hooks have not run yet ([`SupTable::children_stopping`],
    /// [`SupTable::child_gone`]). No successor is due before they have: a
    /// successor that started its own children earlier would race the old ones
    /// for the endpoints they still serve. May go below 0 for a moment, when a
    /// child's hook runs before the count is added.
    pub children: i16,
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
            held: false,
            recorded: false,
            #[cfg(feature = "driver-swap")]
            swap_pending: false,
            #[cfg(feature = "driver-swap")]
            successor: 0,
            children: 0,
        }
    }

    /// The image path.
    pub fn image(&self) -> &[u8] {
        &self.image[..self.image_len as usize]
    }
}

/// What a task's death means for the supervisor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExitVerdict {
    /// Not a supervised driver: release everything as usual.
    NotSupervised,
    /// Keep its slot, endpoints and names for a successor: restart
    /// `attempt` of the policy's burst within its interval, due at
    /// `not_before`.
    Restart { slot: usize, attempt: u8, not_before: u64 },
    /// Budget spent: release everything; the image stays down. `restarts` is
    /// the total granted before.
    GiveUp { slot: usize, restarts: u8 },
    /// It exited 0: release everything, no restart (`Restart=on-failure`).
    Exited { slot: usize, restarts: u8 },
    /// It ended with `code` under `restart = no`: release everything, no
    /// restart, whatever the code.
    NoRestart { slot: usize, restarts: u8, code: i32 },
}

/// A supervised driver's final end, as the supervisor task records it on the
/// flight recorder (`SAFETY_DRIVER_SUPERVISOR`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupFall {
    /// Its restart budget is spent, or no successor could be created: down.
    GaveUp,
    /// It ended under its row's `restart = no`: not restarted, by policy.
    NoRestart,
}

fn fall_of(e: &SupEntry) -> Option<SupFall> {
    match e.state {
        SupState::Down => Some(SupFall::GaveUp),
        SupState::Exited if e.restart == SupRestart::No => Some(SupFall::NoRestart),
        _ => None,
    }
}

/// Does a child of the component manager, ending with `code`, keep its named
/// endpoints for the successor the manager will start? `managed`: the mark the
/// spawn put on the child itself (never its parent's row, whose slot may be
/// freed before the child's exit hook runs); `restart`: its row's key.
pub fn manager_child_holds(managed: bool, restart: SupRestart, code: i32) -> bool {
    managed
        && match restart {
            SupRestart::Always => true,
            SupRestart::No => false,
            SupRestart::OnFailure => code != 0,
        }
}

/// The supervisor's table. Pure: no clock, no lock, no scheduler.
pub struct SupTable {
    entries: [SupEntry; MAX_SUPERVISED],
}

impl SupTable {
    pub const fn new() -> Self {
        SupTable { entries: [SupEntry::empty(); MAX_SUPERVISED] }
    }

    fn slot_of_tid(&self, tid: u32) -> Option<usize> {
        if tid == 0 {
            return None; // 0 is "no task", never a live TID
        }
        self.entries.iter().position(|e| e.state != SupState::Free && e.tid == tid)
    }

    /// The kernel is about to release `tid`, a task it spawned from `image`
    /// because the system declares it (a topology `start = true` row, the ML
    /// service). Supervised from now on, before it runs a single instruction:
    /// the entry is `Serving`. `None` when the table is full or
    /// the path does not fit: the program then runs unsupervised.
    pub fn note_started(&mut self, tid: u32, image: &[u8]) -> Option<usize> {
        self.note_supervised(tid, image, SupOrigin::Spawned)
    }

    /// The kernel has just created `tid`, the host task of a driver placed
    /// in the kernel, named `name`: supervised from now on, as
    /// [`Self::note_started`], with origin [`SupOrigin::KernelHost`].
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

    /// The restart policy of `slot` (its topology row's `restart`). Set by
    /// the kernel right after [`Self::note_started`], before the task can run. `false` for a free slot.
    pub fn set_restart(&mut self, slot: usize, restart: SupRestart) -> bool {
        match self.entries.get_mut(slot) {
            Some(e) if e.state != SupState::Free => {
                e.restart = restart;
                true
            }
            _ => false,
        }
    }

    /// Task `tid` is dying at `now` with exit code `code` (0 = a clean exit,
    /// anything else a failure: `128 + signal` for a kill).
    pub fn on_exit(&mut self, tid: u32, now: u64, code: i32, policy: SupPolicy) -> ExitVerdict {
        let Some(i) = self.slot_of_tid(tid) else {
            return ExitVerdict::NotSupervised;
        };
        let e = &mut self.entries[i];
        match e.state {
            SupState::Serving | SupState::Restarting => {
                // A death during a swap ends it: the kernel's swap sees the
                // entry's task changed and cancels what it started.
                #[cfg(feature = "driver-swap")]
                {
                    e.swap_pending = false;
                    e.successor = 0;
                }
                e.dead_tid = tid;
                e.tid = 0;
                e.died_at = now;
                e.recorded = false;
                e.children = 0;
                if e.restart == SupRestart::No {
                    // `restart = no`: any end is final, clean or not. Left
                    // unrecorded: a supervised driver gone for good belongs on
                    // the flight recorder, as a give-up does.
                    e.state = SupState::Exited;
                    e.recorded = false;
                    return ExitVerdict::NoRestart { slot: i, restarts: e.restarts, code };
                }
                if code == 0 && e.restart == SupRestart::OnFailure {
                    // Finished on purpose: `Restart=on-failure`.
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

    /// One failure of `e` at `now`, against the policy's window: another
    /// restart, or the give-up. Shared by a death ([`Self::on_exit`]) and a
    /// successor that could not be created ([`Self::respawn_refused`]).
    fn failed(e: &mut SupEntry, i: usize, now: u64, policy: SupPolicy) -> ExitVerdict {
        // Forget the restarts the interval has left behind.
        let n = e.window_n as usize;
        let kept = e.window[..n]
            .iter()
            .filter(|&&t| now.saturating_sub(t) < policy.interval)
            .count();
        e.window.copy_within(n - kept..n, 0);
        e.window_n = kept as u8;
        if kept >= policy.burst_limit() {
            e.state = SupState::Down;
            e.recorded = false;
            ExitVerdict::GiveUp { slot: i, restarts: e.restarts }
        } else {
            e.restarts = e.restarts.saturating_add(1);
            e.window[kept] = now;
            e.window_n = kept as u8 + 1;
            e.state = SupState::Restarting;
            e.not_before = if kept == 0 {
                now
            } else {
                now.max(e.respawned_at.saturating_add(policy.cooldown))
            };
            ExitVerdict::Restart { slot: i, attempt: e.window_n, not_before: e.not_before }
        }
    }

    /// The supervisor tried to spawn a successor for `slot` at `now` and the
    /// spawn was refused before any task existed (the image is gone, its bytes
    /// match no profile, its row has no instance left, the actuation gate is
    /// absent, safe mode). A failure like a death: another attempt within the
    /// window (`Restart`, due after the cooldown), or `GiveUp`.
    ///
    /// Nothing died, so what the last dead task left held stays held for the
    /// next attempt: `held` and `dead_tid` are kept, and `respawned_at` is set
    /// to `now` so the next attempt keeps the cooldown. On `GiveUp` the caller
    /// releases those orphans. `NotSupervised` when the slot was not waiting
    /// for a successor.
    pub fn respawn_refused(&mut self, slot: usize, now: u64, policy: SupPolicy) -> ExitVerdict {
        match self.entries.get_mut(slot) {
            Some(e) if e.state == SupState::Restarting && e.tid == 0 => {
                e.respawned_at = now;
                Self::failed(e, slot, now, policy)
            }
            _ => ExitVerdict::NotSupervised,
        }
    }

    /// The exit hook of `slot`'s dead task has held everything its successor
    /// takes over: from now on the successor may be created. `true` if the
    /// slot was waiting for exactly that.
    pub fn held(&mut self, slot: usize) -> bool {
        match self.entries.get_mut(slot) {
            Some(e) if e.state == SupState::Restarting && e.tid == 0 && !e.held => {
                e.held = true;
                true
            }
            _ => false,
        }
    }

    /// The dead task of `slot` stopped `n` children with it: its successor
    /// waits for their exit hooks ([`Self::child_gone`]). `false` unless the
    /// slot is waiting for a successor.
    pub fn children_stopping(&mut self, slot: usize, n: usize) -> bool {
        match self.entries.get_mut(slot) {
            Some(e) if e.state == SupState::Restarting && e.tid == 0 => {
                e.children = e.children.saturating_add(n.min(i16::MAX as usize) as i16);
                true
            }
            _ => false,
        }
    }

    /// A child stopped with `parent` has run its exit hook. The slot whose
    /// dead task is `parent`, if one is waiting for its successor.
    pub fn child_gone(&mut self, parent: u32) -> Option<usize> {
        if parent == 0 {
            return None;
        }
        let i = self.entries.iter().position(|e| e.state == SupState::Restarting && e.tid == 0 && e.dead_tid == parent)?;
        self.entries[i].children = self.entries[i].children.saturating_sub(1);
        Some(i)
    }

    /// The first entry whose successor is due at `now`, if any, and the
    /// earliest time a pending one becomes due otherwise. An entry whose exit
    /// hook has not finished holding ([`Self::held`]), or whose dead task's
    /// children have not all finished theirs, is neither.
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

    /// The supervisor created `heir` for `slot` at `now`. `false` (and nothing
    /// changed) when the slot is no longer waiting for one.
    pub fn respawned(&mut self, slot: usize, heir: u32, now: u64) -> bool {
        match self.entries.get_mut(slot) {
            Some(e) if e.state == SupState::Restarting && e.tid == 0 && heir != 0 => {
                e.state = SupState::Serving;
                e.tid = heir;
                e.respawned_at = now;
                true
            }
            _ => false,
        }
    }

    /// The supervisor could not create a successor for `slot` (task pool
    /// full): the entry goes down. `true` if it was waiting for one.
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

    /// The first entry that went `Down`, or ended under `restart = no`,
    /// without the supervisor recording it ([`Self::fall`] says which). (A
    /// restart is recorded by the supervisor as it creates the successor, so
    /// it needs no mark; a clean exit under `on-failure` is marked recorded
    /// as it happens: nothing to record.)
    pub fn next_unrecorded(&self) -> Option<usize> {
        self.entries.iter().position(|e| !e.recorded && fall_of(e).is_some())
    }

    /// What the supervisor records for `slot`'s current state: the give-up
    /// (`Down`), the end under `restart = no` (`Exited` with that policy), or
    /// `None` for a state that is not a final end worth a record.
    pub fn fall(&self, slot: usize) -> Option<SupFall> {
        self.entries.get(slot).and_then(fall_of)
    }

    /// Mark `slot`'s current transition recorded.
    pub fn mark_recorded(&mut self, slot: usize) {
        if let Some(e) = self.entries.get_mut(slot) {
            e.recorded = true;
        }
    }

    pub fn entry(&self, slot: usize) -> Option<SupEntry> {
        self.entries.get(slot).copied().filter(|e| e.state != SupState::Free)
    }
}

impl SupTable {
    /// Stop supervising the task `tid` stands for, as if it had never been:
    /// its entry is freed, so its end is nobody's failure and nothing is
    /// restarted or recorded. For a task a placement move ends or replaces on
    /// purpose (the driver now runs on its other host). `true` if `tid` had an
    /// entry.
    pub fn retire(&mut self, tid: u32) -> bool {
        match self.slot_of_tid(tid) {
            Some(i) => {
                self.entries[i] = SupEntry::empty();
                true
            }
            None => false,
        }
    }

    /// The entry of the image started from `image` (the path, byte for byte).
    pub fn find_image(&self, image: &[u8]) -> Option<(usize, SupEntry)> {
        self.entries
            .iter()
            .position(|e| e.state != SupState::Free && e.image() == image)
            .map(|i| (i, self.entries[i]))
    }
}

/// Live update (Level 1 hooks): the entry's task is replaced by a
/// successor made from the same signed row, with its endpoints handed over
/// rather than drained.
#[cfg(feature = "driver-swap")]
impl SupTable {
    /// Ask for a swap of `slot`'s task. Only a `Spawned` image can be (it
    /// is created again from its signed row, a kernel host is not); only a
    /// serving entry with no swap under way. `true` when recorded.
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

    /// The first entry with a swap asked for and not begun.
    pub fn next_swap(&self) -> Option<usize> {
        self.entries.iter().position(|e| e.state == SupState::Serving && e.swap_pending && e.successor == 0)
    }

    /// The swap of `slot` was refused before any task was created (the
    /// gate, safe mode, the spawn): forget the request.
    pub fn swap_refused(&mut self, slot: usize) {
        if let Some(e) = self.entries.get_mut(slot) {
            e.swap_pending = false;
        }
    }

    /// The supervisor created `successor` to replace `slot`'s task. `false`
    /// (nothing changed) unless the entry is serving, asked for a swap and
    /// has no successor; the successor must be another task.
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

    /// The handover is done: `successor` is the entry's task. The old one
    /// is returned for the kernel to retire; it is no longer supervised, so
    /// its end is not a death and starts no restart. The budget and
    /// the window are the entry's own, unchanged. `None` unless a swap is
    /// under way.
    pub fn swap_commit(&mut self, slot: usize, now: u64) -> Option<(u32, u32)> {
        let e = self.entries.get_mut(slot)?;
        if e.state != SupState::Serving || e.successor == 0 || e.tid == 0 {
            return None;
        }
        let (old, new) = (e.tid, e.successor);
        e.tid = new;
        e.successor = 0;
        e.respawned_at = now;
        Some((old, new))
    }

    /// The swap failed or was given up: the old task stays the entry's.
    /// Returns the successor the kernel must stop (0 for none).
    pub fn swap_abort(&mut self, slot: usize) -> u32 {
        match self.entries.get_mut(slot) {
            Some(e) => {
                e.swap_pending = false;
                core::mem::take(&mut e.successor)
            }
            None => 0,
        }
    }
}

impl Default for SupTable {
    fn default() -> Self {
        Self::new()
    }
}

// ── The kernel's one table ───────────────────────────────────────────────

static SUPERVISOR: SpinLock<SupTable> = SpinLock::new(SupTable::new());

/// [`SupTable::note_started`] on the kernel's table.
pub fn sup_note_started(tid: u32, image: &[u8]) -> Option<usize> {
    SUPERVISOR.lock().note_started(tid, image)
}

/// [`SupTable::note_kernel_host`] on the kernel's table.
pub fn sup_note_kernel_host(tid: u32, name: &[u8]) -> Option<usize> {
    SUPERVISOR.lock().note_kernel_host(tid, name)
}

/// [`SupTable::retire`] on the kernel's table.
pub fn sup_retire(tid: u32) -> bool {
    SUPERVISOR.lock().retire(tid)
}

/// [`SupTable::respawn_refused`] on the kernel's table.
pub fn sup_respawn_refused(slot: usize, now: u64, policy: SupPolicy) -> ExitVerdict {
    SUPERVISOR.lock().respawn_refused(slot, now, policy)
}

/// [`SupTable::set_restart`] on the kernel's table.
pub fn sup_set_restart(slot: usize, restart: SupRestart) -> bool {
    SUPERVISOR.lock().set_restart(slot, restart)
}

/// [`SupTable::on_exit`] on the kernel's table.
pub fn sup_on_exit(tid: u32, now: u64, code: i32, policy: SupPolicy) -> ExitVerdict {
    SUPERVISOR.lock().on_exit(tid, now, code, policy)
}

/// [`SupTable::held`] on the kernel's table.
pub fn sup_held(slot: usize) -> bool {
    SUPERVISOR.lock().held(slot)
}

/// [`SupTable::children_stopping`] on the kernel's table.
pub fn sup_children_stopping(slot: usize, n: usize) -> bool {
    SUPERVISOR.lock().children_stopping(slot, n)
}

/// [`SupTable::child_gone`] on the kernel's table.
pub fn sup_child_gone(parent: u32) -> Option<usize> {
    SUPERVISOR.lock().child_gone(parent)
}

/// [`SupTable::next_due`] on the kernel's table.
pub fn sup_next_due(now: u64) -> (Option<usize>, Option<u64>) {
    SUPERVISOR.lock().next_due(now)
}

/// [`SupTable::respawned`] on the kernel's table.
pub fn sup_respawned(slot: usize, heir: u32, now: u64) -> bool {
    SUPERVISOR.lock().respawned(slot, heir, now)
}

/// [`SupTable::respawn_failed`] on the kernel's table.
pub fn sup_respawn_failed(slot: usize) -> bool {
    SUPERVISOR.lock().respawn_failed(slot)
}

/// [`SupTable::next_unrecorded`] + [`SupTable::entry`] + [`SupTable::fall`]
/// in one hold.
pub fn sup_next_unrecorded() -> Option<(usize, SupEntry, SupFall)> {
    let t = SUPERVISOR.lock();
    let slot = t.next_unrecorded()?;
    Some((slot, t.entry(slot)?, t.fall(slot)?))
}

/// [`SupTable::mark_recorded`] on the kernel's table.
pub fn sup_mark_recorded(slot: usize) {
    SUPERVISOR.lock().mark_recorded(slot)
}

/// [`SupTable::entry`] on the kernel's table.
pub fn sup_entry(slot: usize) -> Option<SupEntry> {
    SUPERVISOR.lock().entry(slot)
}

/// The supervisor task's TID, 0 until it runs (set by the kernel).
#[cfg(feature = "driver-swap")]
static SUPERVISOR_TASK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The kernel's supervisor task is `tid`: where a swap request wakes it.
#[cfg(feature = "driver-swap")]
pub fn sup_set_task(tid: u32) {
    SUPERVISOR_TASK.store(tid, core::sync::atomic::Ordering::Release);
}

/// [`SupTable::request_swap`] on the kernel's table, and the supervisor task
/// woken to begin it (the operator's `swap` command, `azos_shell`).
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

/// [`SupTable::next_swap`] on the kernel's table.
#[cfg(feature = "driver-swap")]
pub fn sup_next_swap() -> Option<usize> {
    SUPERVISOR.lock().next_swap()
}

/// [`SupTable::swap_refused`] on the kernel's table.
#[cfg(feature = "driver-swap")]
pub fn sup_swap_refused(slot: usize) {
    SUPERVISOR.lock().swap_refused(slot)
}

/// [`SupTable::swap_begin`] on the kernel's table.
#[cfg(feature = "driver-swap")]
pub fn sup_swap_begin(slot: usize, successor: u32) -> bool {
    SUPERVISOR.lock().swap_begin(slot, successor)
}

/// [`SupTable::swap_commit`] on the kernel's table.
#[cfg(feature = "driver-swap")]
pub fn sup_swap_commit(slot: usize, now: u64) -> Option<(u32, u32)> {
    SUPERVISOR.lock().swap_commit(slot, now)
}

/// [`SupTable::swap_abort`] on the kernel's table.
#[cfg(feature = "driver-swap")]
pub fn sup_swap_abort(slot: usize) -> u32 {
    SUPERVISOR.lock().swap_abort(slot)
}

/// [`SupTable::find_image`] on the kernel's table.
pub fn sup_find_image(image: &[u8]) -> Option<(usize, SupEntry)> {
    SUPERVISOR.lock().find_image(image)
}

// ── The component manager's rows: the kernel's receipts ──────────────────

/// Rows the kernel tracks for the manager at once (its own table's size).
pub const MANAGER_ROWS: usize = 24;

/// A row of the component manager whose task died with its endpoints held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagerRow {
    /// Its topology row.
    pub row: u16,
    /// The Domain of the task that died last (its key: a handle the manager
    /// holds to it names it after it ended).
    pub dead: u32,
    /// The manager that spawned it: the one task that may give it up.
    pub manager: u32,
    /// Deaths with a hold, and successors started, in total.
    pub deaths: u8,
    pub restarts: u8,
    /// Its endpoints are held now.
    pub held: bool,
}

/// What the kernel records of the manager's rows: each death with a hold,
/// each successor the manager starts for a held row, and the manager's
/// give-up. Pure, like [`SupTable`].
pub struct ManagerRows {
    rows: [Option<ManagerRow>; MANAGER_ROWS],
}

impl ManagerRows {
    pub const fn new() -> Self {
        ManagerRows { rows: [None; MANAGER_ROWS] }
    }

    /// The task of Domain `dead`, spawned by `manager` for `row`, died and
    /// its endpoints are held: the deaths so far, `None` when the table is full.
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

    /// The manager started a task for `row`: a restart when the row is held
    /// (the restarts so far), else `None`.
    pub fn started(&mut self, row: u16) -> Option<u8> {
        let r = self.rows.iter_mut().flatten().find(|r| r.row == row && r.held)?;
        r.held = false;
        r.restarts = r.restarts.saturating_add(1);
        Some(r.restarts)
    }

    /// The manager `caller` gives up the row whose task ran in Domain `dead`:
    /// `(row, restarts)` when that death is held and `caller` spawned it; the
    /// hold ends.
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

/// [`ManagerRows::died`] on the kernel's table.
pub fn sup_manager_child_died(row: u16, dead: u32, manager: u32) -> Option<u8> {
    MANAGER_ROWS_TABLE.lock().died(row, dead, manager)
}

/// [`ManagerRows::started`] on the kernel's table.
pub fn sup_manager_child_started(row: u16) -> Option<u8> {
    MANAGER_ROWS_TABLE.lock().started(row)
}

/// [`ManagerRows::give_up`] on the kernel's table.
pub fn sup_manager_gives_up(caller: u32, dead: u32) -> Option<(u16, u8)> {
    MANAGER_ROWS_TABLE.lock().give_up(caller, dead)
}
