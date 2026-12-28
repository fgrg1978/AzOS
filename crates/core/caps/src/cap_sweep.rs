// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The sweep: what settles the warrant tree after slots were freed. A slot whose parent was REVOKED is freed, with the subtree below
//! it; one whose parent was DELETED is hung under the first live ancestor of the deleted slot (a re-parent row says which); a slot
//! parked at its last generation starts again.
//!
//! It passes over every table until a pass changes nothing, and can stop after any chunk and go on later ([`Sweep`]): it holds one
//! table's lock for one chunk at a time and nothing between them. Until it has confirmed a revocation, a use of a descendant is
//! refused by the walk of its chain (`CapTable::chain_alive`), a move or a copy of it too, so nothing waits for it to be right.
//!
//! Who makes it: the caller that revoked, for a revoke, up to its budget when no copy can have more than its slot; the task that parked a slot, since it wants the slot back; the kernel's
//! sweeping task for everything else ([`set_sweeper_hook`]), so no task's call pays for what another freed. A kernel without that
//! task sweeps where the debt is found.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_decision::{numbers, Rule, Verdict};

use super::{below, cap_event, ending, fate_of, wref, CapEvent, SweptSet, TableCell, CAP_TABLES, HOOKS_INFLIGHT, NO_OWNER, OWNER};
use crate::cap::chunk::{FAR, SLOTS};
use crate::cap::WARRANT_DEPTH_MAX;

/// What the last sweep did, or the running one so far: passes ended, slots examined, slots revoked.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct SweepStats {
    pub passes: u32,
    pub examined: u32,
    pub revoked: u32,
}

static PASSES: AtomicU32 = AtomicU32::new(0);
static EXAMINED: AtomicU32 = AtomicU32::new(0);
static REVOKED: AtomicU32 = AtomicU32::new(0);

/// The last sweep's numbers (a sweep that found nothing owed leaves them).
pub fn last_sweep() -> SweepStats {
    SweepStats {
        passes: PASSES.load(Ordering::Relaxed),
        examined: EXAMINED.load(Ordering::Relaxed),
        revoked: REVOKED.load(Ordering::Relaxed),
    }
}

/// Wake the task that sweeps. Any context; no lock held by the caller but its own.
pub type SweeperHook = fn();

azos_common::ro_hook! {
    static SWEEPER_HOOK: SweeperHook;
}

/// Say who sweeps from now on. Boot, once, when that task runs.
pub fn set_sweeper_hook(wake: SweeperHook) {
    SWEEPER_HOOK.set(wake);
}

/// Is there a task that finishes what others leave?
pub(super) fn sweeper_set() -> bool {
    SWEEPER_HOOK.get().is_some()
}

/// Forget the registered [`SweeperHook`]: host-test hygiene, the hook is process-wide.
#[cfg(not(target_os = "none"))]
pub fn __clear_sweeper_hook_for_tests() {
    SWEEPER_HOOK.clear_for_tests();
}

/// Is there work for the sweeping task: files and sockets to take, or an owed sweep that can confirm something now? It cannot while an
/// unmap collected by another one has not run: its end wakes the task. A file with a step under way is looked at in turns
/// ([`super::withdrawn_waits`]).
pub fn sweep_ready() -> bool {
    ending::fresh() || crate::cap::sweep_pending() && HOOKS_INFLIGHT.load(Ordering::Acquire) == 0
}

/// The last unmap in flight ended: a sweep that waited for it can go on.
pub(super) fn hooks_ended() {
    ending::wake();
    if crate::cap::sweep_pending() {
        wake_sweeper();
    }
}

/// An earlier deadline or new work is ready for the sweeping task.
pub fn wake_sweeper() {
    if let Some(wake) = SWEEPER_HOOK.get() {
        wake();
    }
}

/// A sweep is owed: made here by the one that parked a slot, else by the sweeping task, else here for want of one.
#[inline(never)]
pub(super) fn sweep_soon() {
    let parked = crate::cap::park_owed_take();
    match SWEEPER_HOOK.get() {
        Some(wake) if !parked => wake(),
        _ => sweep(),
    }
}

/// End the files and sockets left to be ended: the sweeping task, or here for want of one. No table lock may be held.
pub(super) fn end_soon() {
    if !ending::fresh() {
        return;
    }
    if sweeper_set() { wake_sweeper() } else { ending::end_withdrawn() }
}

/// Make the owed sweep, if any, to its end. No table lock may be held.
pub fn sweep() {
    if let Some(mut s) = Sweep::begin() {
        while s.step(u32::MAX) {}
    }
    if !sweeper_set() {
        ending::end_withdrawn();
    }
}

/// The marks of a pass: what was already freed when it began, and so is settled when it ends with nothing changed. Read before the
/// pass looks at its first table and never again while it goes on: a revocation that comes in the middle has descendants in tables
/// already passed.
struct Marks {
    epoch: u64,
    rows: u64,
    parks: u64,
    below: u64,
}

impl Marks {
    fn now() -> Self {
        Marks { epoch: crate::cap::sweep_epoch(), rows: crate::cap::forward_mark(), parks: crate::cap::parks_mark(), below: below::marks_made() }
    }
}

/// A sweep under way. Whoever runs it keeps it between steps; dropped before its end, the sweep is owed again.
pub struct Sweep {
    table: usize,
    chunk: usize,
    pass: usize,
    marks: Marks,
    /// The pass freed or re-parented a slot.
    changed: bool,
    st: SweepStats,
    done: bool,
}

impl Sweep {
    /// Take the owed sweep; `None` when none is owed.
    pub fn begin() -> Option<Self> {
        crate::cap::sweep_take().then(|| Sweep {
            table: 0,
            chunk: 0,
            pass: 0,
            marks: Marks::now(),
            changed: false,
            st: SweepStats::default(),
            done: false,
        })
    }

    /// Go on until about `budget` more slots were looked at (one chunk at least). `false` when the sweep ended.
    ///
    /// Each slot revoked is told to the hook ([`CapEvent::Revoked`]), recorded (`Rule::CapRevoke`, the descendant flag set) and left as
    /// a notice for its holder.
    pub fn step(&mut self, budget: u32) -> bool {
        let mut left = budget;
        while !self.done && left != 0 {
            left = left.saturating_sub(self.next_chunk());
        }
        PASSES.store(self.st.passes, Ordering::Relaxed);
        EXAMINED.store(self.st.examined, Ordering::Relaxed);
        REVOKED.store(self.st.revoked, Ordering::Relaxed);
        crate::cap::senders::flush();
        crate::cap::serving::flush();
        crate::cap::message_refs::flush();
        !self.done
    }

    /// The next chunk with something to look at, or the end of the pass. What it cost, in slots; a table skipped counts as one.
    fn next_chunk(&mut self) -> u32 {
        let Some(cell) = CAP_TABLES.get(self.table) else {
            if self.table >= azos_sched::task::MAX_TASKS {
                self.end_pass();
            } else {
                self.next_table();
            }
            return 1;
        };
        if self.chunk == 0 && cell.table.derived() == 0 {
            self.next_table();
            return 1;
        }
        let Some((examined, freed, moved)) = sweep_chunk(self.table, cell, self.chunk) else {
            self.next_table();
            return 1;
        };
        self.st.examined += examined as u32;
        self.st.revoked += freed as u32;
        self.changed |= freed + moved != 0;
        self.chunk += 1;
        if self.chunk > FAR {
            self.next_table();
        }
        examined as u32
    }

    /// The table and the chunk it looks at next.
    #[doc(hidden)]
    pub fn position(&self) -> (usize, usize) {
        (self.table, self.chunk)
    }

    fn next_table(&mut self) {
        (self.table, self.chunk) = (self.table + 1, 0);
    }

    fn end_pass(&mut self) {
        self.st.passes += 1;
        if !self.changed {
            self.done = true;
            crate::cap::message_refs::flush();
            if (crate::cap::message_refs::busy() || HOOKS_INFLIGHT.load(Ordering::Acquire) != 0) && !cfg!(feature = "hooks-inflight-ignored-canary") {
                crate::cap::sweep_owed();
                return;
            }
            // No slot with a dead ancestor is left, so the lazy-revocation window those revocations opened is shut, and no slot
            // names a deleted one, so its row can go.
            crate::cap::sweep_confirmed(self.marks.epoch);
            below::retire(self.marks.below);
            crate::cap::forward_retire(self.marks.rows);
            // A park since the marks may have children this pass did not see dead; it owes the next sweep, which restarts it.
            if crate::cap::parks_mark() == self.marks.parks {
                for (_, cell) in CAP_TABLES.made().filter(|(_, c)| c.table.parked() != 0) {
                    cell.lock().unpark();
                }
            }
            return;
        }
        if self.pass == WARRANT_DEPTH_MAX {
            // A derive raced the sweep past the depth bound's worth of passes: owe it again rather than loop.
            self.done = true;
            crate::cap::sweep_owed();
            return;
        }
        self.pass += 1;
        (self.table, self.chunk, self.changed) = (0, 0, false);
        self.marks = Marks::now();
    }
}

impl Drop for Sweep {
    fn drop(&mut self) {
        if !self.done {
            crate::cap::sweep_owed();
        }
    }
}

/// One pass over chunk `chunk` of table `idx`: its slots examined, revoked and re-parented, `None` past the last. Nothing carries
/// over from one chunk to the next: what a derive or a move put into a chunk already passed came out of a slot still to be passed,
/// or of one this pass changed, and a pass that changed anything is not the last.
fn sweep_chunk(idx: usize, cell: &'static TableCell, chunk: usize) -> Option<(usize, usize, usize)> {
    let t = cell.lock();
    let key = OWNER[idx].load(Ordering::Acquire);
    let mut swept = SweptSet::<SLOTS>::new();
    swept.open();
    let done = t.sweep_dead(chunk, fate_of, |h, kind, perms, resource, parent| {
        cap_event(CapEvent::Revoked { slot: idx, kind, perms, resource });
        azos_decision::record(Rule::CapRevoke, Verdict::Deny, key, [wref(key, h), parent, numbers::Revoked::Descendant.code()]);
        swept.push(kind, resource);
    })?;
    swept.note_held(&t);
    drop(t);
    if key != NO_OWNER {
        swept.run(key);
    }
    if ending::fresh() {
        wake_sweeper();
    }
    Some(done)
}
