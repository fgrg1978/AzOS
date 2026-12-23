// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The counter floors that rise only after boot-good: the signed topology's and
//! `CONFIG.SIG`'s.
//!
//! They travel in one update set, so raising one without the other locks the
//! device out: the slot it falls back to holds a set of the lower counters, and
//! a `CONFIG.SIG` below its stored floor is refused, which latches the emergency
//! stop. Each admitted counter is held as it was admitted; the trusted boot-good
//! path raises both together, to those counters, only when the boot was
//! confirmed. A floor never goes down.
//!
//! One exception, written in the signed file: a topology that carries `floor_now = true` raises its
//! floor when it is admitted, where the build honours the mark (Kconfig `TOPOLOGY_EARLY_FLOOR`, which the
//! security level defaults). The same writer does it; only the moment differs.

use crate::device_record::{FloorStep, PendingFloor};

/// The sector of the topology floor with the counter `floor`, from the sector as read: the account
/// record beside the floor, and every other byte, stay as they were.
pub fn topology_sector(old: &[u8; 512], floor: u64) -> [u8; 512] {
    crate::accounts::floor_sector(old, floor)
}

/// What the build does with the signed early-floor mark, from [`mark_effect`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    /// The file carries no mark.
    Absent,
    /// The mark is honoured: the floor rises at admission.
    Honoured,
    /// The file carries the mark and this build does not honour it: the floor waits for boot-good.
    Ignored,
}

/// Whether this build honours the mark: Kconfig `TOPOLOGY_EARLY_FLOOR`.
pub const HONOURS_MARK: bool = azos_limits::TOPOLOGY_EARLY_FLOOR;

/// What a build with `honour` does with a file that carries the mark (`mark`).
///
/// Canary `early-floor-ignored-canary`: the mark is never honoured.
/// Canary `early-floor-always-canary`: it is honoured where the build does not.
pub const fn mark_effect(mark: bool, honour: bool) -> Mark {
    let honour = (honour || cfg!(feature = "early-floor-always-canary")) && !cfg!(feature = "early-floor-ignored-canary");
    match (mark, honour) {
        (false, _) => Mark::Absent,
        (true, true) => Mark::Honoured,
        (true, false) => Mark::Ignored,
    }
}

/// Is the build's policy weaker than the level's default?
pub const fn weaker_than_level(honour: bool, level_honours: bool) -> bool {
    level_honours && !honour
}

/// A floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloorKind {
    /// The signed topology's counter.
    Topology,
    /// The `CONFIG.SIG` counter, in the device record.
    Config,
}

/// Where the floors live: one writer, which makes each write durable or says it did not.
pub trait FloorStore {
    /// The floor as judged by storage policy; an unknown topology floor is refused or treated as zero.
    fn stored(&mut self, kind: FloorKind) -> u64;
    /// Write `new` over `old`, and report a write that could not be made durable.
    fn raise(&mut self, kind: FloorKind, old: u64, new: u64);
}

/// The counters admitted this boot and not yet raised.
pub struct Floors {
    topology: PendingFloor,
    config: PendingFloor,
}

impl Floors {
    /// Nothing held.
    pub const fn new() -> Self {
        Self { topology: PendingFloor::new(), config: PendingFloor::new() }
    }

    fn held(&self, kind: FloorKind) -> &PendingFloor {
        match kind {
            FloorKind::Topology => &self.topology,
            FloorKind::Config => &self.config,
        }
    }

    /// The counter `counter` was admitted. `confirms_boot`: a boot-good path exists to call
    /// [`on_boot_mark`](Self::on_boot_mark); without one the floor rises now.
    pub fn admit(&self, store: &mut impl FloorStore, kind: FloorKind, counter: u64, confirms_boot: bool) -> FloorStep {
        self.admit_marked(store, kind, counter, confirms_boot, Mark::Absent)
    }

    /// [`admit`](Self::admit) for a counter whose file carries `mark`: a honoured mark raises the floor now
    /// even where a boot-good path exists. The counter still has to be above the stored floor.
    pub fn admit_marked(
        &self,
        store: &mut impl FloorStore,
        kind: FloorKind,
        counter: u64,
        confirms_boot: bool,
        mark: Mark,
    ) -> FloorStep {
        let confirms_boot = confirms_boot && mark != Mark::Honoured;
        let stored = store.stored(kind);
        let step = self.held(kind).admit(stored, counter, confirms_boot);
        if let FloorStep::Raise(c) = step {
            store.raise(kind, stored, c);
        }
        step
    }

    /// The boot-good mark was asked: `confirmed` is whether it was granted. Only a granted mark raises, and
    /// then both floors, each to the counter it was admitted at. How many rose.
    ///
    /// Canary `floor-refused-commit-canary`: a refused mark raises them too.
    pub fn on_boot_mark(&self, store: &mut impl FloorStore, confirmed: bool) -> usize {
        if !confirmed && !cfg!(feature = "floor-refused-commit-canary") {
            return 0;
        }
        let mut raised = 0;
        for kind in [FloorKind::Topology, FloorKind::Config] {
            let stored = store.stored(kind);
            if let Some(c) = self.held(kind).commit(stored) {
                store.raise(kind, stored, c);
                raised += 1;
            }
        }
        raised
    }
}

impl Default for Floors {
    fn default() -> Self {
        Self::new()
    }
}
