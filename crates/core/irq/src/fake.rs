// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Calls are logged in order. Ownership, masking, and pending lines are tracked alongside.
//! One controller is shared per process, so suites have to serialise.

extern crate std;

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Mutex, MutexGuard};
use std::vec::Vec;

pub struct FakeChip;

impl FakeChip {
    pub const NEW: Self = Self;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Claim(u32),
    Complete(u32),
    Mask(u32),
    Unmask(u32),
    Route(u32, u32),
    Release(u32),
    Retrigger(u32, u32),
}

struct State {
    log: Vec<Op>,
    pending: VecDeque<u32>,
    owned: BTreeSet<u32>,
    masked: BTreeSet<u32>,
    kernel: BTreeSet<u32>,
    refused: BTreeSet<u32>,
    /// Lines whose edge is lost while they are masked.
    lossy: BTreeSet<u32>,
}

static STATE: Mutex<State> = Mutex::new(State {
    log: Vec::new(),
    pending: VecDeque::new(),
    owned: BTreeSet::new(),
    masked: BTreeSet::new(),
    kernel: BTreeSet::new(),
    refused: BTreeSet::new(),
    lossy: BTreeSet::new(),
});

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn reset() {
    #[cfg(feature = "irq-move-deferred-kept-on-unbind-canary")]
    { *KEPT_MOVE.lock().unwrap() = None; }
    let mut s = state();
    s.log.clear();
    s.pending.clear();
    s.owned.clear();
    s.masked.clear();
    s.kernel.clear();
    s.refused.clear();
    s.lossy.clear();
}

/// Calls since the previous `take_log`, in call order.
pub fn take_log() -> Vec<Op> {
    core::mem::take(&mut state().log)
}

/// Leave `line` pending for a later claim. A masked line that loses its edge ([`lossy`]) forgets it.
pub fn raise(line: u32) {
    let mut s = state();
    if !(s.lossy.contains(&line) && s.masked.contains(&line)) {
        s.pending.push_back(line);
    }
}

/// `line` signals by edge and forgets one that arrives while it is masked, as an IOAPIC pin does.
pub fn lossy(line: u32) {
    state().lossy.insert(line);
}

/// The kernel drives `line`. Ring 3 may not take it.
pub fn kernel_line(line: u32) {
    state().kernel.insert(line);
}

/// Undeliverable: past the controller's sources, or not delegated.
pub fn refuse(line: u32) {
    state().refused.insert(line);
}

pub fn is_masked(line: u32) -> bool {
    state().masked.contains(&line)
}

impl super::IrqChip for FakeChip {
    fn line_limit(&self) -> u32 { u32::MAX }

    fn open_cpu(&self, _cpu: u32, _lines: u32) -> bool { true }

    const LPI_DESCS: usize = crate::desc::LPI_POOL;

    fn ipi_work(&self) {}
    fn claim(&self, _cpu: u32) -> Option<u32> {
        let mut s = state();
        let line = s.pending.iter().position(|l| !s.masked.contains(l)).and_then(|i| s.pending.remove(i))?;
        s.log.push(Op::Claim(line));
        Some(line)
    }

    fn complete(&self, _cpu: u32, line: u32) {
        state().log.push(Op::Complete(line));
    }

    fn mask(&self, line: u32) {
        let mut s = state();
        s.log.push(Op::Mask(line));
        s.masked.insert(line);
    }

    fn unmask(&self, line: u32) {
        let mut s = state();
        s.log.push(Op::Unmask(line));
        s.masked.remove(&line);
    }

    fn bindable(&self, line: u32) -> bool {
        line != 0 && !state().kernel.contains(&line)
    }

    fn owned(&self, line: u32) -> bool {
        state().owned.contains(&line)
    }

    fn route_user(&self, line: u32, cpu: u32) -> Option<u32> {
        let mut s = state();
        s.log.push(Op::Route(line, cpu));
        if line == 0 || s.kernel.contains(&line) || s.refused.contains(&line) {
            return None;
        }
        s.owned.insert(line);
        s.masked.remove(&line);
        Some(cpu)
    }

    fn release_user(&self, line: u32) {
        let mut s = state();
        s.log.push(Op::Release(line));
        if s.owned.remove(&line) {
            s.masked.insert(line);
        }
    }

    fn move_kernel(&self, _line: u32, _from: u32, _to: u32) -> bool {
        false
    }

    fn loses_masked_edge(&self, line: u32) -> bool {
        state().lossy.contains(&line)
    }

    fn retrigger(&self, line: u32, cpu: u32) {
        let mut s = state();
        s.log.push(Op::Retrigger(line, cpu));
        s.pending.push_back(line);
    }
}

#[cfg(feature = "irq-move-deferred-kept-on-unbind-canary")]
static KEPT_MOVE: Mutex<Option<(u32, u32)>> = Mutex::new(None);

#[cfg(feature = "irq-move-deferred-kept-on-unbind-canary")]
pub(crate) fn keep_move(line: u32, dest: Option<u32>) {
    *KEPT_MOVE.lock().unwrap() = dest.map(|cpu| (line, cpu));
}

#[cfg(feature = "irq-move-deferred-kept-on-unbind-canary")]
pub(crate) fn take_move(line: u32) -> Option<u32> {
    KEPT_MOVE.lock().unwrap().take_if(|(irq, _)| *irq == line).map(|(_, cpu)| cpu)
}
