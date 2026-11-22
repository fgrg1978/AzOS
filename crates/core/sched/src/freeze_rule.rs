// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the freezer decides for one task at its return to user mode, with no
//! state of its own: the row masks, the wake sources of the signed topology,
//! and the rule. The runtime is `scheduler::freezer`; the host suite
//! (`tests/host/sched-policy-tests`) pulls this file in with `#[path]`.
//!
//! Rows are numbered from 1 (`TaskMem::row`); 0 is a task with no row, which
//! a freeze always stops.

/// Words of a [`RowMask`]: one bit per row, rows 1 to `MAX_TASKS`.
pub const ROW_WORDS: usize = (azos_limits::MAX_TASKS + 1).div_ceil(64);

/// A set of rows.
pub type RowMask = [u64; ROW_WORDS];

pub const EMPTY: RowMask = [0; ROW_WORDS];

/// Is `row` in `m`? Row 0 never is.
#[inline]
pub const fn has(m: &RowMask, row: u16) -> bool {
    let r = row as usize;
    r != 0 && r / 64 < ROW_WORDS && m[r / 64] & (1 << (r % 64)) != 0
}

/// Add `row` to `m`; row 0 and a row past the mask are ignored.
#[inline]
pub fn add(m: &mut RowMask, row: u16) {
    let r = row as usize;
    if r != 0 && r / 64 < ROW_WORDS {
        m[r / 64] |= 1 << (r % 64);
    }
}

/// What a wake source is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    /// An interrupt the holder row is granted (`irq.<N>`, `msi.<k>`).
    Irq,
    /// The kernel input drivers' stream (`input.events`).
    Input,
    /// A timer activity with `wakes = true`: the holder is its task.
    Timer,
}

/// One wake source of the signed topology: the row that takes it (`holder`),
/// the row it names (`root`), and the set it thaws (the root's signed
/// closure, the holder added).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub kind: SourceKind,
    pub holder: u16,
    pub root: u16,
    pub set: RowMask,
}

/// What made a task runnable, as its wake recorded it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// Nothing recorded: it was running or ready when the freeze began.
    None,
    /// Its own timer.
    Timer,
    /// An event on a port or a ring: an interrupt delivered to it, a stream.
    Event,
    /// A call from a task of row `from`.
    Call { from: u16 },
}

/// The freezer's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The row runs.
    Run,
    /// The task waits until its row thaws.
    Park,
    /// The task's wake is wake source `sources[i]`: thaw its set.
    Thaw(usize),
    /// A task of a running row called it: thaw its row.
    Widen,
}

/// The rule for a task of `row` woken by `cause`, while `thawed` rows run.
pub fn decide(row: u16, cause: Cause, sources: &[Source], thawed: &RowMask) -> Verdict {
    if has(thawed, row) {
        return Verdict::Run;
    }
    let source = match cause {
        Cause::Timer => sources.iter().position(|s| s.kind == SourceKind::Timer && s.holder == row),
        Cause::Event => sources.iter().position(|s| s.kind != SourceKind::Timer && s.holder == row),
        Cause::Call { from } if has(thawed, from) && !cfg!(feature = "freeze-no-widen-canary") => {
            return Verdict::Widen;
        }
        _ => None,
    };
    match source {
        Some(i) => Verdict::Thaw(i),
        None => Verdict::Park,
    }
}

/// The set a source thaws: its root's closure, with the holder.
pub fn source_set(closure: &RowMask, holder: u16) -> RowMask {
    let mut m = *closure;
    add(&mut m, holder);
    m
}

/// Cause words a wake stores for the freeze point (`scheduler::freezer`).
pub const fn cause_word(c: Cause) -> u32 {
    match c {
        Cause::None => 0,
        Cause::Timer => 1,
        Cause::Event => 2,
        Cause::Call { from } => 3 | (from as u32) << 8,
    }
}

/// The inverse of [`cause_word`].
pub const fn cause_of(w: u32) -> Cause {
    match w & 0xFF {
        1 => Cause::Timer,
        2 => Cause::Event,
        3 => Cause::Call { from: (w >> 8) as u16 },
        _ => Cause::None,
    }
}
