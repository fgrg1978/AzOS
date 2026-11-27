// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Row 0 has no topology row, so a freeze always parks it.

/// One bit per row. Row 0 is never set.
pub const ROW_WORDS: usize = (azos_limits::MAX_TASKS + 1).div_ceil(64);

pub type RowMask = [u64; ROW_WORDS];

pub const EMPTY: RowMask = [0; ROW_WORDS];

#[inline]
pub const fn has(m: &RowMask, row: u16) -> bool {
    let r = row as usize;
    r != 0 && r / 64 < ROW_WORDS && m[r / 64] & (1 << (r % 64)) != 0
}

#[inline]
pub fn add(m: &mut RowMask, row: u16) {
    let r = row as usize;
    if r != 0 && r / 64 < ROW_WORDS {
        m[r / 64] |= 1 << (r % 64);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    /// `irq.<N>` or `msi.<k>` granted to the holder.
    Irq,
    /// Kernel input stream `input.events`.
    Input,
    /// Timer activity with `wakes = true`.
    Timer,
}

/// `set` is the root's signed closure plus the holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub kind: SourceKind,
    pub holder: u16,
    pub root: u16,
    pub set: RowMask,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// Running or ready when the freeze began.
    None,
    Timer,
    /// Port, ring, or stream event.
    Event,
    /// Call from row `from`.
    Call { from: u16 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Run,
    /// Wait until this row thaws.
    Park,
    /// Wake source `sources[i]` thaws its set.
    Thaw(usize),
    /// A thawed row called in: thaw this row too.
    Widen,
}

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

pub fn source_set(closure: &RowMask, holder: u16) -> RowMask {
    let mut m = *closure;
    add(&mut m, holder);
    m
}

/// Low byte is the kind, the row sits in bits 8..
pub const fn cause_word(c: Cause) -> u32 {
    match c {
        Cause::None => 0,
        Cause::Timer => 1,
        Cause::Event => 2,
        Cause::Call { from } => 3 | (from as u32) << 8,
    }
}

pub const fn cause_of(w: u32) -> Cause {
    match w & 0xFF {
        1 => Cause::Timer,
        2 => Cause::Event,
        3 => Cause::Call { from: (w >> 8) as u16 },
        _ => Cause::None,
    }
}
