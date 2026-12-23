// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RISC-V PMP encoding. No CSR is written here.
//! One `pmpcfg` byte (`R`, `W`, `X`, address mode `A` in bits 3..4, `L` in bit 7) and one `pmpaddr`, shifted right by two.
//! A power-of-two block aligned to its size is one NAPOT entry.
//! Anything else is a TOR pair: the entry below holds the base and is switched off, and the TOR entry holds the end.
//! M-mode ignores unlocked entries, so nothing here sets `L`.

pub const R: u8 = 1;
pub const W: u8 = 2;
pub const X: u8 = 4;

const LOCK: u8 = 1 << 7;
const A_MASK: u8 = 3 << 3;
const A_OFF: u8 = 0;
const A_TOR: u8 = 1 << 3;
const A_NA4: u8 = 2 << 3;
const A_NAPOT: u8 = 3 << 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PmpEntry {
    /// `pmpcfg` byte.
    pub cfg: u8,
    /// `pmpaddr`: the address shifted right by two.
    pub addr: usize,
}

impl PmpEntry {
    pub const OFF: Self = Self { cfg: A_OFF, addr: 0 };
}

/// What one region costs in entries. One for NAPOT, or NA4 when the region is four bytes. Two for a TOR pair, base entry first.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cost {
    entries: [PmpEntry; 2],
    n: u8,
}

impl Cost {
    /// Entries, lowest PMP index first.
    pub fn entries(&self) -> &[PmpEntry] {
        &self.entries[..self.n as usize]
    }

    /// Entries used. One or two.
    pub fn count(&self) -> usize {
        self.n as usize
    }
}

/// `[base, base + size)` is a power of two aligned to its own size.
/// Eight bytes and up can be one NAPOT entry. Four bytes is NA4, which `region` encodes on its own.
pub const fn napot_fits(base: usize, size: usize) -> bool {
    size >= 4 && size.is_power_of_two() && base & (size - 1) == 0
}

/// Entries for `[base, base + size)` with rights `perm` (`R|W|X` bits).
/// Four bytes is NA4. An aligned power of two is NAPOT. Anything else is a TOR pair.
/// `None` when the region is empty, wraps the address space, or `base` or `size` is not a multiple of the granule (`1 << grain_log2`).
/// The hart could not express that range exactly. A wider region would be authority nobody granted.
/// Write without read is the reserved `R=0 W=1` encoding (legal only under Smepmp `mml`), so it is refused too.
pub fn region(base: usize, size: usize, perm: u8, grain_log2: u32) -> Option<Cost> {
    let grain = 1usize << grain_log2;
    if size == 0 || base & (grain - 1) != 0 || size & (grain - 1) != 0 {
        return None;
    }
    let end = base.checked_add(size)?;
    let perm = perm & (R | W | X);
    if perm & (R | W) == W {
        return None;
    }
    let mut entries = [PmpEntry::OFF; 2];
    // NA4, and the smallest NAPOT block, need a four-byte grain.
    // A coarser PMP has neither. The spec drops NA4 when G > 2.
    if grain_log2 == 2 && size == 4 {
        entries[0] = PmpEntry { cfg: A_NA4 | perm, addr: base >> 2 };
        return Some(Cost { entries, n: 1 });
    }
    if size >= 8 && napot_fits(base, size) {
        entries[0] = PmpEntry { cfg: A_NAPOT | perm, addr: (base >> 2) | ((size >> 3) - 1) };
        return Some(Cost { entries, n: 1 });
    }
    entries[0] = PmpEntry { cfg: A_OFF, addr: base >> 2 };
    entries[1] = PmpEntry { cfg: A_TOR | perm, addr: end >> 2 };
    Some(Cost { entries, n: 2 })
}

/// How many entries the region needs with these rights. `None` exactly when [`region`] has no encoding for it.
pub fn entries_needed(base: usize, size: usize, perm: u8, grain_log2: u32) -> Option<usize> {
    let perm = if cfg!(feature = "pmp-cost-any-perm-canary") { R } else { perm };
    region(base, size, perm, grain_log2).map(|c| c.count())
}

/// `pmpcfg` CSR word `word`, packed from the per-entry bytes.
/// Entry `i` is byte `i % per_word` of CSR `i / per_word`, little-endian in the word.
/// `per_word` is how many entries one CSR holds: XLEN in bytes, 4 on rv32 and 8 on rv64. On rv64 the odd-numbered CSRs do not exist.
pub fn pack_cfg(cfgs: &[u8], word: usize, per_word: usize) -> usize {
    let mut v = 0usize;
    for k in 0..per_word {
        let b = cfgs.get(word * per_word + k).copied().unwrap_or(0);
        v |= (b as usize) << (8 * k);
    }
    v
}

/// What a boot-time read of the implemented `pmpcfg` bytes shows.
/// A locked entry keeps its address and rights until reset, and a locked TOR entry also freezes the address below it.
/// The lowest index wins, so the table starts after the last locked entry and every entry below it stays as found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Probe {
    pub implemented: usize,
    pub first_free: usize,
    /// A locked entry that grants rights applies to every domain, whatever the task's own entries say.
    pub locked_grant: bool,
}

impl Probe {
    /// Entries the table can use.
    pub const fn free(&self) -> usize {
        self.implemented - self.first_free
    }
}

/// `cfgs` holds one byte per implemented entry, as read back at boot.
pub fn probe(cfgs: &[u8]) -> Probe {
    let mut first_free = 0;
    let mut locked_grant = false;
    for (i, &c) in cfgs.iter().enumerate() {
        if c & LOCK != 0 {
            first_free = i + 1;
            locked_grant |= c & A_MASK != A_OFF && c & (R | W | X) != 0;
        }
    }
    Probe { implemented: cfgs.len(), first_free, locked_grant }
}

/// Entries one task's domain may spend: what is free after the shared code window, capped by `cap`.
/// `None` when not even one is left.
pub const fn task_budget(free: usize, code: usize, cap: usize) -> Option<usize> {
    match free.checked_sub(code) {
        Some(n) if n > 0 => Some(if n < cap { n } else { cap }),
        _ => None,
    }
}

/// `pmpcfg` CSRs needed to hold `entries` PMP entries.
pub const fn cfg_words(entries: usize, per_word: usize) -> usize {
    entries.div_ceil(per_word)
}
