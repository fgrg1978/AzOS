// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A leaf needs AF. Hardware would set it with a stage-2 write, and the read-only pool refuses those. No DBM. No contiguous hint, or one TLB entry could cover a frozen neighbour. A leaf is never both writable and executable at EL1.
//! The level a pool page serves is fixed the first time it is used.

#[path = "../../../../../arch/aarch64/src/mmu/pte_fmt.rs"]
#[allow(dead_code, reason = "shared by source with the kernel's page-table code, which uses the rest")]
pub mod pte_fmt;

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use pte_fmt::*;

/// Set once the page has a level. `TAG_IMAGE` means the page maps the locked image, or leads to a table that does.
pub const TAG_SET: u8 = 0x80;
pub const TAG_IMAGE: u8 = 0x40;
const TAG_LEVEL: u8 = 0x3;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Word {
    Invalid,
    Table(u64),
    Leaf { pa: u64, size: u64 },
}

pub const fn block_size(level: usize, page_shift: u32) -> u64 {
    1 << (page_shift + (page_shift - 3) * level as u32)
}

pub fn classify(word: u64, level: usize, page_shift: u32) -> Result<Word, &'static str> {
    if !is_valid(word) {
        return Ok(Word::Invalid);
    }
    let pa = phys_addr(word) as u64;
    if is_table(word, level) {
        if word != make_table(pa as usize) { return Err("table descriptor with attributes"); }
        if pa % (1 << page_shift) != 0 { return Err("table not page-aligned"); }
        return Ok(Word::Table(pa));
    }
    if is_leaf(word, level) {
        let size = block_size(level, page_shift);
        if pa % size != 0 { return Err("leaf not aligned to its size"); }
        return Ok(Word::Leaf { pa, size });
    }
    Err("reserved descriptor")
}

fn overlaps(lo: u64, hi: u64, r: [u64; 2]) -> bool {
    lo < r[1] && r[0] < hi
}

pub fn word_error(w: Word, word: u64) -> Option<&'static str> {
    if !matches!(w, Word::Leaf { .. }) { return None; }
    if word & AF == 0 { return Some("leaf without AF"); }
    if word & DBM != 0 { return Some("leaf with DBM"); }
    if word & CONT != 0 { return Some("leaf with the contiguous hint"); }
    if el1_writable(word) && el1_executable(word) { return Some("leaf writable and executable"); }
    None
}

/// What [`word_error`] rejects, plus a block over the image. Splitting that block later would rewrite a frozen slot.
pub fn lock_word_error(w: Word, word: u64, level: usize, image: &[[u64; 2]]) -> Option<&'static str> {
    if level > 0 && maps_image(w, image) { return Some("a block leaf over the image"); }
    word_error(w, word)
}

pub fn unreached_error(tag: u8, mut words: impl Iterator<Item = u64>) -> Option<&'static str> {
    if tag & TAG_SET == 0 && words.any(|w| w != 0) { Some("a pool page nothing links has words in it") } else { None }
}

/// A leaf that covers the locked image. That leaf, and the table that leads to it, stay as they are.
pub fn maps_image(w: Word, image: &[[u64; 2]]) -> bool {
    matches!(w, Word::Leaf { pa, size } if image.iter().any(|i| overlaps(pa, pa + size, *i)))
}

pub const fn tag_of(level: usize) -> u8 {
    TAG_SET | level as u8
}

pub const fn tag_level(tag: u8) -> Option<usize> {
    if tag & TAG_SET != 0 { Some((tag & TAG_LEVEL) as usize) } else { None }
}

pub fn claim(tag: u8, level: usize) -> Result<u8, &'static str> {
    match tag_level(tag) {
        None => Ok(tag_of(level)),
        Some(l) if l == level => Ok(tag),
        Some(_) => Err("page serves another level"),
    }
}

/// Levels a checked write locks in: the written page (`entry`), and the table it links (`target`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    pub entry: usize,
    pub target: Option<(u64, usize)>,
}

pub fn write_error(
    expected: u64,
    new: u64,
    level: usize,
    entry_tag: u8,
    page_shift: u32,
    image: &[[u64; 2]],
    in_pool: impl Fn(u64) -> bool,
    tag: impl Fn(u64) -> u8,
) -> Result<Claims, &'static str> {
    claim(entry_tag, level)?;
    let now = classify(expected, level, page_shift)?;
    if expected != new {
        if maps_image(now, image) { return Err("slot maps the image"); }
        if let Word::Table(t) = now {
            if in_pool(t) && tag(t) & TAG_IMAGE != 0 { return Err("slot leads to the image"); }
        }
    }
    let w = classify(new, level, page_shift)?;
    if let Some(e) = word_error(w, new) { return Err(e); }
    let target = match w {
        Word::Table(t) if !in_pool(t) => return Err("table outside the pool"),
        Word::Table(t) => {
            claim(tag(t), level - 1)?;
            Some((t, level - 1))
        }
        _ => None,
    };
    Ok(Claims { entry: level, target })
}

/// `(pa, descriptor)` of the leaf `va` hits. `None` when a word is invalid or reserved, or the levels run out.
pub fn resolve(read: impl Fn(u64) -> u64, root: u64, va: u64, page_shift: u32) -> Option<(u64, u64)> {
    let bits = page_shift - 3;
    let mut table = root;
    for level in (0..LEVELS).rev() {
        let idx = (va >> (page_shift + bits * level as u32)) & ((1 << bits) - 1);
        let word = read(table + idx * 8);
        match classify(word, level, page_shift).ok()? {
            Word::Invalid => return None,
            Word::Table(t) => table = t,
            Word::Leaf { pa, size } => return Some((pa + (va & (size - 1)), word)),
        }
    }
    None
}

/// Each page of `[va, va + len)` must land on the matching page of `pa`, read-only, and executable only for text.
pub fn image_error(read: impl Fn(u64) -> u64, root: u64, va: u64, pa: u64, len: u64, text: bool, page_shift: u32) -> Option<&'static str> {
    let page = 1u64 << page_shift;
    let mut off = 0;
    while off < len {
        let Some((got, word)) = resolve(&read, root, va + off, page_shift) else { return Some("image page not mapped") };
        if got != pa + off { return Some("image page maps another frame"); }
        if el1_writable(word) { return Some("image page writable"); }
        if el1_executable(word) != text { return Some(if text { "text page not executable" } else { "data page executable" }); }
        off += page;
    }
    None
}

/// `TTBR1_EL1.BADDR`, bits 47:1. Bit 0 is CnP, so it stays out of the compare. The ASID occupies bits 63:48.
pub const TTBR1_BADDR: u64 = 0x0000_FFFF_FFFF_FFFE;
const TTBR1_ASID: u64 = 0xFFFF << 48;
/// `TCR_EL1` fields the compare covers: T1SZ, IRGN1, ORGN1, SH1, TG1, and DS. EPD1, A1, HA, TBI, and IPS are left out. Under the monitor's root, a half that is off, or read with another ASID, reaches nothing.
pub const TCR_WALK: u64 = 0xFF3F_0000 | TCR_DS;
/// `TCR_EL1.DS` (FEAT_LPA2). It changes how descriptor bits 9:8 are read.
pub const TCR_DS: u64 = 1 << 59;
/// `TCR_EL1.EPD1`. The upper half is off, whatever the rest of the register says.
pub const TCR_EPD1: u64 = 1 << 23;

pub fn ttbr1_error(ttbr1: u64, root: u64) -> Option<&'static str> {
    if ttbr1 & TTBR1_ASID != 0 { return Some("TTBR1 carries an ASID"); }
    if ttbr1 & TTBR1_BADDR != root { return Some("TTBR1 is not the locked root"); }
    None
}

pub fn tcr_error(tcr: u64, locked: u64) -> Option<&'static str> {
    if (tcr ^ locked) & TCR_WALK != 0 { Some("TCR walks the kernel half differently") } else { None }
}

/// `SCTLR_EL1.M`, plus E0E, EE, and WXN. Byte order changes how the walk reads the tables. WXN changes what a leaf's permissions mean.
const SCTLR_M: u64 = 1;
pub const SCTLR_FIXED: u64 = 1 << 25 | 1 << 24 | 1 << 19;

pub fn sctlr_error(v: u64, locked: u64) -> Option<&'static str> {
    if v & SCTLR_M == 0 { return Some("SCTLR turns the MMU off"); }
    if (v ^ locked) & SCTLR_FIXED != 0 { return Some("SCTLR changes the byte order or WXN"); }
    None
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Locked {
    pub ttbr1: u64,
    pub tcr: u64,
    pub sctlr: u64,
}

pub fn pe_regs_error(live: Locked, locked: Locked) -> Option<&'static str> {
    ttbr1_error(live.ttbr1, locked.ttbr1 & TTBR1_BADDR)
        .or_else(|| tcr_error(live.tcr, locked.tcr))
        .or_else(|| sctlr_error(live.sctlr, locked.sctlr))
}

pub fn lock_regs_error(pinned: bool, ttbr1: u64, root: u64) -> Option<&'static str> {
    if !pinned { return Some("the calling core has not pinned"); }
    ttbr1_error(ttbr1, root)
}

/// What a secondary or a resume installs before EL1: the locked `TTBR1_EL1` and `TCR_EL1`, ignoring the copy in kernel data, with writes to them trapped.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EntryPlan {
    pub ttbr1: u64,
    pub tcr: u64,
}

pub fn entry_plan(locked: Option<Locked>) -> Option<EntryPlan> {
    locked.map(|l| EntryPlan { ttbr1: l.ttbr1, tcr: l.tcr })
}

/// EL1 registers whose writes trap once the pool is locked.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Vm {
    Sctlr,
    Tcr,
    Ttbr1,
}

/// Refused while the half stays on and the walk differs. EPD1, the boot identity-map form, turns the half off and the walk reaches nothing.
pub fn tcr_write_error(v: u64, locked: u64) -> Option<&'static str> {
    if v & TCR_EPD1 != 0 { None } else { tcr_error(v, locked) }
}

pub fn write_allowed(reg: Vm, v: u64, locked: Option<Locked>) -> bool {
    let Some(l) = locked else { return false };
    match reg {
        Vm::Ttbr1 => ttbr1_error(v, l.ttbr1 & TTBR1_BADDR).is_none(),
        Vm::Tcr => tcr_write_error(v, l.tcr).is_none(),
        Vm::Sctlr => sctlr_error(v, l.sctlr).is_none(),
    }
}

/// Aff3:Aff2:Aff1:Aff0 from `MPIDR_EL1`. Aff0 alone is not a core id. On DynamIQ the number lives in Aff1 and Aff0 is 0.
pub const fn affinity(mpidr: u64) -> u64 {
    mpidr & AFF_MASK
}

pub const AFF_MASK: u64 = 0x0000_00FF_00FF_FFFF;

/// One EL2 stack and one resume context per core, keyed by full affinity. A core that goes off and comes back gets the same slot.
/// `keys` is first. The entry stub reads it by symbol and checks the key before taking the stack. `psci` stores the context the kernel wants back in x0.
#[repr(C)]
pub struct PeSlots<const N: usize> {
    pub keys: [AtomicU64; N],
    ctx: [AtomicU64; N],
    /// `ctx` waits for its core. The callers' lock orders it with the rest.
    pending: [AtomicBool; N],
}

impl<const N: usize> PeSlots<N> {
    pub const fn new() -> Self {
        PeSlots {
            keys: [const { AtomicU64::new(0) }; N],
            ctx: [const { AtomicU64::new(0) }; N],
            pending: [const { AtomicBool::new(false) }; N],
        }
    }

    /// Save `ctx` (the kernel's x0 on resume) for `aff`. Hands back the slot firmware gets, and whether this call took it.
    /// `None` while the core still has a context to come back with: a second start does not replace it.
    pub fn record(&self, aff: u64, ctx: u64) -> Option<(usize, bool)> {
        let (slot, fresh) = self.claim(aff)?;
        if self.pending[slot].load(Ordering::Relaxed) && !cfg!(feature = "hyp-pending-ctx-canary") {
            return None;
        }
        self.ctx[slot].store(ctx, Ordering::Relaxed);
        self.pending[slot].store(true, Ordering::Relaxed);
        Some((slot, fresh))
    }

    /// Undo a `record` whose core did not go through the entry. The slot is freed too when that call took it (`fresh`).
    pub fn cancel(&self, slot: usize, aff: u64, fresh: bool) {
        if self.keys.get(slot).is_some_and(|k| k.load(Ordering::Acquire) == Self::key(aff)) {
            self.pending[slot].store(false, Ordering::Relaxed);
            if fresh {
                self.keys[slot].store(0, Ordering::Release);
            }
        }
    }

    /// The context waiting for `slot`, once. 0 when there is none.
    pub fn take_ctx(&self, slot: usize) -> u64 {
        match self.pending.get(slot) {
            Some(p) if p.swap(false, Ordering::Relaxed) => self.ctx[slot].load(Ordering::Relaxed),
            _ => 0,
        }
    }

    /// Word a slot holds for an affinity. Never 0, because 0 means free. The entry stub builds the same word from `MPIDR_EL1`.
    pub const fn key(aff: u64) -> u64 {
        // Canary `hyp-pe-aff0-canary` (host suite only): the core's number is taken from Aff0 alone.
        (aff & if cfg!(feature = "hyp-pe-aff0-canary") { 0xff } else { AFF_MASK }) | 1 << 63
    }

    /// Slot of `aff`, and whether this call took it. `None` when every slot belongs to some other core. `N` bounds cores, not power cycles. A released slot can leave a hole.
    pub fn claim(&self, aff: u64) -> Option<(usize, bool)> {
        let key = Self::key(aff);
        // Canary `hyp-pe-seq-canary` (host suite only): every call takes a fresh slot.
        if cfg!(feature = "hyp-pe-seq-canary") {
            return self.keys.iter().position(|s| s.compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire).is_ok()).map(|i| (i, true));
        }
        if let Some(i) = self.keys.iter().position(|s| s.load(Ordering::Acquire) == key) { return Some((i, false)); }
        self.keys.iter().position(|s| s.compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire).is_ok()).map(|i| (i, true))
    }
}

pub struct PinTable<const N: usize>([AtomicU64; N]);

impl<const N: usize> PinTable<N> {
    pub const fn new() -> Self {
        PinTable([const { AtomicU64::new(0) }; N])
    }

    /// Word stored for an affinity. Never 0, because 0 means empty.
    const fn key(aff: u64) -> u64 {
        aff | 1 << 63
    }

    pub fn contains(&self, aff: u64) -> bool {
        self.0.iter().any(|s| s.load(Ordering::Acquire) == Self::key(aff))
    }

    /// Record a pinned core. False when the table is full.
    pub fn insert(&self, aff: u64) -> bool {
        if self.contains(aff) { return true; }
        self.0.iter().any(|s| s.compare_exchange(0, Self::key(aff), Ordering::AcqRel, Ordering::Acquire).is_ok())
    }

    /// The core is off, or about to power down. It pins again when it returns.
    pub fn remove(&self, aff: u64) {
        for s in self.0.iter() {
            let _ = s.compare_exchange(Self::key(aff), 0, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    pub fn count(&self) -> u64 {
        self.0.iter().filter(|s| s.load(Ordering::Acquire) != 0).count() as u64
    }
}

/// CPU features that change how a stage-1 descriptor or the walk is read. The monitor does not re-check these in every word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Extensions {
    /// No `TCR2_EL1` and no `PIR_EL1`. Nothing to hold.
    None,
    /// FEAT_TCRX or FEAT_S1PIE, and FEAT_HCX. `HCRX_EL2` traps EL1, and `TCR2_EL1` is written zero.
    Trap,
    /// FEAT_TCRX or FEAT_S1PIE, with no FEAT_HCX. Nothing can hold those registers, so the lock is refused.
    Unenforceable,
}

/// `ID_AA64MMFR1_EL1.HCX`, bits 43:40. Reset is UNKNOWN, so every such PE gets the whole register written.
pub fn has_hcrx(mmfr1: u64) -> bool {
    !cfg!(feature = "hyp-hcrx-skip-canary") && (mmfr1 >> 40) & 0xf != 0
}

/// `ID_AA64MMFR1_EL1.HCX` (bits 43:40) and `ID_AA64MMFR3_EL1.TCRX` (3:0), `S1PIE` (11:8), `S1POE` (19:16).
pub fn extensions(mmfr1: u64, mmfr3: u64) -> Extensions {
    if mmfr3 & (0xf | 0xf << 8 | 0xf << 16) == 0 { return Extensions::None; }
    if (mmfr1 >> 40) & 0xf != 0 { Extensions::Trap } else { Extensions::Unenforceable }
}
