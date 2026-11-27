// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Slide the kernel image inside a window that does not overlap the linear map.
//! Panic-free and pointer-based: this runs before relocations, so a panic would jump through an address that is not valid yet.

use crate::isa::ExtPolicy;

/// `n` never randomizes. `probe` randomizes when the boot finds entropy. `require` refuses to boot without it.
pub const POLICY: ExtPolicy = ExtPolicy::from_kconfig(azos_limits::KASLR_NEVER, azos_limits::KASLR_REQUIRE);

/// A hidden choice would read as `probe`. `KASLR_AVAILABLE` is false there, so no relocation code is built.
pub const ENABLED: bool = azos_limits::KASLR_AVAILABLE && POLICY.allowed();

/// RNDRRS, the `seed` CSR, or RDSEED/RDRAND fed the slide.
pub const SEED_HW: u64 = 1;
/// The device tree's `/chosen/kaslr-seed` or `/chosen/rng-seed` fed the slide.
pub const SEED_DT: u64 = 2;

// `#[inline(always)]` on everything the boot calls before relocations: a GOT slot still holds zero.

/// Bytes from the window's start, so no value has to represent 2^64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub window_start: u64,
    pub window_bytes: u64,
    /// Virtual and physical addresses agree modulo this, so the boot maps with blocks of this size (2 MiB at a 4 KiB granule on aarch64).
    pub align: u64,
    /// The image must not straddle a multiple of this (one page-table root entry), so one table maps it. A power of two, a multiple of `align`, and `window_start` and `window_bytes` are multiples of it.
    pub no_cross: u64,
}

impl Layout {
    pub const fn is_valid(&self) -> bool {
        self.align.is_power_of_two()
            && self.no_cross.is_power_of_two()
            && self.no_cross >= self.align
            && self.window_start % self.no_cross == 0
            && self.window_bytes != 0
            && self.window_bytes % self.no_cross == 0
    }
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slide {
    pub image_va: u64,
    /// `image_va` rounded down to `align`.
    pub block_va: u64,
    pub blocks: u64,
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlideError {
    BadLayout,
    /// The image plus its offset in the first block does not fit in one `no_cross` span.
    ImageTooLarge,
}

/// `phase` is the physical start modulo `align` (a block map needs them to agree). Bias is below `slots / 2^64`.
/// Inside the window, `image_va % align == phase`, and no `no_cross` boundary inside the image.
#[inline(always)]
pub const fn pick_slide(layout: &Layout, phase: u64, bytes: u64, entropy: u64) -> Result<Slide, SlideError> {
    let g = match geometry(layout, phase, bytes) {
        Ok(g) => g,
        Err(e) => return Err(e),
    };
    let slot = entropy % g.slots;
    let region = slot / g.starts;
    let start = slot % g.starts;
    let block_va = layout.window_start + region * layout.no_cross + start * layout.align;
    Ok(Slide { image_va: block_va + phase, block_va, blocks: g.blocks })
}

/// 0 when [`pick_slide`] would return an error.
#[inline(always)]
pub const fn slide_slots(layout: &Layout, phase: u64, bytes: u64) -> u64 {
    match geometry(layout, phase, bytes) {
        Ok(g) => g.slots,
        Err(_) => 0,
    }
}

struct Geometry {
    blocks: u64,
    /// Starts inside one `no_cross` region that keep the image whole.
    starts: u64,
    /// Regions times starts. Never 0.
    slots: u64,
}

#[inline(always)]
const fn geometry(layout: &Layout, phase: u64, bytes: u64) -> Result<Geometry, SlideError> {
    if !layout.is_valid() || phase >= layout.align || bytes == 0 {
        return Err(SlideError::BadLayout);
    }
    let span = match phase.checked_add(bytes) {
        Some(s) => s,
        None => return Err(SlideError::ImageTooLarge),
    };
    let blocks = (span - 1) / layout.align + 1;
    let per_region = layout.no_cross / layout.align;
    if blocks > per_region {
        return Err(SlideError::ImageTooLarge);
    }
    let starts = per_region - blocks + 1;
    let regions = layout.window_bytes / layout.no_cross;
    Ok(Geometry { blocks, starts, slots: regions * starts })
}

/// Floor of log2. 0 for 0 or 1 slot.
#[inline(always)]
pub const fn slide_bits(slots: u64) -> u32 {
    if slots < 2 { 0 } else { 63 - slots.leading_zeros() }
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Slide(Slide),
    /// `probe`, and nothing could be chosen. Keep the link address.
    Unslid(Cause),
    /// `require`, and nothing could be chosen.
    Refuse(Cause),
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The policy is `n`: the build does not slide.
    Off,
    NoEntropy,
    NoSlot,
}

impl Cause {
    pub const fn text(self) -> &'static str {
        match self {
            Cause::Off => "the build has KASLR off",
            Cause::NoEntropy => "no entropy source (the CPU's random-number source, or a device-tree seed)",
            Cause::NoSlot => "no slot for the image in the window",
        }
    }
}

/// `entropy` is `None` when no source answered.
#[inline(always)]
pub const fn decide(policy: ExtPolicy, layout: &Layout, phase: u64, bytes: u64, entropy: Option<u64>) -> Outcome {
    if !policy.allowed() {
        // Policy `n` compiles no relocation code. Kept so tests cover every policy.
        return Outcome::Unslid(Cause::Off);
    }
    let cause = match entropy {
        None => Cause::NoEntropy,
        Some(e) => match pick_slide(layout, phase, bytes, e) {
            Ok(s) => return Outcome::Slide(s),
            Err(_) => Cause::NoSlot,
        },
    };
    match policy {
        ExtPolicy::Require => Outcome::Refuse(cause),
        _ => Outcome::Unslid(cause),
    }
}

/// Two sources through [`crate::splitmix64`] of their sum: commutative, and two equal words keep their entropy where an XOR would cancel to slot 0.
/// A readable device-tree seed does not weaken a hardware word it is mixed with.
#[inline(always)]
pub const fn mix(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (None, None) => None,
        (Some(x), None) | (None, Some(x)) => Some(x),
        (Some(x), Some(y)) => Some(crate::splitmix64(x.wrapping_add(y))),
    }
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Added to every relocation addend: run VA minus link VA, wrapping. 0 when the image stays where it was linked.
    pub delta: u64,
    pub image_va: u64,
    /// Whole bits of entropy the slide drew on; 0 when it did not slide.
    pub bits: u32,
}

/// `Err` is why a `require` boot stops. `entropy` is `None` when no source answered.
#[inline(always)]
pub const fn plan(layout: &Layout, link_va: u64, img_pa: u64, bytes: u64, entropy: Option<u64>) -> Result<Plan, Cause> {
    let phase = img_pa & layout.align.wrapping_sub(1);
    match decide(POLICY, layout, phase, bytes, entropy) {
        Outcome::Slide(s) => Ok(Plan {
            delta: s.image_va.wrapping_sub(link_va),
            image_va: s.image_va,
            bits: slide_bits(slide_slots(layout, phase, bytes)),
        }),
        Outcome::Unslid(_) => Ok(Plan { delta: 0, image_va: link_va, bits: 0 }),
        Outcome::Refuse(c) => Err(c),
    }
}

/// Both ends rounded down to the block. They agree modulo the block by [`pick_slide`]'s `phase`.
#[inline(always)]
pub const fn image_blocks(layout: &Layout, image_va: u64, image_pa: u64, bytes: u64) -> (u64, u64, u64) {
    let mask = layout.align - 1;
    let va_block = image_va & !mask;
    let pa_block = image_pa & !mask;
    let blocks = (image_pa - pa_block + bytes + mask) / layout.align;
    (va_block, pa_block, blocks)
}

/// Empty ranges never share a byte.
#[inline(always)]
pub const fn overlaps(a: u64, alen: u64, b: u64, blen: u64) -> bool {
    alen != 0 && blen != 0 && a < b.saturating_add(blen) && b < a.saturating_add(alen)
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Refused(Cause),
    Relocation(RelocError),
}

impl Failure {
    /// Fixed bytes. No console exists yet, so this is what the early printer gets.
    pub const fn text(&self) -> &'static [u8] {
        match self {
            Failure::Refused(Cause::NoEntropy) => {
                b"\r\n[KASLR] FATAL: Kconfig KASLR_REQUIRE, but no entropy source answered (the CPU's random-number source, or a device-tree seed); refusing to boot. Choose probe or n in make config, or boot a CPU or loader that supplies a seed.\r\n"
            }
            Failure::Refused(Cause::Off) => b"\r\n[KASLR] FATAL: refused with KASLR off in this build; this is a kernel bug.\r\n",
            Failure::Refused(Cause::NoSlot) => {
                b"\r\n[KASLR] FATAL: Kconfig KASLR_REQUIRE, but the image fits no slot in the image window; refusing to boot.\r\n"
            }
            Failure::Relocation(RelocError::EmptyTable) => {
                b"\r\n[KASLR] FATAL: the image has no relocation table: it was not linked position-independent (the `-pie` link, kernel/build.rs), so its pointers cannot follow a slide; refusing to boot. Rebuild the kernel, or choose n in make config.\r\n"
            }
            Failure::Relocation(_) => {
                b"\r\n[KASLR] FATAL: the relocation table has an entry that is not a relative relocation or lies outside the image, or the table itself is outside it; refusing to boot. The link was not the position-independent one this boot expects.\r\n"
            }
        }
    }
}

/// `Elf64_Rela`: 24 bytes.
pub const RELA_BYTES: usize = 24;

pub const R_AARCH64_RELATIVE: u32 = 1027;
pub const R_RISCV_RELATIVE: u32 = 3;
pub const R_X86_64_RELATIVE: u32 = 8;

/// A half-relocated kernel cannot run, so the boot halts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocError {
    TableSize,
    /// A symbol-bound relocation means the link was not position-independent in the way this walk assumes.
    UnsupportedType { index: usize, ty: u32 },
    /// Writes outside `[link_start, link_start + len)`.
    OutsideImage { index: usize },
    /// The boot stage handed bounds that are not this image.
    TableOutsideImage,
    /// Not linked `-pie`. A Rust image always has pointers in data. Slid, they would still name the link address.
    EmptyTable,
}

/// The word at `r_offset` becomes `r_addend + delta`. Stops at the first entry it cannot apply. Earlier ones stay applied.
///
/// # Safety
/// `rela` must be readable for `rela_bytes`, `dest` writable for `len`
/// bytes, and nothing else may access either meanwhile. Both may be
/// unaligned.
#[inline(always)]
pub unsafe fn apply_relative(
    rela: *const u8,
    rela_bytes: usize,
    dest: *mut u8,
    len: u64,
    link_start: u64,
    delta: u64,
    ty: u32,
) -> Result<usize, RelocError> {
    if rela_bytes % RELA_BYTES != 0 {
        return Err(RelocError::TableSize);
    }
    let n = rela_bytes / RELA_BYTES;
    let mut i = 0usize;
    while i < n {
        // SAFETY: i < n, so the entry lies inside the caller's table.
        let (off, info, addend) = unsafe {
            let e = rela.add(i * RELA_BYTES);
            (
                core::ptr::read_unaligned(e as *const u64),
                core::ptr::read_unaligned(e.add(8) as *const u64),
                core::ptr::read_unaligned(e.add(16) as *const u64),
            )
        };
        let t = info as u32;
        if t != ty || info >> 32 != 0 {
            return Err(RelocError::UnsupportedType { index: i, ty: t });
        }
        let rel = off.wrapping_sub(link_start);
        if off < link_start || rel > len || len - rel < 8 {
            return Err(RelocError::OutsideImage { index: i });
        }
        // SAFETY: rel + 8 <= len, so the word is inside the image.
        unsafe { core::ptr::write_unaligned(dest.add(rel as usize) as *mut u64, addend.wrapping_add(delta)) };
        i += 1;
    }
    Ok(n)
}

/// The table must lie inside the image. The bounds are PC-relative linker symbols. An empty table is refused.
///
/// # Safety
/// As [`apply_relative`]: the image is writable at `img` for its length,
/// and nothing else accesses it meanwhile.
#[inline(always)]
pub unsafe fn relocate_image(
    img: u64,
    img_end: u64,
    rela: u64,
    rela_end: u64,
    link_va: u64,
    delta: u64,
    ty: u32,
) -> Result<usize, RelocError> {
    if img_end < img || rela < img || rela_end < rela || rela_end > img_end {
        return Err(RelocError::TableOutsideImage);
    }
    if rela_end == rela {
        return Err(RelocError::EmptyTable);
    }
    // SAFETY: the table is inside the image (above), which the caller owns.
    unsafe { apply_relative(rela as *const u8, (rela_end - rela) as usize, img as *mut u8, img_end - img, link_va, delta, ty) }
}

const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

/// `None` unless `off + 4 <= total`.
///
/// # Safety
/// `blob` must be readable for `total` bytes.
#[inline(always)]
unsafe fn be32(blob: *const u8, total: usize, off: usize) -> Option<u32> {
    if off > total || total - off < 4 {
        return None;
    }
    // SAFETY: off + 4 <= total.
    Some(u32::from_be(unsafe { core::ptr::read_unaligned(blob.add(off) as *const u32) }))
}

/// The offset just past the NUL on a match.
///
/// # Safety
/// `blob` must be readable for `limit` bytes.
#[inline(always)]
unsafe fn str_eq(blob: *const u8, limit: usize, off: usize, want: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i < want.len() {
        if off >= limit || limit - off <= i {
            return None;
        }
        // SAFETY: off + i < limit.
        if unsafe { *blob.add(off + i) } != want[i] {
            return None;
        }
        i += 1;
    }
    if off >= limit || limit - off <= i {
        return None;
    }
    // SAFETY: off + i < limit.
    if unsafe { *blob.add(off + i) } != 0 { None } else { Some(off + i + 1) }
}

/// Counts the NUL. `None` if it runs past `limit`.
///
/// # Safety
/// `blob` must be readable for `limit` bytes.
#[inline(always)]
unsafe fn str_len(blob: *const u8, limit: usize, off: usize) -> Option<usize> {
    let mut i = off;
    while i < limit {
        // SAFETY: i < limit.
        if unsafe { *blob.add(i) } == 0 {
            return Some(i - off + 1);
        }
        i += 1;
    }
    None
}

/// Header `totalsize`, capped at `max_bytes`. The overlap check uses this bound, not the window the tree sits in.
///
/// # Safety
/// `blob` must be readable for 8 bytes, or for `max_bytes` if that is less.
#[inline(always)]
pub unsafe fn fdt_size(blob: *const u8, max_bytes: usize) -> Option<usize> {
    // SAFETY: bounded by `max_bytes`.
    unsafe {
        if be32(blob, max_bytes, 0)? != FDT_MAGIC {
            return None;
        }
        let t = be32(blob, max_bytes, 4)? as usize;
        Some(if t < max_bytes { t } else { max_bytes })
    }
}

/// [`mix`] of `kaslr-seed` (8 bytes) and `rng-seed`, then the properties are zeroed in place. A tree damaged after that still returns what was taken. A zero result is no source: `None`.
///
/// # Safety
/// `blob` must be readable and writable for the `totalsize` its own header
/// declares, or for `max_bytes`, whichever is smaller; nothing else may
/// access it meanwhile.
#[inline(always)]
pub unsafe fn take_dt_seed(blob: *mut u8, max_bytes: usize) -> Option<u64> {
    // SAFETY: the caller's contract; `fdt_size` reads only the header.
    let total = unsafe { fdt_size(blob, max_bytes)? };
    let mut taken: Option<u64> = None;
    // SAFETY: `scan` stays inside `total`.
    let _ = unsafe { scan_chosen(blob, total, &mut taken) };
    taken.filter(|&s| s != 0)
}

/// `None` stops early. What was already taken stays.
///
/// # Safety
/// `blob` readable and writable for `total` bytes.
#[inline(always)]
unsafe fn scan_chosen(blob: *mut u8, total: usize, taken: &mut Option<u64>) -> Option<()> {
    // SAFETY (all reads below): bounded by `total`.
    let off_struct = unsafe { be32(blob, total, 8)? } as usize;
    let off_strings = unsafe { be32(blob, total, 12)? } as usize;
    if off_struct > total || off_strings > total {
        return None;
    }
    let mut p = off_struct;
    let mut depth = 0usize;
    // Inside the root's child "chosen" (and not in a node below it).
    let mut in_chosen = false;
    loop {
        let tok = unsafe { be32(blob, total, p)? };
        p += 4;
        match tok {
            FDT_BEGIN_NODE => {
                depth += 1;
                // The root (depth 1) has an empty name. "chosen" is its child. A node below it is not /chosen.
                if depth == 2 {
                    in_chosen = unsafe { str_eq(blob, total, p, b"chosen") }.is_some();
                }
                let l = unsafe { str_len(blob, total, p)? };
                p = p.checked_add(l)?.checked_add(3)? & !3;
            }
            FDT_END_NODE => {
                if depth == 0 {
                    return None;
                }
                if depth == 2 && in_chosen {
                    // /chosen is done: both seeds are behind us.
                    return Some(());
                }
                depth -= 1;
            }
            FDT_PROP => {
                let len = unsafe { be32(blob, total, p)? } as usize;
                let nameoff = unsafe { be32(blob, total, p + 4)? } as usize;
                let data = p.checked_add(8)?;
                let next = data.checked_add(len)?.checked_add(3)? & !3;
                if next > total {
                    return None;
                }
                if in_chosen && depth == 2 {
                    let name = off_strings.checked_add(nameoff)?;
                    let is_kaslr = len == 8 && unsafe { str_eq(blob, total, name, b"kaslr-seed") }.is_some();
                    let is_rng = len != 0 && unsafe { str_eq(blob, total, name, b"rng-seed") }.is_some();
                    if is_kaslr || is_rng {
                        // Fold into 8 bytes (XOR of its words, a partial last one zero-padded), then erase it.
                        let mut acc = 0u64;
                        let mut i = 0usize;
                        while i < len {
                            // SAFETY: data + len <= next <= total.
                            let b = unsafe { *blob.add(data + i) } as u64;
                            // kaslr-seed is a big-endian cell pair, so byte i lands in bits 56 - 8 * (i % 8).
                            acc ^= b << (56 - 8 * (i % 8) as u32);
                            unsafe { *blob.add(data + i) = 0 };
                            i += 1;
                        }
                        *taken = mix(*taken, Some(acc));
                    }
                }
                p = next;
            }
            FDT_NOP => {}
            FDT_END => return None,
            _ => return None,
        }
    }
}
