// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a system image and the programs that run on it are placed.
//!
//! A client has two groups of addresses. The image group is the image's window and, right above it, the client's own copy of
//! the image's data. The own group is everything else. Each group moves as a block, so code reaches its own group by a
//! distance the linker fixed, and the other group only through a relocated word.

use super::*;

/// `p_type` of the header of `SYSIMG.ELF` that covers its relocation table: `DT_RELR` words that name each read-only word of
/// the window holding an address of the group. `p_memsz` is the length of the group.
pub const PT_SYSIMAGE_RELR: u32 = 0x6000_0001;

/// `p_type` of the header of a client that covers the addresses the image calls it at: whole pages of the client's file, the
/// first of its data for the image.
pub const PT_SYSIMAGE_CALLS: u32 = 0x6000_0002;

/// The lowest address an image is placed at: where native programs are linked.
pub const IMAGE_FLOOR: usize = 0x20_0000;

/// A system image and where this boot put its window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlacedImage {
    pub image: SysImage,
    pub at: usize,
}

/// The images a kernel maps. `None` is one it does not.
pub type SysImages = [Option<PlacedImage>; SYSIMAGES];

impl PlacedImage {
    /// Not moved: at its linked address. `None` when that is no address here.
    pub fn linked(image: SysImage) -> Option<Self> {
        Some(PlacedImage { image, at: usize::try_from(image.base).ok()? })
    }

    /// The pages the group occupies.
    pub fn group(&self, page: usize) -> Option<(usize, usize)> {
        let (lo, hi) = self.image.group()?;
        Some((self.at, page_up(self.at.checked_add(hi - lo)?, page)))
    }
}

/// How far each group of an image sits from its linked address. The distances wrap: an image can be placed below it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Slide {
    pub own: usize,
    pub image: usize,
    /// The image group, as linked. Empty for a program with no system image.
    group: (usize, usize),
}

impl Slide {
    /// Everything moves by `own`.
    pub const fn whole(own: usize) -> Self {
        Slide { own, image: 0, group: (0, 0) }
    }

    pub fn is_none(&self) -> bool {
        self.own == 0 && self.image == 0
    }

    /// The displacement of what is linked at `va`.
    fn at(&self, va: usize) -> usize {
        if self.group.0 <= va && va < self.group.1 { self.image } else { self.own }
    }

    /// Where what is linked at `va` is loaded.
    pub fn of(&self, va: usize) -> usize {
        va.saturating_add_signed(self.at(va) as isize)
    }

    /// The value of a stored address. One past the image group still names the group: the linker leaves a gap below the
    /// group, so the end of the own group is never its first byte.
    pub fn word(&self, word: u64) -> u64 {
        let named = usize::try_from(word).is_ok_and(|w| self.group.0 <= w && w <= self.group.1 && self.group.1 != 0);
        word.wrapping_add_signed((if named { self.image } else { self.own }) as isize as i64)
    }
}

/// What the program headers of an `ET_DYN` image say about its placement.
struct Span {
    /// The own group.
    lo: usize,
    hi: usize,
    /// Largest `p_align` of a `PT_LOAD`.
    align: usize,
    native: bool,
    /// The image its note names, when this kernel maps it. The walk refuses the others by name.
    sysimage: Option<PlacedImage>,
}

/// `Ok(None)` when a program header is outside the blob; `Err` when a segment's end wraps.
fn image_span(elf: &[u8], hdr: ElfHeader, p: &ImageParams) -> Result<Option<Span>, SegReject> {
    let mut s = Span { lo: usize::MAX, hi: 0, align: 0, native: false, sysimage: None };
    for i in 0..hdr.phnum {
        let Some(ph) = ph_at(elf, hdr, i) else { return Ok(None) };
        match rd32(elf, ph) {
            PT_NOTE => {
                s.native |= abi_note(elf, ph, p.abi_note_type, p.abi_note_type_pre_v1).is_some();
                azos_notes(elf, ph, &mut |ty, desc| {
                    if ty == p.sysimage_note_type {
                        s.sysimage = sysimage_note(desc).and_then(|named| sysimage_served(named, p.sysimages).ok());
                    }
                    Ok(())
                });
            }
            PT_LOAD if rd64(elf, ph + 40) != 0 => {
                let vaddr = rd64(elf, ph + 16) as usize;
                let Some(end) = vaddr.checked_add(rd64(elf, ph + 40) as usize) else { return Err(SegReject::Span) };
                s.align = s.align.max(rd64(elf, ph + 48) as usize);
                if s.sysimage.and_then(|i| i.image.group()).is_none_or(|(lo, hi)| vaddr < lo || vaddr >= hi) {
                    s.lo = s.lo.min(vaddr);
                    s.hi = s.hi.max(end);
                }
            }
            _ => {}
        }
    }
    Ok(Some(s))
}

/// Where the image `elf` is loaded. The own group of a native `ET_DYN` image takes `p.aslr_delta` (checked against the null
/// guard and the end of the low area), and its image group the place of the system image. A foreign `ET_DYN` image whose
/// lowest segment lies under the null guard takes `p.guest_dyn`'s base. Every other image: nowhere else.
/// The whole span `[base + lowest p_vaddr, base + highest p_vaddr + p_memsz)` is
/// checked here, before the first segment is mapped, against the null guard
/// and [`DynPlacement::ceiling`]: a segment accepted one at a time could still
/// leave a later one over the stack or the mmap area.
/// Canary `lx-dyn-bias-canary`: no foreign bias, the image is refused at the guard.
pub fn load_slide(elf: &[u8], hdr: ElfHeader, p: &ImageParams) -> Result<Slide, SegReject> {
    let still = Ok(Slide::default());
    let images_moved = || p.sysimages.iter().flatten().any(|i| i.at as u64 != i.image.base);
    if hdr.e_type != ET_DYN || (p.guest_dyn.is_none() && p.aslr_delta == 0 && !images_moved()) {
        return still;
    }
    let Some(span) = image_span(elf, hdr, p)? else { return still };
    if span.native {
        return native_slide(&span, p);
    }
    let Some(place) = p.guest_dyn else { return still };
    if cfg!(feature = "lx-dyn-bias-canary") || span.hi == 0 || span.lo >= p.limits.guard_limit {
        return still;
    }
    let fits = place.base % p.limits.page_size == 0
        && place.base.checked_add(span.lo).is_some_and(|start| start >= p.limits.guard_limit)
        && place.base.checked_add(page_up(span.hi, p.limits.page_size)).is_some_and(|end| end <= place.ceiling);
    if fits { Ok(Slide::whole(place.base)) } else { Err(SegReject::Span) }
}

fn native_slide(span: &Span, p: &ImageParams) -> Result<Slide, SegReject> {
    let mut slide = Slide::default();
    if let Some((i, group)) = span.sysimage.and_then(|i| Some((i, i.image.group()?))) {
        slide = Slide { own: 0, image: i.at.wrapping_sub(group.0), group };
    }
    let d = p.aslr_delta;
    if d == 0 || span.hi == 0 {
        return Ok(slide);
    }
    let aligned = d % p.limits.page_size == 0 && (span.align <= 1 || d % span.align == 0);
    let fits = span.lo.checked_add(d).is_some_and(|start| start >= p.limits.guard_limit)
        && page_up(span.hi, p.limits.page_size).checked_add(d).is_some_and(|end| end <= p.limits.low_max);
    if aligned && fits { Ok(Slide { own: d, ..slide }) } else { Err(SegReject::Span) }
}

/// The pages of [`PT_SYSIMAGE_CALLS`] as linked, for a client of `image`. `None`: not one such header, or not whole pages of
/// one writable segment's file bytes right behind the window.
pub(super) fn client_calls(elf: &[u8], hdr: ElfHeader, image: &SysImage, page: usize) -> Option<(usize, usize)> {
    let mut headers = (0..hdr.phnum).filter_map(|i| ph_at(elf, hdr, i)).filter(|&ph| rd32(elf, ph) == PT_SYSIMAGE_CALLS);
    let (Some(ph), None) = (headers.next(), headers.next()) else { return None };
    let (at, len) = (usize::try_from(rd64(elf, ph + 16)).ok()?, usize::try_from(rd64(elf, ph + 40)).ok()?);
    let pages = image.window()?.1 == at && at % page == 0 && len != 0 && len % page == 0;
    (pages && in_filled_writable(elf, hdr, at, len)).then(|| (at, at + len))
}

/// The places something can be put at: multiples of `step`, `count` of them, without the `skip` that start at `gap`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Places {
    pub step: usize,
    pub count: usize,
    gap: usize,
    skip: usize,
    upper: Option<(usize, usize)>,
}

impl Places {
    pub const fn every(step: usize, count: usize) -> Self {
        Places { step, count, gap: count, skip: 0, upper: None }
    }

    /// The place `word`, 64 uniform bits, picks. 0 when there is none.
    pub fn pick(&self, word: u64) -> usize {
        if self.count == 0 {
            return 0;
        }
        let k = pick_delta(word, 1, self.count);
        if let Some((lower_count, first)) = self.upper {
            if k >= lower_count { return (first + (k - lower_count)) * self.step; }
        }
        (if k >= self.gap { k + self.skip } else { k }) * self.step
    }
}

/// The displacements the own group of a native `ET_DYN` image can take. The step is `want` raised to the page size and to
/// the segments' alignment. Each leaves the group under the end of the low area (`SegLimits::low_max`) and clear of the
/// system image the program runs on. `None` for a foreign or fixed-address image, and for one whose only place is its linked
/// address. No places at all: the walk refuses the image.
pub fn aslr_steps(elf: &[u8], hdr: ElfHeader, p: &ImageParams, want: usize) -> Option<Places> {
    aslr_steps_above(elf, hdr, p, want, (0, 0))
}

/// Also use whole placements inside a free band above the linked-image area.
pub fn aslr_steps_above(elf: &[u8], hdr: ElfHeader, p: &ImageParams, want: usize, upper: (usize, usize)) -> Option<Places> {
    if hdr.e_type != ET_DYN {
        return None;
    }
    let span = image_span(elf, hdr, p).ok()??;
    if !span.native || span.hi == 0 || span.lo < p.limits.guard_limit {
        return None;
    }
    let page = p.limits.page_size;
    let step = want.max(page).max(span.align).checked_next_power_of_two()?;
    let hi = page_up(span.hi, page);
    let all = p.limits.low_max.checked_sub(hi)? / step + 1;
    let mut places = match span.sysimage.and_then(|i| i.group(page)) {
        Some((from, to)) if !cfg!(feature = "sysimage-place-taken-canary") => {
            let gap = from.checked_sub(hi).map_or(0, |room| room / step + 1).min(all);
            let resume = to.saturating_sub(span.lo & !(page - 1)).div_ceil(step).clamp(gap, all);
            Places { step, count: gap + (all - resume), gap, skip: resume - gap, upper: None }
        }
        _ => Places::every(step, all),
    };
    if upper.0 >= p.limits.low_max && upper.0 < upper.1 {
        let first = upper.0.saturating_sub(span.lo & !(page - 1)).div_ceil(step);
        if let Some(last) = upper.1.checked_sub(hi).map(|room| room / step).filter(|last| *last >= first) {
            places.upper = Some((places.count, first));
            places.count += last - first + 1;
        }
    }
    (places.upper.is_some() || places.count != 1 || places.gap == 0).then_some(places)
}

/// Where the window of `file` goes for `word`, and out of how many places: a multiple of `want`, raised to the page size,
/// above [`IMAGE_FLOOR`]. The linked address when its group does not fit.
pub fn image_place(file: &SysImageFile, limits: SegLimits, want: usize, word: u64) -> (usize, usize) {
    let step = want.max(limits.page_size);
    let room = limits.low_max.checked_sub(IMAGE_FLOOR).and_then(|r| r.checked_sub(page_up(file.span, limits.page_size)));
    let Some(room) = room else { return (file.base, 0) };
    let count = room / step + 1;
    (IMAGE_FLOOR + pick_delta(word, step, count), count)
}

/// The words of a `DT_RELR` table, one entry at a time.
#[derive(Default)]
pub(super) struct Relr {
    next: usize,
}

impl Relr {
    pub(super) fn entry(&mut self, entry: u64, f: &mut dyn FnMut(usize) -> Result<(), RelocReject>) -> Result<(), RelocReject> {
        let bad = RelocReject::Target(entry);
        if entry & 1 == 0 {
            let va = usize::try_from(entry).map_err(|_| bad)?;
            f(va)?;
            self.next = va.checked_add(RELR_ENT).ok_or(bad)?;
            return Ok(());
        }
        for bit in 1..64usize {
            if entry >> bit & 1 != 0 {
                f((bit - 1).checked_mul(RELR_ENT).and_then(|o| self.next.checked_add(o)).ok_or(bad)?)?;
            }
        }
        self.next = self.next.checked_add(63 * RELR_ENT).ok_or(bad)?;
        Ok(())
    }
}

/// Each word of the read-only part of the image `file` that holds an address of its group: its offset in the window and what
/// it holds. Refused: a place out of order, unaligned or outside that part, and an address outside the group.
/// Canary `sysimage-reloc-unchecked-canary`: the place alone is checked.
pub fn sysimage_words(file: &[u8], at: &SysImageFile, f: &mut dyn FnMut(usize, u64)) -> Result<usize, SysImageFileRefusal> {
    let bad = SysImageFileRefusal::Reloc;
    let window = file.get(at.window..).and_then(|w| w.get(..at.len)).ok_or(bad)?;
    let table = file.get(at.window + at.len..).ok_or(bad)?;
    let (mut relr, mut count, mut last) = (Relr::default(), 0usize, None::<usize>);
    for entry in table.chunks(RELR_ENT) {
        let entry = get64(entry, 0).ok_or(bad)?;
        relr.entry(entry, &mut |va| {
            let out = RelocReject::Target(va as u64);
            let off = va.checked_sub(at.base).filter(|o| o % RELR_ENT == 0 && last.is_none_or(|l| *o > l)).ok_or(out)?;
            let word = get64(&window[..at.text - at.base], off).ok_or(out)?;
            let inside = word.checked_sub(at.base as u64).is_some_and(|o| o <= at.span as u64);
            if !inside && !cfg!(feature = "sysimage-reloc-unchecked-canary") {
                return Err(out);
            }
            last = Some(off);
            count += 1;
            f(off, word);
            Ok(())
        })
        .map_err(|_| bad)?;
    }
    Ok(count)
}

/// Copy the read-only part of the image `file` into `out` with each address moved by `delta`. `out` is not mapped anywhere yet.
pub fn sysimage_rodata(file: &[u8], at: &SysImageFile, delta: usize, out: &mut [u8]) -> Result<usize, SysImageFileRefusal> {
    let len = at.text - at.base;
    let (Some(from), Some(to)) = (file.get(at.window..at.window + len), out.get_mut(..len)) else {
        return Err(SysImageFileRefusal::Layout);
    };
    to.copy_from_slice(from);
    sysimage_words(file, at, &mut |off, word| {
        to[off..off + RELR_ENT].copy_from_slice(&word.wrapping_add_signed(delta as isize as i64).to_le_bytes());
    })
}
