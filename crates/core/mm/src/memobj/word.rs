// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The words and spans of an object the kernel reads or writes through its own map of RAM.

use super::*;
use azos_bytepipe::SharedMap;

/// The region `tid` maps at `va`: `(packed reference, byte offset)`, or `None`
/// when nothing covers it or the kernel may not read the page (Paged and not
/// cached, or [`ATTR_NO_KERNEL_MAP`]). The futex key is (region, offset). No
/// address comes out: the lock drops on return. A repeated ask hits
/// [`MemObjTable::resolved`].
pub fn memobj_resolve_mapped(tid: u32, va: usize) -> Option<(u32, usize)> {
    let m = Mapper::of(tid)?;
    let mut regions = MEMOBJS.lock();
    hold_canary();
    let w = resolve_mapped_locked(&mut regions, m, va)?;
    Some((LAYOUT.pack(w.idx as u32, regions[w.idx].generation), w.off))
}

/// Run `f` on the aligned word `tid` maps at `va`, table locked across `f`.
/// `None` if `va` is misaligned, names no word, or `write` meets a read-only
/// mapping, a read-only object, or a frame a clone shares (that write skips COW).
/// A `write` into a file page marks the page dirty in its object (`dirty::kernel_store`): no leaf records a store through the kernel's map.
/// `f` is one atomic and must not take this lock or run under the futex table.
/// Frames return only under this lock. `Err(WordBusy::PageOut)`: the page is out.
pub fn memobj_with_mapped_word<R>(
    tid: u32, va: usize, write: bool, f: impl FnOnce(u32, usize, &AtomicU32) -> R,
) -> Result<Option<R>, WordBusy> {
    let Some(m) = Mapper::of(tid) else { return Ok(None) };
    if va % 4 != 0 {
        return Ok(None);
    }
    with_mapped_word_locked(MEMOBJS.lock(), m, va, write, f)
}

/// Why a shm word cannot be read now. Drop what you hold, settle, and look again.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WordBusy {
    /// The region table is held by someone else ([`memobj_try_with_mapped_word`]).
    Table,
    /// The word's page is out: it belongs to a swappable object whose page the
    /// storm took.
    PageOut,
}

/// [`memobj_with_mapped_word`] that never spins: the caller holds the futex table.
/// `Err`: drop it, settle as [`WordBusy`] says, start over.
///
/// Canary `memobj-word-spin-canary`: spins, deadlocking an interrupt that wakes a futex.
pub fn memobj_try_with_mapped_word<R>(
    tid: u32, va: usize, write: bool, f: impl FnOnce(u32, usize, &AtomicU32) -> R,
) -> Result<Option<R>, WordBusy> {
    let Some(m) = Mapper::of(tid) else { return Ok(None) };
    if va % 4 != 0 {
        return Ok(None);
    }
    let regions = if cfg!(feature = "memobj-word-spin-canary") {
        MEMOBJS.lock()
    } else {
        MEMOBJS.try_lock().ok_or(WordBusy::Table)?
    };
    with_mapped_word_locked(regions, m, va, write, f)
}

/// Until the holder that made a [`memobj_try_with_mapped_word`] answer
/// [`WordBusy::Table`] has let go. No lock held.
pub fn memobj_wait_unlocked() {
    drop(MEMOBJS.lock());
}

fn with_mapped_word_locked<R>(
    mut regions: SpinLockGuard<'_, MemObjTable>, m: Mapper, va: usize, write: bool,
    f: impl FnOnce(u32, usize, &AtomicU32) -> R,
) -> Result<Option<R>, WordBusy> {
    hold_canary();
    let Some(w) = resolve_mapped_locked(&mut regions, m, va) else { return Ok(None) };
    let region = &regions[w.idx];
    // A page that is out has no word to read.
    let Some(phys) = w.phys else { return Err(WordBusy::PageOut) };
    if write
        && (!region.holders[w.holder].map_write
            || region.perms != MemPerms::ReadWrite
            || region.pages.has(Mark::Cow, w.page))
    {
        return Ok(None);
    }
    let note = if write { dirty::kernel_store(&mut regions[w.idx], w.page) } else { None };
    let region = &regions[w.idx];
    let packed = LAYOUT.pack(w.idx as u32, region.generation);
    // Canary `memobj-word-unlocked-canary`: the word is used with the table
    // unlocked, as the futex paths did with the frame they had resolved.
    let held = if cfg!(feature = "memobj-word-unlocked-canary") {
        drop(regions);
        None
    } else {
        Some(regions)
    };
    #[cfg(not(target_os = "none"))]
    {
        let h = *WORD_HOOK.lock();
        if let Some(h) = h {
            h(phys);
        }
    }
    // A frame of the live region, kept by the guard (see the doc).
    let out = crate::pmm::with_frame_word(phys, |word| f(packed, w.off, word));
    drop(held);
    if let Some((backing, key)) = note {
        backing.note_dirty(&key, 1);
    }
    Ok(out)
}

/// Canary `memobj-hold-canary` (the `scale` vsbench lanes): the futex
/// lookups hold the table a few thousand spins longer, so futex calls on
/// several harts queue on it. Nothing without the feature.
#[inline(always)]
fn hold_canary() {
    if cfg!(feature = "memobj-hold-canary") {
        for i in 0..4000u32 {
            core::hint::black_box(i);
        }
    }
}

/// Host suites only: called with the frame address between the lookup of a
/// word in [`memobj_with_mapped_word`] and `f` (`futex_shm_race.rs` parks a
/// futex there).
#[cfg(not(target_os = "none"))]
static WORD_HOOK: SpinLock<Option<fn(usize)>> = SpinLock::new(None);

/// Host suites only: install or remove [`WORD_HOOK`].
#[cfg(not(target_os = "none"))]
pub fn shim_set_word_hook(hook: Option<fn(usize)>) {
    *WORD_HOOK.lock() = hook;
}

/// A word [`resolve_mapped_locked`] found: region index, holder index, byte
/// offset into the region, page index (masked) and the word's physical
/// address. Valid only while the table lock that found it is held.
struct MappedWord {
    idx: usize,
    holder: usize,
    off: usize,
    page: usize,
    /// The word's physical address; `None` while its page is out.
    phys: Option<usize>,
}

/// [`memobj_resolve_mapped`] under the lock: from one of `tid`'s two cache
/// entries when it answers for `va`, else by a scan that refills the entry of
/// the answer's kind.
fn resolve_mapped_locked(t: &mut MemObjTable, m: Mapper, va: usize) -> Option<MappedWord> {
    let key = m.key;
    let slot = key as usize % RESOLVE_WAYS;
    for e in &t.resolved[slot] {
        if e.key != key || e.root != m.root || va < e.lo || va >= e.hi {
            continue;
        }
        match e.hit {
            None if e.epoch == t.map_epoch => return None,
            None => {}
            Some((i, h)) => {
                if let Ok(w) = mapped_word_locked(&t.regions[i as usize], i as usize, h as usize, m, va) {
                    return w;
                }
            }
        }
    }
    let page = azos_arch::PAGE_SIZE;
    // The gap around `va`, cut at every range `tid` has recorded.
    let (mut lo, mut hi) = (0usize, usize::MAX);
    let mut found = None;
    let mut ineligible = false;
    for (i, region) in t.regions.iter().enumerate() {
        for (h, hd) in region.holders.iter().enumerate() {
            if hd.key != key || hd.map_va == 0 || (m.root != 0 && hd.root() != m.root) {
                continue;
            }
            let end = hd.map_va.saturating_add(hd.map_pages.saturating_mul(page));
            if va < hd.map_va {
                hi = hi.min(hd.map_va);
            } else if va >= end {
                lo = lo.max(end);
            } else if region.active && hd.refs > 0 && region.attrs & ATTR_NO_KERNEL_MAP == 0 {
                found = Some((i, h, end));
            } else {
                // The word is the kernel's to leave alone: no entry.
                ineligible = true;
            }
        }
    }
    let epoch = t.map_epoch;
    match found {
        Some((i, h, end)) => {
            let lo = t.regions[i].holders[h].map_va;
            t.resolved[slot][HIT] = ResolveEntry { key, root: m.root, epoch, lo, hi: end, hit: Some((i as u16, h as u8)) };
            mapped_word_locked(&t.regions[i], i, h, m, va).ok().flatten()
        }
        None => {
            if !ineligible {
                t.resolved[slot][GAP] = ResolveEntry { key, root: m.root, epoch, lo, hi, hit: None };
            }
            None
        }
    }
}

/// The word at `va` through holder `h` of region `region` (index `i`):
/// `Err` when that holder no longer records a live mapping of `tid` that
/// covers `va` (the caller scans), `Ok(None)` when it does but names no word
/// (past a shrunk object's last page, or a Paged page out of the cache).
fn mapped_word_locked(region: &MemObj, i: usize, h: usize, m: Mapper, va: usize) -> Result<Option<MappedWord>, ()> {
    let page = azos_arch::PAGE_SIZE;
    let hd = &region.holders[h];
    // The word is read and written by the kernel through the direct map.
    if !region.active || region.attrs & ATTR_NO_KERNEL_MAP != 0 || !m.maps(hd) {
        return Err(());
    }
    let span = (hd.map_off + hd.map_pages).min(region.page_count) * page;
    if va < hd.map_va || va - hd.map_va >= hd.map_pages * page {
        return Err(());
    }
    let off = hd.map_off * page + (va - hd.map_va);
    if off >= span {
        return Ok(None);
    }
    // `va` is the caller's (a futex or notify a0): the page index is masked
    // after the check (Spectre v1, `azos_limits::nospec`).
    let pg = azos_limits::nospec::array_index_nospec(off / page, span / page);
    // A Paged page that is not in the cache names no word. A swappable page
    // that is out names its (object, offset) all the same, with no frame to
    // read it through.
    let Some(frame) = region.frame(pg) else {
        // Canary `swap-word-away-canary`: it names no word, as a Paged page's.
        let away = region.attrs & ATTR_SWAPPABLE != 0
            && (region.pages.has(Mark::Out, pg) || region.pages.has(Mark::Transit, pg))
            && !cfg!(feature = "swap-word-away-canary");
        return Ok(away.then_some(MappedWord { idx: i, holder: h, off, page: pg, phys: None }));
    };
    Ok(Some(MappedWord { idx: i, holder: h, off, page: pg, phys: Some(frame + off % page) }))
}

/// The physical address of page `page_idx` of the region a packed reference
/// names: `Ok(None)` past the region's last page, and for a page of a Paged
/// object that is not in the cache (it has no frame: a map must not install
/// address 0; [`memobj_paged_frame_mapped_ref`] brings it in).
pub fn memobj_page_phys_ref(r: u32, page_idx: usize) -> Result<Option<usize>, MemObjError> {
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &regions[i];
    Ok(if page_idx < region.page_count { region.frame(page_idx) } else { None })
}

/// [`memobj_page_phys_ref`] for the KERNEL's own access to the page through
/// the direct map (a robust-list sweep, a doorbell word): `Ok(None)` past the
/// object and for an object with [`ATTR_NO_KERNEL_MAP`], whose frames only a
/// user mapping may reach.
pub fn memobj_kernel_page_phys_ref(r: u32, page_idx: usize) -> Result<Option<usize>, MemObjError> {
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &regions[i];
    Ok(if page_idx < region.page_count && region.attrs & KERNEL_BLIND == 0 {
        region.frame(page_idx)
    } else {
        None
    })
}

/// A word of a region the kernel may read and not write: [`memobj_with_word_ref`] hands out no way to store, because a store through it into a file
/// page would be recorded by nothing (`memobj_with_mapped_word` marks the page for a write).
#[derive(Clone, Copy)]
pub struct WordRead<'a>(&'a AtomicU32);

impl WordRead<'_> {
    #[inline]
    pub fn load(&self, order: Ordering) -> u32 {
        self.0.load(order)
    }
}

/// Run `f` on the 32-bit word at byte `offset`, table locked across `f`.
/// `Ok(None)` past the last page or for a word the kernel may not read.
/// The lock pins the page (`drop_refs_locked`). `f` must be short and must not
/// take this lock. The offset splits on `azos_arch::PAGE_SIZE`: a fixed 4096
/// reads a later frame on a 16/64 KiB build. The caller checks 4-alignment.
pub fn memobj_with_word_ref<R>(
    r: u32,
    offset: usize,
    f: impl FnOnce(WordRead<'_>) -> R,
) -> Result<Option<R>, MemObjError> {
    let page_size = azos_arch::PAGE_SIZE;
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &regions[i];
    let page = offset / page_size;
    // `None` for an object the kernel does not map, as for an offset past it:
    // there is no word the kernel may read.
    // Canary `memobj-no-kernel-map-canary`: the attribute is not consulted.
    let hidden = region.attrs & KERNEL_BLIND != 0 && !cfg!(feature = "memobj-no-kernel-map-canary");
    if page >= region.page_count || offset % 4 != 0 || hidden {
        return Ok(None);
    }
    // `offset` is the caller's (`OP_NOTIFY_WAIT`'s SQE): the page index is
    // masked after the check (Spectre v1, `azos_limits::nospec`), as in
    // `memobj_resolve_mapped`.
    let page = azos_limits::nospec::array_index_nospec(page, region.page_count);
    // A Paged page that is not in the cache has no word to read.
    let Some(frame) = region.frame(page) else {
        return Ok(None);
    };
    // A live page of the region, kept by this guard (see the doc).
    let out = crate::pmm::with_frame_word(frame + offset % page_size, |word| f(WordRead(word)));
    drop(regions);
    Ok(out)
}

/// The first `bytes` of `region` as the kernel maps them. `None` when they are not one piece, or a frame is missing.
pub(super) fn direct_map(region: &MemObj, bytes: usize) -> Option<SharedMap<'_>> {
    let page = azos_arch::PAGE_SIZE;
    // A purged object has no first frame.
    let first = region.frame(0)?;
    if (1..bytes.div_ceil(page)).any(|k| region.frame(k) != Some(first + k * page)) {
        return None;
    }
    // SAFETY: frames of a live object, one run in the direct map, that go back only under the table lock, which whoever
    // reaches the object by reference holds.
    unsafe { SharedMap::from_mapping(crate::addr::phys_to_virt(first), bytes) }
}

/// Run `f` on the kernel's view of the first `bytes`, table locked across `f`.
/// `Ok(None)` when the span is not one direct-map piece (too long,
/// `ATTR_NO_KERNEL_MAP`, read-only, `cow_shared`, or frames not contiguous).
/// `Err` when stale. The view does not outlive the call. `f` must be short and must
/// not take this lock.
pub fn memobj_with_span_ref<R>(r: u32, bytes: usize, f: impl FnOnce(SharedMap<'_>) -> R) -> Result<Option<R>, MemObjError> {
    let page = azos_arch::PAGE_SIZE;
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &regions[i];
    let pages = bytes.div_ceil(page);
    let hidden = region.attrs & KERNEL_BLIND != 0 && !cfg!(feature = "memobj-no-kernel-map-canary");
    // The kernel writes through this address and nothing records it: a file page is not for it (`memobj_write_pin` refuses it too).
    // Canary `span-file-page-canary`: a file page is handed out.
    let file_page = region.kind == MemKind::Paged && !cfg!(feature = "span-file-page-canary");
    if bytes == 0
        || pages > region.page_count
        || hidden
        || file_page
        || region.perms != MemPerms::ReadWrite
        || region.pages.any_in(Mark::Cow, 0, pages)
    {
        return Ok(None);
    }
    Ok(direct_map(region, bytes).map(f))
}

/// Kernel hold on the first `bytes`, so a copy can run outside the table lock.
/// Each page's direct-map address goes to `out`; the kernel reference keeps the
/// frames ([`memobj_frames_unpin`] gives it back) and blocks a purge. `Ok(None)`
/// when the kernel must not write: too long, hidden, read-only, `cow_shared`,
/// `Paged`, or a page with no frame.
pub fn memobj_write_pin(r: u32, bytes: usize, out: &mut [usize]) -> Result<Option<usize>, MemObjError> {
    let page = azos_arch::PAGE_SIZE;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &mut regions[i];
    let pages = bytes.div_ceil(page);
    let hidden = region.attrs & ATTR_NO_KERNEL_MAP != 0 && !cfg!(feature = "memobj-no-kernel-map-canary");
    if bytes == 0
        || pages > region.page_count
        || pages > out.len()
        || hidden
        || region.kind == MemKind::Paged
        || region.perms != MemPerms::ReadWrite
        || region.pages.any_in(Mark::Cow, 0, pages)
        || !region.pages.all_in(Mark::Resident, 0, pages)
    {
        return Ok(None);
    }
    acquire_locked(region, MEMOBJ_KERNEL_OWNER).ok_or(MemObjError::Closed)?;
    for (k, slot) in out[..pages].iter_mut().enumerate() {
        #[cfg(not(feature = "memobj-write-first-frame-canary"))]
        let pa = region.frame(k).unwrap_or(0);
        #[cfg(feature = "memobj-write-first-frame-canary")]
        let pa = region.frame(0).unwrap_or(0) + k * page;
        *slot = crate::addr::phys_to_virt(pa);
    }
    Ok(Some(pages))
}

/// The kernel's view of the region `r` for a pipe call it makes itself: each
/// page's direct-map address, written to `out`, and the page count. The region
/// must be Anon or Contig and read-write with every page resident; `ATTR_NO_KERNEL_MAP`
/// or longer than `out` is `BadArg`, and a page a clone shares is `Busy`: the
/// kernel writes through these addresses.
/// The kernel takes a reference booked to no task so the frames outlive a
/// holder that lets go; [`memobj_frames_unpin`] gives it back.
// `inline`: a kernel where nothing calls it carries no copy of it.
#[inline]
pub fn memobj_frames_pin(r: u32, out: &mut [usize]) -> Result<usize, MemObjError> {
    let (room, mut pages) = (out.len(), 0);
    pin_frames(r, |have| {
        pages = have;
        (have <= room).then_some(0..have)
    }, out)?;
    Ok(pages)
}

/// The pages of `r` that `of` picks from its page count, addressed in `out`, and the kernel's reference on it.
fn pin_frames(r: u32, of: impl FnOnce(usize) -> Option<core::ops::Range<usize>>, out: &mut [usize]) -> Result<(), MemObjError> {
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    pin_frames_locked(&mut regions[i], of, out)
}

fn pin_frames_locked(
    region: &mut MemObj, of: impl FnOnce(usize) -> Option<core::ops::Range<usize>>, out: &mut [usize],
) -> Result<(), MemObjError> {
    if region.attrs & KERNEL_BLIND != 0
        || !matches!(region.kind, MemKind::Anon | MemKind::Contig)
        || region.perms != MemPerms::ReadWrite
        || region.page_count == 0
    {
        return Err(MemObjError::BadArg);
    }
    let range = of(region.page_count).ok_or(MemObjError::BadArg)?;
    if region.purge == PurgeState::Purged {
        return Err(MemObjError::Purged);
    }
    reclaim_sole_frames(region);
    if region.pages.any(Mark::Cow) {
        return Err(MemObjError::Busy);
    }
    for (k, slot) in range.zip(out.iter_mut()) {
        *slot = crate::addr::phys_to_virt(region.frame(k).ok_or(MemObjError::BadArg)?);
    }
    acquire_locked(region, MEMOBJ_KERNEL_OWNER).ok_or(MemObjError::Closed)?;
    Ok(())
}

/// Kernel reference on `r` for a device (`azos_dma::bind`): physical address of
/// the first byte and the length. Read-write Contig with `device_visible` only;
/// `BadArg` otherwise. The reference keeps the frames until [`memobj_frames_unpin`],
/// called once the device can no longer reach them.
pub fn memobj_dma_pin(r: u32) -> Result<(u64, usize), MemObjError> {
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &mut regions[i];
    if region.kind != MemKind::Contig
        || !region.device_visible
        || region.perms != MemPerms::ReadWrite
        || region.page_count == 0
    {
        return Err(MemObjError::BadArg);
    }
    acquire_locked(region, MEMOBJ_KERNEL_OWNER).ok_or(MemObjError::Closed)?;
    Ok((region.frame(0).unwrap_or(0) as u64, region.page_count * azos_arch::PAGE_SIZE))
}

/// [`memobj_frames_pin`] of `out.len()` pages from `first`, `BadArg` past the object's end, for a buffer the Domain of `tid`, a
/// holder of `r`, registers with a ring. A reference of its own stays with the pin, so the object counts in its accounts until
/// [`memobj_buffer_unpin`], whatever it unmaps, releases or moves before: frames the kernel keeps for a program are never
/// charged to nobody. The key to give the pin back with.
///
/// Mutant `memobj-buffer-pin-unpaid`.
pub fn memobj_buffer_pin(tid: u32, r: u32, first: usize, out: &mut [usize]) -> Result<u32, MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let end = first.checked_add(out.len()).ok_or(MemObjError::BadArg)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &mut regions[i];
    let hi = holder_index(region, key).filter(|&hi| region.holders[hi].refs != u32::MAX).ok_or(MemObjError::Closed)?;
    pin_frames_locked(region, |have| (first < end && end <= have).then_some(first..end), out)?;
    let h = &mut region.holders[hi];
    h.refs += 1;
    h.kept += 1;
    Ok(key)
}

/// Give back what [`memobj_buffer_pin`] took on `r` for Domain `key`. One that ended gave its references back then.
pub fn memobj_buffer_unpin(r: u32, key: u32) {
    let mut regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, r) else { return };
    let region = &mut regions[i];
    // The kernel's reference is still there: nothing is freed yet.
    let own = holder_index(region, key).filter(|&hi| region.holders[hi].kept != 0).map(|hi| {
        region.holders[hi].kept -= 1;
        drop_refs_locked(region, hi, 1)
    });
    let kernels = release_locked(region, MEMOBJ_KERNEL_OWNER);
    drop(regions);
    own.into_iter().chain(kernels).for_each(Reclaim::free);
}

/// Give back the reference [`memobj_frames_pin`] or [`memobj_dma_pin`] took on `r`.
pub fn memobj_frames_unpin(r: u32) {
    let mut regions = MEMOBJS.lock();
    let freed = live_index(&regions, r).ok().and_then(|i| release_locked(&mut regions[i], MEMOBJ_KERNEL_OWNER));
    drop(regions);
    if let Some(f) = freed {
        f.free();
    }
}
