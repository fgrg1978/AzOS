// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The writer stores the leaf, fences, then reads each CPU's word. The reader stores odd, fences, then reads the leaf.
//! Gate canary `uaccess-race-canary`: [`wait_readers`] returns at once.

use core::sync::atomic::{fence, AtomicU64, Ordering};

use azos_arch::{ArchPlatform as _, PAGE_SIZE, ARCH};
use azos_sync::lockdep::SECTION;

use crate::vmm;

/// One word per CPU, on its own cache line.
#[repr(C, align(64))]
struct Seq(AtomicU64);

const NCPU: usize = azos_limits::NR_CPUS;

static SEQ: [Seq; NCPU] = [const { Seq(AtomicU64::new(0)) }; NCPU];

/// A power-of-two `NR_CPUS` masks the id: the same word, two instructions fewer.
#[inline(always)]
fn slot(cpu: usize) -> usize {
    if NCPU.is_power_of_two() {
        cpu & (NCPU - 1)
    } else {
        cpu
    }
}

#[cfg(target_os = "none")]
use crate::kheap::{irq_off, irq_restore};

#[cfg(not(target_os = "none"))]
fn irq_off() -> usize {
    0
}
#[cfg(not(target_os = "none"))]
fn irq_restore(_: usize) {}

// percpu-hint: read only by `enter`, after its `irq_off`.
#[cfg(target_os = "none")]
#[inline(always)]
fn this_cpu() -> usize {
    use azos_arch_api::Cpu as _;
    ARCH.hart_id()
}

/// The live set, not Kconfig `NR_CPUS`.
#[cfg(target_os = "none")]
#[inline(always)]
fn cpus() -> usize {
    azos_percpu::nr_cpu_ids().min(NCPU)
}

#[cfg(not(target_os = "none"))]
std::thread_local! {
    static HOST_CPU: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

#[cfg(not(target_os = "none"))]
fn this_cpu() -> usize {
    HOST_CPU.with(|c| c.get())
}

#[cfg(not(target_os = "none"))]
fn cpus() -> usize {
    NCPU
}

#[cfg(not(target_os = "none"))]
pub fn shim_set_cpu(cpu: usize) {
    assert!(cpu < NCPU);
    HOST_CPU.with(|c| c.set(cpu));
}

#[cfg(not(target_os = "none"))]
static HOOK: azos_sync::SpinLock<Option<fn(usize)>> = azos_sync::SpinLock::new(None);

#[cfg(not(target_os = "none"))]
pub fn shim_set_hook(hook: Option<fn(usize)>) {
    *HOOK.lock() = hook;
}

/// Runs in the section, once the frame is known.
#[cfg(not(target_os = "none"))]
fn run_hook(pa: usize) {
    let h = *HOOK.lock();
    if let Some(h) = h {
        h(pa);
    }
}
#[cfg(target_os = "none")]
#[inline(always)]
fn run_hook(_: usize) {}

/// Not `Send`: the word is this CPU's.
pub struct Section {
    irq: usize,
    word: &'static AtomicU64,
    odd: u64,
    _cpu: core::marker::PhantomData<*mut ()>,
}

/// Interrupts stay off. Nothing here may fault a page in, allocate, lock or unmap.
#[inline(always)]
pub fn enter() -> Section {
    let irq = irq_off();
    SECTION.hold();
    let word = &SEQ[slot(this_cpu())].0;
    let odd = word.load(Ordering::Relaxed) | 1;
    word.store(odd, Ordering::Relaxed);
    // The odd store before the walk's loads (the writer's fence pairs).
    fence(Ordering::SeqCst);
    Section { irq, word, odd, _cpu: core::marker::PhantomData }
}

impl Drop for Section {
    #[inline(always)]
    fn drop(&mut self) {
        // Every access of the section before the even store.
        self.word.store(self.odd.wrapping_add(1), Ordering::Release);
        SECTION.leave();
        irq_restore(self.irq);
    }
}

/// Run `f` in a section: a leaf table of a running space it reaches through the level-1 word is not freed until it ends. A walker that
/// neither holds the space's lock nor finds its entry again under it walks here: a promotion trades the table for one leaf at any moment.
/// Nothing in `f` may wait, fault, allocate, lock or shoot down.
/// Mutant `walk-section-open`: `f` runs outside the section.
#[inline(always)]
pub(crate) fn walking<R>(f: impl FnOnce() -> R) -> R {
    let _s = enter();
    walk_hook();
    f()
}

/// Host suites only: run at the start of each [`walking`] section.
#[cfg(not(target_os = "none"))]
static WALK_HOOK: azos_sync::SpinLock<Option<fn()>> = azos_sync::SpinLock::new(None);

#[cfg(not(target_os = "none"))]
pub fn shim_set_walk_hook(hook: Option<fn()>) {
    *WALK_HOOK.lock() = hook;
}

#[cfg(not(target_os = "none"))]
fn walk_hook() {
    let h = *WALK_HOOK.lock();
    if let Some(h) = h {
        h();
    }
}
#[cfg(target_os = "none")]
#[inline(always)]
fn walk_hook() {}

/// After the leaf store and the shootdown, before the old frame, or the leaf table a promotion or a fork unhooked, is freed or reused.
pub fn wait_readers() {
    if cfg!(feature = "uaccess-race-canary") {
        return;
    }
    SECTION.wait();
    // The caller's leaf stores before the loads of the words.
    fence(Ordering::SeqCst);
    for s in &SEQ[..cpus()] {
        let w = s.0.load(Ordering::Acquire);
        if w & 1 != 0 {
            while s.0.load(Ordering::Acquire) == w {
                core::hint::spin_loop();
            }
        }
    }
}

#[inline(always)]
fn resident(pt: usize, va: usize, write: bool) -> Option<usize> {
    if write {
        vmm::translate_user_writable_nofault(pt, va)
    } else {
        vmm::translate_user_readable_nofault(pt, va)
    }
}

/// Lockdep must see a fault-in, even when this call does not take one.
#[inline(always)]
fn might_fault() {
    azos_sync::lockdep::might_sleep("user memory access that may fault");
}

/// The fault-in runs outside the section. Interrupts are on between tries.
#[inline(always)]
fn with_frame<R>(pt: usize, va: usize, write: bool, f: impl FnOnce(usize) -> R) -> Option<R> {
    might_fault();
    loop {
        {
            let _s = enter();
            if let Some(pa) = resident(pt, va, write) {
                run_hook(pa);
                // PAN/SUM do not gate the kernel map. The walk above is what makes the access safe.
                let _ua = ARCH.user_access();
                return Some(f(pa));
            }
        }
        vmm::translate_user(pt, va, write)?;
    }
}

/// Bytes copied with interrupts off at most: a power of two, so a piece never leaves its page.
pub const HOLD: usize = {
    let asked = azos_limits::UACCESS_HOLD_BYTES;
    1 << (if asked < PAGE_SIZE { asked } else { PAGE_SIZE }).ilog2()
};

/// What one section copies of the `left` bytes at `va`.
#[inline(always)]
fn chunk(va: usize, left: usize) -> usize {
    (HOLD - (va & (HOLD - 1))).min(left)
}

/// # Safety
///
/// `dst` and `src` are valid for `n` bytes and do not overlap.
#[inline(always)]
unsafe fn copy_bytes(dst: *mut u8, src: *const u8, n: usize) {
    use core::ptr::{read_unaligned as rd, write_unaligned as wr};
    // SAFETY: the caller's contract, for each width.
    unsafe {
        let aligned = (dst as usize | src as usize) & n.wrapping_sub(1) == 0;
        match n {
            1 => *dst = *src,
            // Unaligned: the bytewise sequence a riscv64 without Zicclsm needs.
            2 if aligned => (dst as *mut u16).write((src as *const u16).read()),
            4 if aligned => (dst as *mut u32).write((src as *const u32).read()),
            8 if aligned => (dst as *mut u64).write((src as *const u64).read()),
            2 => wr(dst as *mut u16, rd(src as *const u16)),
            4 => wr(dst as *mut u32, rd(src as *const u32)),
            8 => wr(dst as *mut u64, rd(src as *const u64)),
            // x86_64 `memcpy` is `rep movs`, which neither loop below beats.
            _ if n >= 64 && !STRING_MOVE && (dst as usize | src as usize) & 7 == 0 => copy_words(dst, src, n),
            _ if n >= 64 && !STRING_MOVE => copy_shifted(dst, src, n),
            _ => core::ptr::copy_nonoverlapping(src, dst, n),
        }
    }
}

/// Host tests: take the copy that can be given up, whatever the configuration says.
#[cfg(not(target_os = "none"))]
pub static HOST_RECOVERS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Kconfig `RAS_USER_COPY`.
#[inline(always)]
fn recovers() -> bool {
    #[cfg(not(target_os = "none"))]
    if HOST_RECOVERS.load(Ordering::Relaxed) {
        return true;
    }
    azos_limits::RAS_USER_COPY
}

/// [`copy_bytes`] out of a user's frame. `false`: a memory error in the frame ended it, and the frame is on its way out of service.
///
/// # Safety
///
/// As [`copy_bytes`].
#[inline(always)]
#[must_use]
unsafe fn copy_user(dst: *mut u8, src: *const u8, n: usize) -> bool {
    // SAFETY: the caller's contract.
    unsafe {
        if recovers() {
            return ARCH.user_copy(dst, src, n);
        }
        copy_bytes(dst, src, n);
    }
    true
}

/// x86_64 `memcpy` is `rep movs`. Elsewhere it is the loop [`copy_words`]
/// and [`copy_shifted`] beat.
const STRING_MOVE: bool = cfg!(target_arch = "x86_64");

/// Volatile so the loop-idiom pass cannot turn it back into `memcpy`.
///
/// # Safety
///
/// As [`copy_bytes`], with `dst` and `src` 8-aligned.
#[inline(never)]
unsafe fn copy_words(dst: *mut u8, src: *const u8, n: usize) {
    let (d, s) = (dst as *mut u64, src as *const u64);
    let blocks = n / 64;
    // SAFETY: `blocks * 64 <= n` bytes of each, 8-aligned.
    unsafe {
        for b in 0..blocks {
            let (d, s) = (d.add(b * 8), s.add(b * 8));
            let w = [
                s.read_volatile(), s.add(1).read_volatile(), s.add(2).read_volatile(), s.add(3).read_volatile(),
                s.add(4).read_volatile(), s.add(5).read_volatile(), s.add(6).read_volatile(), s.add(7).read_volatile(),
            ];
            for (k, v) in w.into_iter().enumerate() {
                d.add(k).write_volatile(v);
            }
        }
        let done = blocks * 64;
        core::ptr::copy_nonoverlapping(src.add(done), dst.add(done), n - done);
    }
}

/// Words may be read past the NUL. Those bytes stay inside the page the caller validated.
///
/// # Safety
///
/// `k` is valid for reads of `n` bytes, and of the aligned word around any
/// of them (one page).
#[inline(always)]
unsafe fn nul_in(k: *const u8, n: usize) -> Option<usize> {
    let mut i = 0;
    // SAFETY: every read is inside `[k, k + n)` or the aligned word around a byte of it, inside the page.
    unsafe {
        while i < n && (k as usize + i) & 7 != 0 {
            if *k.add(i) == 0 {
                return Some(i);
            }
            i += 1;
        }
        while i + 8 <= n && !has_zero_byte((k.add(i) as *const u64).read_volatile()) {
            i += 8;
        }
        while i < n {
            if *k.add(i) == 0 {
                return Some(i);
            }
            i += 1;
        }
    }
    None
}

/// Strict-align: `memcpy` would assemble each word from eight byte loads.
///
/// # Safety
///
/// As [`copy_bytes`].
#[inline(never)]
unsafe fn copy_shifted(dst: *mut u8, src: *const u8, n: usize) {
    // SAFETY: every access is inside `[dst, dst + n)` / `[src, src + n)`, the word loads 8-aligned.
    unsafe {
        let head = (dst as usize).wrapping_neg() & 7;
        core::ptr::copy_nonoverlapping(src, dst, head);
        let (d, s, len) = (dst.add(head), src.add(head), n - head);
        let off = s as usize & 7;
        if off == 0 {
            return copy_words(d, s, len);
        }
        let mut lo = 0u64;
        for j in 0..8 - off {
            lo |= (*s.add(j) as u64) << (8 * j);
        }
        let base = s.sub(off) as *const u64;
        let (rs, ls) = (8 * off as u32, 8 * (8 - off) as u32);
        let mut i = 0;
        while 8 * i + 16 - off <= len {
            let hi = base.add(i + 1).read_volatile();
            (d.add(8 * i) as *mut u64).write_volatile(lo | (hi << ls));
            lo = hi >> rs;
            i += 1;
        }
        core::ptr::copy_nonoverlapping(s.add(8 * i), d.add(8 * i), len - 8 * i);
    }
}

/// Does the word hold a zero byte? (The classic test: a byte borrows into
/// its top bit only when it was zero.)
#[inline(always)]
const fn has_zero_byte(w: u64) -> bool {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    w.wrapping_sub(LO) & !w & HI != 0
}

const SMALL: usize = 16;

/// One section, so the general loop's frame is not paid. `None`: the page is not resident. `Some(false)`: its memory is bad.
#[inline(never)]
fn copy_small(pt: usize, user: usize, k: *mut u8, len: usize, to_user: bool) -> Option<bool> {
    let _s = enter();
    let pa = resident(pt, user, to_user)?;
    run_hook(pa);
    let _ua = ARCH.user_access();
    let u = crate::addr::phys_to_virt(pa) as *mut u8;
    // SAFETY: `pa` is a frame of `pt` resolved inside this section with the permission the direction needs, `len` bytes fit in its page, and `k` holds `len` bytes.
    unsafe {
        if to_user {
            copy_bytes(u, k, len);
            Some(true)
        } else {
            Some(copy_user(k, u, len))
        }
    }
}

#[inline(always)]
fn small(va: usize, len: usize) -> bool {
    len != 0 && len <= SMALL && (va & (PAGE_SIZE - 1)) + len <= PAGE_SIZE
}

/// `false` when a page cannot be made user-writable. Pages before that one are written.
#[inline]
pub fn copy_out(pt: usize, va: usize, src: *const u8, len: usize) -> bool {
    might_fault();
    if small(va, len) && copy_small(pt, va, src as *mut u8, len, true).is_some() {
        return true;
    }
    copy_out_pages(pt, va, src, len)
}

/// Out of line: thirteen saved registers on riscv64, not paid by the scalar path.
#[inline(never)]
fn copy_out_pages(pt: usize, va: usize, src: *const u8, len: usize) -> bool {
    if va.checked_add(len).is_none() {
        return false;
    }
    let mut done = 0;
    while done < len {
        let at = va + done;
        let n = chunk(at, len - done);
        // SAFETY: `pa` is a user-writable frame of `pt` resolved inside this section, `n` bytes stay inside its page, and `src` holds `len` bytes.
        let ok = with_frame(pt, at, true, |pa| unsafe {
            copy_bytes(crate::addr::phys_to_virt(pa) as *mut u8, src.add(done), n);
        });
        if ok.is_none() {
            return false;
        }
        done += n;
    }
    true
}

/// A reserved page not touched yet is committed first.
#[inline]
pub fn copy_in(pt: usize, dst: *mut u8, va: usize, len: usize) -> bool {
    might_fault();
    if small(va, len) {
        if let Some(whole) = copy_small(pt, va, dst, len, false) {
            return whole;
        }
    }
    copy_in_pages(pt, dst, va, len)
}

#[inline(never)]
fn copy_in_pages(pt: usize, dst: *mut u8, va: usize, len: usize) -> bool {
    if va.checked_add(len).is_none() {
        return false;
    }
    let mut done = 0;
    while done < len {
        let at = va + done;
        let n = chunk(at, len - done);
        // SAFETY: as `copy_out`, for a user-readable frame and `dst`.
        let ok = with_frame(pt, at, false, |pa| unsafe {
            copy_user(dst.add(done), crate::addr::phys_to_virt(pa) as *const u8, n)
        });
        if ok != Some(true) {
            return false;
        }
        done += n;
    }
    true
}

/// Never faults a page in. For a reader in interrupt context, or one that holds a lock.
pub fn copy_in_resident(pt: usize, dst: *mut u8, va: usize, len: usize) -> usize {
    copy_resident(pt, va, dst, len, false)
}

/// [`copy_in_resident`] the other way: the bytes written before the first page that is not user-writable now. A
/// copy-on-write page is not: breaking it is a fault.
pub fn copy_out_resident(pt: usize, va: usize, src: *const u8, len: usize) -> usize {
    copy_resident(pt, va, src as *mut u8, len, true)
}

/// A page of the caller that is the kernel's own end of the copy (it mapped the file it reads) also ends it.
fn copy_resident(pt: usize, va: usize, k: *mut u8, len: usize, to_user: bool) -> usize {
    let mut done = 0;
    while done < len {
        let Some(at) = va.checked_add(done) else { break };
        let n = chunk(at, len - done);
        let _s = enter();
        let Some(pa) = resident(pt, at, to_user) else { break };
        run_hook(pa);
        let _ua = ARCH.user_access();
        let (u, k) = (crate::addr::phys_to_virt(pa) as *mut u8, k.wrapping_add(done));
        // The whole page, not this piece: a later piece would read what this one wrote.
        let page = u as usize & !(PAGE_SIZE - 1);
        if page < k as usize + n && (k as usize) < page + PAGE_SIZE {
            break;
        }
        // SAFETY: `pa` is a frame of `pt` resolved inside this section with the permission the direction needs, `n` bytes stay
        // inside its page, `k` holds `len` bytes, and the two do not overlap.
        let whole = unsafe {
            if to_user {
                copy_bytes(u, k, n);
                true
            } else {
                copy_user(k, u, n)
            }
        };
        if !whole {
            break;
        }
        done += n;
    }
    done
}

/// The ring-3 instruction at `va`, from pages ring 3 may execute (an execute-only one included), never faulted in.
/// A 16-bit parcel ends it unless its low bits are `0b11`; a 32-bit one may cross into the next page.
pub fn fetch_insn_resident(pt: usize, va: usize) -> Option<u32> {
    if va & 1 != 0 {
        return None;
    }
    let _s = enter();
    let parcel = |at: usize| -> Option<u32> {
        let pa = vmm::translate_user_exec_nofault(pt, at)?;
        // SAFETY: `pa` is a 2-aligned RAM frame address of `pt`, resolved inside this section.
        Some(unsafe { core::ptr::read_volatile(crate::addr::phys_to_virt(pa) as *const u16) } as u32)
    };
    let lo = parcel(va)?;
    if lo & 0b11 != 0b11 {
        return Some(lo);
    }
    Some(lo | parcel(va.checked_add(2)?)? << 16)
}

/// The length without the NUL. `None` when no NUL comes within `dst.len()` bytes.
pub fn cstr_in(pt: usize, dst: &mut [u8], va: usize) -> Option<usize> {
    let mut len = 0usize;
    loop {
        if len >= dst.len() {
            return None;
        }
        let at = va.checked_add(len)?;
        let n = chunk(at, dst.len() - len);
        let start = len;
        let found = with_frame(pt, at, false, |pa| {
            let k = crate::addr::phys_to_virt(pa) as *const u8;
            if recovers() {
                // The scan reads as the copy does, so it runs on what was copied.
                let out = &mut dst[start..start + n];
                // SAFETY: `n` bytes of the frame's page, validated by the walk, into as many of `out`.
                return unsafe { copy_user(out.as_mut_ptr(), k, n) }.then(|| out.iter().position(|&b| b == 0).map(|e| start + e));
            }
            // SAFETY: `n` bytes of the frame's page, validated by the walk.
            let nul = unsafe { nul_in(k, n) };
            let m = nul.map_or(n, |e| e + 1);
            // SAFETY: `m <= n` bytes of the page into `dst[start..start + m]` (`n <= dst.len() - start`).
            unsafe { copy_bytes(dst[start..start + m].as_mut_ptr(), k, m) };
            Some(nul.map(|e| start + e))
        })??;
        if found.is_some() {
            return found;
        }
        len += n;
    }
}

/// `fault` makes a copy-on-write page writable first. No lock may be held then.
pub fn cas_u32(pt: usize, va: usize, old: u32, new: u32, fault: bool) -> Result<(), Option<u32>> {
    if va & 3 != 0 {
        return Err(None);
    }
    let cas = |pa: usize| {
        // SAFETY: a user-writable frame resolved in this section; `pa` is 4-aligned inside it, and the kernel's map of RAM is valid for an atomic 32-bit access.
        let w = unsafe { &*(crate::addr::phys_to_virt(pa) as *const core::sync::atomic::AtomicU32) };
        w.compare_exchange(old, new, Ordering::AcqRel, Ordering::Acquire).map(|_| ()).map_err(Some)
    };
    if fault {
        return with_frame(pt, va, true, cas).unwrap_or(Err(None));
    }
    let _s = enter();
    match resident(pt, va, true) {
        Some(pa) => {
            let _ua = ARCH.user_access();
            cas(pa)
        }
        None => Err(None),
    }
}

/// Copy into writable, resident pages of an address space nobody runs in yet. It takes no access section, so a
/// published `user_pt` is a use after free: another CPU can unmap the frame under the copy.
pub fn copy_to_unpublished(user_pt: usize, mut va: usize, mut src: &[u8]) -> Option<()> {
    va.checked_add(src.len())?;
    while !src.is_empty() {
        let pa = vmm::translate_user_writable_nofault(user_pt, va)?;
        let n = src.len().min(PAGE_SIZE - va % PAGE_SIZE);
        // SAFETY: a writable user frame of the unpublished image, through the kernel's map of RAM; `n` stays in it.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), crate::addr::phys_to_virt(pa) as *mut u8, n);
        }
        src = &src[n..];
        va += n;
    }
    Some(())
}
