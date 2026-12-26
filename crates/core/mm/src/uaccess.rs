// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The writer stores the leaf, fences, then reads each CPU's word. The reader stores odd, fences, then reads the leaf.
//! Gate canary `uaccess-race-canary`: [`wait_readers`] returns at once.

use core::sync::atomic::{fence, AtomicU64, Ordering};

use azos_arch::{ArchPlatform as _, PAGE_SIZE, ARCH};
use azos_common::error::KernelError;
use azos_sync::lockdep::SECTION;

use crate::{pmm, vmm};

#[path = "uaccess/ends.rs"]
mod ends;
#[path = "uaccess/ptr.rs"]
mod ptr;
use ends::{End, Room, Source};
pub use ptr::{Pod, RunningSpace, UserCStr, UserPtr, UserSlice};

/// Why the caller's memory could not be used. Only [`Fault`](Self::Fault) says the address is wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserError {
    /// Not mapped, not the task's memory, without the right, or a range that wraps.
    Fault,
    /// No frame was to be had for the page.
    NoMemory,
    /// The page could not be read back from the file or the swap that holds it, or its memory is bad.
    Io,
    /// The page went again as soon as it was in, and the task has a stop pending.
    Interrupted,
}

impl UserError {
    pub const fn status(self) -> azos_abi::error::Status {
        use azos_abi::error::Status;
        match self {
            UserError::Fault => Status::Fault,
            UserError::NoMemory => Status::NoMemory,
            UserError::Io => Status::Io,
            UserError::Interrupted => Status::Interrupted,
        }
    }

    pub const fn to_syscall_ret(self) -> i64 {
        self.status().to_syscall_ret()
    }
}

impl From<KernelError> for UserError {
    /// Mutant `copy-all-fault`: every refusal is the address's.
    fn from(e: KernelError) -> Self {
        match e {
            KernelError::OutOfMemory
            | KernelError::Quota
            | KernelError::Busy
            | KernelError::CapacityFull
            | KernelError::EncodeFailed => UserError::NoMemory,
            KernelError::IoError => UserError::Io,
            _ => UserError::Fault,
        }
    }
}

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

/// User bytes that share a page: [`chunk`], [`small`] and [`word`] make them.
#[derive(Clone, Copy)]
struct Span {
    va: usize,
    len: usize,
}

/// What a program's page is asked for. The kernel's map of RAM is writable, so only this keeps a store out of a page the program may not
/// write, or shares.
trait Right: Copy {
    const WRITE: bool;
    /// Where a copy between the user's `u` and the kernel's `k` stores, and where it loads.
    fn ways(u: Piece<'_, Self>, k: *mut u8) -> (*mut u8, *const u8);
}

#[derive(Clone, Copy)]
struct Read;
#[derive(Clone, Copy)]
struct Write;

impl Right for Read {
    const WRITE: bool = false;
    #[inline(always)]
    fn ways(u: Piece<'_, Self>, k: *mut u8) -> (*mut u8, *const u8) {
        (k, u.at())
    }
}

impl Right for Write {
    const WRITE: bool = true;
    #[inline(always)]
    fn ways(u: Piece<'_, Self>, k: *mut u8) -> (*mut u8, *const u8) {
        (u.at_mut(), k)
    }
}

/// A [`Span`] resolved in the section `'s` with the right `R`: `at` is valid for `len` bytes until the section ends. Only a piece asked
/// for with [`Write`] has an address to store through.
#[derive(Clone, Copy)]
struct Piece<'s, R> {
    pa: usize,
    len: usize,
    _in: core::marker::PhantomData<(&'s Section, R)>,
}

impl<R> Piece<'_, R> {
    #[inline(always)]
    fn at(&self) -> *const u8 {
        crate::addr::phys_to_virt(self.pa) as *const u8
    }
}

impl Piece<'_, Write> {
    #[inline(always)]
    fn at_mut(&self) -> *mut u8 {
        crate::addr::phys_to_virt(self.pa) as *mut u8
    }
}

/// Mutant `resident-copy-faults`: a page to write is only looked up as one to read.
#[inline(always)]
fn resident<'s, R: Right>(_in: &'s Section, pt: usize, user: Span, _right: R) -> Option<Piece<'s, R>> {
    let pa = if R::WRITE {
        vmm::translate_user_writable_nofault(pt, user.va)
    } else {
        vmm::translate_user_readable_nofault(pt, user.va)
    }?;
    run_hook(pa);
    Some(Piece { pa, len: user.len, _in: core::marker::PhantomData })
}

/// Lockdep must see a fault-in, even when this call does not take one.
#[inline(always)]
fn might_fault() {
    azos_sync::lockdep::might_sleep("user memory access that may fault");
}

/// The fault-in runs outside the section. Interrupts are on between tries.
#[inline(always)]
fn with_frame<R: Right, T>(pt: usize, user: Span, right: R, f: impl FnOnce(Piece<'_, R>) -> T) -> Result<T, UserError> {
    might_fault();
    let mut lost = false;
    loop {
        {
            let _s = enter();
            if let Some(u) = resident(&_s, pt, user, right) {
                // PAN/SUM do not gate the kernel map. The walk above is what makes the access safe.
                let _ua = ARCH.user_access();
                return Ok(f(u));
            }
        }
        if lost {
            may_retry()?;
        }
        vmm::fault_in_user(pt, user.va, R::WRITE)?;
        lost = true;
    }
}

/// A page taken back again and again would hold a stopped task in the kernel, where ring 3 would have gone back to user mode and met the stop.
/// No count bounds the retries: a bound would answer `Fault` for a good address.
/// Mutant `copy-retry-ignores-stop`: the stop is not looked at.
#[inline(never)]
pub(crate) fn may_retry() -> Result<(), UserError> {
    if crate::path_reserve::must_stop() { Err(UserError::Interrupted) } else { Ok(()) }
}

/// Bytes copied with interrupts off at most: a power of two, so a piece never leaves its page.
pub const HOLD: usize = {
    let asked = azos_limits::UACCESS_HOLD_BYTES;
    1 << (if asked < PAGE_SIZE { asked } else { PAGE_SIZE }).ilog2()
};

/// What one section copies of the `left` bytes at `va`.
#[inline(always)]
fn chunk(va: usize, left: usize) -> Span {
    Span { va, len: (HOLD - (va & (HOLD - 1))).min(left) }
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
unsafe fn copy_from_frame(dst: *mut u8, src: *const u8, n: usize) -> bool {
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

/// Moves `u.len` bytes, or what is left of `k`, between the user's `u` and `k` from byte `from` on. `Io`: the frame's memory is bad.
#[inline(always)]
fn move_bytes<E: End>(k: E, from: usize, u: Piece<'_, E::Right>) -> Result<(), UserError> {
    let k = k.part(from, u.len);
    let (dst, src) = E::Right::ways(u, k.at());
    // SAFETY: `k` is as much of a live borrow ([`End`]) and `u` at least as much of a page of RAM until its section ends ([`Piece`]). They are
    // apart: a kernel buffer that can be a page the program maps goes through [`copy_resident`], which asks first.
    let whole = unsafe {
        if E::TO_USER {
            copy_bytes(dst, src, k.len());
            true
        } else {
            copy_from_frame(dst, src, k.len())
        }
    };
    if whole { Ok(()) } else { Err(UserError::Io) }
}

/// One section, so the general loop's frame is not paid. `None`: the page is not resident.
#[inline(never)]
fn copy_small<E: End>(pt: usize, user: Span, k: E) -> Option<Result<(), UserError>> {
    let _s = enter();
    let u = resident(&_s, pt, user, E::RIGHT)?;
    let _ua = ARCH.user_access();
    Some(move_bytes(k, 0, u))
}

#[inline(always)]
fn small(va: usize, len: usize) -> Option<Span> {
    (len != 0 && len <= SMALL && (va & (PAGE_SIZE - 1)) + len <= PAGE_SIZE).then_some(Span { va, len })
}

/// `Err`: why the first page that could not be made user-writable was not. Pages before it are written.
#[inline]
pub fn copy_out(pt: usize, va: usize, src: &[u8]) -> Result<(), UserError> {
    copy_user(pt, va, Source::of(src))
}

/// A reserved page not touched yet is committed first. A failed copy can leave a prefix in `dst`.
#[inline]
pub fn copy_in(pt: usize, dst: &mut [u8], va: usize) -> Result<(), UserError> {
    copy_user(pt, va, Room::of(dst))
}

#[inline(always)]
fn copy_user<E: End>(pt: usize, va: usize, k: E) -> Result<(), UserError> {
    might_fault();
    if let Some(copied) = small(va, k.len()).and_then(|user| copy_small(pt, user, k)) {
        return copied;
    }
    copy_pages(pt, va, k)
}

/// Out of line: thirteen saved registers on riscv64, not paid by the scalar path.
#[inline(never)]
fn copy_pages<E: End>(pt: usize, va: usize, k: E) -> Result<(), UserError> {
    va.checked_add(k.len()).ok_or(UserError::Fault)?;
    let mut done = 0;
    while done < k.len() {
        let user = chunk(va + done, k.len() - done);
        with_frame(pt, user, E::RIGHT, |u| move_bytes(k, done, u))??;
        done += user.len;
    }
    Ok(())
}

/// Never faults a page in: the bytes read before the first page that is not there. For a reader in interrupt context, or one that holds a lock.
pub fn copy_in_resident(pt: usize, dst: &mut [u8], va: usize) -> usize {
    copy_resident(pt, va, Room::of(dst))
}

/// [`copy_in_resident`] the other way: the bytes written before the first page that is not user-writable now. A
/// copy-on-write page is not: breaking it is a fault.
pub fn copy_out_resident(pt: usize, va: usize, src: &[u8]) -> usize {
    copy_resident(pt, va, Source::of(src))
}

/// A page of the caller that is the kernel's own end of the copy (it mapped the file it reads) also ends it.
fn copy_resident<E: End>(pt: usize, va: usize, k: E) -> usize {
    let mut done = 0;
    while done < k.len() {
        let Some(at) = va.checked_add(done) else { break };
        let user = chunk(at, k.len() - done);
        let _s = enter();
        let Some(u) = resident(&_s, pt, user, E::RIGHT) else { break };
        let _ua = ARCH.user_access();
        // The whole page, not this piece: a later piece would read what this one wrote.
        let page = u.at() as usize & !(PAGE_SIZE - 1);
        let own = k.at() as usize + done;
        if page < own + u.len && own < page + PAGE_SIZE {
            break;
        }
        if move_bytes(k, done, u).is_err() {
            break;
        }
        done += u.len;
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

/// The length without the NUL. `None`: `dst` is full of the string and holds no NUL.
pub fn cstr_in(pt: usize, dst: &mut [u8], va: usize) -> Result<Option<usize>, UserError> {
    let mut len = 0usize;
    loop {
        if len >= dst.len() {
            return Ok(None);
        }
        let at = va.checked_add(len).ok_or(UserError::Fault)?;
        let user = chunk(at, dst.len() - len);
        let out = &mut dst[len..len + user.len];
        let nul = with_frame(pt, user, Read, |u| -> Result<_, UserError> {
            if recovers() {
                // The scan reads as the copy does, so it runs on what was copied.
                move_bytes(Room::of(out), 0, u)?;
                return Ok(out.iter().position(|&b| b == 0));
            }
            // SAFETY: `u.len` bytes of one page ([`Piece`]), and `m` of them into `out`, which holds as many.
            unsafe {
                let nul = nul_in(u.at(), u.len);
                let m = nul.map_or(u.len, |e| e + 1);
                copy_bytes(out.as_mut_ptr(), u.at(), m);
                Ok(nul)
            }
        })??;
        if let Some(e) = nul {
            return Ok(Some(len + e));
        }
        len += user.len;
    }
}

/// Make every page of the range user-writable: copy-on-write broken, a reserved page committed. No lock may be held.
pub fn prepare_write(pt: usize, va: usize, len: usize) -> Result<(), UserError> {
    let end = va.checked_add(len).ok_or(UserError::Fault)?;
    let mut at = va;
    while at < end {
        vmm::fault_in_user(pt, at, true)?;
        at = (at | (PAGE_SIZE - 1)).saturating_add(1);
    }
    Ok(())
}

/// A futex word, `None` when it is not aligned: an aligned one does not leave its page.
fn word(va: usize) -> Option<Span> {
    (va & 3 == 0).then_some(Span { va, len: 4 })
}

/// The [`word`] at `u`, exchanged if it holds `old`. `Err(v)`: it held `v`.
fn cas_at(u: Piece<'_, Write>, old: u32, new: u32) -> Result<(), u32> {
    // SAFETY: a 4-aligned word of a page of RAM until `u`'s section ends, valid through the kernel's map for an atomic 32-bit access.
    let w = unsafe { &*u.at_mut().cast::<core::sync::atomic::AtomicU32>() };
    w.compare_exchange(old, new, Ordering::AcqRel, Ordering::Acquire).map(|_| ())
}

/// Makes a copy-on-write page writable first. No lock may be held then. A word that is not aligned is a fault.
pub fn cas_u32(pt: usize, va: usize, old: u32, new: u32) -> Result<Result<(), u32>, UserError> {
    with_frame(pt, word(va).ok_or(UserError::Fault)?, Write, |u| cas_at(u, old, new))
}

/// [`cas_u32`] that never faults. `None`: the page is not user-writable now.
pub fn cas_u32_resident(pt: usize, va: usize, old: u32, new: u32) -> Option<Result<(), u32>> {
    let user = word(va)?;
    let _s = enter();
    let u = resident(&_s, pt, user, Write)?;
    let _ua = ARCH.user_access();
    Some(cas_at(u, old, new))
}

/// Copy into writable, resident pages of an address space nobody runs in yet. It takes no access section, so a
/// published `user_pt` is a use after free: another CPU can unmap the frame under the copy.
pub fn copy_to_unpublished(user_pt: usize, va: usize, src: &[u8]) -> Option<()> {
    unpublished_pages(va, src, |va| vmm::translate_user_writable_nofault(user_pt, va))
}

/// The file's bytes into the pages the loader mapped for a segment, under the rule of [`copy_to_unpublished`]. Text and read-only data are
/// filled through it, so what the page lets the program do is not asked. A frame the kernel shares among programs is no page of this image.
/// A relocation is no fill: its address comes from the image, and it asks for a writable page.
pub fn fill_segment(user_pt: usize, va: usize, src: &[u8]) -> Option<()> {
    unpublished_pages(va, src, |va| {
        let pa = vmm::translate_user(user_pt, va, false)?;
        (!vmm::user_leaf_is_kernel_shared(user_pt, va)).then_some(pa)
    })
}

fn unpublished_pages(mut va: usize, mut src: &[u8], frame: impl Fn(usize) -> Option<usize>) -> Option<()> {
    va.checked_add(src.len())?;
    while !src.is_empty() {
        let pa = frame(va)?;
        let at = pa % PAGE_SIZE;
        let n = src.len().min(PAGE_SIZE - at);
        pmm::with_frame_bytes(pa - at, |page| page[at..at + n].copy_from_slice(&src[..n]))?;
        src = &src[n..];
        va += n;
    }
    Some(())
}

/// Write the vDSO base into each word of the whole pages `ranges` that a program reads it from (`azos_abi::vdso::BASE_MARK`), under the
/// rule of [`copy_to_unpublished`]. How many there are; `None` when a page is not the program's own or not writable.
pub fn hand_vdso_base(user_pt: usize, ranges: &[(usize, usize)], base: usize) -> Option<usize> {
    use azos_abi::vdso::{BASE_AT, BASE_MARK, BASE_STEP};
    let mut words = 0;
    for va in ranges.iter().flat_map(|&(start, end)| (start..end).step_by(PAGE_SIZE)) {
        let pa = vmm::translate_user_writable_nofault(user_pt, va)?;
        pmm::with_frame_bytes(pa, |page| {
            for word in page.chunks_exact_mut(BASE_STEP).filter(|w| w[..BASE_AT] == BASE_MARK) {
                word[BASE_AT..][..size_of::<usize>()].copy_from_slice(&base.to_le_bytes());
                words += 1;
            }
        })?;
    }
    Some(words)
}

/// Bytes of an image being loaded, wherever its table maps them: relocations are read in text and read-only pages too.
/// Nobody runs there yet, as for [`copy_to_unpublished`].
pub fn image_read(user_pt: usize, va: usize, dst: &mut [u8]) -> Result<(), UserError> {
    va.checked_add(dst.len()).ok_or(UserError::Fault)?;
    let mut done = 0;
    while done < dst.len() {
        let at = va + done;
        let n = (PAGE_SIZE - at % PAGE_SIZE).min(dst.len() - done);
        let pa = vmm::fault_in_user(user_pt, at, false)?;
        let from = pa % PAGE_SIZE;
        pmm::with_frame_read(pa - from, |page| dst[done..done + n].copy_from_slice(&page[from..from + n])).ok_or(UserError::Fault)?;
        done += n;
    }
    Ok(())
}
