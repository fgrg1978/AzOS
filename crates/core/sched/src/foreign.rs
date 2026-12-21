// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel side of `azos_abi::foreign`: per-thread entry, trap reflect, resume, and the ring-3 runtime image.
//! The kernel does not interpret the hosted ABI. Runtime mode traps are native; foreign mode reflects the next trap.
//! Reflect and resume finish on return to user mode, where the trap-return hook writes the request into the trap frame.
//! `scheduler::return_work::WORK` counts pending work, so a thread with none pays only the load that hook already does.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

use azos_abi::foreign::{frame_base, ForeignFrame, FLAGS_USER_MASK, REG_RESULT, REG_SP};
use azos_arch::PAGE_SIZE;
use azos_arch_api::PagePerms;
use azos_mm::{pmm, vmm};

use crate::scheduler::{current_slot, return_work::WORK};
use crate::task::MAX_TASKS;
use azos_abi::error::Status;

/// The runtime's trap entry per slot (0: none registered).
static ENTRY: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];
/// How many slots have an entry. The trap path loads this before it looks at the slot.
/// A task with nothing registered therefore pays one load.
static LIVE: AtomicU32 = AtomicU32::new(0);
/// What is waiting for this slot's return to user mode.
static PEND: [AtomicU8; MAX_TASKS] = [const { AtomicU8::new(PEND_NONE) }; MAX_TASKS];
/// Reflect: the foreign call's number. Resume: the frame's address.
static PEND_A: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];
/// Reflect: the first argument's value at the trap. The trap path overwrites that register with the call's result.
static PEND_B: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];

const PEND_NONE: u8 = 0;
const PEND_REFLECT: u8 = 1;
const PEND_RESUME: u8 = 2;

/// What [`take_pending`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pending {
    /// A trap taken in foreign mode: the call number and the first argument register.
    Reflect { num: u64, arg0: u64 },
    /// A `SYS_FOREIGN_RESUME`: the user address of the frame to restore.
    Resume { frame: u64 },
}

/// Set slot `idx`'s entry, keeping [`LIVE`] the count of non-zero ones.
fn set_entry(idx: usize, new: u64) {
    let old = ENTRY[idx].swap(new, Ordering::Relaxed);
    match (old == 0, new == 0) {
        (true, false) => {
            LIVE.fetch_add(1, Ordering::Relaxed);
        }
        (false, true) => {
            LIVE.fetch_sub(1, Ordering::Relaxed);
        }
        _ => {}
    }
}

/// Has any thread registered an entry? One relaxed load, which the trap path checks before [`request_reflect`].
#[inline(always)]
pub fn any_registered() -> bool {
    LIVE.load(Ordering::Relaxed) != 0
}

/// A new occupant of slot `idx` has no entry and nothing pending. Called where the slot's syscall word is published.
pub(crate) fn clear_slot(idx: usize) {
    set_entry(idx, 0);
    if PEND[idx].swap(PEND_NONE, Ordering::AcqRel) != PEND_NONE {
        WORK.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The entry the current thread registered; 0 if none.
#[inline]
pub fn current_entry() -> u64 {
    match current_slot() {
        Some(idx) => ENTRY[idx].load(Ordering::Relaxed),
        None => 0,
    }
}

/// `SYS_FOREIGN_ENTRY`: register the current thread's trap entry, or withdraw it when `entry` is 0.
/// The thread is in runtime mode for the call and stays there.
pub fn register(entry: u64) -> i64 {
    let Some(idx) = current_slot() else { return Status::Invalid.to_syscall_ret() };
    if entry >= user_va_top() as u64 {
        return Status::Invalid.to_syscall_ret();
    }
    set_entry(idx, entry);
    0
}

/// The top of the user address space. No entry or resumed program counter may be at or above it.
fn user_va_top() -> usize {
    crate::process::USER_STACK_TOP
}

/// The current thread's new child (fork, fork-COW, or thread create) inherits its entry and starts in runtime mode.
/// Its syscall word is published from its `abi` at creation, and it returns from the creating call into the runtime.
/// Called before the child is runnable.
pub(crate) fn inherit_from_current(child: usize) {
    if child >= MAX_TASKS {
        return;
    }
    if let Some(parent) = current_slot() {
        set_entry(child, ENTRY[parent].load(Ordering::Relaxed));
    }
}

/// The thread replaced its image, so the old entry is cleared. It is in runtime mode, having made the call.
pub fn on_exec() {
    if let Some(idx) = current_slot() {
        set_entry(idx, 0);
    }
}

fn set_pending(idx: usize, kind: u8, a: u64, b: u64) {
    PEND_A[idx].store(a, Ordering::Relaxed);
    PEND_B[idx].store(b, Ordering::Relaxed);
    if PEND[idx].swap(kind, Ordering::AcqRel) == PEND_NONE {
        WORK.fetch_add(1, Ordering::AcqRel);
    }
}

/// A foreign-mode trap: reflect it on return to user mode.
/// `num` is the call number from the number register, and `arg0` is the first argument's value.
/// Returns `false` when the thread has no entry, and the caller then handles the trap as usual.
pub fn request_reflect(num: u64, arg0: u64) -> bool {
    let Some(idx) = current_slot() else { return false };
    if ENTRY[idx].load(Ordering::Relaxed) == 0 {
        return false;
    }
    set_pending(idx, PEND_REFLECT, num, arg0);
    true
}

/// `SYS_FOREIGN_RESUME`: restore `frame` on return to user mode.
/// The `0` given back to the trap path is what the restore overwrites.
pub fn request_resume(frame: u64) -> i64 {
    let Some(idx) = current_slot() else { return Status::Invalid.to_syscall_ret() };
    if ENTRY[idx].load(Ordering::Relaxed) == 0 {
        return Status::Invalid.to_syscall_ret();
    }
    // The frame is read once, on return to user mode. An unreadable frame ends the thread there,
    // as a runtime fault would: the runtime owns the memory, and a frame it cannot read is its bug, not a result.
    if frame == 0 || frame & 7 != 0 {
        return Status::Fault.to_syscall_ret();
    }
    set_pending(idx, PEND_RESUME, frame, 0);
    0
}

/// Take the current thread's pending reflect or resume, if any.
pub fn take_pending() -> Option<Pending> {
    let idx = current_slot()?;
    let kind = PEND[idx].swap(PEND_NONE, Ordering::AcqRel);
    if kind == PEND_NONE {
        return None;
    }
    WORK.fetch_sub(1, Ordering::AcqRel);
    let a = PEND_A[idx].load(Ordering::Relaxed);
    let b = PEND_B[idx].load(Ordering::Relaxed);
    match kind {
        PEND_REFLECT => Some(Pending::Reflect { num: a, arg0: b }),
        _ => Some(Pending::Resume { frame: a }),
    }
}

/// Read the frame at user address `ptr`.
pub fn read_frame(ptr: u64) -> Option<ForeignFrame> {
    if ptr == 0 || ptr & 7 != 0 {
        return None;
    }
    crate::UserPtr::<ForeignFrame>::new(ptr).read().ok()
}

/// Push `frame` below `frame.gpr[REG_SP]` and the ABI red zone, then enter runtime mode.
/// Returns the entry to jump to and where the frame was stored. `None` if the stack cannot hold it.
/// The caller then ends the thread as a fault would.
pub fn reflect(frame: &ForeignFrame) -> Option<(u64, u64)> {
    let idx = current_slot()?;
    let entry = ENTRY[idx].load(Ordering::Relaxed);
    if entry == 0 {
        return None;
    }
    let base = frame_base(frame.gpr[REG_SP])?;
    crate::UserPtr::<ForeignFrame>::new(base).write(frame).ok()?;
    crate::scheduler::set_current_trap_reflection(false);
    Some((entry, base))
}

/// Resume into `frame` in foreign mode. Flags are reduced to the bits a frame may set.
/// `None` if the program counter lies outside user space.
pub fn resume(mut frame: ForeignFrame) -> Option<ForeignFrame> {
    if frame.pc >= user_va_top() as u64 {
        return None;
    }
    frame.flags &= FLAGS_USER_MASK;
    // Gate canary only (`foreign-regs-canary`): the frame's other registers are not restored.
    // A value kept in a register across a trap is lost (abitest's foreign probe).
    if cfg!(feature = "foreign-regs-canary") {
        let (sp, result) = (frame.gpr[REG_SP], frame.gpr[REG_RESULT]);
        frame.gpr = [0; 32];
        frame.gpr[REG_SP] = sp;
        frame.gpr[REG_RESULT] = result;
    }
    crate::scheduler::set_current_trap_reflection(true);
    Some(frame)
}

/// The runtime ELF (ring-3 half of a hosted ABI), embedded by boot code so the kernel image signature covers it.
static RUNTIME_IMAGE: core::sync::atomic::AtomicPtr<u8> = core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
static RUNTIME_LEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Install the runtime image. Called once at boot, by the code that embeds it.
pub fn set_runtime_image(image: &'static [u8]) {
    RUNTIME_LEN.store(image.len(), Ordering::Release);
    RUNTIME_IMAGE.store(image.as_ptr() as *mut u8, Ordering::Release);
}

fn runtime_image() -> Option<&'static [u8]> {
    let p = RUNTIME_IMAGE.load(Ordering::Acquire);
    if p.is_null() {
        return None;
    }
    // SAFETY: set from a `&'static [u8]` by `set_runtime_image`.
    Some(unsafe { core::slice::from_raw_parts(p, RUNTIME_LEN.load(Ordering::Acquire)) })
}

pub use azos_abi::foreign::{RUNTIME_BASE, RUNTIME_LIMIT};

/// Read-only and read-execute segments are sealed once and mapped by reference (`azos_mm::sealed`).
/// One physical copy serves every hosted task, stored as `(first page, run)` in header order.
/// Writable segments are copied into each task.
const SHARED_SEGS: usize = 2;
static SHARED: [core::sync::atomic::AtomicUsize; 3 * SHARED_SEGS] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; 3 * SHARED_SEGS];
/// 0: not sealed, 1: sealing, 2: sealed (SHARED holds what there is).
static SHARED_STATE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// The sealed run of the read-only segment starting at `first_page`. The first call seals every such segment.
/// `None` while another task is sealing, or if sealing failed: the caller then copies the segment.
fn shared_seg(img: &[u8], first_page: usize) -> Option<azos_mm::sealed::Run> {
    use core::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed, Release};
    if SHARED_STATE.compare_exchange(0, 1, AcqRel, Acquire).is_ok() {
        seal_runtime(img);
        SHARED_STATE.store(2, Release);
    }
    if SHARED_STATE.load(Acquire) != 2 {
        return None;
    }
    (0..SHARED_SEGS).find_map(|k| {
        let pa = SHARED[3 * k + 1].load(Relaxed);
        (pa != 0 && SHARED[3 * k].load(Relaxed) == first_page).then(|| azos_mm::sealed::Run {
            pa,
            pages: SHARED[3 * k + 2].load(Relaxed) >> 1,
            exec: SHARED[3 * k + 2].load(Relaxed) & 1 != 0,
        })
    })
}

fn seal_runtime(img: &[u8]) {
    use core::sync::atomic::Ordering::Relaxed;
    let (Some(phoff), Some(phent), Some(phnum)) = (rd64(img, 32), rd16(img, 54), rd16(img, 56)) else { return };
    let mut k = 0;
    for i in 0..phnum as usize {
        let Some(ph) = (phoff as usize).checked_add(i * phent as usize) else { return };
        let (Some(1), Some(flags), Some(off), Some(va), Some(filesz), Some(memsz)) = (
            rd32(img, ph), rd32(img, ph + 4), rd64(img, ph + 8), rd64(img, ph + 16), rd64(img, ph + 32), rd64(img, ph + 40),
        ) else { continue };
        let (off, va, filesz, memsz) = (off as usize, va as usize, filesz as usize, memsz as usize);
        if flags & 2 != 0 || memsz == 0 || filesz > memsz || k == SHARED_SEGS {
            continue;
        }
        let Some(src) = img.get(off..off.saturating_add(filesz)) else { return };
        let first = va & !(PAGE_SIZE - 1);
        let pages = (va + memsz - first).div_ceil(PAGE_SIZE);
        let exec = flags & 1 != 0;
        let Some(run) = azos_mm::sealed::seal_with(pages, exec, |dst| {
            dst[va - first..va - first + filesz].copy_from_slice(src);
        }) else { return };
        SHARED[3 * k].store(first, Relaxed);
        SHARED[3 * k + 2].store(run.pages << 1 | exec as usize, Relaxed);
        SHARED[3 * k + 1].store(run.pa, Relaxed);
        k += 1;
    }
}

/// What [`attach_runtime`] mapped.
#[derive(Clone, Copy, Debug)]
pub struct Attached {
    /// The runtime's entry point.
    pub entry: u64,
    /// Data frames charged to the row's budget: writable segments only. The shared ones are the kernel's.
    pub frames: u32,
}

#[cfg(target_arch = "riscv64")]
const EXPECTED_MACHINE: u16 = 0xf3;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const EXPECTED_MACHINE: u16 = 0xb7;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
const EXPECTED_MACHINE: u16 = 0x3e;
#[cfg(not(any(target_arch = "riscv64", all(any(target_arch = "aarch64", target_arch = "x86_64"), target_os = "none"))))]
const EXPECTED_MACHINE: u16 = 0xf3;

fn rd16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn rd32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn rd64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// Map the runtime into `user_pt` before any task runs there. Each `PT_LOAD` gets exactly its declared permissions.
/// Read-write is never executable, and an executable segment is never writable.
/// Segments lie inside [`RUNTIME_BASE`]..[`RUNTIME_LIMIT`], on their own pages, in ascending order.
/// The caller destroys `user_pt` if this fails.
pub fn attach_runtime(user_pt: usize) -> Option<Attached> {
    let img = runtime_image()?;
    if img.get(0..4)? != b"\x7fELF" || *img.get(4)? != 2 || *img.get(5)? != 1 {
        return None;
    }
    if rd16(img, 18)? != EXPECTED_MACHINE {
        return None;
    }
    let e_entry = rd64(img, 24)?;
    let e_phoff = rd64(img, 32)? as usize;
    let e_phentsize = rd16(img, 54)? as usize;
    let e_phnum = rd16(img, 56)? as usize;
    if e_phentsize < 56 || e_phnum == 0 {
        return None;
    }
    let mut frames = 0u32;
    let mut prev_end = RUNTIME_BASE;
    if RUNTIME_BASE & (PAGE_SIZE - 1) != 0 {
        return None;
    }
    let mut entry_ok = false;
    for i in 0..e_phnum {
        let ph = e_phoff.checked_add(i.checked_mul(e_phentsize)?)?;
        if rd32(img, ph)? != 1 {
            continue; // not PT_LOAD
        }
        let flags = rd32(img, ph + 4)?;
        let off = rd64(img, ph + 8)? as usize;
        let va = rd64(img, ph + 16)? as usize;
        let filesz = rd64(img, ph + 32)? as usize;
        let memsz = rd64(img, ph + 40)? as usize;
        if memsz == 0 {
            continue;
        }
        let end = va.checked_add(memsz)?;
        let end_page = end.checked_add(PAGE_SIZE - 1)? & !(PAGE_SIZE - 1);
        let first_page = va & !(PAGE_SIZE - 1);
        // A segment may begin inside its first page (file offset and address stay congruent) but must not share a page.
        // Each page gets exactly one segment's permissions.
        if first_page < prev_end || end_page > RUNTIME_LIMIT || filesz > memsz {
            return None;
        }
        if off.checked_add(filesz)? > img.len() {
            return None;
        }
        let (w, x) = (flags & 2 != 0, flags & 1 != 0);
        if w && x {
            return None;
        }
        let perms = if w {
            PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW }
        } else if x {
            PagePerms { accessed: true, ..PagePerms::USER_RX }
        } else {
            PagePerms { accessed: true, ..PagePerms::USER_RO }
        };
        if x && e_entry as usize >= va && (e_entry as usize) < va + filesz {
            entry_ok = true;
        }
        if !w {
            if let Some(run) = shared_seg(img, first_page).filter(|r| first_page + r.pages * PAGE_SIZE == end_page) {
                azos_mm::sealed::map(run, user_pt, first_page)?;
                prev_end = end_page;
                continue;
            }
        }
        let mut page = first_page;
        while page < end_page {
            let frame = pmm::alloc_page().ok()?;
            frames += 1;
            let pa = frame.as_usize();
            if vmm::map(user_pt, page, pa, perms).is_err() {
                let _ = pmm::free_page(frame);
                return None;
            }
            // Where this page overlaps the segment's file bytes.
            let lo = page.max(va);
            let hi = (page + PAGE_SIZE).min(va + filesz);
            if lo < hi {
                // SAFETY: the page just allocated, reached through the
                // kernel's map; the source range was bounds-checked above.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        img.as_ptr().add(off + (lo - va)),
                        (azos_mm::addr::phys_to_virt(pa) + (lo - page)) as *mut u8,
                        hi - lo,
                    );
                }
            }
            page += PAGE_SIZE;
        }
        prev_end = end_page;
        if x {
            crate::process::sync_image_text(user_pt, first_page, end_page);
        }
    }
    if !entry_ok || e_entry & 1 != 0 {
        return None;
    }
    Some(Attached { entry: e_entry, frames })
}
