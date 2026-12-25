// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Threads over `SYS_THREAD_CREATE`.
//!
//! A thread runs on a stack this layer maps, guard pages included, and ends with
//! `SYS_THREAD_EXIT`. The kernel clears the 32-bit word `ctid` names and wakes its
//! futex once the thread is gone. [`Thread::join`] waits on that word. Drop without
//! a join leaves the stack mapped: the thread cannot unmap the stack it stands on,
//! so detaching costs the stack.
//!
//! Thread-local storage is the [`crate::tls`] registry ([`REG`], one per process).
//! [`spawn`] claims a stack range. Exit runs the destructors and gives the range back.

use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::tls::Registry;
use crate::tp::Tp;
use crate::{alloc, config, futex, mem, sys};
use azos_abi::error::Status;
use azos_abi::syscall_nr::{SYS_CAP_CLOSE, SYS_THREAD_CREATE, SYS_THREAD_EXIT};

pub use crate::tls::{Dtor, KEYS_MAX, MAX_THREADS};

/// What `std::thread::available_parallelism` answers, from the online mask of the vDSO page: no system call.
pub fn available_parallelism() -> usize {
    use azos_abi::vdso::{online_mask, VDSO_ONLINE_MASK_MAX};
    let mut online = [0u64; VDSO_ONLINE_MASK_MAX / 8];
    online_mask(crate::time::page_u32, &mut online);
    crate::tls::parallelism(&online)
}

/// Default thread stack, in bytes.
pub const DEFAULT_STACK: usize = config::SDK_THREAD_STACK_KB * 1024;

static REG: Registry = Registry::new(alloc::malloc_shared, alloc::free_shared);

/// An address on the calling thread's stack.
#[inline(always)]
pub(crate) fn stack_pointer() -> usize {
    sp()
}

#[inline(always)]
fn sp() -> usize {
    let x = 0u8;
    ptr::addr_of!(x) as usize
}

/// A new key, or `None` once [`KEYS_MAX`] are in use.
pub fn key_create(dtor: Option<Dtor>) -> Option<usize> {
    REG.key_create(dtor)
}

/// Free key `k`. Values threads still hold under it are left alone.
pub fn key_destroy(k: usize) {
    REG.key_destroy(k)
}

/// The calling thread as the registry knows it: by its thread pointer, or, where that cannot be read or is not
/// one of the registry's cells, by its stack pointer.
#[derive(Clone, Copy)]
pub enum Me {
    Tp(usize),
    Sp(usize),
}

/// The calling thread, or `None` for one this layer did not start (a raw `SYS_THREAD_CREATE`, a foreign stack): it has no values and no allocator cache.
#[inline]
pub fn me() -> Option<Me> {
    if let Some(t) = Tp::read() {
        if REG.owns_tp(t) {
            return Some(Me::Tp(t));
        }
    }
    let s = sp();
    REG.knows(s).then_some(Me::Sp(s))
}

impl Me {
    /// This thread's value under `k`, or null if it was never set.
    #[inline]
    pub fn key_get(self, k: usize) -> *mut u8 {
        match self {
            Me::Tp(t) => REG.key_get_tp(t, k),
            Me::Sp(s) => REG.key_get(s, k),
        }
    }

    /// Set this thread's value under `k`. `false` when the block could not be allocated.
    #[inline]
    pub fn key_set(self, k: usize, v: *mut u8) -> bool {
        match self {
            Me::Tp(t) => REG.key_set_tp(t, k, v),
            Me::Sp(s) => REG.key_set(s, k, v),
        }
    }
}

/// This thread's value under `k`, or null if it was never set, or the thread is not one this layer started.
pub fn key_get(k: usize) -> *mut u8 {
    me().map_or(ptr::null_mut(), |m| m.key_get(k))
}

/// Set this thread's value under `k`. `false` when the block could not be allocated, or the thread is not one this layer started.
pub fn key_set(k: usize, v: *mut u8) -> bool {
    me().is_some_and(|m| m.key_set(k, v))
}

/// Make the calling thread the main thread, from the stack pointer `sp0` it entered with: its stack is the range
/// below it up to `USER_STACK_MAX_KB`, and where the ISA allows its thread pointer names its cell. Before this no
/// thread is the main thread. An unrepresentable page boundary leaves the main thread unregistered.
pub fn adopt_main(sp0: usize) {
    let Some(hi) = mem::page_up(sp0) else { return };
    REG.set_main(hi.saturating_sub(config::USER_STACK_MAX_KB * 1024), hi);
    Tp::write(REG.tp_of(None));
}

/// A started thread: its stack, exit word, function, and the `Cap<Thread>` from create.
/// Drop closes that handle.
pub struct Thread {
    ctl: *mut Ctl,
    handle: azos_abi::cap::HandleWord,
}

// SAFETY: the control block is only touched by the creator (before the
// start), the thread (its own fields) and the joiner (after the exit word
// reads 0).
unsafe impl Send for Thread {}
unsafe impl Sync for Thread {}

#[repr(C)]
struct Ctl {
    /// The kernel clears this and wakes the futex when the thread is gone.
    ctid: AtomicU32,
    slot: usize,
    stack: usize,
    stack_len: usize,
    f: unsafe extern "C" fn(usize),
    arg: usize,
}

extern "C" fn trampoline(_zero: u64, _sp: u64, arg: u64) -> ! {
    let ctl = arg as *mut Ctl;
    // SAFETY: `spawn` made it and keeps it until the join or the leak.
    let (f, a, slot) = unsafe { ((*ctl).f, (*ctl).arg, (*ctl).slot) };
    // SAFETY: `spawn`'s contract; this thread runs it once.
    unsafe { f(a) };
    REG.run_dtors(sp());
    // Past this point nothing keys off the registry.
    REG.release(slot);
    // SAFETY: a plain call; it does not return.
    unsafe { sys::syscall6(SYS_THREAD_EXIT, 0, 0, 0, 0, 0, 0) };
    sys::trap()
}

/// Start `f(arg)` on a new stack of `stack` bytes, rounded up to pages. 0 uses the default.
///
/// # Safety
/// `f(arg)` is sound to run once on another thread. After an error it has not run and will not.
pub unsafe fn spawn(stack: usize, f: unsafe extern "C" fn(usize), arg: usize) -> Result<Thread, Status> {
    let Some(len) = mem::page_up(if stack == 0 { DEFAULT_STACK } else { stack }) else { return Err(Status::NoMemory) };
    let Some(base) = mem::map(len) else { return Err(Status::NoMemory) };
    let ctl = alloc::malloc_shared(core::mem::size_of::<Ctl>(), core::mem::align_of::<Ctl>()) as *mut Ctl;
    if ctl.is_null() {
        // SAFETY: the new stack has no running thread.
        unsafe { mem::unmap(base, len) };
        return Err(Status::NoMemory);
    }
    let Some(slot) = REG.claim(base, len) else {
        // SAFETY: the block made above; no thread was given it.
        unsafe { alloc::free_shared(ctl as *mut u8, core::mem::size_of::<Ctl>()) };
        // SAFETY: the new stack has no running thread.
        unsafe { mem::unmap(base, len) };
        return Err(Status::Again);
    };
    // SAFETY: fresh memory of the right size and alignment.
    unsafe {
        ctl.write(Ctl { ctid: AtomicU32::new(1), slot, stack: base, stack_len: len, f, arg });
    }
    let top = (base + len) & !15;
    // SAFETY: a plain call; the entry is `trampoline`, which never returns.
    let r = unsafe {
        sys::syscall6(
            SYS_THREAD_CREATE,
            trampoline as *const () as usize as u64,
            top as u64,
            ctl as u64,
            // `ctl` is live, and this field's address stays put.
            ptr::addr_of!((*ctl).ctid) as u64,
            REG.tp_of(Some(slot)) as u64,
            0,
        )
    };
    match sys::answer(r).and_then(|h| if h == 0 { Err(Status::Refused) } else { Ok(h) }) {
        Ok(handle) => Ok(Thread { ctl, handle }),
        Err(e) => {
            REG.release(slot);
            // SAFETY: the block made above; the thread that was to have it did not start.
            unsafe { alloc::free_shared(ctl as *mut u8, core::mem::size_of::<Ctl>()) };
            // SAFETY: the new stack has no running thread.
            unsafe { mem::unmap(base, len) };
            Err(e)
        }
    }
}

impl Thread {
    /// Wait until the thread ends, then unmap its stack.
    pub fn join(self) {
        // SAFETY: `ctl` is valid until `release` frees it.
        let ctid = unsafe { &(*self.ctl).ctid };
        loop {
            let v = ctid.load(Ordering::Acquire);
            if v == 0 {
                break;
            }
            futex::wait(ctid, v, None);
        }
        // `drop` unmaps the stack once the thread is gone.
    }
}

impl Drop for Thread {
    /// A finished thread returns its stack. One still running keeps it, because it
    /// stands on that stack. That is what a detach costs.
    fn drop(&mut self) {
        // SAFETY: a plain call; closing the handle does not stop the thread.
        unsafe { sys::syscall6(SYS_CAP_CLOSE, self.handle as u64, 0, 0, 0, 0, 0) };
        // SAFETY: `ctl` is valid until freed here.
        if unsafe { (*self.ctl).ctid.load(Ordering::Acquire) } != 0 {
            return;
        }
        // SAFETY: the thread is gone; nothing else points at the block.
        let (stack, len) = unsafe { ((*self.ctl).stack, (*self.ctl).stack_len) };
        // SAFETY: its thread has ended.
        unsafe { mem::unmap(stack, len) };
        // SAFETY: `spawn` made the block with this size, and its thread has ended.
        unsafe { alloc::free_shared(self.ctl as *mut u8, core::mem::size_of::<Ctl>()) };
    }
}
