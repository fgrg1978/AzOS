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
use crate::{alloc, config, futex, mem, sys};
use azos_abi::syscall_nr::{SYS_CAP_CLOSE, SYS_THREAD_CREATE, SYS_THREAD_EXIT};

pub use crate::tls::{Dtor, KEYS_MAX, MAX_THREADS};

/// Default thread stack, in bytes.
pub const DEFAULT_STACK: usize = config::SDK_THREAD_STACK_KB * 1024;

static REG: Registry = Registry::new(alloc::malloc, alloc::free);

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

/// This thread's value under `k`, or null if it was never set.
pub fn key_get(k: usize) -> *mut u8 {
    REG.key_get(sp(), k)
}

/// Set this thread's value under `k`. `false` when the block could not be allocated.
pub fn key_set(k: usize, v: *mut u8) -> bool {
    REG.key_set(sp(), k, v)
}

/// A started thread: its stack, exit word, function, and the `Cap<Thread>` from create.
/// Drop closes that handle.
pub struct Thread {
    ctl: *mut Ctl,
    handle: u32,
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
    f: extern "C" fn(usize),
    arg: usize,
}

extern "C" fn trampoline(_zero: u64, _sp: u64, arg: u64) -> ! {
    let ctl = arg as *mut Ctl;
    // SAFETY: `spawn` made it and keeps it until the join or the leak.
    let (f, a, slot) = unsafe { ((*ctl).f, (*ctl).arg, (*ctl).slot) };
    f(a);
    REG.run_dtors(sp());
    // Past this point nothing keys off the registry.
    REG.release(slot);
    // SAFETY: a plain call; it does not return.
    unsafe { sys::syscall6(SYS_THREAD_EXIT, 0, 0, 0, 0, 0, 0) };
    sys::trap()
}

const NO_MEMORY: isize = azos_abi::error::Status::NoMemory.to_syscall_ret() as isize;
const AGAIN: isize = azos_abi::error::Status::Again.to_syscall_ret() as isize;

/// Start `f(arg)` on a new stack of `stack` bytes, rounded up to pages. 0 uses the default.
/// `Err` is the native code.
pub fn spawn(stack: usize, f: extern "C" fn(usize), arg: usize) -> Result<Thread, isize> {
    let len = mem::page_up(if stack == 0 { DEFAULT_STACK } else { stack });
    let Some(base) = mem::map(len) else { return Err(NO_MEMORY) };
    let ctl = alloc::malloc(core::mem::size_of::<Ctl>(), core::mem::align_of::<Ctl>()) as *mut Ctl;
    if ctl.is_null() {
        mem::unmap(base, len);
        return Err(NO_MEMORY);
    }
    let Some(slot) = REG.claim(base, len) else {
        alloc::free(ctl as *mut u8, core::mem::size_of::<Ctl>());
        mem::unmap(base, len);
        return Err(AGAIN);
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
            0,
            0,
        )
    };
    if r <= 0 {
        REG.release(slot);
        alloc::free(ctl as *mut u8, core::mem::size_of::<Ctl>());
        mem::unmap(base, len);
        return Err(if r == 0 { -1 } else { r });
    }
    Ok(Thread { ctl, handle: r as u32 })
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
        unsafe { sys::syscall6(SYS_CAP_CLOSE, u64::from(self.handle), 0, 0, 0, 0, 0) };
        // SAFETY: `ctl` is valid until freed here.
        if unsafe { (*self.ctl).ctid.load(Ordering::Acquire) } != 0 {
            return;
        }
        // SAFETY: the thread is gone; nothing else points at the block.
        let (stack, len) = unsafe { ((*self.ctl).stack, (*self.ctl).stack_len) };
        mem::unmap(stack, len);
        alloc::free(self.ctl as *mut u8, core::mem::size_of::<Ctl>());
    }
}
