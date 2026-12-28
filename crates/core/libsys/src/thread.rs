// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

use azos_abi::call_error::ThreadError;
use azos_abi::cap::{targets::Thread, Cap};
use azos_abi::syscall_nr::SYS_THREAD_CREATE;
use azos_rt_core::futex;

use super::{syscall5, ThreadEntry};

/// `N` bytes for the frames of one thread at a time. A static of it starts one thread after another ([`start`]); in a
/// `Claim` it is handed out once ([`create`]).
#[repr(C, align(16))]
pub struct Stack<const N: usize> {
    frames: [AtomicU8; N],
    /// Not 0 while a thread has the frames. The kernel clears the word of a [`start`] as its thread ends.
    taken: AtomicU32,
}

impl<const N: usize> Stack<N> {
    pub const fn new() -> Self {
        const { assert!(N != 0 && N.is_multiple_of(16), "a stack's top is 16-byte aligned") };
        Self { frames: [const { AtomicU8::new(0) }; N], taken: AtomicU32::new(0) }
    }

    /// The thread of the last [`start`] has ended, or none was started.
    pub fn is_free(&self) -> bool {
        self.taken.load(Ordering::Acquire) == 0
    }
}

/// Process-shared `Cap<Thread>`: dropping it closes the handle, the thread runs on. `entry(0, stack_top, arg)` on `stack`, which is
/// the thread's for good, sharing this process. `Again` at the most threads of a process, or of multi-thread processes, this kernel is
/// built for. `Cap(NoSpace)` does not start the thread.
pub fn create<const N: usize>(entry: ThreadEntry, stack: &'static mut Stack<N>, arg: u64) -> Result<Cap<Thread>, ThreadError> {
    let stack: &'static Stack<N> = stack;
    run(entry, stack, arg, core::ptr::null_mut())
}

/// [`create`] on a stack that comes back when the thread ends. `Again` too while a thread has it, and the call is not made.
pub fn start<const N: usize>(entry: ThreadEntry, stack: &'static Stack<N>, arg: u64) -> Result<Cap<Thread>, ThreadError> {
    run(entry, stack, arg, stack.taken.as_ptr())
}

/// Sleep until the thread of a [`start`] ends, at most `timeout_ns`: [`Stack::is_free`]. It may answer early.
pub fn join<const N: usize>(stack: &Stack<N>, timeout_ns: u64) -> bool {
    let seen = stack.taken.load(Ordering::Acquire);
    if seen != 0 {
        let _ = futex::wait(&stack.taken, seen, timeout_ns);
    }
    stack.is_free()
}

fn run<const N: usize>(entry: ThreadEntry, stack: &'static Stack<N>, arg: u64, ended: *mut u32) -> Result<Cap<Thread>, ThreadError> {
    if stack.taken.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed).is_err() {
        return Err(ThreadError::Again);
    }
    let top = stack.frames.as_ptr_range().end as usize;
    // SAFETY: the word was free, so no thread has the frames, which are a static's, and their top is 16-byte aligned; `ended` is null or
    // that word; there is no thread pointer.
    let made = unsafe { create_with_tls(entry, top, arg, ended, 0) };
    if made.is_err() {
        stack.taken.store(0, Ordering::Release);
    }
    made
}

/// [`create`] on any stack. Exit clears `ctid` (if not null) and wakes one futex waiter. `tls` sets `tp` / `TPIDR_EL0` / the FS base
/// before the first instruction (0 starts at 0). x86_64 ring 3 cannot write its own FS base: `set_thread_pointer` asks the kernel.
///
/// # Safety
/// `stack_top` is the 16-byte aligned top of mapped memory that is only the thread's until it ended, large enough for `entry`.
/// `ctid` is null or a word that is still there when the thread ends. `tls` is what `entry` takes for its thread pointer.
#[inline(always)]
pub unsafe fn create_with_tls(
    entry: ThreadEntry, stack_top: usize, arg: u64, ctid: *mut u32, tls: u64,
) -> Result<Cap<Thread>, ThreadError> {
    // SAFETY: the caller's contract; the kernel checks the rest.
    let r = unsafe { syscall5(SYS_THREAD_CREATE, entry as usize as u64, stack_top as u64, arg, ctid as u64, tls) };
    if r > 0 {
        Cap::from_raw(r as azos_abi::cap::HandleWord).ok_or(ThreadError::Invalid)
    } else {
        Err(thread_error(r))
    }
}

#[cold]
fn thread_error(w: isize) -> ThreadError {
    ThreadError::from_word(w)
}
