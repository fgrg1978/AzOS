// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::call_error::ThreadError;
use azos_abi::cap::{targets::Thread, Cap};
use azos_abi::syscall_nr::SYS_THREAD_CREATE;

use super::{syscall5, ThreadEntry};

/// `N` bytes for the frames of one thread. In a static, a `Claim` hands it out once.
#[repr(C, align(16))]
pub struct Stack<const N: usize>([u8; N]);

impl<const N: usize> Stack<N> {
    pub const fn new() -> Self {
        const { assert!(N != 0 && N.is_multiple_of(16), "a stack's top is 16-byte aligned") };
        Self([0; N])
    }
}

/// Process-shared `Cap<Thread>`: dropping it closes the handle, the thread runs on. `entry(0, stack_top, arg)` on `stack`, which is
/// the thread's for good, sharing this process. `Again` at the most threads of a process, or of multi-thread processes, this kernel is
/// built for. `Cap(NoSpace)` does not start the thread.
pub fn create<const N: usize>(entry: ThreadEntry, stack: &'static mut Stack<N>, arg: u64) -> Result<Cap<Thread>, ThreadError> {
    let top = stack.0.as_mut_ptr_range().end as usize;
    // SAFETY: `stack` is given up for good, its top is 16-byte aligned, and there is no word to clear nor thread pointer.
    unsafe { create_with_tls(entry, top, arg, core::ptr::null_mut(), 0) }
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
        // SAFETY: a positive answer is the handle the call minted.
        Ok(unsafe { Cap::from_raw_unchecked(r as azos_abi::cap::HandleWord) })
    } else {
        Err(thread_error(r))
    }
}

#[cold]
fn thread_error(w: isize) -> ThreadError {
    ThreadError::from_word(w)
}
