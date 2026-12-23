// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::call_error::ThreadError;
use azos_abi::cap::{targets::Thread, Cap};
use azos_abi::syscall_nr::SYS_THREAD_CREATE;

use super::{syscall5, ThreadEntry};

/// Process-shared `Cap<Thread>`: dropping it closes the handle, the thread runs on. `entry(0, stack_top, arg)` on a 16-byte-aligned `stack_top`, sharing this process. Exit clears `ctid` (if not null) and wakes one futex waiter. `Again` at the most threads of a process, or of multi-thread processes, this kernel is built for. `Cap(NoSpace)` does not start the thread. `create_with_tls` sets `tp` / `TPIDR_EL0` / the FS base before the first instruction (0 starts at 0). x86_64 ring 3 cannot write its own FS base: `set_thread_pointer` asks the kernel.
#[inline(always)]
pub fn create(entry: ThreadEntry, stack_top: usize, arg: u64, ctid: *mut u32) -> Result<Cap<Thread>, ThreadError> {
    create_with_tls(entry, stack_top, arg, ctid, 0)
}

#[inline(always)]
pub fn create_with_tls(
    entry: ThreadEntry, stack_top: usize, arg: u64, ctid: *mut u32, tls: u64,
) -> Result<Cap<Thread>, ThreadError> {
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
