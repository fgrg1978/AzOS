// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A kernel task that names a user-range address is refused, and nothing is stored through it.
//! Canary (runtime): `canary=copyout-raw-kernel-ctx` stops enforcing the floor: the first predicate says yes for the user-range VA and the test is `not ok` before any copy runs.

use azos_sched::process::{ktest_raw_kernel_ctx, kernel_ctx_refusals, USER_STACK_TOP};
use azos_sched::{UserCStr, UserError, UserSlice};

fn at(va: usize, len: usize) -> UserSlice<u8> {
    UserSlice::new(va as u64, len)
}

/// Endpoint thread stack in a ring-3 image linked at 0x1_0000.
const USER_VA: usize = 0x14fb8;

/// Puts the floor back whichever way the test ends.
struct Restore;
impl Drop for Restore {
    fn drop(&mut self) {
        ktest_raw_kernel_ctx(false);
    }
}

azos_ktest::ktest_late! {
    fn copyout_refused_in_kernel_context() {
        if azos_sched::current_user_pt() != 0 {
            return Err("the ktest task has a user page table: this is not a kernel context");
        }
        let _restore = Restore;

        // `current_user_pt()` masks interrupts across the hart-id and slot reads, and must leave that state as it found it. It nests.
        {
            use azos_arch::Interrupts;
            let was_on = azos_arch::ARCH.interrupts_enabled();
            let _ = azos_sched::current_user_pt();
            if azos_arch::ARCH.interrupts_enabled() != was_on {
                return Err("current_user_pt changed the interrupt state");
            }
            let saved = azos_arch::ARCH.disable_all();
            let _ = azos_sched::current_user_pt();
            let still_masked = !azos_arch::ARCH.interrupts_enabled();
            azos_arch::ARCH.restore(saved);
            if !still_masked {
                return Err("current_user_pt re-enabled interrupts it found masked");
            }
        }
        if canary!("copyout-raw-kernel-ctx") {
            ktest_raw_kernel_ctx(true);
        }

        // Kernel buffers still copy. A kernel task passes a descriptor on its stack.
        let src = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut kdst = [0u8; 8];
        if at(kdst.as_mut_ptr() as usize, kdst.len()).prepare_write().is_err() {
            return Err("a kernel buffer was refused as a destination");
        }
        if at(kdst.as_mut_ptr() as usize, src.len()).write_from(&src).is_err() || kdst != src {
            return Err("a copy to a kernel buffer did not land");
        }
        let mut back = [0u8; 8];
        if at(kdst.as_ptr() as usize, back.len()).read_into(&mut back).is_err() || back != src {
            return Err("a copy from a kernel buffer did not land");
        }
        let cstr = *b"ktest\0";
        let mut name = [0xffu8; 8];
        if UserCStr::new(cstr.as_ptr() as u64).read_into(&mut name) != Ok(Some(5)) || &name[..6] != &cstr[..] {
            return Err("a C string in kernel memory was not read");
        }

        // The check that touches no memory first, so a missing floor fails here instead of faulting.
        let before = kernel_ctx_refusals();
        if at(USER_VA, 8).prepare_write() != Err(UserError::Fault) {
            return Err("prepare_write says yes to a user-range VA in kernel context");
        }
        // A range that starts under the ceiling and runs over it is not a kernel range.
        if at(USER_STACK_TOP - 4, 8).prepare_write() != Err(UserError::Fault) {
            return Err("a range crossing the user ceiling was accepted as a kernel range");
        }
        if at(USER_VA, src.len()).write_from(&src) != Err(UserError::Fault) {
            return Err("a write reached a user-range VA from a task with no user page table");
        }
        let mut sentinel = [0xa5u8; 8];
        if at(USER_VA, 8).read_into(&mut sentinel) != Err(UserError::Fault) || sentinel != [0xa5u8; 8] {
            return Err("a read reached a user-range VA from a task with no user page table");
        }
        let mut name = [0xffu8; 8];
        if UserCStr::new(USER_VA as u64).read_into(&mut name) != Err(UserError::Fault) || name != [0xffu8; 8] {
            return Err("a string read reached a user-range VA from a task with no user page table");
        }
        // A file call copies for a kernel task under the same floor, and asks before the file.
        let files = azos_syscall::file_ops::file_ops().is_some();
        if files && azos_syscall::handlers::sys_read(0, USER_VA as u64, 8) != azos_abi::error::Status::Fault.to_syscall_ret() {
            return Err("a file read took a user-range VA from a task with no user page table");
        }
        // Two questions and three copies, and the read's question.
        if kernel_ctx_refusals().wrapping_sub(before) != 5 + u32::from(files) {
            return Err("the refusals were not counted");
        }
        Ok(())
    }
}
