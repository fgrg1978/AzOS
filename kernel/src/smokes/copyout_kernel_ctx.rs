// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A kernel task that names a user-range address is refused, and nothing is stored through it.
//! Canary (runtime): `canary=copyout-raw-kernel-ctx` stops enforcing the floor: the first predicate says yes for the user-range VA and the test is `not ok` before any copy runs.

use azos_sched::process::{ktest_raw_kernel_ctx, kernel_ctx_refusals, USER_STACK_TOP};
use azos_sched::{copy_cstr_from_user, copy_from_user, copy_to_user, user_range_prepare_write, user_range_writable};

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
        if !user_range_writable(kdst.as_mut_ptr() as usize, kdst.len())
            || !user_range_prepare_write(kdst.as_mut_ptr() as usize, kdst.len())
        {
            return Err("a kernel buffer was refused as a destination");
        }
        if !copy_to_user(kdst.as_mut_ptr() as usize, src.as_ptr(), src.len()) || kdst != src {
            return Err("a copy to a kernel buffer did not land");
        }
        let mut back = [0u8; 8];
        if !copy_from_user(back.as_mut_ptr(), kdst.as_ptr() as usize, back.len()) || back != src {
            return Err("a copy from a kernel buffer did not land");
        }
        let cstr = *b"ktest\0";
        let mut name = [0xffu8; 8];
        if copy_cstr_from_user(&mut name, cstr.as_ptr() as usize) != Some(5) || &name[..6] != &cstr[..] {
            return Err("a C string in kernel memory was not read");
        }

        // Predicates first. They touch no memory, so a missing floor fails here instead of faulting.
        let before = kernel_ctx_refusals();
        if user_range_writable(USER_VA, 8) {
            return Err("user_range_writable says yes to a user-range VA in kernel context");
        }
        if user_range_prepare_write(USER_VA, 8) {
            return Err("user_range_prepare_write says yes to a user-range VA in kernel context");
        }
        // A range that starts under the ceiling and runs over it is not a kernel range.
        if user_range_writable(USER_STACK_TOP - 4, 8) {
            return Err("a range crossing the user ceiling was accepted as a kernel range");
        }
        if copy_to_user(USER_VA, src.as_ptr(), src.len()) {
            return Err("copy_to_user stored to a user-range VA from a task with no user page table");
        }
        let mut sentinel = [0xa5u8; 8];
        if copy_from_user(sentinel.as_mut_ptr(), USER_VA, sentinel.len()) || sentinel != [0xa5u8; 8] {
            return Err("copy_from_user read a user-range VA from a task with no user page table");
        }
        let mut name = [0xffu8; 8];
        if copy_cstr_from_user(&mut name, USER_VA).is_some() || name != [0xffu8; 8] {
            return Err("copy_cstr_from_user read a user-range VA from a task with no user page table");
        }
        // Six refusals: three questions, three copies.
        if kernel_ctx_refusals().wrapping_sub(before) != 6 {
            return Err("the refusals were not counted");
        }
        Ok(())
    }
}
