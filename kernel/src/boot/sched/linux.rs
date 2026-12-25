// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_linux_abi::robust::{exit_robust_list, RobustMem};
use azos_sched::linux_hooks::{LinuxHooks, LinuxRuns};
use azos_sched::UserPtr;

static HOOKS: LinuxHooks = LinuxHooks { runs, stop_signal, robust_exit };

pub(super) fn install() {
    azos_sched::linux_hooks::install(&HOOKS);
}

const _: () = assert!(
    azos_sched::vdso_window::fits(
        azos_linux_abi::vdso::LINUX_VDSO_BASE,
        azos_linux_abi::vdso::MAX_PAGES,
        0,
        azos_arch::PAGE_SIZE,
        azos_abi::foreign::RUNTIME_LIMIT,
        azos_sched::process::LOCKED_ARENA_VA,
    ),
    "the largest Linux vDSO object must fit between the runtime's window and the locked arena",
);

/// Seal the Linux vDSO object when it is the one-segment shape the C library maps; `spawn` and `execve` map it into each Linux process.
pub(in crate::boot) fn seal_vdso(image: &'static [u8]) {
    use azos_arch::{ArchPlatform, PAGE_SIZE};
    use azos_linux_abi::vdso::{object_pages, LINUX_VDSO_BASE};
    let Some(pages) = object_pages(image, <azos_arch::ArchImpl as ArchPlatform>::ELF_MACHINE, PAGE_SIZE) else {
        azos_records::kwarn!("[LINUX] the vDSO object is missing or malformed: processes call the syscall");
        return;
    };
    azos_sched::linux_vdso::set_image(image, LINUX_VDSO_BASE, pages);
}

fn runs() -> LinuxRuns {
    let native = azos_linux_abi::Arch::native();
    LinuxRuns {
        runs: azos_linux_abi::linux_task_runs(azos_limits::PERSONALITY_LINUX, azos_limits::PERSONALITY_LINUX_RUNTIME, native),
        in_kernel_table: native.is_some(),
    }
}

fn stop_signal(reason: azos_abi::ushell::StopReason) -> u32 {
    azos_linux_abi::stop::signal_of(reason, false)
}

struct Mem(u32, usize);

impl RobustMem for Mem {
    fn read_u64(&mut self, addr: u64) -> Option<u64> {
        UserPtr::<u64>::new(addr).read().ok()
    }
    fn read_u32(&mut self, addr: u64) -> Option<u32> {
        UserPtr::<u32>::new(addr).read().ok()
    }
    fn cas_u32(&mut self, addr: u64, old: u32, new: u32) -> Result<(), Option<u32>> {
        // The walk of a dying task ends at a word it cannot use, whatever the reason.
        UserPtr::<u32>::new(addr).cas(old, new).map_err(|_| None)?.map_err(Some)
    }
    // A shm word wakes its region's key.
    fn wake_one(&mut self, addr: u64) {
        let _ = azos_sched::futex::wake_key(azos_sched::futex::robust_key(self.0, addr), 1);
    }
    // A PI word goes to the PI futex code (Kconfig FUTEX_PI).
    fn pi_owner_died(&mut self, addr: u64) -> Option<bool> {
        azos_sync::pi_futex::robust_owner_died(self.0, addr, self.1 as u32)
    }
}

fn robust_exit(proc_id: u32, idx: usize, head: u64, tid: u32) {
    let limit = azos_limits::LINUX_ROBUST_LIST_LIMIT as u32;
    let _ = exit_robust_list(&mut Mem(proc_id, idx), head, tid, limit);
}
