// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a copy of this process holds (`SYS_FOREIGN_FORK`, the call of a runtime that hosts another ABI): the registers
//! its parent kept over the call, and none of the runtime handles the parent holds beside its row and its files.
//!
//! Canary: the kernel feature `native-fork-copy-canary` (the copy keeps the parent's other handles).

use super::*;
use azos_abi::cap::CapError;
use azos_abi::syscall_nr::SYS_FOREIGN_FORK;
use sys::call_error::PortError;

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("abichild: a copy names a callee-saved register of riscv64, aarch64 and x86_64: a new ISA names its own here");

const MARK: u64 = 0x5AFE_C0DE;

/// [`azos_lx_sys::foreign_fork`] with [`MARK`] kept in a callee-saved register, and that register after the call.
fn fork_keeping() -> (isize, u64) {
    let pid: isize;
    let kept: u64;
    // SAFETY: the call takes no argument; both sides go on from here on a stack of their own.
    unsafe {
        #[cfg(target_arch = "riscv64")]
        azos_abi::syscall_asm!(riscv;
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_FOREIGN_FORK),
            in("a7") SYS_FOREIGN_FORK,
            inlateout("a0") 0isize => pid,
            in("a1") 0u64, in("a2") 0u64, in("a3") 0u64, in("a4") 0u64, in("a5") 0u64,
            inout("s11") MARK => kept,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
        );
        #[cfg(target_arch = "aarch64")]
        azos_abi::syscall_asm!(aarch64;
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_FOREIGN_FORK),
            in("x8") SYS_FOREIGN_FORK,
            inlateout("x0") 0isize => pid,
            in("x1") 0u64, in("x2") 0u64, in("x3") 0u64, in("x4") 0u64, in("x5") 0u64,
            inout("x20") MARK => kept,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
        );
        #[cfg(target_arch = "x86_64")]
        azos_abi::syscall_asm!(x86_64;
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_FOREIGN_FORK),
            inlateout("rax") SYS_FOREIGN_FORK as isize => pid,
            in("rdi") 0u64, in("rsi") 0u64, in("rdx") 0u64,
            in("r10") 0u64, in("r8") 0u64, in("r9") 0u64,
            inout("r13") MARK => kept,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
        );
    }
    (azos_lx_sys::fork_returned(pid), kept)
}

/// Exits with [`FORK_STEPS`] and one bit for each promise that did not hold; [`FORK_NO_PERSONALITY`] when this kernel
/// has no such call; any other code is a step that could not be made.
pub fn run() -> ! {
    // SAFETY: an entry written for the state the kernel leaves at a foreign call.
    let rc = unsafe { azos_lx_sys::foreign_entry(foreign_probe_entry as *const () as usize as u64) };
    if rc != 0 {
        sys::exit(if rc as isize == -(sys::Status::Unsupported as isize) { FORK_NO_PERSONALITY } else { 17 });
    }
    let (Ok(port), Ok(shm)) = (sys::port::create(), sys::mem::create(1, sys::SHM_RW)) else { sys::exit(18) };
    let (pid, kept) = fork_keeping();
    let kept = u64::from(kept != MARK);
    if pid == 0 {
        let port_held = sys::port::poll(port.as_ref()).map(|_| ()) != Err(PortError::Cap(CapError::Stale));
        let shm_held = sys::call_error::word_of(sys::mem::map(shm.raw())) != -(sys::Status::CapStale as isize);
        sys::exit(FORK_STEPS | (kept << 1) as i32 | i32::from(port_held) << 2 | i32::from(shm_held) << 3);
    }
    let Ok(child) = azos_abi::cap::HandleWord::try_from(if pid > 0 { azos_lx_sys::domain_child_cap(pid as u32) } else { -1 }) else {
        sys::exit(19)
    };
    let mut note = 0;
    let mut deadline = Deadline::in_ms(10_000);
    while wait_handle(child, &mut note) <= 0 {
        if deadline.expired() {
            sys::exit(20)
        }
        sys::sleep(1);
    }
    // The parent's own handles still name their objects.
    let own = matches!(sys::port::poll(port.as_ref()), Ok(None));
    sys::exit(note | kept as i32 | i32::from(!own) << 4)
}
