// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The trap of the native ABI: one function per argument count and the register form of `invoke`.
//!
//! Every function loads the number and the arguments, then branches to the number's vDSO entry (`azos_abi::vdso::syscall_entry`). The kernel keeps the callee-saved registers and the argument registers it does not reply in, and clobbers the rest; each `asm!` names those clobbers. The `sysabi` gate rows hold the contract.

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("rt-core trap: no trap sequence for this ISA: a new ISA names its `syscall0`..`syscall6`, `invoke` and `trap` here");

use azos_abi::syscall_nr::SYS_INVOKE;
use core::arch::asm;

/// Trap with no argument word; the first reply register comes back as the signed result. Every form loads all six argument registers: the kernel refuses a call that leaves anything but zero in a register it does not name.
///
/// Every form loads all six argument registers: the kernel refuses a call that leaves anything but zero in a register it does not name.
///
/// # Safety
/// The arguments meet the contract of syscall `nr`: pointers are valid for what the call reads and writes.
#[inline(always)]
pub unsafe fn syscall0(nr: u64) -> isize {
    unsafe { syscall6(nr, 0, 0, 0, 0, 0, 0) }
}

/// Trap with one argument word; the first reply register comes back as the signed result. Every form loads all six argument registers: the kernel refuses a call that leaves anything but zero in a register it does not name.
///
/// Every form loads all six argument registers: the kernel refuses a call that leaves anything but zero in a register it does not name.
///
/// # Safety
/// The arguments meet the contract of syscall `nr`: pointers are valid for what the call reads and writes.
#[inline(always)]
pub unsafe fn syscall1(nr: u64, a0: u64) -> isize {
    unsafe { syscall6(nr, a0, 0, 0, 0, 0, 0) }
}

/// Trap with two argument words; the first reply register comes back as the signed result. Every form loads all six argument registers: the kernel refuses a call that leaves anything but zero in a register it does not name.
///
/// Every form loads all six argument registers: the kernel refuses a call that leaves anything but zero in a register it does not name.
///
/// # Safety
/// The arguments meet the contract of syscall `nr`: pointers are valid for what the call reads and writes.
#[inline(always)]
pub unsafe fn syscall2(nr: u64, a0: u64, a1: u64) -> isize {
    unsafe { syscall6(nr, a0, a1, 0, 0, 0, 0) }
}

/// Trap with three argument words; the first reply register comes back as the signed result. Every form loads all six argument registers: the kernel refuses a call that leaves anything but zero in a register it does not name.
///
/// Every form loads all six argument registers: the kernel refuses a call that leaves anything but zero in a register it does not name.
///
/// # Safety
/// The arguments meet the contract of syscall `nr`: pointers are valid for what the call reads and writes.
#[inline(always)]
pub unsafe fn syscall3(nr: u64, a0: u64, a1: u64, a2: u64) -> isize {
    unsafe { syscall6(nr, a0, a1, a2, 0, 0, 0) }
}

/// Trap with four argument words; the first reply register comes back as the signed result. Every form loads all six argument registers: the kernel refuses a call that leaves anything but zero in a register it does not name.
///
/// Every form loads all six argument registers: the kernel refuses a call that leaves anything but zero in a register it does not name.
///
/// # Safety
/// The arguments meet the contract of syscall `nr`: pointers are valid for what the call reads and writes.
#[inline(always)]
pub unsafe fn syscall4(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    unsafe { syscall6(nr, a0, a1, a2, a3, 0, 0) }
}

/// Trap with five argument words; the first reply register comes back as the signed result. Every form loads all six argument registers: the kernel refuses a call that leaves anything but zero in a register it does not name.
///
/// Every form loads all six argument registers: the kernel refuses a call that leaves anything but zero in a register it does not name.
///
/// # Safety
/// The arguments meet the contract of syscall `nr`: pointers are valid for what the call reads and writes.
#[inline(always)]
pub unsafe fn syscall5(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> isize {
    unsafe { syscall6(nr, a0, a1, a2, a3, a4, 0) }
}

/// Trap with six argument words (`a0`..`a5`); the first reply register comes back as the signed result.
///
/// # Safety
/// The arguments meet the contract of syscall `nr`: pointers are valid for what the call reads and writes.
#[inline(always)]
pub unsafe fn syscall6(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> isize {
    let ret: isize;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        azos_abi::syscall_asm!(riscv;
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("a7") nr,
            inlateout("a0") a0 as isize => ret,
            in("a1") a1,
            in("a2") a2,
            in("a3") a3,
            in("a4") a4,
            in("a5") a5,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
        );
        #[cfg(target_arch = "aarch64")]
        azos_abi::syscall_asm!(aarch64;
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("x8") nr,
            inlateout("x0") a0 as isize => ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            in("x5") a5,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
        );
        // x86_64: arguments in rdi rsi rdx r10 r8 r9, number and result in rax; `syscall` writes rcx and r11.
        #[cfg(target_arch = "x86_64")]
        azos_abi::syscall_asm!(x86_64;
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            inlateout("rax") nr as isize => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            in("r9") a5,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
        );
    }
    ret
}

/// A call whose replies land in the argument registers, which `syscall6` declares as plain inputs: the value in `a0` and four reply words in `a1..a4` (the arguments back when the call writes none).
///
/// # Safety
/// The arguments meet the contract of syscall `nr`: pointers are valid for what the call reads and writes.
#[inline(always)]
pub unsafe fn syscall_replies(nr: u64, a: [u64; 6]) -> crate::checked::Reply {
    let ret: isize;
    let (r1, r2, r3, r4): (u64, u64, u64, u64);
    unsafe {
        #[cfg(target_arch = "riscv64")]
        azos_abi::syscall_asm!(riscv;
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("a7") nr,
            inlateout("a0") a[0] => ret,
            inlateout("a1") a[1] => r1,
            inlateout("a2") a[2] => r2,
            inlateout("a3") a[3] => r3,
            inlateout("a4") a[4] => r4,
            inlateout("a5") a[5] => _,
            lateout("a6") _,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
        );
        #[cfg(target_arch = "aarch64")]
        azos_abi::syscall_asm!(aarch64;
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("x8") nr,
            inlateout("x0") a[0] => ret,
            inlateout("x1") a[1] => r1,
            inlateout("x2") a[2] => r2,
            inlateout("x3") a[3] => r3,
            inlateout("x4") a[4] => r4,
            inlateout("x5") a[5] => _,
            lateout("x6") _,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
        );
        // x86_64: a1..a6 come back in rdx rsi rdi r8 r9 r10 (the kernel's `SYSCALL_OUT`).
        #[cfg(target_arch = "x86_64")]
        azos_abi::syscall_asm!(x86_64;
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            inlateout("rax") nr as isize => ret,
            inlateout("rdi") a[0] => r3,
            inlateout("rsi") a[1] => r2,
            inlateout("rdx") a[2] => r1,
            inlateout("r10") a[3] => _,
            inlateout("r8") a[4] => r4,
            inlateout("r9") a[5] => _,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
        );
    }
    (ret, [r1, r2, r3, r4])
}

/// Invoke `op` on `handle` in the register form: words in `a2..a5`, the value back in `a0` and four reply words in `a1..a4` (the words passed in when the op replies none). The kernel reads, writes, protects or makes executable what the words name.
/// [`invoke_values`](crate::invoke_values), [`invoke_reads`](crate::invoke_reads), [`invoke_writes`](crate::invoke_writes) and [`invoke_name`](crate::invoke_name) are the safe forms.
///
/// # Safety
/// Memory a word names is valid for what `op` does to it, and what the program still uses keeps the access it relies on.
#[inline(always)]
pub unsafe fn invoke(handle: azos_abi::cap::HandleWord, op: u16, w: [u64; 4]) -> crate::checked::Reply {
    // SAFETY: the caller's contract.
    unsafe { syscall_replies(SYS_INVOKE, [handle as u64, op as u64 | azos_abi::invoke::INVOKE_REGS, w[0], w[1], w[2], w[3]]) }
}

/// Invoke `op` on `handle` in the descriptor form: `*desc` carries the words in and the reply out.
///
/// # Safety
/// As [`invoke`], for the words `desc` carries.
#[inline(always)]
pub unsafe fn invoke_desc(handle: azos_abi::cap::HandleWord, op: u16, desc: &mut azos_abi::ipc_msg::MsgDesc) -> isize {
    // SAFETY: the caller's contract, and the descriptor is this call's for its whole length. The three words the form does not name are zero.
    unsafe { syscall3(SYS_INVOKE, handle as u64, op as u64, desc as *mut azos_abi::ipc_msg::MsgDesc as u64) }
}

/// Trap instruction. The kernel ends the task with a fault status.
#[inline(always)]
pub fn trap() -> ! {
    // SAFETY: a trap instruction; the kernel ends the task.
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!("ebreak", options(noreturn));
        #[cfg(target_arch = "aarch64")]
        asm!("brk #0", options(noreturn));
        #[cfg(target_arch = "x86_64")]
        asm!("ud2", options(noreturn));
    }
}
