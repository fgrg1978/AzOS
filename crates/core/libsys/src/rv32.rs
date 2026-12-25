// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv32 syscall wrappers for AzOS-micro. Same ABI as the 64-bit half (`ecall`, number in a7, arguments a0..a5, result a0). A `u64` that does not fit a register is `-EINVAL`, never truncated.
//! `caps`, `domain`, `mem`, `sched` and `time` sit on the word layer below. The rest of `libsys` is `u64` (rings need 64-bit atomics) and is not built here.
//! No statics and no vDSO: a micro task reaches only its own region, so [`print`] looks the console up on every call and [`uptime_ns`] always traps.

use azos_abi::call_error::IpcError;
use azos_abi::invoke::{join_words, DOMAIN_SELF, DOMAIN_UPTIME, INVOKE_REGS, LOG_CONSOLE_WRITE};
use crate::checked::{invoke_reads, invoke_values};
use azos_abi::syscall_nr::{
    SYS_CAP_CLOSE, SYS_EXIT, SYS_INVOKE, SYS_IPC_ACCEPT, SYS_IPC_CALL,
    SYS_IPC_REPLY_ACCEPT,
};

/// Raw trap: `nr` in a7, `a` in a0..a5, result in a0.
///
/// # Safety
/// The arguments meet the contract of syscall `nr`: memory they name is valid for what the call does to it.
#[inline(always)]
pub unsafe fn syscall(nr: u64, a: [usize; 6]) -> isize {
    let ret: isize;
    // SAFETY: `ecall` traps to the kernel; every register it writes is declared.
    unsafe {
        azos_abi::syscall_asm!(riscv;
            "ecall",
            in("a7") nr as usize,
            inlateout("a0") a[0] => ret,
            inlateout("a1") a[1] => _,
            inlateout("a2") a[2] => _,
            inlateout("a3") a[3] => _,
            inlateout("a4") a[4] => _,
            inlateout("a5") a[5] => _,
            lateout("a6") _, lateout("a7") _,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _,
        );
    }
    ret
}

/// `SYS_CAP_CLOSE` for a dropped `azos_abi::cap::Cap`.
#[no_mangle]
pub extern "Rust" fn azos_cap_close(raw: azos_abi::cap::HandleWord) {
    // SAFETY: the kernel checks the word.
    unsafe { syscall(SYS_CAP_CLOSE, [raw as usize, 0, 0, 0, 0, 0]) };
}

pub fn exit(code: i32) -> ! {
    // SAFETY: a plain call.
    unsafe { syscall(SYS_EXIT, [code as usize, 0, 0, 0, 0, 0]) };
    // The kernel does not return to a task that exited.
    loop {}
}

/// Sleep `ms` milliseconds.
pub fn sleep(ms: u64) {
    let _ = super::time::sleep_for(ms.saturating_mul(1_000_000));
}

/// A call with replies: the value in `a0`, four reply words in `a1..a4` (the arguments, if the call writes none). A `u64` that does not fit is `-EINVAL`, not cut.
///
/// # Safety
/// The arguments meet the contract of syscall `nr`: pointers are valid for what the call reads and writes.
#[inline(always)]
pub(crate) unsafe fn syscall_replies(nr: u64, a: [u64; 6]) -> (isize, [u64; 4]) {
    let Some(a) = narrow(a) else { return (einval(), [0; 4]) };
    let ret: isize;
    let (r1, r2, r3, r4): (usize, usize, usize, usize);
    // SAFETY: as `syscall`; the replies land in a1..a4 and are declared written, so the compiler assumes nothing about them across the trap.
    unsafe {
        azos_abi::syscall_asm!(riscv;
            "ecall",
            in("a7") nr as usize,
            inlateout("a0") a[0] => ret,
            inlateout("a1") a[1] => r1,
            inlateout("a2") a[2] => r2,
            inlateout("a3") a[3] => r3,
            inlateout("a4") a[4] => r4,
            inlateout("a5") a[5] => _,
            lateout("a6") _, lateout("a7") _,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _,
        );
    }
    (ret, [r1 as u64, r2 as u64, r3 as u64, r4 as u64])
}

/// Register-form invoke (`azos_abi::invoke`): words in `a2..a5`, value in `a0`, reply words in `a1..a4` (the words passed, if the op replies none).
///
/// # Safety
/// Memory a word names is valid for what `op` does to it, and what the program still uses keeps the access it relies on.
#[inline(always)]
pub unsafe fn invoke(handle: azos_abi::cap::HandleWord, op: u16, w: [u64; 4]) -> (isize, [u64; 4]) {
    // SAFETY: the caller's contract.
    unsafe { syscall_replies(SYS_INVOKE, [handle as u64, INVOKE_REGS | op as u64, w[0], w[1], w[2], w[3]]) }
}

/// Nanoseconds since boot (`DOMAIN_UPTIME`), always a trap: the two reply words, joined.
pub fn uptime_ns() -> u64 {
    let (_, w) = invoke_values::<DOMAIN_UPTIME>(DOMAIN_SELF.to_word(), [0; 4]);
    join_words(w[0], w[1], usize::BITS)
}

/// Write `s` to the console. Nothing is written if this task holds no console.
pub fn print(s: &[u8]) {
    if let Ok(h) = super::caps::find::<azos_abi::cap::targets::Console>(0) {
        invoke_reads::<LOG_CONSOLE_WRITE>(h.raw(), s, 0, 0);
    }
}

/// Words in one fast-IPC message. A machine word each, where the 64-bit API carries `u64`.
pub const FAST_IPC_MAX_WORDS: usize = 4;

/// One accepted fast-IPC request. The 64-bit `FastRequest` fields this kernel's tasks do not read (the endpoint in a1, moved cap in a6) are absent.
#[derive(Clone, Copy)]
pub struct FastRequest {
    /// Pass back to [`fast_ipc_reply_accept`] untouched.
    pub handle: usize,
    pub words: [usize; FAST_IPC_MAX_WORDS],
}

/// Block until a client calls an endpoint this task serves. `None` when the kernel returned an error (ask again).
pub fn fast_ipc_accept_req() -> Option<FastRequest> {
    let (r0, r2, r3, r4, r5): (isize, usize, usize, usize, usize);
    // SAFETY: as `syscall`; the kernel writes a0..a6 on this call.
    unsafe {
        azos_abi::syscall_asm!(riscv;
            "ecall",
            in("a7") SYS_IPC_ACCEPT as usize,
            inlateout("a0") 0usize => r0,
            inlateout("a1") 0usize => _,
            inlateout("a2") 0usize => r2,
            inlateout("a3") 0usize => r3,
            inlateout("a4") 0usize => r4,
            inlateout("a5") 0usize => r5,
            lateout("a6") _, lateout("a7") _,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _,
        );
    }
    request(r0, [r2, r3, r4, r5])
}

/// Reply to `handle` with `words` and accept the next request, in one trap. `Ok(Some)` is that request, `Ok(None)` is a reply with nothing queued, `Err` is a reply that did not go out.
pub fn fast_ipc_reply_accept(
    handle: usize,
    words: [usize; FAST_IPC_MAX_WORDS],
) -> Result<Option<FastRequest>, IpcError> {
    let (r0, r2, r3, r4, r5): (isize, usize, usize, usize, usize);
    // SAFETY: as `fast_ipc_accept_req`.
    unsafe {
        azos_abi::syscall_asm!(riscv;
            "ecall",
            in("a7") SYS_IPC_REPLY_ACCEPT as usize,
            inlateout("a0") handle => r0,
            inlateout("a1") 0usize => _,
            inlateout("a2") words[0] => r2,
            inlateout("a3") words[1] => r3,
            inlateout("a4") words[2] => r4,
            inlateout("a5") words[3] => r5,
            lateout("a6") _, lateout("a7") _,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _,
        );
    }
    match r0 {
        r if r >= 0 => Ok(request(r0, [r2, r3, r4, r5])),
        -1 => Ok(None),
        e => Err(IpcError::from_word(e)),
    }
}

fn request(r0: isize, words: [usize; FAST_IPC_MAX_WORDS]) -> Option<FastRequest> {
    (r0 >= 0).then_some(FastRequest { handle: r0 as usize, words })
}

/// Call `endpoint` with four words. The four reply words, or the kernel's code (`-1` refused or abandoned, `PeerDied`, `Revoked`). Moves no capability.
pub fn fast_ipc_call_ep_status(
    endpoint: azos_abi::cap::HandleWord,
    words: [usize; FAST_IPC_MAX_WORDS],
) -> Result<[usize; FAST_IPC_MAX_WORDS], IpcError> {
    let ret: isize;
    let (r0, r1, r2, r3): (usize, usize, usize, usize);
    // SAFETY: as `syscall`; the reply comes back in a1..a4.
    unsafe {
        azos_abi::syscall_asm!(riscv;
            "ecall",
            in("a7") SYS_IPC_CALL as usize,
            inlateout("a0") endpoint as usize => ret,
            inlateout("a1") 0usize => r0,
            inlateout("a2") words[0] => r1,
            inlateout("a3") words[1] => r2,
            inlateout("a4") words[2] => r3,
            inlateout("a5") words[3] => _,
            lateout("a6") _, lateout("a7") _,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _,
        );
    }
    if ret != 0 {
        return Err(IpcError::from_word(ret));
    }
    Ok([r0, r1, r2, r3])
}

// A `u64` that does not fit a register is `-EINVAL` before the trap, never cut to 32 bits.
fn narrow<const N: usize>(w: [u64; N]) -> Option<[usize; N]> {
    let mut out = [0usize; N];
    for (o, &v) in out.iter_mut().zip(w.iter()) {
        *o = usize::try_from(v).ok()?;
    }
    Some(out)
}

fn einval() -> isize {
    -(azos_abi::error::Status::Invalid as isize)
}

pub(crate) unsafe fn syscall6(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> isize {
    match narrow([a0, a1, a2, a3, a4, a5]) {
        // SAFETY: the caller's contract.
        Some(a) => unsafe { syscall(nr, a) },
        None => einval(),
    }
}
pub(crate) unsafe fn syscall5(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> isize {
    syscall6(nr, a0, a1, a2, a3, a4, 0)
}
pub(crate) unsafe fn syscall4(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    syscall6(nr, a0, a1, a2, a3, 0, 0)
}
pub(crate) unsafe fn syscall3(nr: u64, a0: u64, a1: u64, a2: u64) -> isize {
    syscall6(nr, a0, a1, a2, 0, 0, 0)
}
pub(crate) unsafe fn syscall2(nr: u64, a0: u64, a1: u64) -> isize {
    syscall6(nr, a0, a1, 0, 0, 0, 0)
}
pub(crate) unsafe fn syscall1(nr: u64, a0: u64) -> isize {
    syscall6(nr, a0, 0, 0, 0, 0, 0)
}

/// Descriptor-form invoke: `*desc` carries the words in and the reply out.
///
/// # Safety
/// As [`invoke`], for the words `desc` carries.
pub(crate) unsafe fn invoke_desc(handle: azos_abi::cap::HandleWord, op: u16, desc: &mut azos_abi::ipc_msg::MsgDesc) -> isize {
    let d = desc as *mut azos_abi::ipc_msg::MsgDesc as usize;
    // SAFETY: the caller's contract, and the descriptor is this call's for its whole length.
    unsafe { syscall(SYS_INVOKE, [handle as usize, op as usize, d, 0, 0, 0]) }
}
