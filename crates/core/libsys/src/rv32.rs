// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv32 syscall wrappers for AzOS-micro. Same ABI as the 64-bit half (`ecall`, number in a7, arguments a0..a5, result a0). A `u64` that does not fit a register is `-EINVAL`, never truncated.
//! `caps`, `domain`, `mem`, `sched` and `time` sit on the word layer below. The rest of `libsys` is `u64` (rings need 64-bit atomics) and is not built here.
//! No statics and no vDSO: a micro task reaches only its own region, so [`print`] looks the console up on every call and [`uptime_counter`] always traps.

use core::arch::asm;

use azos_abi::cap::ty;
use azos_abi::invoke::{join_words, DOMAIN_SELF, DOMAIN_UPTIME, INVOKE_REGS, LOG_CONSOLE_WRITE};
use azos_abi::syscall_nr::{
    CAP_INFO_LOOKUP, SLEEP_RELATIVE, SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_EXIT, SYS_INVOKE, SYS_IPC_ACCEPT, SYS_IPC_CALL,
    SYS_IPC_REPLY_ACCEPT, SYS_SLEEP_UNTIL,
};

/// Raw trap: `nr` in a7, `a` in a0..a5, result in a0.
#[inline(always)]
pub fn syscall(nr: u64, a: [usize; 6]) -> isize {
    let ret: isize;
    // SAFETY: `ecall` traps to the kernel; every register it writes is declared.
    unsafe {
        asm!(
            "ecall",
            in("a7") nr as usize,
            inlateout("a0") a[0] => ret,
            inlateout("a1") a[1] => _,
            inlateout("a2") a[2] => _,
            inlateout("a3") a[3] => _,
            inlateout("a4") a[4] => _,
            inlateout("a5") a[5] => _,
            lateout("a6") _,
            options(nostack),
        );
    }
    ret
}

/// `SYS_CAP_CLOSE` for a dropped `azos_abi::cap::Cap`.
#[no_mangle]
pub extern "Rust" fn azos_cap_close(raw: u32) {
    syscall(SYS_CAP_CLOSE, [raw as usize, 0, 0, 0, 0, 0]);
}

pub fn exit(code: i32) -> ! {
    syscall(SYS_EXIT, [code as usize, 0, 0, 0, 0, 0]);
    // The kernel does not return to a task that exited.
    loop {}
}

/// Sleep `ms` milliseconds. The deadline is nanoseconds in one word (~4.29 s max). A longer `ms` saturates and does not wrap.
pub fn sleep(ms: u64) {
    let ns = usize::try_from(ms.saturating_mul(1_000_000)).unwrap_or(usize::MAX);
    syscall(SYS_SLEEP_UNTIL, [ns, SLEEP_RELATIVE as usize, 0, 0, 0, 0]);
}

/// Handle of a capability this task already holds. A positive handle, or `NotFound`.
pub fn cap_lookup(kind: u8, resource: u32) -> isize {
    syscall(SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, kind as usize, resource as usize, 0, 0])
}

/// Register-form invoke (`azos_abi::invoke`): words in `a2..a5`, value in `a0`, reply words in `a1..a4` (the inputs, if the op replies none). A `u64` that does not fit is `-EINVAL`, not cut.
#[inline(always)]
pub fn invoke(handle: u32, op: u16, w: [u64; 4]) -> (isize, [u64; 4]) {
    let Some(w) = narrow(w) else { return (einval(), w) };
    let opw = (INVOKE_REGS | op as u64) as usize;
    let ret: isize;
    let (r1, r2, r3, r4): (usize, usize, usize, usize);
    // SAFETY: as `syscall`; the replies land in a1..a4 and are declared written, so the compiler assumes nothing about them across the trap.
    unsafe {
        asm!(
            "ecall",
            in("a7") SYS_INVOKE as usize,
            inlateout("a0") handle as usize => ret,
            inlateout("a1") opw => r1,
            inlateout("a2") w[0] => r2,
            inlateout("a3") w[1] => r3,
            inlateout("a4") w[2] => r4,
            inlateout("a5") w[3] => _,
            lateout("a6") _,
            options(nostack),
        );
    }
    (ret, [r1 as u64, r2 as u64, r3 as u64, r4 as u64])
}

/// Timebase counter: the domain uptime op's two words, joined (`join_words`). Always the trap (no vDSO). Subtracting the low words is right across the wrap.
pub fn uptime_counter() -> u64 {
    let (lo, w) = invoke(DOMAIN_SELF.as_raw(), DOMAIN_UPTIME, [0; 4]);
    join_words(lo as usize as u64, w[0], usize::BITS)
}

/// Write `s` to the console. Nothing is written if this task holds no console.
pub fn print(s: &[u8]) {
    let h = cap_lookup(ty::CONSOLE.raw(), 0);
    if h > 0 {
        invoke(h as u32, LOG_CONSOLE_WRITE, [s.as_ptr() as usize as u64, s.len() as u64, 0, 0]);
    }
}

/// Words in one fast-IPC message. A machine word each, where the 64-bit API carries `u64`.
pub const FAST_IPC_MAX_WORDS: usize = 4;

/// One accepted fast-IPC request. The 64-bit `FastRequest` fields this kernel's tasks do not read (caller TID in a1, moved cap in a6) are absent.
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
        asm!(
            "ecall",
            in("a7") SYS_IPC_ACCEPT as usize,
            inlateout("a0") 0usize => r0,
            inlateout("a1") 0usize => _,
            inlateout("a2") 0usize => r2,
            inlateout("a3") 0usize => r3,
            inlateout("a4") 0usize => r4,
            inlateout("a5") 0usize => r5,
            lateout("a6") _,
            options(nostack),
        );
    }
    request(r0, [r2, r3, r4, r5])
}

/// Reply to `handle` with `words` and accept the next request, in one trap. `Ok(Some)` is that request, `Ok(None)` is a reply with nothing queued, `Err` is a reply that did not go out.
pub fn fast_ipc_reply_accept(
    handle: usize,
    words: [usize; FAST_IPC_MAX_WORDS],
) -> Result<Option<FastRequest>, isize> {
    let (r0, r2, r3, r4, r5): (isize, usize, usize, usize, usize);
    // SAFETY: as `fast_ipc_accept_req`.
    unsafe {
        asm!(
            "ecall",
            in("a7") SYS_IPC_REPLY_ACCEPT as usize,
            inlateout("a0") handle => r0,
            inlateout("a1") 0usize => _,
            inlateout("a2") words[0] => r2,
            inlateout("a3") words[1] => r3,
            inlateout("a4") words[2] => r4,
            inlateout("a5") words[3] => r5,
            lateout("a6") _,
            options(nostack),
        );
    }
    match r0 {
        r if r >= 0 => Ok(request(r0, [r2, r3, r4, r5])),
        -1 => Ok(None),
        e => Err(e),
    }
}

fn request(r0: isize, words: [usize; FAST_IPC_MAX_WORDS]) -> Option<FastRequest> {
    (r0 >= 0).then_some(FastRequest { handle: r0 as usize, words })
}

/// Call `endpoint` with four words. The four reply words, or the kernel's code (`-1` refused or abandoned, `PeerDied`, `Revoked`). Moves no capability.
pub fn fast_ipc_call_ep_status(
    endpoint: u32,
    words: [usize; FAST_IPC_MAX_WORDS],
) -> Result<[usize; FAST_IPC_MAX_WORDS], isize> {
    let (r0, r1, r2, r3): (isize, usize, usize, usize);
    // SAFETY: as `syscall`; the reply comes back in a0..a3.
    unsafe {
        asm!(
            "ecall",
            in("a7") SYS_IPC_CALL as usize,
            inlateout("a0") endpoint as usize => r0,
            inlateout("a1") 0usize => r1,
            inlateout("a2") words[0] => r2,
            inlateout("a3") words[1] => r3,
            inlateout("a4") words[2] => _,
            inlateout("a5") words[3] => _,
            lateout("a6") _,
            options(nostack),
        );
    }
    if r0 < 0 {
        return Err(r0);
    }
    Ok([r0 as usize, r1, r2, r3])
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
        Some(a) => syscall(nr, a),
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
pub(crate) fn invoke_desc(handle: u32, op: u16, desc: &mut azos_abi::ipc_msg::MsgDesc) -> isize {
    let d = desc as *mut azos_abi::ipc_msg::MsgDesc as usize;
    syscall(SYS_INVOKE, [handle as usize, op as usize, d, 0, 0, 0])
}
