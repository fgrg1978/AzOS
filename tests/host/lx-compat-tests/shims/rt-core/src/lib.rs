// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_rt_core`. The trap calls take their answer from a queue the test fills and record the number and the six words they were given; the kernel's rule that a call leaves no unnamed word set holds here too.
//! The identity cache and the pipe ends are the shipped files.

use std::cell::RefCell;
use std::collections::VecDeque;

use azos_abi::invoke::INVOKE_REGS;
use azos_abi::syscall_nr::SYS_INVOKE;

#[path = "../../../../../../crates/core/rt-core/src/identity.rs"]
pub mod identity;
#[path = "../../../../../../crates/core/rt-core/src/pipe_end.rs"]
pub mod pipe_end;

#[path = "../../../../../../crates/core/rt-core/src/checked.rs"]
mod checked;
pub use checked::{invoke_args, invoke_name, invoke_reads, invoke_values, invoke_writes, Name};

/// One trap: the number and the six argument words.
pub type Call = (u64, [u64; 6]);

#[derive(Default)]
struct Kernel {
    calls: Vec<Call>,
    answers: VecDeque<isize>,
    reply: Option<[u64; 4]>,
}

thread_local! {
    static K: RefCell<Kernel> = RefCell::new(Kernel::default());
}

/// A fresh kernel answering `answers` in order.
pub fn kernel(answers: &[isize]) {
    K.with(|k| *k.borrow_mut() = Kernel { answers: answers.iter().copied().collect(), ..Kernel::default() });
}

/// The reply words of the next `invoke` (the words it was given when none).
pub fn reply_with(words: [u64; 4]) {
    K.with(|k| k.borrow_mut().reply = Some(words));
}

/// The traps since the last call, oldest first.
pub fn calls() -> Vec<Call> {
    K.with(|k| core::mem::take(&mut k.borrow_mut().calls))
}

fn trap(nr: u64, a: [u64; 6]) -> isize {
    assert!(azos_abi::syscall_nr::unused_args_zero(nr, &a, 64), "call {nr} with {a:x?}");
    if nr == SYS_INVOKE {
        let mut w = [0u64; azos_abi::ipc_msg::MSG_WORDS_MAX];
        w[..4].copy_from_slice(&a[2..6]);
        assert!(azos_abi::invoke::unused_words_zero(a[1] as u16, &w), "op {:#x} with {w:x?}", a[1]);
    }
    K.with(|k| {
        let mut k = k.borrow_mut();
        k.calls.push((nr, a));
        k.answers.pop_front().expect("a trap the test queued no answer for")
    })
}

pub fn syscall0<const NR: u64>() -> isize {
    const { assert!(azos_abi::syscall_nr::args_named(NR, &[0; 6], 64) == 0) };
    trap(NR, [0; 6])
}
pub unsafe fn syscall1(nr: u64, a0: u64) -> isize {
    trap(nr, [a0, 0, 0, 0, 0, 0])
}
pub unsafe fn syscall2(nr: u64, a0: u64, a1: u64) -> isize {
    trap(nr, [a0, a1, 0, 0, 0, 0])
}
pub unsafe fn syscall3(nr: u64, a0: u64, a1: u64, a2: u64) -> isize {
    trap(nr, [a0, a1, a2, 0, 0, 0])
}
pub unsafe fn syscall5(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> isize {
    trap(nr, [a0, a1, a2, a3, a4, 0])
}

/// The register form of `invoke`: the op word carries `INVOKE_REGS` as it does on the target.
pub unsafe fn invoke(handle: azos_abi::cap::HandleWord, op: u16, w: [u64; 4]) -> (isize, [u64; 4]) {
    let r = trap(SYS_INVOKE, [handle as u64, op as u64 | INVOKE_REGS, w[0], w[1], w[2], w[3]]);
    (r, K.with(|k| k.borrow_mut().reply.take()).unwrap_or(w))
}
