// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The personalities this build enables, in one list, and the calls routed
//! by the task's personality through it (`azos_personality::personalities!`:
//! a generated `match`, native first; a personality Kconfig leaves off has
//! no arm, no type and no code).
//!
//! A native task's call never comes here: its filter word is not 0, and the
//! native path is the dispatch's. What does come here is a call whose word
//! is 0 and that the foreign-ABI family did not reflect.

use azos_abi::error::Status;
use azos_personality::{Native, Personality, PersonalityId};

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
use crate::SyscallOut;

const _: () = assert!(azos_sched::task::ABI_NATIVE == PersonalityId::NATIVE.0);
#[cfg(feature = "personality-linux")]
const _: () = assert!(azos_sched::task::ABI_LINUX == PersonalityId::LINUX.0);
const _: () = {
    let mut i = 0;
    while i < PersonalityId::KNOWN.len() {
        assert!(PersonalityId::KNOWN[i].1 .0 & azos_sched::task::ABI_HOSTED == 0, "an id takes the hosted bit");
        i += 1;
    }
};

/// A call whose filter word was 0, in the personality's own terms.
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub(crate) trait ZeroWord {
    #[allow(clippy::too_many_arguments)]
    fn zero_word(
        num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64,
        sepc: u64, user_sp: u64, regs: &azos_sched::UserRegs, out: &mut SyscallOut,
    ) -> i64;
}

/// A native call with no word published (no task current, a word not
/// published yet): judged by the slot's own filter. A task hosted by the
/// ring-3 runtime never gets here (its entry word is the runtime's or the
/// native one): a word-0 trap of one is a breach, not a native call under a
/// foreign number.
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
impl ZeroWord for Native {
    #[inline(always)]
    fn zero_word(
        num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64,
        sepc: u64, user_sp: u64, regs: &azos_sched::UserRegs, out: &mut SyscallOut,
    ) -> i64 {
        if azos_sched::scheduler::current_is_foreign() {
            crate::handlers::seccomp_deny_kill(num)
        }
        crate::dispatch::zero_word_native(
            azos_sched::scheduler::zero_word_native_verdict(num), num, a0, a1, a2, a3, a4, a5, sepc, user_sp, regs, out,
        )
    }
}

azos_personality::personalities! {
    [Native, #[cfg(feature = "personality-linux")] crate::linux::Linux]
    /// The call of a task whose filter word was 0, by its personality `id`.
    #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn zero_word[id](
        num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64,
        sepc: u64, user_sp: u64, regs: &azos_sched::UserRegs, out: &mut SyscallOut,
    ) -> i64 = zero_word(num, a0, a1, a2, a3, a4, a5, sepc, user_sp, regs, out)
        else <Native as ZeroWord>::zero_word(num, a0, a1, a2, a3, a4, a5, sepc, user_sp, regs, out);
    /// Status `s` as personality `id`'s return word.
    pub fn encode_status[id](s: Status) -> i64 = encode_status(s) else Native::encode_status(s);
}

/// `Denied` as the current task's personality answers it: what a call gets
/// when the prologue refused it. A hosted task's program gets its
/// personality's word, its runtime the native one
/// (`azos_sched::scheduler::current_refusal_personality`). Out of line, so
/// the native path keeps its shape.
#[inline(never)]
pub fn refused() -> i64 {
    encode_status(PersonalityId(azos_sched::scheduler::current_refusal_personality()), Status::Denied)
}

/// [`zero_word`] out of line, so the dispatch that calls it keeps its size
/// and is inlined into the trap path. `id` is the verdict's: the
/// personality of the task the word belongs to.
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(crate) fn zero_word_out(
    id: PersonalityId,
    num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64,
    sepc: u64, user_sp: u64, regs: &azos_sched::UserRegs, out: &mut SyscallOut,
) -> i64 {
    zero_word(id, num, a0, a1, a2, a3, a4, a5, sepc, user_sp, regs, out)
}
