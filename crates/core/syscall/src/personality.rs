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

/// What a spawn's request hands the child: its strings, its working
/// directory, the startup block's flags and its roles.
pub struct Startup<'a> {
    pub argv: &'a [u8],
    pub argc: usize,
    pub env: &'a [u8],
    pub envc: usize,
    pub cwd: &'a [u8],
    pub flags: u32,
    pub roles: &'a [azos_abi::ushell::RoleEntry; azos_abi::ushell::STARTUP_ROLES],
}

/// What starting a task asks of its personality.
pub(crate) trait Hooks {
    /// Does a ring-3 runtime of this personality host its tasks on this
    /// build? The spawn maps it into the child (`azos_sched::foreign`).
    fn runtime() -> bool;
    /// A spawned child, before it runs: its personality's state for it.
    /// `false` refuses the spawn.
    fn on_spawn(child: &azos_sched::spawn::SpawnPrepared, row: &str, exe: &[u8]) -> bool;
    /// The child's initial stack in this personality's layout, from the
    /// request `st` (`None`: a spawn with no request, whose program is given
    /// only its image's name `name`). `None`: the native layout, which the
    /// caller writes; `Some(false)`: it did not fit, the spawn is refused.
    fn exec_layout(child: &mut azos_sched::spawn::SpawnPrepared, st: Option<&Startup<'_>>, name: &[u8]) -> Option<bool>;
}

impl Hooks for Native {
    #[inline(always)]
    fn runtime() -> bool {
        false
    }
    #[inline(always)]
    fn on_spawn(_: &azos_sched::spawn::SpawnPrepared, _: &str, _: &[u8]) -> bool {
        true
    }
    #[inline(always)]
    fn exec_layout(_: &mut azos_sched::spawn::SpawnPrepared, _: Option<&Startup<'_>>, _: &[u8]) -> Option<bool> {
        None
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
    /// Is personality `id` hosted by a ring-3 runtime on this build?
    pub(crate) fn runtime[id]() -> bool = runtime() else false;
    /// Personality `id`'s state for a spawned child; `false` refuses it.
    pub(crate) fn on_spawn[id](child: &azos_sched::spawn::SpawnPrepared, row: &str, exe: &[u8]) -> bool
        = on_spawn(child, row, exe) else false;
    /// The child's initial stack in personality `id`'s layout, `None` for the
    /// native one.
    pub(crate) fn exec_layout[id](
        child: &mut azos_sched::spawn::SpawnPrepared, st: Option<&Startup<'_>>, name: &[u8],
    ) -> Option<bool> = exec_layout(child, st, name) else None;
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

/// [`zero_word`] for the current task, by the personality whose kernel arm
/// answers its word-0 calls (`current_dispatch_personality`: a hosted
/// task's is native). Out of line, and the id read here rather than carried
/// by the verdict, so the native entry keeps its shape and the dispatch
/// that calls it is inlined into the trap path.
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(crate) fn zero_word_current(
    num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64,
    sepc: u64, user_sp: u64, regs: &azos_sched::UserRegs, out: &mut SyscallOut,
) -> i64 {
    let id = PersonalityId(azos_sched::scheduler::current_dispatch_personality());
    zero_word(id, num, a0, a1, a2, a3, a4, a5, sepc, user_sp, regs, out)
}
