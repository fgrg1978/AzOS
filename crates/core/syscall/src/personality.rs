// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Only unreflected word-0 calls reach this path. Published native words use the fast dispatch path.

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
    #[allow(clippy::too_many_arguments, reason = "one parameter per syscall register")]
    fn zero_word(
        num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64,
        sepc: u64, user_sp: u64, regs: &azos_sched::UserRegs, out: &mut SyscallOut,
    ) -> i64;
}

/// Use the slot filter if no native word has been published (including when there is no current task).
/// A hosted task's word-0 trap is an ABI breach.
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

/// Startup data supplied to a child.
pub struct Startup<'a> {
    pub argv: &'a [u8],
    pub argc: u32,
    pub pers: &'a [u8],
    pub console: bool,
    pub flags: u32,
    pub roles: &'a [azos_abi::ushell::RoleEntry],
}

/// What starting a task asks of its personality.
pub(crate) trait Hooks {
    /// If true, spawn maps the personality's ring-3 runtime into the child.
    fn runtime() -> bool;
    /// Prepare personality state before the child runs; `false` refuses the spawn.
    fn on_spawn(child: &azos_sched::spawn::SpawnPrepared, row: &str, exe: &[u8]) -> bool;
    /// `st == None` supplies only the image name. A `None` result leaves the native layout to the caller.
    /// `Some(false)` refuses the spawn if the personality cannot prepare its stack.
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

// List native first. A Kconfig-disabled personality contributes no dispatch arm or code.
azos_personality::personalities! {
    [Native, #[cfg(feature = "personality-linux")] crate::linux::Linux]
    /// The call of a task whose filter word was 0, by its personality `id`.
    #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
    #[allow(clippy::too_many_arguments, reason = "one parameter per syscall register")]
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
    /// A `None` result leaves the native stack layout to the caller. `Some(false)` refuses the spawn.
    pub(crate) fn exec_layout[id](
        child: &mut azos_sched::spawn::SpawnPrepared, st: Option<&Startup<'_>>, name: &[u8],
    ) -> Option<bool> = exec_layout(child, st, name) else None;
}

/// Does the row named `row` run native images? A name no row has counts as native.
pub fn row_is_native(row: &str) -> bool {
    azos_topology::get().is_none_or(|t| t.abi_of(row.as_bytes()) == PersonalityId::NATIVE)
}

/// Encode prologue refusals for the hosted program's ABI or the native ABI for its runtime.
/// Keep the helper out of line to preserve the native fast path.
#[inline(never)]
pub fn refused() -> i64 {
    encode_status(PersonalityId(azos_sched::scheduler::current_refusal_personality()), Status::Denied)
}

/// Hosted tasks use the native kernel arm. Read the personality out of line so native trap dispatch can stay inlined.
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
#[allow(clippy::too_many_arguments, reason = "one parameter per syscall register")]
#[inline(never)]
pub(crate) fn zero_word_current(
    num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64,
    sepc: u64, user_sp: u64, regs: &azos_sched::UserRegs, out: &mut SyscallOut,
) -> i64 {
    let id = PersonalityId(azos_sched::scheduler::current_dispatch_personality());
    zero_word(id, num, a0, a1, a2, a3, a4, a5, sepc, user_sp, regs, out)
}
