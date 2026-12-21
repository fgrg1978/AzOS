// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One function per number. Inlining every arm into one `match` made an arm's cost depend on the others.
//! [`syscall_table!`] evaluates that `match` once per number, so the first matching arm still wins and an unreachable arm is still an error. Eight arguments stay in registers on riscv64 (`a0..a7`) and aarch64 (`x0..x7`).

/// What a handler receives besides `num` and `a0..a5`: the trapping PC and
/// user stack pointer and the saved user registers (read by fork only), and
/// the extra output registers (`SyscallOut` in the kernel).
pub struct SysCtx<'a, R, O> {
    pub sepc: u64,
    pub user_sp: u64,
    pub regs: &'a R,
    pub out: &'a mut O,
}

/// One entry of the table: `(num, a0, a1, a2, a3, a4, a5, ctx)`.
pub type SyscallFn<R, O> = fn(u64, u64, u64, u64, u64, u64, u64, &mut SysCtx<'_, R, O>) -> i64;

/// The answer to a syscall number this kernel does not serve: one past the
/// table, unassigned, or a call this build leaves out. `Unsupported`, so a
/// program built against a newer minor tells it from a malformed call.
/// Canary `syscall-unknown-number-canary`: `-1`.
pub const UNKNOWN_CALL: i64 = if cfg!(feature = "syscall-unknown-number-canary") {
    -1
} else {
    azos_abi::error::Status::Unsupported.to_syscall_ret()
};

/// Build a `[SyscallFn<R, O>; LEN]` from `match` arms. See the module doc.
///
/// ```ignore
/// static TABLE: [SyscallFn<Regs, Out>; 16] = syscall_table!(16, Regs, Out;
///     |num, a0, a1, a2, a3, a4, a5, sepc, user_sp, regs, out| {
///         3 => f(a0),
///         4 | 5 => g(num, out),
///         _ => -1,
///     });
/// ```
///
/// Numbers `>= LEN` have no entry: the caller answers them itself.
macro_rules! syscall_table {
    (
        $len:expr, $regs_ty:ty, $out_ty:ty;
        |$num:ident, $a0:ident, $a1:ident, $a2:ident, $a3:ident, $a4:ident, $a5:ident,
         $sepc:ident, $user_sp:ident, $regs:ident, $out:ident| {
            $( $(#[$attr:meta])* $pat:pat => $body:expr, )*
        }
    ) => {{
        fn unset(
            _: u64, _: u64, _: u64, _: u64, _: u64, _: u64, _: u64,
            _: &mut $crate::syscall_table::SysCtx<'_, $regs_ty, $out_ty>,
        ) -> i64 {
            -1
        }
        let mut table: [$crate::syscall_table::SyscallFn<$regs_ty, $out_ty>; $len] = [unset; $len];
        let mut i = 0;
        while i < $len {
            table[i] = match i as u64 {
                $(
                    $(#[$attr])*
                    $pat => {
                        #[allow(unused_variables, reason = "the macro binds every register; an arm reads few of them")]
                        fn arm(
                            $num: u64,
                            $a0: u64, $a1: u64, $a2: u64, $a3: u64, $a4: u64, $a5: u64,
                            ctx: &mut $crate::syscall_table::SysCtx<'_, $regs_ty, $out_ty>,
                        ) -> i64 {
                            let $sepc: u64 = ctx.sepc;
                            let $user_sp: u64 = ctx.user_sp;
                            let $regs: &$regs_ty = ctx.regs;
                            let $out: &mut $out_ty = &mut *ctx.out;
                            $body
                        }
                        arm
                    }
                )*
            };
            i += 1;
        }
        table
    }};
}
pub(crate) use syscall_table;
