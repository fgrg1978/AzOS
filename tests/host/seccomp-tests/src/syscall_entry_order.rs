// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SYSFLOOR: the trap entries answer `getpid`/`yield` before they
//! build a syscall's arguments. These pin that the shortcut cannot run ahead
//! of the filter: `syscall_entry_fast` takes the verdict (`syscall_verdict`)
//! before any `Done`, and each trap entry reaches the dispatcher only through
//! one of the two. Chain E cut 7: the native entries' IPC branch (`FAST`)
//! takes `syscall_verdict` alone, the ordinary entry `syscall_entry_fast`.

const DISPATCH: &str = include_str!("../../../../crates/core/syscall/src/dispatch.rs");
/// The one syscall flow (`crates/core/syscall/src/trap/syscall.rs`) and the kernel's
/// services behind it (`kernel/src/trap/kernel.rs`); each ISA's trap entry
/// only instantiates the flow over its own frame.
const FLOW: &str = include_str!("../../../../crates/core/syscall/src/trap/syscall.rs");
const KERNEL: &str = include_str!("../../../../kernel/src/trap/kernel.rs");
const RV: &str = include_str!("../../../../kernel/src/entry/riscv64/trap.rs");
const ARM: &str = include_str!("../../../../kernel/src/entry/aarch64/trap.rs");
const X86: &str = include_str!("../../../../kernel/src/entry/x86_64/trap.rs");

/// Text of `fn <name>(` up to the next line that is exactly `}`.
fn body<'a>(src: &'a str, sig: &str) -> &'a str {
    let at = src.find(sig).unwrap_or_else(|| panic!("`{sig}` not found"));
    let end = src[at..].find("\n}\n").unwrap_or_else(|| panic!("end of `{sig}` not found"));
    &src[at..at + end]
}

#[test]
fn the_filter_verdict_comes_before_every_shortcut() {
    // The verdict itself: the filter read, and nothing answered.
    let v = body(DISPATCH, "pub fn syscall_verdict(");
    assert!(v.contains("current_syscall_verdict(num)"), "syscall_verdict takes no filter verdict");
    assert!(!v.contains("SyscallEntry::Done("), "syscall_verdict answers a call");
    // The register-only answers live in one function, called only after
    // the verdict, from `syscall_entry_fast` alone.
    let r = body(DISPATCH, "fn syscall_register_only(");
    for done in ["SyscallEntry::Done(sys_getpid())", "SyscallEntry::Done(sys_yield())"] {
        assert!(r.contains(done), "`{done}` is not answered in syscall_register_only");
        assert_eq!(DISPATCH.matches(done).count(), 1, "`{done}` is answered somewhere else too");
    }
    let b = body(DISPATCH, "pub fn syscall_entry_fast(");
    let verdict = b.find("syscall_verdict(num)").expect("no filter verdict");
    let shortcut = b.find("syscall_register_only(num)").expect("no register-only calls");
    assert!(verdict < shortcut, "the register-only calls are answered before the filter verdict");
    assert_eq!(DISPATCH.matches("syscall_register_only(num)").count(), 1,
        "syscall_register_only is called from somewhere else");
    // `syscall_dispatch_out` (aarch64 personality callers, host shims) is
    // the same two halves, filter first.
    let out = body(DISPATCH, "pub fn syscall_dispatch_out(");
    let fast = out.find("syscall_entry_fast(num)").expect("dispatch_out skips the filter");
    let checked = out.find("syscall_dispatch_checked(").expect("dispatch_out does not dispatch");
    assert!(fast < checked);
}

#[test]
fn each_trap_entry_dispatches_only_what_the_filter_returned() {
    // The flow: the filter's verdict, then the prologue (tracepoint and
    // counter), and only then the call: the register-only answers
    // (`getpid`, `yield`) RUN when asked for, after the prologue.
    let b = body(FLOW, "pub fn enter<");
    let verdict = b.find("S::verdict(num)").expect("the flow does not run the filter");
    let kind = b.find("let kind = S::kind(&entry)").expect("the flow does not read the verdict");
    let matched = b.find("prologue::<S, F>(frame, num, kind)").expect("the flow has no prologue");
    let shortcut = b.find("S::shortcut(num)").expect("the flow has no register-only shortcut");
    assert!(verdict < kind && kind < matched && matched < shortcut,
        "a call is answered or dispatched before the verdict and the prologue");
    assert_eq!(b.matches("S::shortcut(num)").count(), 1, "the shortcut is asked from somewhere else too");
    // The verdict is `syscall_verdict` and nothing else, so nothing is
    // answered inside it; the shortcut is the one function that answers.
    assert_eq!(KERNEL.matches("azos_syscall::syscall_verdict(num)").count(), 1);
    assert_eq!(KERNEL.matches("azos_syscall::syscall_register_only(num)").count(), 1);
    assert!(!KERNEL.contains("syscall_entry_fast("), "the filter and the shortcut are one call again");
    // The slow half is reached with the `entry` the filter gave; the fast
    // path only for a native entry, in both places that try it.
    assert_eq!(KERNEL.matches("syscall_dispatch_checked(").count(), 1,
        "one call to syscall_dispatch_checked, inside the out-of-line slow path");
    assert!(KERNEL.contains("syscall_dispatch_checked(entry, num,"), "syscall_dispatch_checked is not handed the filter's entry");
    assert!(!KERNEL.contains("syscall_dispatch_out("), "a second, unfiltered-shape dispatch is back");
    assert!(!KERNEL.contains("dispatch_slow("), "dispatch_slow called around the filter");
    let tries = KERNEL.matches("azos_syscall::fastpath::entry(").count();
    let guarded = KERNEL.matches("azos_syscall::fastpath::wants(num) && matches!(entry, SyscallEntry::Native)").count();
    assert_eq!(tries, guarded, "the fast path is tried for an entry the filter did not call native");
    // Each ISA reaches a syscall only through the flow, never around it.
    for (name, src) in [("riscv64", RV), ("aarch64", ARM), ("x86_64", X86)] {
        assert!(src.contains("azos_syscall::trap::syscall::enter::<Kernel, TrapFrame, FAST>(frame)"),
            "{name}: the native entries do not go through the flow");
        for around in ["syscall_entry_fast(", "syscall_verdict(", "syscall_dispatch_checked(", "fastpath::entry(", "dispatch_slow("] {
            assert!(!src.contains(around), "{name}: `{around}` is called around the flow");
        }
    }
}
