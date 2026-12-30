// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The trap lives in `azos_rt_core` and nowhere else: libsys and stdrt call it, neither carries a copy.
//! The `sysabi` gate rows hold the register discipline of the one trap.

const LIBSYS: &str = include_str!("../../../../crates/core/libsys/src/lib.rs");
const STDRT: &str = include_str!("../../../../crates/core/stdrt/src/sys.rs");
const TRAP: &str = include_str!("../../../../crates/core/rt-core/src/trap.rs");

fn code(src: &str) -> impl Iterator<Item = &str> {
    src.lines().filter(|l| !l.trim_start().starts_with("//"))
}

/// A source that defines a trap of its own: a `syscallN` or `invoke` body.
fn defines_trap(src: &str) -> bool {
    code(src).any(|l| l.contains("fn syscall") || l.contains("fn invoke("))
}

#[test]
fn stdrt_traps_through_rt_core() {
    assert!(!defines_trap(STDRT));
    assert!(!code(STDRT).any(|l| l.contains("asm!(")));
    assert!(code(STDRT).any(|l| l.contains("pub use azos_rt_core::{invoke, syscall6, trap};")));
}

#[test]
fn libsys_traps_through_rt_core() {
    assert!(!defines_trap(LIBSYS));
    assert!(code(LIBSYS).any(|l| l.contains("use azos_rt_core::{syscall0, ")));
    assert!(code(LIBSYS).any(|l| l.contains("syscall_replies};")));
    assert!(code(LIBSYS).any(|l| l.contains("pub use azos_rt_core::invoke;")));
    assert!(traps(LIBSYS).is_empty());
}

/// The one safe trap is for a call that names no register: any other number does not compile.
#[test]
fn safe_trap_takes_no_arguments() {
    let body = TRAP.split_once("pub fn syscall0<const NR: u64>()").expect("the safe trap").1;
    let first = body.lines().nth(1).unwrap().trim();
    assert!(first.starts_with("const { assert!(args_named(NR, &[0; 6], u64::BITS) == 0"), "{first}");
}

/// **Canary.** The check discriminates: a copied `syscall6` or `invoke` is noticed.
#[test]
fn a_copied_trap_is_noticed() {
    assert!(defines_trap("pub unsafe fn syscall6(nr: u64) -> isize {"));
    assert!(defines_trap("pub fn invoke(handle: u32) {"));
    assert!(!defines_trap("pub fn invoke_values(handle: u32) {"));
}

/// Sources with their own vDSO entry assembly.
const STUBS: &[(&str, &str)] = &[
    ("rt-core", TRAP),
    ("lxrt", include_str!("../../../../userspace/services/lxrt/src/main.rs")),
    ("hello", include_str!("../../../../userspace/tests/hello/src/main.rs")),
    ("syscall_test", include_str!("../../../../userspace/tests/syscall_test/src/main.rs")),
    ("ipctest", include_str!("../../../../userspace/tests/ipctest/src/main.rs")),
    ("abichild fork riscv64", include_str!("../../../../userspace/tests/abichild/src/riscv64_linux_fork.rs")),
    ("abichild fork aarch64", include_str!("../../../../userspace/tests/abichild/src/aarch64_linux_fork.rs")),
    ("abichild fork x86_64", include_str!("../../../../userspace/tests/abichild/src/x86_64_linux_fork.rs")),
    ("abitest fpu", include_str!("../../../../userspace/tests/abitest/src/fpu.rs")),
    ("abitest process", include_str!("../../../../userspace/tests/abitest/src/process.rs")),
];

/// The `asm!` blocks of `src` that enter the kernel through the vDSO, without comments or whitespace.
fn traps(src: &str) -> Vec<String> {
    let code: String = src.lines().map(|l| l.split("//").next().unwrap()).collect();
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let block = |rest: &str| {
        let mut depth = 1usize;
        let end = rest.bytes().position(|c| {
            match c {
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
            depth == 0
        });
        rest[..end.expect("unbalanced parentheses")].to_string()
    };
    code.split("asm!(").skip(1).map(block).filter(|b| b.contains("syscall_entry(")).collect()
}

/// The argument registers a trap block does not load. The kernel refuses a call that leaves junk in one.
fn unloaded(block: &str) -> Vec<&'static str> {
    let regs = if block.contains("(\"a7\")") {
        ["a0", "a1", "a2", "a3", "a4", "a5"]
    } else if block.contains("(\"x8\")") {
        ["x0", "x1", "x2", "x3", "x4", "x5"]
    } else {
        ["rdi", "rsi", "rdx", "r10", "r8", "r9"]
    };
    let loads = |r: &str| ["in", "inout", "inlateout"].iter().any(|op| block.contains(&format!("{op}(\"{r}\")")));
    regs.into_iter().filter(|r| !loads(r)).collect()
}

/// Mutant `libsys-accept-junk-register`. An exit is the one call the kernel takes with any register set.
#[test]
fn stubs_load_every_argument_register() {
    for (name, src) in STUBS {
        let blocks = traps(src);
        assert!(!blocks.is_empty(), "{name}: no trap block read");
        for b in blocks.iter().filter(|b| !b.contains("syscall_entry(SYS_EXIT)")) {
            assert!(unloaded(b).is_empty(), "{name}: {:?} not loaded in {b}", unloaded(b));
        }
    }
}

#[test]
fn ipc_keeps_reply_register_order() {
    let blocks = traps(TRAP);
    for regs in [
        ["a1", "a2", "a3", "a4", "a5", "a6"],
        ["x1", "x2", "x3", "x4", "x5", "x6"],
        ["rdx", "rsi", "rdi", "r8", "r9", "r10"],
    ] {
        let block = blocks.iter().find(|b| b.contains("=>r1,") && b.contains(&format!("(\"{}\")", regs[5])))
            .expect("replying trap");
        for (i, reg) in regs.iter().enumerate() {
            let at = block.find(&format!("(\"{reg}\")")).expect("reply register");
            let operand = block[at..].split(',').next().unwrap();
            let word = format!("r{}", i + 1);
            assert!(operand.ends_with(word.as_str()), "{operand} should carry {word}");
        }
    }
    assert!(LIBSYS.contains("syscall_replies(SYS_IPC_CALL, [endpoint as u64, 0, w0, w1, w2, w3])"));
    assert!(LIBSYS.contains("syscall_registers(SYS_IPC_ACCEPT, [0; 6])"));
    assert!(LIBSYS.contains("syscall_registers(SYS_IPC_REPLY_ACCEPT, [handle, 0, w0, w1, w2, w3])"));
    assert_eq!(LIBSYS.matches("let (ret, [endpoint, w0, w1, w2, w3, moved])").count(), 2);
}

/// The stubs that trap with no vDSO entry of their own, beside [`STUBS`].
const RAW_STUBS: &[(&str, &str)] = &[
    ("libsys rv32", include_str!("../../../../crates/core/libsys/src/rv32.rs")),
    ("captest", include_str!("../../../../userspace/tests/captest/src/main.rs")),
    ("abitest syscall_entry", include_str!("../../../../userspace/tests/abitest/src/syscall_entry.rs")),
];

/// **Every stub declares the floating-point and vector registers a call may change**: it is written with
/// `syscall_asm!`, or it is a probe that names the whole file itself. A call that does not come back needs none.
/// Mutant `libsys-stub-hides-fp`.
#[test]
fn stubs_declare_the_fp_registers() {
    for (name, src) in STUBS.iter().chain(RAW_STUBS) {
        let code: String = src.lines().map(|l| l.split("//").next().unwrap()).collect();
        let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        let mut seen = 0;
        for (at, _) in code.match_indices("asm!(") {
            let open = at + "asm!(".len();
            let mut depth = 1usize;
            let len = code[open..].bytes().position(|c| {
                depth = match c {
                    b'(' => depth + 1,
                    b')' => depth - 1,
                    _ => depth,
                };
                depth == 0
            });
            let block = &code[open..open + len.expect("unbalanced parentheses")];
            let traps = ["syscall_entry(", "\"ecall\"", "\"svc#0\"", "\"syscall\"", "\"jalra6\"", "\"blrx6\"", "\"jmpr11\""];
            let whole_file = |r: &str, last: u32| (0..=last).all(|i| block.contains(&format!("out(\"{r}{i}\")_")));
            if code[..at].ends_with("global_") || block.contains("noreturn") || !traps.iter().any(|t| block.contains(t)) {
                continue;
            }
            seen += 1;
            assert!(
                code[..at].ends_with("azos_abi::syscall_") || whole_file("v", 31) || whole_file("xmm", 15),
                "{name}: a call hides the floating-point registers it changes: {block}"
            );
        }
        assert!(seen > 0, "{name}: no call read");
    }
}
