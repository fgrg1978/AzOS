// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The x86_64 ring-3 return paths, pinned on the shipped sources: nothing here
//! runs the asm, each test fails on the shape that had the defect.

use std::path::Path;

fn code(rel: &str, comment: &str) -> Vec<String> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").join(rel);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("{rel}: {e}"))
        .lines()
        .map(|l| l.split(comment).next().unwrap_or("").trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

fn span(lines: &[String], from: &str, to: &str) -> Vec<String> {
    let a = lines.iter().position(|l| l == from).unwrap_or_else(|| panic!("`{from}` is gone"));
    let n = lines[a + 1..].iter().position(|l| l.starts_with(to)).unwrap_or_else(|| panic!("no `{to}` after `{from}`"));
    lines[a..a + 1 + n].to_vec()
}

fn at(lines: &[String], what: &str) -> usize {
    lines.iter().position(|l| l.contains(what)).unwrap_or_else(|| panic!("no `{what}` in {lines:?}"))
}

const TRAP: &str = "kernel/src/entry/x86_64/asm/trap_entry.S";

/// A `iretq` to ring 3 with a non-canonical RIP faults in ring 0 on the user GS.
/// There is one such `iretq`, it is named, and `trap_common` turns a #GP at it into a ring-3 #GP.
/// Canary: drop the compare or the frame move and the test fails.
#[test]
fn faulting_iretq_is_ring3_fault() {
    let asm = code(TRAP, "//");
    let tail = span(&asm, "iret_user_tail:", "ret_kernel:");
    assert_eq!(tail.iter().filter(|l| *l == "iretq").count(), 1, "{tail:?}");
    assert!(at(&tail, "swapgs") < at(&tail, "iret_user_site:"), "the site must follow the swapgs: {tail:?}");
    assert_eq!(tail[at(&tail, "iret_user_site:") + 1], "iretq");

    let common = span(&asm, "trap_common:", "subq $TF_VECTOR, %rsp");
    let ring3 = at(&common, "testb $3, 24(%rsp)");
    let vec = at(&common, "cmpq $GP_VEC, (%rsp)");
    let site = at(&common, "leaq iret_user_site(%rip)");
    let mv = at(&common, "movq 40(%rsp), %rsp");
    let sw = at(&common, "2:  swapgs");
    assert!(ring3 < vec && vec < site && site < mv && mv < sw, "order: {common:?}");
    assert_eq!(common[mv + 1..mv + 3], ["pushq $0".to_string(), "pushq $GP_VEC".to_string()], "{common:?}");
}

/// The lean syscall return has no `iretq` of its own: its fallback (a rebuilt or non-canonical frame) joins the checked one.
#[test]
fn lean_sysret_shares_checked_iretq() {
    let asm = code(TRAP, "//");
    let ret = span(&asm, "syscall_return:", ".if IPC_FAST_ENTRY");
    assert!(!ret.iter().any(|l| l == "iretq"), "a second user iretq: {ret:?}");
    assert_eq!(ret[ret.len() - 1], "jmp iret_user_tail", "{ret:?}");
}

/// NMI and #MC return through `ist_common`: every return clears the CPU buffers, whatever it interrupted
/// (an NMI between a normal exit's clear and its `sysret` returns to the kernel, then to ring 3 with refilled buffers).
#[test]
fn ist_return_ring3_runs_verw() {
    let asm = code(TRAP, "//");
    let ist = span(&asm, "ist_common:", "syscall_entry:");
    let end = ist.iter().rposition(|l| l == "iretq").expect("ist_common's iretq");
    let verw = at(&ist, "VERW_ON_EXIT");
    assert!(verw < end, "VERW after the last step before iretq: {ist:?}");
    assert!(!ist.iter().any(|l| l.starts_with("testb")), "VERW must not be limited to a ring-3 frame: {ist:?}");
    assert!(at(&ist, "addq $TF_RIP, %rsp") < verw, "{ist:?}");
}

/// A same-root switch still honours flush word 2 (rollover, skipped shootdown, untracked space), as riscv64 and aarch64 do.
#[test]
fn same_root_switch_reads_flush() {
    let asm = code("kernel/src/entry/x86_64/asm/context_switch.S", "//");
    let eq = span(&asm, "cmpq %rdx, %r8", "ctx_pt_switch:");
    assert_eq!(eq[1], "jne ctx_pt_switch", "{eq:?}");
    assert!(at(&eq, "AZOS_TLB_SWITCH_FLUSH") < at(&eq, "movq %rdx, %cr3"), "{eq:?}");
    assert!(eq.iter().any(|l| l == "cmpq $2, (%r10,%r9,8)"), "{eq:?}");
    assert!(!eq.iter().any(|l| l.contains("btsq")), "a reload with bit 63 set would not flush: {eq:?}");
}

/// A fork child's rcx and r11 are the syscall's RIP and RFLAGS, not the stale slots of a lean frame.
#[test]
fn child_rcx_r11_from_frame() {
    let rs = code("kernel/src/entry/x86_64/trap.rs", "//").join("\n");
    let f = &rs[rs.find("fn with_user_regs").expect("with_user_regs")..];
    let f = &f[..f.find("r.rsp = self.rsp").expect("the rsp copy")];
    assert!(f.contains("self.vector == idt::SYSCALL_VECTOR"), "{f}");
    assert!(f.contains("r.gpr[gpr::RCX] = self.rip") && f.contains("r.gpr[gpr::R11] = self.rflags"), "{f}");
}

/// No ring-3 value stays in a register across the call into Rust: every GPR but rdi (the frame) is zeroed, after the frame save, on every entry.
/// Canary: drop one `xorl` or one CLEAR_REGS and a test fails.
#[test]
fn every_entry_clears_user_registers() {
    let asm = code(TRAP, "//");
    let m = span(&asm, ".macro CLEAR_REGS", ".endm");
    for r in ["eax", "ebx", "ecx", "edx", "esi", "ebp", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"] {
        assert!(m.iter().any(|l| l == &format!("xorl %{r}, %{r}")), "CLEAR_REGS leaves {r}: {m:?}");
    }
    assert!(!m.iter().any(|l| l.contains("rdi") || l.contains("edi") || l.contains("rsp")), "{m:?}");

    let common = span(&asm, "trap_common:", "trap_irq_here:");
    assert!(at(&common, "SAVE_REGS") < at(&common, "movq %rsp, %rdi") && at(&common, "movq %rsp, %rdi") < at(&common, "CLEAR_REGS"));
    assert!(at(&common, "CLEAR_REGS") < at(&common, "call x86_64_trap_entry"), "{common:?}");

    let ist = span(&asm, "ist_common:", "syscall_entry:");
    assert!(at(&ist, "CLEAR_REGS") < at(&ist, "call x86_64_trap_entry"), "{ist:?}");

    let sys = span(&asm, "syscall_entry:", "syscall_return:");
    let calls: Vec<usize> = sys.iter().enumerate().filter(|(_, l)| l.starts_with("call ")).map(|(i, _)| i).collect();
    assert_eq!(calls.len(), 2, "native syscall and the full trap entry: {sys:?}");
    for c in calls {
        assert!(sys[..c].iter().rposition(|l| l == "CLEAR_REGS").is_some_and(|k| !sys[k..c].iter().any(|l| l.contains("SAVE_REGS"))),
            "a call into Rust with no CLEAR_REGS before it: {sys:?}");
    }
    let fast = span(&asm, ".Lsyscall_fast_ipc:", "jmp syscall_return");
    assert_eq!(fast[1], "CLEAR_REGS", "{fast:?}");
}

/// The BHB-clearing loop runs on syscall entry after the frame is saved (it clobbers rax, ecx and r11) and before the fast-IPC test that reads rax,
/// guarded by the BHB bytes of the boot's X86_USER_MIT word, which also hold its inner (byte 1) and outer (byte 2) counts.
#[test]
fn syscall_entry_clears_branch_history() {
    let asm = code(TRAP, "//");
    let sys = span(&asm, "syscall_entry:", "syscall_return:");
    let save = at(&sys, "SAVE_REGS_SYSCALL");
    let bhb = at(&sys, "BHB_CLEAR");
    assert!(save < bhb && bhb < at(&sys, "leaq -IPC_FAST_LO(%rax), %rcx"), "{sys:?}");
    let full = &sys[at(&sys, ".else")..];
    assert!(at(full, "SAVE_REGS") < at(full, "BHB_CLEAR"), "{full:?}");

    let m = span(&asm, ".macro BHB_CLEAR", ".endm");
    assert_eq!(m[2], "cmpw $0, X86_USER_MIT+1(%rip)", "{m:?}");
    assert!(at(&m, "movq %rax, %r11") < at(&m, "call x86_bhb_clear_loop") && at(&m, "call x86_bhb_clear_loop") < at(&m, "movq %r11, %rax"), "{m:?}");

    let l = span(&asm, "x86_bhb_clear_loop:", ".endif");
    let ops: Vec<&str> = l.iter().map(String::as_str).filter(|o| !o.starts_with('.') || o.ends_with(':')).collect();
    assert_eq!(
        ops,
        ["x86_bhb_clear_loop:", "movzbl X86_USER_MIT+2(%rip), %ecx", "call .Lbhb_outer", "jmp .Lbhb_done", ".Lbhb_outer:", "call .Lbhb_inner", ".Lbhb_ret1:", "ret",
         ".Lbhb_inner:", "movzbl X86_USER_MIT+1(%rip), %eax", ".Lbhb_spin:", "jmp .Lbhb_next", "nop", ".Lbhb_next:", "subl $1, %eax", "jnz .Lbhb_spin",
         "subl $1, %ecx", "jnz .Lbhb_outer", ".Lbhb_ret2:", "ret", ".Lbhb_done:", "lfence", "ret"]
    );
}
