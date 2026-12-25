// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `isolate_entry.S`, on the shipped source with its macros and `.if`s expanded: what it touches while CR3 names ring 3's root, and how
//! many instructions it adds. Nothing here runs the asm.

use std::collections::HashMap;

const TRAP: &str = include_str!("../../../../kernel/src/entry/x86_64/asm/trap_entry.S");
const ISOLATE: &str = include_str!("../../../../kernel/src/entry/x86_64/ext/isolate_entry.S");

/// Every mitigation on, no canary and no IPC branch: the longest shipped paths.
const TRUE: [&str; 8] = ["ISOLATE", "MIT_VERW", "SYSCALL_LEAN", "USE_SYSRET", "MIT_SWAPGS", "SMAP_CLAC", "MIT_BHB", "SYSCALL_LEAN && USE_SYSRET"];

fn expand(lines: &[String], macros: &HashMap<String, Vec<String>>, out: &mut Vec<String>) {
    let mut taken: Vec<bool> = Vec::new();
    for l in lines {
        if let Some(cond) = l.strip_prefix(".if ") {
            taken.push(TRUE.contains(&cond));
        } else if l.starts_with(".elseif") {
            *taken.last_mut().unwrap() = false;
        } else if l == ".else" {
            let t = taken.last_mut().unwrap();
            *t = !*t;
        } else if l == ".endif" {
            taken.pop();
        } else if taken.iter().all(|t| *t) {
            let mut op = l.as_str();
            if let Some((name, rest)) = l.split_once(':').filter(|(n, _)| n.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '.')) {
                out.push(format!("{name}:"));
                op = rest.trim();
            }
            match op.split_whitespace().next() {
                None => {}
                Some(m) if macros.contains_key(m) => expand(&macros[m], macros, out),
                Some(d) if d.starts_with('.') => {}
                Some(_) => out.push(op.to_string()),
            }
        }
    }
}

fn program() -> Vec<String> {
    let mut lines = TRAP.lines().chain(ISOLATE.lines()).map(|l| l.split("//").next().unwrap().trim().to_string()).filter(|l| !l.is_empty());
    let (mut macros, mut body) = (HashMap::new(), Vec::new());
    while let Some(l) = lines.next() {
        match l.strip_prefix(".macro ") {
            Some(name) => {
                macros.insert(name.trim().to_string(), lines.by_ref().take_while(|l| l != ".endm").collect());
            }
            None => body.push(l),
        }
    }
    let mut out = Vec::new();
    expand(&body, &macros, &mut out);
    out
}

fn span<'a>(p: &'a [String], from: &str, to: &str) -> &'a [String] {
    let a = p.iter().position(|l| l == from).unwrap_or_else(|| panic!("`{from}` is gone"));
    let n = p[a + 1..].iter().position(|l| l == to).unwrap_or_else(|| panic!("no `{to}` after `{from}`"));
    &p[a..a + 1 + n]
}

fn count(ops: &[String]) -> usize {
    ops.iter().filter(|l| !l.ends_with(':')).count()
}

fn writes_cr3(l: &str) -> bool {
    l.ends_with(", %cr3")
}

/// The memory operand of an instruction, if it names any.
fn memory(l: &str) -> Option<&str> {
    let (_, args) = l.split_once(char::is_whitespace)?;
    let mut depth = 0;
    args.split(|c: char| { depth += (c == '(') as i32 - (c == ')') as i32; c == ',' && depth == 0 })
        .map(str::trim)
        .find(|a| a.contains('(') || a.starts_with("%gs:"))
}

/// Ring 3's root maps the entry section, the IDT and each CPU's entry part: before the CR3 write of an entry, and after the one of an exit,
/// only those are touched, and no jump leaves the section.
/// **Mutation.** Read the flip word where the kernel keeps its own (`PC_CR3_FLIP`), or test `X86_USER_MIT` after the switch: red.
#[test]
fn entry_touches_only_mapped_pages() {
    let p = program();
    let stack = |m: &str| m.ends_with("(%rsp)");
    for (from, to, allowed) in [
        ("iso_trap:", "iso_off_ist:", ["%gs:PC_ENTRY_FLIP", "iso_iret_site(%rip)"]),
        ("iso_ist:", "x86_iso_syscall_entry:", ["PC_ENTRY_FLIP(%rcx)", ""]),
        ("x86_iso_syscall_entry:", "iso_iret_tail:", ["%gs:PC_ENTRY_FLIP", "%gs:PC_ENTRY_RSP"]),
    ] {
        let ops = span(&p, from, to);
        let switch = ops.iter().position(|l| writes_cr3(l)).unwrap_or_else(|| panic!("{from} never leaves ring 3's root"));
        for m in ops[..switch].iter().filter_map(|l| memory(l)) {
            assert!(stack(m) || allowed.contains(&m), "{from} touches {m} on ring 3's root");
        }
    }
    let stubs = span(&p, "iso_vector_entry:", "iso_trap:");
    assert!(stubs.iter().filter(|l| l.starts_with("jmp")).all(|l| l.starts_with("jmp iso_")), "{stubs:?}");
    for (from, to) in [("iso_iret_tail:", "iso_ist_tail:"), ("iso_ist_tail:", "iso_sysret_tail:"), ("iso_sysret_tail:", "entry_verw_sel:")] {
        let ops = span(&p, from, to);
        assert!(writes_cr3(&ops[1]), "{from} starts with the switch: {ops:?}");
        for m in ops[2..].iter().filter_map(|l| memory(l)) {
            assert!(stack(m) || m == "entry_verw_sel(%rip)", "{from} touches {m} on ring 3's root");
        }
        assert!(!ops.iter().any(|l| l.starts_with('j') || l.starts_with("call")), "{ops:?}");
    }
}

/// The last thing an exit does on ring 3's root before it returns is `verw`, and the register it borrowed is not left on the entry stack.
/// **Mutation.** Drop the store of `POP_RAX_CLEAN`: red.
#[test]
fn exits_leave_no_register_behind() {
    let p = program();
    for (from, to) in [("iso_iret_tail:", "iso_ist_tail:"), ("iso_ist_tail:", "iso_sysret_tail:"), ("iso_sysret_tail:", "entry_verw_sel:")] {
        let ops: Vec<&String> = span(&p, from, to).iter().filter(|l| !l.ends_with(':')).collect();
        assert_eq!((ops[1].as_str(), ops[2].as_str()), ("popq %rax", "movq $0, -8(%rsp)"), "{from}");
        assert_eq!(ops[ops.len() - 2], "verw entry_verw_sel(%rip)", "{from}: {ops:?}");
        assert!(["iretq", "sysretq"].contains(&ops[ops.len() - 1].as_str()), "{from}: {ops:?}");
    }
}

/// The entry stacks are readable by every program of an affected core: the words a program put there are cleared once they are copied.
/// **Mutation.** Leave out the store at 48(%rax), ring 3's RSP: red.
#[test]
fn entries_clear_their_stack() {
    let p = program();
    let cleared = |ops: &[String], base: &str| -> Vec<String> {
        ops.iter().filter_map(|l| l.strip_prefix("movq $0, ")).filter(|m| m.ends_with(base)).map(str::to_string).collect()
    };
    assert_eq!(cleared(span(&p, "iso_from_user:", "iso_off_ist:"), "(%rax)"), ["(%rax)", "24(%rax)", "40(%rax)", "48(%rax)"], "rax, RIP, RFLAGS, RSP");
    assert_eq!(cleared(span(&p, "iso_ist:", "x86_iso_syscall_entry:"), "(%rcx)"),
               ["(%rcx)", "8(%rcx)", "16(%rcx)", "40(%rcx)", "56(%rcx)", "64(%rcx)"], "rdx, rcx, rax, RIP, RFLAGS, RSP");
}

/// An NMI that found ring 3's root goes back to it, by the entry stack it came in on. `ist_common` asks the word the entry left.
/// **Mutation.** The return leaves out IST_GO_BACK: the CPU goes back to whatever rdx held, red.
#[test]
fn ist_return_restores_cr3() {
    let p = program();
    let ops = span(&p, "iso_ist_return:", "iso_syscall_return:");
    assert_eq!(ops[1..3], ["movq TF_SIZE+IST_GO_BACK(%rsp), %rdx", "movq TF_SIZE+IST_CAME_BY(%rsp), %rcx"], "{ops:?}");
    assert!(ops.iter().any(|l| l == "movq %rdx, R_RAX(%rsp)"), "the tail loads CR3 from rax: {ops:?}");
    assert_eq!(ops.last().unwrap(), "jmp iso_ist_tail");
    let ist = span(&p, "ist_common:", "syscall_entry:");
    let ask = ist.iter().position(|l| l == "cmpq $0, TF_SIZE+8(%rsp)").expect("ist_common asks");
    assert_eq!(ist[ask + 1..ask + 3], ["je 1f", "jmp iso_ist_return"]);
    let entry = span(&p, "iso_ist:", "x86_iso_syscall_entry:");
    assert!(entry.iter().any(|l| l == "movq %rax, IST_GO_BACK(%rdx)") && ISOLATE.contains(".equ IST_GO_BACK,    8 "), "{entry:?}");
}

/// Every way back to ring 3 asks which root it is for before it touches RSP0, which must stay the entry stack.
/// **Mutation.** Drop the test in `syscall_return`: red.
#[test]
fn both_returns_ask_first() {
    let p = program();
    for (from, to, target) in [("trap_return:", "iret_user:", "jne iso_return"), ("syscall_return:", "x86_64_ipc_resume_stub:", "jne iso_syscall_return")] {
        let ops = span(&p, from, to);
        let ask = ops.iter().position(|l| l == "cmpq $0, %gs:PC_CR3_FLIP").unwrap_or_else(|| panic!("{from} does not ask"));
        assert_eq!(ops[ask + 1], target);
        let rsp0: Vec<usize> = ops.iter().enumerate().filter(|(_, l)| l.contains("PC_TSS_RSP0")).map(|(i, _)| i).collect();
        assert!(!rsp0.is_empty() && rsp0.iter().all(|&i| i > ask), "{from}");
        // The space's other PCID goes with every flush of the kernel's.
        let load = ops.iter().position(|l| l == "movq %rbx, %cr3").unwrap();
        assert_eq!(ops[load + 1], "call x86_64_drop_user_pcid", "{from}");
    }
}

/// A switch that flushes a space's kernel PCID flushes ring 3's too; one that keeps the first keeps both. The same in `load_flushed`, for the
/// roots Rust loads.
/// **Mutation.** Drop the call after the write that keeps nothing: ring 3 runs on entries of pages that are gone, red.
#[test]
fn flushed_switch_drops_both_pcids() {
    let asm = include_str!("../../../../kernel/src/entry/x86_64/asm/context_switch.S");
    let ops: Vec<&str> = asm.lines().map(|l| l.split("//").next().unwrap().trim()).filter(|l| !l.is_empty()).collect();
    let after = |write: &str| {
        let at = ops.iter().position(|l| *l == write).unwrap_or_else(|| panic!("no `{write}`"));
        assert_eq!(ops.iter().filter(|l| **l == write).count(), 1);
        ops[at + 1..].iter().take_while(|l| **l != ".endif").copied().collect::<Vec<_>>()
    };
    assert_eq!(after("movq %rdx, %cr3"), [".if ISOLATE", "call x86_64_drop_user_pcid"]);
    assert_eq!(after("movq %rcx, %cr3"), [".if ISOLATE", "testq %rcx, %rcx", "js ctx_skip_pt_switch", "call x86_64_drop_user_pcid"]);
    let mmu = include_str!("../../../../arch/x86_64/src/mmu.rs");
    let load = mmu.split("pub fn load_flushed(cr3: u64) {").nth(1).unwrap().split("\n    }").next().unwrap();
    assert!(load.contains("user_pcid(cr3_pcid(cr3))") && load.contains("invpcid(INVPCID_SINGLE, user, 0)"), "{load}");
}

/// The cost `Documentation/security.md` states, in instructions counted from the source.
#[test]
fn isolation_cost_is_stated() {
    let p = program();
    let after_ask = |from: &str, to: &str, last: &str| {
        let ops = span(&p, from, to);
        let ask = ops.iter().position(|l| l == "cmpq $0, %gs:PC_CR3_FLIP").unwrap();
        let end = ops.iter().position(|l| l == last).unwrap();
        count(&ops[ask + 2..=end])
    };
    let entry = count(span(&p, "x86_iso_syscall_entry:", "iso_iret_tail:")) - count(span(&p, "syscall_entry:", "syscall_on_kernel_root:"));
    let back = count(span(&p, "iso_syscall_return:", "1:")) + count(span(&p, "iso_sysret_tail:", "entry_verw_sel:"))
        - after_ask("syscall_return:", "x86_64_ipc_resume_stub:", "sysretq");
    let trap_in = 2 + count(span(&p, "iso_from_user:", "iso_off_ist:")) - 7; // trap_common: clac behind its test, the CS test, swapgs, lfence
    let trap_out = count(span(&p, "iso_return:", "iso_ist_return:")) + count(span(&p, "iso_iret_tail:", "iso_ist_tail:"))
        - (3 + count(span(&p, "iret_user:", "iret_user_site:")) + 1); // RSP0 and the vector test before `iret_user`
    assert_eq!((entry + back, trap_in + trap_out), (18, 38));
    let doc = include_str!("../../../../Documentation/security.md");
    assert!(doc.contains("18 instructions per `syscall`") && doc.contains("38 per interrupt or exception from ring 3"), "the document states other numbers");
}
