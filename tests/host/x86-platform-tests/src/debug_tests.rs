// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What may be armed in the debug registers, and the shape of the #DB path on the shipped sources.

use crate::cpu::debug::{plan, resume_flags, Kind, Plan, Watch, WatchError, DR7_OFF};
use crate::cpu::{RFLAGS_RF, RFLAGS_TF};

const ASM: &str = include_str!("../../../../kernel/src/entry/x86_64/asm/trap_entry.S");
const TRAP: &str = include_str!("../../../../kernel/src/entry/x86_64/trap.rs");
const FP: &str = include_str!("../../../../kernel/src/entry/x86_64/fp.rs");
const INIT: &str = include_str!("../../../../kernel/src/entry/x86_64/ext/cpu_init.rs");

fn one(addr: u64, len: u8, kind: Kind) -> Result<([u64; 4], u64), WatchError> {
    plan(&[Some(Watch { addr, len, kind }), None, None, None]).map(|p| p.parts())
}

/// The statements of the block `head` opens, comments cut.
fn body(src: &str, head: &str) -> Vec<String> {
    let at = src.find(head).unwrap_or_else(|| panic!("`{head}` is gone"));
    let rest = &src[at + head.len()..];
    rest[..rest.find("\n}\n").expect("the block closes")]
        .lines()
        .map(|l| l.split("//").next().unwrap_or("").trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

fn asm_block(from: &str, to: &str) -> Vec<String> {
    let lines: Vec<String> = ASM.lines().map(|l| l.split("//").next().unwrap_or("").trim().to_string()).filter(|l| !l.is_empty()).collect();
    let a = lines.iter().position(|l| l == from).unwrap_or_else(|| panic!("`{from}` is gone"));
    let n = lines[a..].iter().position(|l| l == to).unwrap_or_else(|| panic!("no `{to}` after `{from}`"));
    lines[a + 1..a + n].to_vec()
}

/// The layout of DR7: enable bits 2n + 1, type at 16 + 4n, length at 18 + 4n (1, 2, 8 and 4 bytes are 0 to 3).
#[test]
fn plan_encodes_dr7() {
    assert_eq!(plan(&[None; 4]), Ok(Plan::NONE));
    assert_eq!(Plan::NONE.parts(), ([0; 4], DR7_OFF));
    assert_eq!(Plan::kernel_execute(u64::MAX, 7).parts(), ([u64::MAX, 7, 0, 0], 0x40a));
    assert_eq!(one(0x1001, 1, Kind::Execute), Ok(([0x1001, 0, 0, 0], 0x402)));
    assert_eq!(one(0x1008, 8, Kind::Write), Ok(([0x1008, 0, 0, 0], 0x9_0402)));
    let w = |len, kind| Some(Watch { addr: 0x2000, len, kind });
    let (addr, dr7) = plan(&[None, w(2, Kind::Write), None, w(4, Kind::ReadWrite)]).unwrap().parts();
    assert_eq!(addr, [0, 0x2000, 0, 0x2000]);
    assert_eq!(dr7, 0x400 | 1 << 3 | 0b0101 << 20 | 1 << 7 | 0b1111 << 28);
    assert_eq!(dr7 & 1 << 13, 0, "DR7.GD would trap the handler's own reads");
}

/// **Mutation.** Check only the first byte, or add without a carry check: red.
#[test]
fn plan_takes_user_addresses_only() {
    let end = 1u64 << 47;
    assert!(one(end - 8, 8, Kind::Write).is_ok());
    for (addr, len) in [(end, 1), (end, 8), (0xffff_8000_0000_0000, 8), (u64::MAX, 1), (u64::MAX - 7, 8)] {
        assert_eq!(one(addr, len, Kind::ReadWrite), Err(WatchError::NotUser), "{addr:#x}+{len}");
    }
    for len in [0, 3, 5, 16] {
        assert_eq!(one(0x1000, len, Kind::Write), Err(WatchError::Length), "{len}");
    }
    assert_eq!(one(0x1000, 4, Kind::Execute), Err(WatchError::Length));
    assert_eq!(one(0x1004, 8, Kind::Write), Err(WatchError::Unaligned));
}

#[test]
fn kernel_debug_resumes_past_it() {
    assert_eq!(resume_flags(0x202 | RFLAGS_TF), 0x202 | RFLAGS_RF);
}

/// A ring-3 frame leaves the IST stack before Rust runs; a ring-0 one takes the entry that does not trust GS.
/// **Mutation.** Drop the copy, or send ring 0 to `trap_common`: red.
#[test]
fn debug_frame_leaves_ist() {
    let db = asm_block("off_ist_entry:", "ist_common:");
    assert_eq!(db[..2], ["testb $3, 24(%rsp)", "jz ist_common"]);
    let at = |what: &str| db.iter().position(|l| l == what).unwrap_or_else(|| panic!("no `{what}` in {db:?}"));
    let stack = at("movq %gs:PC_TSS_RSP0, %rsp");
    assert!(at("swapgs") < at("lfence") && at("lfence") < stack, "{db:?}");
    let copied: Vec<&str> = db[stack + 1..].iter().map(String::as_str).take(7).collect();
    assert_eq!(copied, ["pushq 56(%rax)", "pushq 48(%rax)", "pushq 40(%rax)", "pushq 32(%rax)", "pushq 24(%rax)", "pushq 16(%rax)", "pushq 8(%rax)"]);
    assert_eq!(db.last().map(String::as_str), Some("jmp trap_framed"));
    assert!(!db.iter().any(|l| l.starts_with("call")), "{db:?}");
}

/// **Mutation.** Leave DR7 armed in the #DB, NMI or #MC handler: red.
#[test]
fn handlers_disarm_first() {
    let db = body(TRAP, "fn kernel_debug(frame: &mut TrapFrame) {");
    assert_eq!(db[0], "let armed = cpu::debug::quiet();");
    assert_eq!(db.last().unwrap(), "cpu::debug::resume(armed);");
    let nmi = body(TRAP, "fn count_nmi() {");
    assert_eq!((nmi[0].as_str(), nmi.last().unwrap().as_str()), ("let armed = cpu::debug::quiet();", "cpu::debug::resume(armed);"));
    let mc = body(TRAP, "fn machine_check(frame: &mut TrapFrame) {");
    assert_eq!(mc[0], "let armed = cpu::debug::quiet();");
    assert_eq!(mc.iter().filter(|l| *l == "cpu::debug::resume(armed);").count(), 2, "both ways out: {mc:?}");
}

/// Every way into ring 3 of a new image or thread asks what it is held to, after the FP state that carries the answer is its own.
/// **Mutation.** Drop the call in `x86_64_enter_user_forked`, where a spawned image enters: red.
#[test]
fn fresh_images_start_marked() {
    assert_eq!(TRAP.matches("fp::start_image(").count(), 2);
    assert_eq!(TRAP.matches("fp::discard_current(").count(), 0);
    let child = body(TRAP, "pub unsafe extern \"C\" fn x86_64_enter_user_forked(entry: u64, cr3: u64, regs: *const azos_sched::UserRegs) -> ! {");
    let adopt = child.iter().position(|l| l == "fp::adopt(&regs.fp);").expect("the child takes its state");
    assert!(child[adopt + 1].starts_with("fp::start_child("), "{child:?}");
}

/// A fresh image gives up the shadow stack of the one before it, and only then is asked whether it keeps one.
/// **Mutation.** Drop the call of `forget`: red.
#[test]
fn fresh_image_forgets_first() {
    let start = body(FP, "pub fn start_image(root: u64, entry: u64) {");
    let at = |what: &str| start.iter().position(|l| l == what).unwrap_or_else(|| panic!("no `{what}` in {start:?}"));
    assert!(at("super::ext::shstk::forget();") < at("hold_to_marks(root, entry);"), "{start:?}");
}

/// Every CPU starts with nothing armed, whatever the firmware left.
#[test]
fn each_cpu_clears_debug_registers() {
    let init = body(INIT, "pub fn init_cpu(cpu: usize) {");
    let at = |what: &str| init.iter().position(|l| l.contains(what)).unwrap_or_else(|| panic!("no `{what}`"));
    assert!(at("cpu::load_idt(") < at("cpu::debug::reset_this_cpu();"));
}
