// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each test reads the shipped entry assembly. The boot rows run it.

use std::path::Path;

fn read(rel: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn code(rel: &str, comment: &str) -> Vec<String> {
    read(rel)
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

/// The lazy F/D switch serves every riscv64 task: no personality or foreign-task condition may gate it.
#[test]
fn riscv64_lazy_fp_serves_native_tasks() {
    let fp = code("crates/core/sched/src/fp.rs", "//").join("\n");
    for banned in ["PERSONALITY_LINUX", "current_is_foreign"] {
        assert!(!fp.contains(banned), "fp.rs gates the F/D switch on `{banned}`: native riscv64gc tasks trap on first F/D use");
    }
    assert!(fp.contains("pub const SWITCH_STATE: bool = cfg!(all(target_arch = \"riscv64\", target_os = \"none\"));"));
}

/// Both ways in from ring 3 turn FS off after the frame has it. VS stays on: `rvv_ctx_switch` reads the live VS to save
/// ring 3's vector registers. A trap from the kernel keeps both.
#[test]
fn rv_trap_turns_fs_off() {
    let f = "kernel/src/entry/riscv64/asm/trap_entry.S";
    let user = between(f, "#", "bnez t0, save_smode_sp", "save_smode_sp:");
    assert_eq!(user[user.len() - 2..], ["li   t4, SSTATUS_OFF_USER", "j save_csrs"]);
    let kernel = between(f, "#", "save_smode_sp:", "save_csrs:");
    assert_eq!(kernel.last().unwrap(), "li t4, SSTATUS_OFF_KERNEL");
    let full = between(f, "#", "save_csrs:", "trap_call_here:");
    assert!(at(&full, "sd t5, TF_SSTATUS(sp)") < at(&full, "csrc sstatus, t4"), "the frame must hold the user's FS: {full:?}");
    let lean = between(f, "#", "trap_from_user:", "call riscv64_native_syscall");
    let read = at(&lean, "csrr a1, sstatus");
    let clear = [
        "csrr a1, sstatus",
        "sd   a1, TF_SSTATUS(sp)",
        "li   t1, SSTATUS_FS",
        "and  t2, a1, t1",
        "beqz t2, .Llean_fs_off",
        "csrc sstatus, t1",
        ".Llean_fs_off:",
    ];
    assert_eq!(lean[read..read + clear.len()], clear, "the lean entry must clear FS when it is on, and write sstatus only then");

    let ops = code("kernel/src/entry/riscv64/asm.rs", "//").join("\n");
    assert!(ops.contains("sstatus_off_user = const TRAP_SUM_OFF | TRAP_FS_OFF,"));
    assert!(ops.contains("sstatus_fs = const TRAP_FS_OFF,"));
    assert!(ops.contains("const TRAP_FS_OFF: usize = if cfg!(feature = \"rv-fs-entry-canary\") { 0 } else { azos_arch::cpu::SSTATUS_FS_MASK };"));
    assert!(!ops.contains("SSTATUS_VS"), "ring 3's live vector registers would be lost at the next switch");
    assert!(ops.contains("sstatus_off_kernel = const TRAP_SUM_OFF,"));
    let boot = between("kernel/src/entry/riscv64/asm/boot.S", "#", ".macro ENTRY_STATE", ".endm");
    assert!(boot.iter().all(|l| !l.starts_with("csrs")), "a hart starts with a unit on: {boot:?}");
}

/// The compiler may put a jump table in any function, the device tree reader's included. Its words are relocated ones.
#[test]
fn rv_relocates_before_rust() {
    let f = "kernel/src/entry/riscv64/asm/boot.S";
    let before = between(f, "#", "clear_bss_done:", "call    riscv64_early_kaslr");
    assert!(before.iter().all(|l| !l.starts_with("call") && !l.starts_with("tail")), "Rust runs before the relocations: {before:?}");
    let walk = between(f, "#", "relocate_in_place:", "relocated_in_place:");
    let want = ["ld      t5, 0(t0)", "bne     t6, t4, 3f", "ld      t6, 16(t0)", "sd      t6, 0(t5)", "j       relocate_in_place"];
    let found: Vec<usize> = want.iter().map(|w| at(&walk, w)).collect();
    assert!(found.is_sorted(), "{walk:?}");
}

/// The identity map comes first: a word written with the MMU off may hide under a stale cache line.
#[test]
fn a64_relocates_before_rust() {
    let f = "kernel/src/entry/aarch64/asm/boot.S";
    let before = between(f, "//", "bl      aarch64_early_mmu_init", "bl      aarch64_early_kaslr");
    assert!(before[1..].iter().all(|l| !l.starts_with("bl ") && !l.starts_with("blr")), "Rust runs before the relocations: {before:?}");
    assert!(at(&before, "sub     x2, x22, x2") < at(&before, "relocate_in_place:"), "the words get their link address: {before:?}");
    let walk = between(f, "//", "relocate_in_place:", "relocated_in_place:");
    let want = ["ldp     x5, x6, [x0], #16", "ldr     x7, [x0], #8", "cmp     x6, x4", "add     x5, x5, x2", "cmp     x5, x22", "cmp     x5, x3",
        "add     x7, x7, x2", "str     x7, [x5]", "b       relocate_in_place"];
    let found: Vec<usize> = want.iter().map(|w| at(&walk, w)).collect();
    assert!(found.is_sorted(), "{walk:?}");
}

#[test]
fn x86_relocates_before_rust() {
    let f = "kernel/src/entry/x86_64/asm/boot.S";
    let before = between(f, "//", "long_entry:", "call x86_64_early_kaslr");
    let calls: Vec<&String> = before.iter().filter(|l| l.starts_with("call")).collect();
    assert_eq!(calls, ["call early_idt_load"], "Rust runs before the relocations");
    let walk = between(f, "//", "relocate_in_place:", "relocated_in_place:");
    let want = ["movq (%rax), %r8", "subq %rdi, %r8", "cmpq %rdx, %r8", "cmpq %rsi, %r8", "cmpq $R_RELATIVE, 8(%rax)", "movq 16(%rax), %r9",
        "movq %r9, (%r8)", "jmp relocate_in_place"];
    let found: Vec<usize> = want.iter().map(|w| at(&walk, w)).collect();
    assert!(found.is_sorted(), "{walk:?}");
}

/// After the walk a relocated word names the upper half, which is not mapped until the jump: the refusal would fault, not print.
#[test]
fn kaslr_refusal_precedes_the_walk() {
    for f in ["arch/aarch64/src/mmu/kaslr_boot.rs", "arch/x86_64/src/mmu/kaslr_boot.rs"] {
        let boot = between(f, "//", "pub unsafe fn boot(", "BOOT_SEED.keep(entropy);");
        assert!(at(&boot, "return Err(Failure::Refused(c))") < at(&boot, "shared::relocate_image("), "{f}: {boot:?}");
    }
}

/// `tp` is the hart id, and a switch never changes hart. `context.tp` is saved, never restored.
#[test]
fn riscv64_context_switch_keeps_the_harts_tp() {
    for f in ["kernel/src/entry/riscv64/asm/context_switch.S", "kernel/src/entry/riscv64/asm/context_switch_rvv.S"] {
        let loads: Vec<_> = code(f, "#")
            .into_iter()
            .filter(|l| {
                let mut w = l.split(|c: char| c.is_whitespace() || c == ',').filter(|t| !t.is_empty());
                matches!((w.next(), w.next()), (Some("ld" | "lw" | "mv" | "li" | "la"), Some("tp" | "x4")))
            })
            .collect();
        assert!(loads.is_empty(), "{f} writes tp: {loads:?}");
    }
}

#[test]
fn x86_64_lean_syscall_return_sends_a_rebuilt_frame_to_the_full_restore() {
    let asm = code("kernel/src/entry/x86_64/asm/trap_entry.S", "//");
    let ret = span(&asm, "syscall_return:", "sysretq");
    let test = ret.iter().position(|l| l == "cmpq $SYSCALL_VEC, TF_VECTOR(%rsp)").expect("no vector test in syscall_return");
    assert_eq!(ret[test + 1], "jne trap_return", "the vector test must branch to trap_return");
    let rcx = ret.iter().position(|l| l == "movq TF_RIP(%rsp), %rcx").expect("rcx = RIP load");
    assert!(test < rcx, "the test must come before rcx/r11 are taken from RIP/RFLAGS: {ret:?}");

    let rs = read("kernel/src/entry/x86_64/trap.rs");
    let regs = &rs[rs.find("impl crate::trap::foreign::ForeignRegs for TrapFrame").expect("the ForeignRegs impl")..];
    let load = &regs[regs.find("fn load(").expect("ForeignRegs::load")..];
    let load = &load[..load.find("fn enter_runtime(").expect("the load's end")];
    assert!(load.contains("self.vector = super::REBUILT_VECTOR"), "the resume's load does not mark its frame: {load}");
    let save = &regs[regs.find("fn save(").expect("ForeignRegs::save")..];
    let save = &save[..save.find("fn load(").expect("the save's end")];
    assert!(save.contains("f.gpr[1] = self.rip") && save.contains("f.gpr[11] = self.rflags"),
        "the reflect's save reports the lean frame's stale rcx/r11 slots: {save}");
}

#[test]
fn aarch64_boot_takes_no_mpidr_gate_and_publishes_cpu_0_at_el1() {
    let asm = code("kernel/src/entry/aarch64/asm/boot.S", "//");
    let primary = span(&asm, "_entry_after_header:", "bl      kernel_main");
    assert!(!primary.iter().any(|l| l.contains("MPIDR_EL1")), "the primary path reads MPIDR_EL1: {primary:?}");
    assert!(!primary.iter().any(|l| l.contains("_secondary_park")), "the primary path can park the boot CPU");
    assert!(primary.iter().any(|l| l == "mov     x20, #0"), "the boot CPU's id is not the logical CPU 0");
    let drop = primary.iter().position(|l| l == "bl      _azos_drop_to_el1").expect("the EL2 drop");
    let tpidr = primary.iter().position(|l| l == "msr     TPIDR_EL1, x20").expect("the TPIDR_EL1 write");
    assert!(drop < tpidr, "TPIDR_EL1 is written at EL2, before the drop");
}

/// Entered at EL1, nothing else defines `SCTLR_EL1`, so firmware SPAN and EL0 controls ride through the MMU enable's read-OR.
#[test]
fn aarch64_entry_paths_write_sctlr_and_the_drop_defines_the_el2_traps() {
    let asm = code("kernel/src/entry/aarch64/asm/boot.S", "//");
    for (from, to) in [("_entry_after_header:", "bl      kernel_main"), ("_aarch64_secondary_entry:", "bl      secondary_main")] {
        let path = span(&asm, from, to);
        let w = path.iter().position(|l| l == "msr     SCTLR_EL1, x9").unwrap_or_else(|| panic!("{from}: no SCTLR_EL1 write"));
        let rust = path.iter().position(|l| l.starts_with("bl      aarch64_")).expect("the first call into Rust");
        assert!(w < rust, "{from}: SCTLR_EL1 is written after compiled code runs");
        assert!(path[..w].iter().any(|l| l == "movk    x9, #{sctlr_hi}, lsl #16"), "{from}: not the boot word");
    }
    let drop = between("arch/aarch64/src/mmu/boot.rs", "//", "_azos_drop_to_el1:", "eret");
    for reg in ["CPTR_EL2", "MDCR_EL2", "SCTLR_EL1"] {
        assert!(drop.iter().any(|l| l.ends_with(&format!("msr     {reg}, x10"))), "the drop does not write {reg}");
    }
}

/// ORing into the UNKNOWN reset of HFGRTR, HFGWTR, HFGITR, HDFGRTR, HDFGWTR keeps firmware trap bits.
/// Canary: read HFGRTR_EL2 back and OR into it, as before, and the second assert fails.
#[test]
fn the_el2_drop_writes_the_fine_grained_traps_whole() {
    let drop = between("arch/aarch64/src/mmu/boot.rs", "//", "_azos_drop_to_el1:", "eret");
    for reg in ["S3_4_C1_C1_4", "S3_4_C1_C1_5", "S3_4_C1_C1_6", "S3_4_C3_C1_4", "S3_4_C3_C1_5"] {
        assert!(drop.iter().any(|l| l.starts_with("msr") && l.contains(&format!("{reg},"))), "the drop does not write {reg}");
        assert!(!drop.iter().any(|l| l.starts_with("mrs") && l.ends_with(reg)), "{reg} is read back and ORed into its reset value");
    }
}

/// UNKNOWN reset can hold GCSEn (bit 22, Linux arch/arm64/tools/sysreg `HCRX_EL2`).
/// A GCSCR_EL1 left set by reset or firmware turns on a guarded control stack the kernel never set up, so the next `bl` pushes through an UNKNOWN GCSPR_EL1.
/// The value is 0 or `TCR2En` and nothing else. `TCR2En` comes from FEAT_TCR2 (MMFR3.TCRX, bits 3:0), as Linux's `__init_el2_hcrx`, so EL1 may zero `TCR2_EL1` before its MMU-on.
/// Canaries: move the block back inside `.if {poe}` (first assert), OR in `#(1 << 22)` (second), probe S1POE (`#16, #4`) instead of TCRX (third).
#[test]
fn the_el2_drop_writes_hcrx_whole_without_gcsen() {
    let drop = between("arch/aarch64/src/mmu/boot.rs", "//", "_azos_drop_to_el1:", "eret");
    let w = at(&drop, "msr     S3_4_C1_C2_2, x11");
    let gated = drop[..w].iter().filter(|l| l.starts_with(".if")).count() > drop[..w].iter().filter(|l| *l == ".endif").count();
    assert!(!gated, "HCRX_EL2 is written only inside an `.if` block");
    let hcx = at(&drop, "ubfx    x10, x10, #40, #4");
    let writes_x11 = |l: &&String| l.split_whitespace().nth(1) == Some("x11,") && !l.starts_with("cb") && !l.starts_with("msr");
    let set: Vec<&String> = drop[hcx..w].iter().filter(writes_x11).collect();
    assert!(set.iter().all(|l| *l == "mov     x11, #0" || *l == "mov     x11, #{tcr2en}"),
        "HCRX_EL2 takes more than 0 or TCR2En: {set:?}");
    let grant = hcx + at(&drop[hcx..w], "mov     x11, #{tcr2en}");
    assert!(drop[hcx..grant].iter().any(|l| l == "ubfx    x10, x10, #0, #4"), "TCR2En is not granted on the FEAT_TCR2 field");
    assert!(!drop.iter().any(|l| l.starts_with("mrs") && l.ends_with("S3_4_C1_C2_2")), "HCRX_EL2 is read back and ORed into its reset value");
}

/// Out of reset PIE, POE and D128 are UNKNOWN and would change what the boot identity map's descriptors mean (Linux's `__cpu_setup` writes it at the same point).
/// FEAT_TCR2 (MMFR3.TCRX) only, and an `isb` makes it take before the MMU comes up.
/// Canaries: drop `azos_tcr2_zero` from either path (the loop), or the `isb` (the macro check).
#[test]
fn both_entry_paths_zero_tcr2_before_the_mmu_comes_up() {
    let f = "kernel/src/entry/aarch64/asm/boot.S";
    let mac = between(f, "//", ".macro azos_tcr2_zero", ".endm");
    let probe = at(&mac, "ubfx    x9, x9, #0, #4");
    let zero = at(&mac, "msr     S3_0_C2_C0_3, xzr");
    assert!(probe < zero && mac[probe + 1] == "cbz     x9, 9f", "TCR2_EL1 is written without the FEAT_TCR2 probe: {mac:?}");
    assert_eq!(mac[zero + 1], "isb", "no isb after the TCR2_EL1 write");
    for from in ["_start:", "_aarch64_secondary_entry:"] {
        let path = between(f, "//", from, "bl      aarch64_early_mmu_init");
        assert!(path.iter().any(|l| l == "azos_tcr2_zero"), "{from}: the MMU comes up with TCR2_EL1 as reset left it");
    }
}

#[test]
fn aarch64_decodes_esr_only_for_a_synchronous_vector() {
    let rs = read("kernel/src/entry/aarch64/trap.rs");
    let class = &rs[rs.find("fn class(&self) -> TrapClass").expect("class()")..];
    let gate = class.find("if !syndrome_is_live(self)").expect("class() does not ask the vector");
    let ec = class.find("let ec = (self.esr_el1").expect("class()'s ESR decode");
    assert!(gate < ec, "class() decodes the ESR before asking the vector");
    let fp = &rs[rs.find("fn arch_exception(&mut self) -> Disposition").expect("arch_exception()")..];
    assert!(fp[..fp.find("fp::first_use()").expect("the FP arm")].contains("!syndrome_is_live(self)"),
        "the FP first-use arm decodes a stale EC");
    let live = &rs[rs.find("fn syndrome_is_live").expect("syndrome_is_live")..];
    let live = &live[..live.find('}').unwrap()];
    assert!(live.contains("VEC_SYNC_CURRENT_EL_SP0") && live.contains("VEC_SYNC_LOWER_EL") && !live.contains("IRQ"),
        "only the two synchronous vectors carry a live syndrome: {live}");
}

fn between(rel: &str, comment: &str, from: &str, to: &str) -> Vec<String> {
    let lines = code(rel, comment);
    let a = lines.iter().position(|l| l.contains(from)).unwrap_or_else(|| panic!("{rel}: `{from}` is gone"));
    let n = lines[a + 1..].iter().position(|l| l.contains(to)).unwrap_or_else(|| panic!("{rel}: no `{to}` after `{from}`"));
    lines[a..a + 1 + n].to_vec()
}

fn at(lines: &[String], what: &str) -> usize {
    lines.iter().position(|l| l.contains(what)).unwrap_or_else(|| panic!("no `{what}` in {lines:?}"))
}

#[test]
fn riscv64_trap_returns_publish_the_root_before_csrw_satp() {
    let f = "kernel/src/entry/riscv64/asm/trap_entry.S";
    let ret = between(f, "#", "trap_return:", "restore_to_smode:");
    let publish = at(&ret, "sd   s2, 0(t3)");
    assert!(publish < at(&ret, "ld x4, 32(sp)"), "published after the user's tp was loaded");
    assert!(publish < at(&ret, "csrw satp, s2"), "trap_return installs before it publishes");
    let native = between(f, "#", "trap_native_return:", ".Lnative_no_pt_switch:");
    assert!(at(&native, "sd   a0, 0(t3)") < at(&native, "csrw satp, a0"), "the native return installs before it publishes");
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Step {
    /// `context_saving` cleared: another CPU may run the old task, end it and free its root.
    Release,
    /// This CPU's published root names the new one.
    Publish,
    /// This CPU stops walking the old one.
    Install,
}

/// (file, comment mark, publish, install, the line that makes the install effective).
const SWITCHES: [(&str, &str, &str, &str, &str); 4] = [
    ("kernel/src/entry/aarch64/asm/context_switch.S", "//", "str  x16, [x15, x12, lsl #3]", "msr TTBR0_EL1, x10", "isb"),
    ("kernel/src/entry/riscv64/asm/context_switch.S", "#", "sd   t1, 0(t3)", "csrw satp, t1", "csrw satp, t1"),
    ("kernel/src/entry/riscv64/asm/context_switch_rvv.S", "#", "sd   t1, 0(t3)", "csrw satp, t1", "csrw satp, t1"),
    ("kernel/src/entry/x86_64/asm/context_switch.S", "//", "movq %r8, (%r10,%r9,8)", "movq %rcx, %cr3", "movq %rcx, %cr3"),
];

/// The steps of a switch that changes the root, in the order the shipped assembly runs them.
fn switch_steps((rel, comment, publish, install, effective): (&str, &str, &str, &str, &str)) -> Vec<Step> {
    let asm = code(rel, comment);
    let release = |l: &String| {
        l.contains("TASK_CTX_SAVING_OFFSET") && ["sb ", "strb ", "movb "].iter().any(|op| l.starts_with(op))
    };
    let releases: Vec<_> = (0..asm.len()).filter(|&i| release(&asm[i])).collect();
    assert_eq!(releases.len(), 1, "{rel}: the old task is released once");
    let written = at(&asm, install);
    let installed = written + at(&asm[written..], effective);
    let mut steps = [(releases[0], Step::Release), (at(&asm, publish), Step::Publish), (installed, Step::Install)];
    if cfg!(feature = "switch-early-release-canary") {
        steps[0].0 = 0;
    }
    steps.sort_by_key(|s| s.0);
    steps.map(|s| s.1).to_vec()
}

/// Another CPU ends the old task after each step that leaves it free to: what its teardown (`destroy_user_pagetable`) does to the root.
fn teardown_during(steps: &[Step]) -> Vec<&'static str> {
    let (mut released, mut names_old, mut walks_old) = (false, true, true);
    let mut harm = Vec::new();
    for s in steps {
        match s {
            Step::Release => released = true,
            Step::Publish => names_old = false,
            Step::Install => walks_old = false,
        }
        if released && names_old {
            harm.push("refused: the root leaks");
        } else if released && walks_old {
            harm.push("freed under a CPU that walks it");
        }
    }
    harm
}

#[test]
fn release_follows_root_install() {
    for sw in SWITCHES {
        let steps = switch_steps(sw);
        assert_eq!(teardown_during(&steps), [""; 0], "{}: {steps:?}", sw.0);
    }
}

#[test]
fn teardown_model_sees_harm() {
    use Step::*;
    assert_eq!(teardown_during(&[Release, Publish, Install]), ["refused: the root leaks", "freed under a CPU that walks it"]);
    assert_eq!(teardown_during(&[Publish, Release, Install]), ["freed under a CPU that walks it"]);
    assert_eq!(teardown_during(&[Publish, Install, Release]), [""; 0]);
}

/// A NULL old (first switch, a freed zombie slot) skips the release.
#[test]
fn null_old_releases_nothing() {
    for (rel, comment, skip) in [
        ("kernel/src/entry/aarch64/asm/context_switch.S", "//", "cbz  x0, 5f"),
        ("kernel/src/entry/riscv64/asm/context_switch.S", "#", "beqz a0, 3f"),
        ("kernel/src/entry/riscv64/asm/context_switch_rvv.S", "#", "beqz t6, 3f"),
        ("kernel/src/entry/x86_64/asm/context_switch.S", "//", "jz 2f"),
    ] {
        let asm = code(rel, comment);
        let release = asm.iter().rposition(|l| l.contains("TASK_CTX_SAVING_OFFSET")).expect("the release");
        assert!(asm[release - 2..release].iter().any(|l| l == skip), "{rel}: {:?}", &asm[release - 2..=release]);
    }
}

/// A DMB does not order the store before the table walks of the root installed after it.
#[test]
fn aarch64_root_publish_uses_dsb() {
    for (rel, store) in [
        ("kernel/src/entry/aarch64/asm/context_switch.S", "str  x16, [x15, x12, lsl #3]"),
        ("kernel/src/entry/aarch64/asm/trap_entry.S", "str     x12, [x11, x10, lsl #3]"),
        ("kernel/src/entry/aarch64/resume.rs", "str     x12, [x11, x10, lsl #3]"),
    ] {
        let asm = code(rel, "//");
        let next = &asm[at(&asm, store) + 1];
        assert_eq!(next.split_whitespace().collect::<Vec<_>>(), ["dsb", "ish"], "{rel}");
    }
    let resume = between("kernel/src/entry/aarch64/resume.rs", "//", "azos_cpu_resume_restore:", "ret");
    assert!(at(&resume, "[x11, x10, lsl #3]") < at(&resume, "ttbr0_el1, x9"), "the resume installs before it publishes");
}

/// The arms join before the first `%gs:` use (Kconfig MITIGATION_SPECTRE_V1_INDEX).
/// The switch hands every live state to `x86_64_fp_release`, a freed slot's included, and the port's scrub is a real load.
#[test]
fn x86_switch_scrubs_fp() {
    let f = "kernel/src/entry/x86_64/asm/context_switch.S";
    let live = between(f, "//", "cmpq $0, %gs:PC_FP_LIVE", "jz restore_new_task");
    assert_eq!(live[1], "je 1f", "only a switch with nothing live skips the release");
    let call = at(&live, "call x86_64_fp_release");
    assert!(live[2..call].iter().all(|l| !l.starts_with('j')), "a live state can skip the release: {live:?}");
    let release = between("kernel/src/entry/x86_64/fp.rs", "//", "fn x86_64_fp_release(", "no_mangle").join(" ");
    assert!(release.contains("USER_FP.release(&ARCH, cpu(), !old.is_null())"), "{release}");
    let scrub = between("arch/x86_64/src/user_fp.rs", "//", "fn fp_scrub(", "fn fp_dirty(").join(" ");
    assert!(scrub.contains("restore_eager(initial_image())"), "the leaver's registers stay: {scrub}");
    let guest = between("arch/x86_64/src/ext/hv/hw.rs", "//", "pub unsafe fn with_guest_fp(", "impl Hw");
    assert!(at(&guest, "save_eager(fp)") < at(&guest, "fp_scrub()"), "the guest's registers stay: {guest:?}");
}

/// The registers of `all` that still hold what the guest left once `asm` has run.
fn never_written<'a>(asm: &[String], all: &[&'a str]) -> Vec<&'a str> {
    let mut left = all.to_vec();
    for l in asm {
        let l = l.trim_matches(|c| c == '"' || c == ',').trim();
        let (op, args) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
        if op.starts_with("sd") || op.starts_with("st") || op == "csrw" || op == "msr" {
            continue;
        }
        let args: Vec<_> = args.split(',').map(str::trim).collect();
        let written = if op == ".irp" { &args[..] } else { &args[..1] };
        left.retain(|r| !written.contains(r));
    }
    left
}

const RV_REGS: [&str; 31] = [
    "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "s2", "s3", "s4",
    "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6",
];

/// Interrupts can come back on at the `sstatus` write, and `ret` is the host's first branch.
#[test]
fn rv_guest_exit_clears_registers() {
    let exit = between("arch/riscv/src/ext/hv/enter.rs", "//", "azos_hv_exit:\"", "csrw   sstatus");
    assert_eq!(never_written(&exit, &RV_REGS), [""; 0]);
}

#[test]
fn a64_guest_exit_clears_registers() {
    let all: Vec<_> = (1..=30).map(|n| format!("x{n}")).collect();
    let all: Vec<_> = all.iter().map(String::as_str).collect();
    let exit = between("arch/aarch64/src/ext/hv/stub.rs", "//", "azos_hv_gexit:", "mov     sp, x1");
    assert_eq!(never_written(&exit, &all), [""; 0]);
    let clear = at(&exit, ".irp reg,");
    assert_eq!(exit[clear + 1..clear + 4], ["mov     \\reg, xzr", ".endr", ".endif"]);
    assert_eq!(exit[clear - 2..clear], ["str     x30, [sp, #240]", ".if {exit_clear}"], "cleared before the guest's were saved");
}

#[test]
fn x86_64_trap_common_fences_the_swapgs_test() {
    let t = between("kernel/src/entry/x86_64/asm/trap_entry.S", "//", "trap_common:", "SAVE_REGS");
    let join = at(&t, "1:");
    assert!(join > at(&t, "swapgs"));
    assert_eq!(t[join + 1..join + 3], [".if MIT_SWAPGS".to_string(), "lfence".to_string()], "no fence at the join: {t:?}");
}

#[test]
fn x86_64_nmi_returns_before_any_guard() {
    let e = between("kernel/src/entry/x86_64/trap.rs", "//", "pub extern \"C\" fn x86_64_trap_entry", "match frame.class()");
    let nmi = at(&e, "if frame.vector as usize == idt::NMI");
    assert!(nmi < at(&e, "TrapBoundary"), "the NMI runs the QSBR guard: {e:?}");
    let end = nmi + at(&e[nmi..], "return 0;");
    assert!(end < at(&e, "idt::MC"), "the NMI arm does not return: {e:?}");
    let allowed = ["#[cfg(", "if ", "} else", "}", "canary!", "fetch_add(1, Ordering::Relaxed);", "frame.regs[gpr::RBX] ^= 1;", "count_nmi();"];
    let odd: Vec<_> = e[nmi + 1..end].iter().filter(|l| !allowed.iter().any(|a| l.contains(a))).collect();
    assert!(odd.is_empty(), "the NMI arm does more than count: {odd:?}");
}

#[test]
fn x86_64_secondary_gs_is_its_percpu_first() {
    let ap = code("kernel/src/entry/x86_64/asm/ap_entry.S", "//");
    assert!(!ap.iter().any(|l| l.starts_with("wrmsr")), "ap_entry.S still writes a provisional GS base");
    let init = between("kernel/src/entry/x86_64/ext/cpu_init.rs", "//", "pub fn init_cpu(cpu: usize)", "build_idt();");
    assert!(at(&init, "cpu::set_percpu(cpu);") < at(&init, "irq_stack_base(cpu)"), "a check runs before the GS base: {init:?}");
}

#[test]
fn aarch64_tick_returns_after_its_eoi() {
    let t = between("kernel/src/entry/aarch64/irq.rs", "//", "if intid == azos_arch::irq::gic::virt_timer_ppi()", "LPI_INTID_BASE {");
    let n = t.len();
    assert_eq!(t[n - 3..], ["CHIP.complete(cpu as u32, intid);".to_string(), "return;".to_string(), "}".to_string()],
        "the timer arm falls through to the device ladder: {:?}", &t[n - 6..]);
    assert!(t.iter().any(|l| l.contains("vdso_hz >= 1000")), "uptime divides by vdso_hz / 1000 without the 1 kHz guard");
}

/// A bare `mrs` may be read ahead of earlier instructions, and `nomem` lets the compiler move it across memory accesses.
#[test]
fn aarch64_clock_reads_are_ordered() {
    let clock = ["arch/aarch64/src/sysregs.rs", "crates/core/libsys/src/lib.rs", "crates/core/stdrt/src/time.rs"];
    for f in clock {
        let text = code(f, "//").join(" ").to_lowercase();
        let mut reads = 0;
        for block in text.split("asm!(").skip(1) {
            let block = &block[..block.find(");").or(block.find(") }")).unwrap_or(block.len())];
            let Some(read) = block.find("cntvct_el0") else { continue };
            reads += 1;
            assert!(block[..read].contains("\"isb\""), "{f}: the counter is read with no `isb` before it: {block}");
            assert!(!block.contains("nomem"), "{f}: the compiler may move the counter read: {block}");
        }
        assert_eq!(reads, 1, "{f}: one clock read");
    }
}

/// Otherwise it runs on the RWX boot alias, or with no upper half.
#[test]
fn aarch64_secondary_parks_without_a_ttbr1() {
    let s = code("kernel/src/entry/aarch64/asm/boot.S", "//");
    let call = at(&s, "bl      aarch64_secondary_ttbr1_attach");
    assert_eq!(s[call + 1], "cbz     x0, _secondary_park", "the attach's refusal is not acted on");
    let f = between("kernel/src/entry/aarch64/mod.rs", "//", "pub extern \"C\" fn aarch64_secondary_ttbr1_attach", "CORE_TTBR1.get(hart)");
    assert!(!f.iter().any(|l| l.contains("TTBR1_BOOT_VALUE")), "the attach still falls back to the boot alias: {f:?}");
}

#[test]
fn crash_dump_decisions_per_task() {
    let rs = read("kernel/src/trap/crash.rs");
    let own = &rs[rs.find("fn own_decisions").expect("own_decisions")..];
    let own = &own[..own.find("\n}\n").unwrap()];
    assert!(own.contains("r.subject == \"tid\"") && own.contains("p.subject == tid || p.subject == proc"),
        "the filter is gone: {own}");
    let cap = &rs[rs.find("pub(super) fn capture").expect("capture")..];
    assert!(cap[..cap.find("read_stack").unwrap()].contains("own_decisions(tid, &mut decisions)"),
        "capture does not take the filtered decisions");
}

#[test]
fn unresolved_el0_abort_not_paged() {
    let rs = read("kernel/src/entry/aarch64/trap.rs");
    let class = &rs[rs.find("fn class(&self) -> TrapClass").expect("class()")..];
    let class = &class[..class.find("fn came_from_user").expect("end of class()")];
    let el0 = class.find("EC_DATA_ABORT_EL0 if el0_abort(self.esr_el1) != El0Abort::Paged => TrapClass::OtherException")
        .expect("class() sends an EL0 abort with any status to the page-fault path");
    let all = class.find("=> TrapClass::PageFault").expect("the page-fault arm");
    assert!(el0 < all, "the status test comes after the arm that takes every abort");
    assert!(rs.contains("(self.vector == VEC_SYNC_LOWER_EL).then(|| fault_kind_of(self.esr_el1))"), "an exception from EL0 is not named by its syndrome");
}

#[test]
fn el0_serror_ends_its_task() {
    let rs = read("kernel/src/entry/aarch64/trap.rs");
    assert!(rs.contains("VEC_SERROR_LOWER_EL | VEC_SERROR_CURRENT_EL_SPX => Some(serror_error(self.esr_el1, serror_verdict_of(self), self.vector == VEC_SERROR_LOWER_EL))"),
        "an SError is not read as a hardware error");
    let v = &rs[rs.find("fn serror_verdict_of").expect("serror_verdict_of")..];
    let v = &v[..v.find("\n}\n").unwrap()];
    assert!(v.contains("VEC_SERROR_LOWER_EL && frame.came_from_user()") && v.contains("SCTLR_EL1_IESB") && v.contains(".ras()"),
        "the verdict skips the vector, IESB or FEAT_RAS: {v}");
    let sl = read("kernel/src/entry/aarch64/asm/trap_entry.S");
    assert!(sl.contains("TRAP_SLOT_EL0 serr_lower64,  VEC_SERR_LO"), "the lower-EL SError slot has its own literal again");
}

#[test]
fn every_pe_sets_iesb() {
    for (f, after) in [("kernel/src/entry/aarch64/boot_hooks.rs", "init_el0_state();"), ("kernel/src/entry/aarch64/arch_entry.rs", "init_el0_state();")] {
        let src = read(f);
        let at = src.find(after).unwrap_or_else(|| panic!("{f}: no {after}"));
        assert!(src[at..].lines().nth(1).unwrap().contains("features::init_ras()"), "{f}: init_ras does not follow init_el0_state");
    }
}
