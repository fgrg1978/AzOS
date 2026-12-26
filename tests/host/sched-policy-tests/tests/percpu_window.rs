// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! No code reads the hart id and then a per-hart table with interrupts on. A tick between the two steps moves the task, and the table read answers for the hart it left.
//! A read is accepted when a mask (`disable_all`, `irq_off`, `IrqOff::new`, `critical_section`, `lock_irqsave`, `with_cpu`, `cli`, `irq_save`) is still open, or a `percpu-hint:` comment says a stale id is harmless. The tag sits in the function body or the comment block above the signature.
//! Not scanned: `kernel/`, `crates/core/sched/src/scheduler/`, and the ISA crates' boot and hypervisor code except x86_64. A new file in a scanned crate is picked up by its directory.

use std::fs;
use std::path::Path;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../..");

/// The reads of the hart id this lint knows. Wrappers around them
/// (`kheap::me`, `kheap_census::hart`, ...) carry the tag themselves.
/// `this_slot()` answers a hart's own slot, so what its caller loads through it is another hart's once the task has moved.
const READS: &[&str] = &["current_cpu_id()", "hart_id()", "hart_id(&", "percpu_id()", "this_cpu()", "this_slot()"];

/// A mask: the hart id read after one of these (and before its restore) is
/// the hart that runs the rest of the window.
const MASKS: &[&str] = &[
    "disable_all(",
    "irq_off(",
    "IrqOff::new(",
    "critical_section(",
    "lock_irqsave(",
    "with_cpu(",
    "cli()",
    "irq_save(",
];

/// What the ISA contract writes of the CPU it is called on (the root it publishes, its root register). The callee trusts its
/// caller to have masked, so the call is held to the same rule as a read of the hart id.
const WRITERS: &[&str] = &["leave_user_root_local(", "install_user_root_local(", "publish_user_root("];

/// What closes a mask.
const RESTORES: &[&str] = &["restore(", "sti()", "drop(irq", "drop(prev"];

const TAG: &str = "percpu-hint:";

/// Directories of the scanned crates: every `*.rs` directly in them.
const DIRS: &[&str] = &[
    "crates/core/sched/src",
    "crates/core/mm/src",
    "crates/core/sync/src",
    "crates/core/syscall/src",
    "crates/core/actuation/src",
    "crates/drivers/console/src",
    "crates/drivers/wdt/src",
    "crates/core/wcet/src",
    "crates/core/irq/src",
    "arch/x86_64/src",
    "arch/x86_64/src/ext/hv",
];

/// Single files of the ISA crates whose other files are boot or hypervisor code.
const FILES: &[&str] = &[
    "arch/riscv/src/tlb.rs",
    "arch/riscv/src/api_impl.rs",
    "arch/riscv/src/platform_impl.rs",
    "arch/riscv/src/cpu/mod.rs",
    "arch/aarch64/src/api_impl.rs",
    "arch/aarch64/src/platform_impl.rs",
    "arch/aarch64/src/cpu/mod.rs",
];

/// A function that IS the accessor (its callers are the sites).
const ACCESSORS: &[&str] = &["hart_id", "this_slot", "current_cpu_id", "percpu_id", "this_cpu", "hw_cpu_id", "percpu_base"];

fn read(rel: &str) -> String {
    fs::read_to_string(Path::new(ROOT).join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn rs_files() -> Vec<String> {
    let mut out: Vec<String> = FILES.iter().map(|s| s.to_string()).collect();
    for d in DIRS {
        let dir = Path::new(ROOT).join(d);
        let mut names: Vec<String> = fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{d}: {e}"))
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "rs"))
            .map(|e| format!("{d}/{}", e.file_name().to_string_lossy()))
            .collect();
        names.sort();
        out.extend(names);
    }
    out
}

/// The code of a line: its `//` comment cut (a `///` or `//!` doc line is all
/// comment).
fn code_of(line: &str) -> &str {
    match line.find("//") {
        Some(i) => &line[..i],
        None => line,
    }
}

fn is_comment(line: &str) -> bool {
    line.trim_start().starts_with("//")
}

/// The name a signature line declares, if it declares a function.
fn fn_name(line: &str) -> Option<String> {
    let c = code_of(line);
    let t = c.trim_start();
    // `fn` as a whole word at the start or after the qualifiers.
    let at = if t.starts_with("fn ") {
        Some(3)
    } else {
        ["pub ", "pub(crate) ", "pub(super) ", "const ", "unsafe ", "extern \"C\" ", "async "]
            .iter()
            .fold(Some(t), |acc, q| acc.map(|a| a.strip_prefix(q).unwrap_or(a)))
            .and_then(|r| r.strip_prefix("fn "))
            .map(|r| t.len() - r.len())
    }?;
    let name: String = t[at..].chars().take_while(|ch| ch.is_alphanumeric() || *ch == '_').collect();
    (!name.is_empty()).then_some(name)
}

/// The first call in `code` of a function that writes this CPU's state ([`WRITERS`]), as its byte offset. Not its declaration.
fn write_at(code: &str) -> Option<usize> {
    let declared = fn_name(code).is_some_and(|n| WRITERS.contains(&format!("{n}(").as_str()));
    if declared { None } else { WRITERS.iter().filter_map(|w| code.find(w)).min() }
}

/// The last read of the hart id in `code` (a whole word: `svm_enabled_this_cpu()`
/// is not `this_cpu()`), as its byte offset.
fn read_at(code: &str) -> Option<usize> {
    READS
        .iter()
        .flat_map(|r| code.match_indices(r).map(|(i, _)| i))
        .filter(|&i| !code[..i].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_'))
        .max()
}

/// One finding: `(line number from 1, the line)`.
type Finding = (usize, String);

/// The reads in `src` that are neither masked nor tagged.
fn unguarded_reads(src: &str) -> Vec<Finding> {
    unguarded(src, read_at)
}

/// The places `at` finds in `src` that are neither masked nor tagged.
fn unguarded(src: &str, at: fn(&str) -> Option<usize>) -> Vec<Finding> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let code = code_of(l);
        if is_comment(l) || at(code).is_none() {
            continue;
        }
        // The signature of the accessor itself is not a read.
        if fn_name(l).is_some_and(|n| ACCESSORS.contains(&n.as_str())) {
            continue;
        }
        // The enclosing function: the nearest signature above.
        let Some(j) = (0..=i).rev().find(|&k| fn_name(lines[k]).is_some()) else {
            out.push((i + 1, l.to_string()));
            continue;
        };
        let name = fn_name(lines[j]).unwrap();
        if ACCESSORS.contains(&name.as_str()) {
            continue;
        }
        // A tag in the comment block above the signature, or in the body.
        let mut top = j;
        while top > 0 && (is_comment(lines[top - 1]) || lines[top - 1].trim_start().starts_with("#[")) {
            top -= 1;
        }
        if lines[top..=i].iter().any(|k| k.contains(TAG)) {
            continue;
        }
        // The last mask before the read, with no restore between it and the read.
        let body: String = lines[j..=i]
            .iter()
            .enumerate()
            .map(|(n, k)| if n == i - j { code } else { code_of(k) })
            .collect::<Vec<_>>()
            .join("\n");
        let before = &body[..body.len() - code.len() + at(code).unwrap()];
        let last_mask = MASKS.iter().filter_map(|m| before.rfind(m)).max();
        let masked = last_mask.is_some_and(|m| !RESTORES.iter().any(|r| before[m..].contains(r)));
        if !masked {
            out.push((i + 1, l.to_string()));
        }
    }
    out
}

#[test]
fn no_scanned_file_reads_the_hart_id_with_interrupts_on() {
    let mut bad = Vec::new();
    for f in rs_files() {
        for (n, l) in unguarded_reads(&read(&f)) {
            bad.push(format!("{f}:{n}: {}", l.trim()));
        }
    }
    assert!(
        bad.is_empty(),
        "these read the hart id with nothing masked in their function; mask before the read \
         (`disable_all`, `irq_off`, `critical_section`), or tag the function with `// {TAG} <why a stale id is harmless>`:\n{}",
        bad.join("\n")
    );
}

/// Every `*.rs` below `dir`, by its path from the root.
fn rs_below(dir: &str) -> Vec<String> {
    let mut out = Vec::new();
    for e in fs::read_dir(Path::new(ROOT).join(dir)).unwrap_or_else(|e| panic!("{dir}: {e}")).filter_map(|e| e.ok()) {
        let rel = format!("{dir}/{}", e.file_name().to_string_lossy());
        if e.path().is_dir() {
            out.extend(rs_below(&rel));
        } else if rel.ends_with(".rs") {
            out.push(rel);
        }
    }
    out.sort();
    out
}

/// A task switched out between the CPU's published root and its register leaves a CPU that no shootdown finds.
/// Mutants `exit-root-around-the-mask`, `member-exit-root-around-the-mask`.
#[test]
fn root_writes_are_masked() {
    let (mut bad, mut calls) = (Vec::new(), 0);
    for f in rs_below("crates/core/sched/src").into_iter().chain(rs_below("crates/core/mm/src")).chain(rs_below("kernel/src")) {
        let src = read(&f);
        calls += src.lines().filter(|l| write_at(code_of(l)).is_some()).count();
        bad.extend(unguarded(&src, write_at).into_iter().map(|(n, l)| format!("{f}:{n}: {}", l.trim())));
    }
    assert!(calls >= 6, "{calls} calls found: the contract's names moved");
    assert!(bad.is_empty(), "these write this CPU's root with interrupts on:\n{}", bad.join("\n"));

    let open = "fn f() {\n    ARCH.leave_user_root_local(word, root);\n}\n";
    let closed = "fn f() {\n    let irq = ARCH.disable_all();\n    ARCH.leave_user_root_local(word, root);\n    ARCH.restore(irq);\n}\n";
    let late = "fn f() {\n    let irq = ARCH.disable_all();\n    ARCH.restore(irq);\n    ARCH.leave_user_root_local(word, root);\n}\n";
    assert_eq!([open, closed, late].map(|s| unguarded(s, write_at).len()), [1, 0, 1]);
}

/// The exit's look at the preemption depth and the repair of it are one CPU's. Mutant `exit-depth-unmasked`.
#[test]
fn exit_reads_its_own_depth() {
    let s = read("crates/core/sched/src/scheduler/lifecycle.rs");
    in_order(
        &body(&s, "pub fn task_exit_with_code("),
        &["ARCH.disable_all()", "preempt::disabled()", "force_zero_depth()", "ARCH.restore(irq)", "proc_exit("],
    );
}

#[test]
fn every_tag_carries_a_reason() {
    let mut bad = Vec::new();
    for f in rs_files() {
        for (n, l) in read(&f).lines().enumerate() {
            if let Some(at) = l.find(TAG) {
                if l[at + TAG.len()..].trim().len() < 8 {
                    bad.push(format!("{f}:{}: {}", n + 1, l.trim()));
                }
            }
        }
    }
    assert!(bad.is_empty(), "a `{TAG}` tag with no reason:\n{}", bad.join("\n"));
}

// ── the lint itself ────────────────────────────────────────────────────────

#[test]
fn the_lint_flags_a_read_before_the_mask() {
    let src = "fn f() {\n    let cpu = current_cpu_id();\n    let irq = ARCH.disable_all();\n    use_it(cpu);\n    ARCH.restore(irq);\n}\n";
    assert_eq!(unguarded_reads(src).len(), 1);
}

#[test]
fn the_lint_accepts_a_read_inside_the_mask() {
    let src = "fn f() {\n    let irq = ARCH.disable_all();\n    let cpu = ARCH.hart_id();\n    use_it(cpu);\n    ARCH.restore(irq);\n}\n";
    assert!(unguarded_reads(src).is_empty());
}

#[test]
fn the_lint_flags_a_read_after_the_mask_was_closed() {
    let src = "fn f() {\n    let irq = ARCH.disable_all();\n    step();\n    ARCH.restore(irq);\n    let cpu = ARCH.hart_id();\n}\n";
    assert_eq!(unguarded_reads(src).len(), 1);
}

/// The shape `preempt::depth` had: the hart named through the contract, and a load through the slot of the hart it was on.
/// Mutants `lint-contract-read-unseen`, `lint-slot-read-unseen`.
#[test]
fn lint_flags_a_slot_read() {
    let contract = "fn f() -> u32 {\n    let hart = azos_arch::Cpu::hart_id(&azos_arch::ARCH);\n    TABLE[hart].load(Relaxed)\n}\n";
    let slot = "fn depth() -> u32 {\n    match this_slot() {\n        Some(s) => s.depth.load(Relaxed),\n        None => 0,\n    }\n}\n";
    let masked = "fn depth() -> u32 {\n    let irq = ARCH.disable_all();\n    let d = load(this_slot());\n    ARCH.restore(irq);\n    d\n}\n";
    assert_eq!([contract, slot, masked].map(|s| unguarded_reads(s).len()), [1, 1, 0]);
}

/// Mutant `depth-second-look-unmasked`.
#[test]
fn depth_looks_again_masked() {
    let s = read("crates/core/sync/src/preempt.rs");
    in_order(&body(&s, "fn depth_masked("), &["disable_all()", "this_slot()", "restore("]);
}

#[test]
fn the_lint_accepts_a_remask_after_a_restore() {
    let src = "fn f() {\n    let t = irq_off();\n    irq_restore(t);\n    work();\n    let t = irq_off();\n    let cpu = ARCH.hart_id();\n    irq_restore(t);\n}\n";
    assert!(unguarded_reads(src).is_empty());
}

#[test]
fn the_lint_accepts_a_tag_and_flags_its_absence() {
    let tagged = "/// A hint.\n// percpu-hint: placement only, a stale hart costs a worse choice\nfn f() -> usize {\n    current_cpu_id()\n}\n";
    assert!(unguarded_reads(tagged).is_empty());
    let bare = "fn f() -> usize {\n    current_cpu_id()\n}\n";
    assert_eq!(unguarded_reads(bare).len(), 1);
}

#[test]
fn a_tag_of_another_function_does_not_cover_this_one() {
    let src = "// percpu-hint: this one is a hint, whatever follows\nfn a() -> usize {\n    current_cpu_id()\n}\n\nfn b() -> usize {\n    current_cpu_id()\n}\n";
    assert_eq!(unguarded_reads(src).len(), 1, "the second function has no tag of its own");
}

#[test]
fn the_lint_ignores_comments_and_the_accessor_itself() {
    let src = "// calls current_cpu_id() in prose\n/// and hart_id() in a doc line\npub fn hart_id() -> usize {\n    read_tp()\n}\nfn g() {\n    // this_cpu() here is only a word\n}\n";
    assert!(unguarded_reads(src).is_empty());
}

// ── the fixed sites keep their window around the right operations ──────────

/// The text of the function `sig` names, from its signature to the next
/// signature at the same indentation or the end of the file.
fn body(src: &str, sig: &str) -> String {
    let at = src.find(sig).unwrap_or_else(|| panic!("`{sig}` moved"));
    let rest = &src[at..];
    let indent = src[..at].rsplit('\n').next().map_or(0, |l| l.len());
    let mut end = rest.len();
    let mut off = 0;
    for (n, l) in rest.split_inclusive('\n').enumerate() {
        if n > 0 && fn_name(l).is_some() && l.len() - l.trim_start().len() <= indent {
            end = off;
            break;
        }
        off += l.len();
    }
    rest[..end].to_string()
}

fn in_order(b: &str, marks: &[&str]) {
    let mut at = 0;
    for m in marks {
        let Some(p) = b[at..].find(m) else { panic!("`{m}` missing or out of order in:\n{b}") };
        at += p + m.len();
    }
}

#[test]
fn timebase_program_masks_before_it_reads_the_hart() {
    let s = read("crates/core/time/src/lib.rs");
    in_order(&body(&s, "fn program("), &["disable_all()", "hart_id()", "set_timer(", "restore("]);
    in_order(&body(&s, "pub fn tick_restart("), &["disable_all()", "tick_stopped()", "programmed()", "program(", "restore("]);
}

/// Both ways the timer interrupt re-arms write the comparator whatever the record says.
///
/// Mutant `isr-arm-trusts-record`.
#[test]
fn timer_interrupt_always_arms() {
    let s = read("crates/core/time/src/lib.rs");
    for f in ["pub fn set_next_tick_from(", "pub fn set_next_tick_smart("] {
        assert_eq!(body(&s, f).matches(", true);").count(), 2, "{f}");
    }
}

#[test]
fn classes_current_masks_across_the_hart_and_its_slot() {
    let s = read("crates/core/sched/src/classes.rs");
    in_order(&body(&s, "pub fn current("), &["disable_all()", "current_cpu_id()", "current_idx", "restore("]);
}

#[test]
fn reserve_keeps_the_caller_on_its_hart_until_it_is_pinned() {
    let s = read("crates/core/sched/src/rt.rs");
    in_order(
        &body(&s, "fn reserve_asked("),
        &["critical_section()", "current_cpu_id()", "set_affinity(cpu as i8)", "drop(admission)"],
    );
}

#[test]
fn the_offline_thread_checks_its_cpu_with_interrupts_off() {
    let s = read("crates/core/sched/src/smp.rs");
    in_order(&body(&s, "fn offline_thread("), &["disable_all()", "current_cpu_id() != cpu", "offline_here("]);
}

#[test]
fn the_mutex_holder_word_reads_hart_and_class_in_one_window() {
    let s = read("crates/core/sync/src/lockdep.rs");
    in_order(&body(&s, "fn holder_word_slow("), &["disable_all()", "hart_id()", "current_is_rt()", "restore("]);
}

#[test]
fn qsbr_decides_and_acts_on_the_return_to_user_on_one_cpu() {
    let s = read("crates/core/sync/src/qsbr.rs");
    in_order(&body(&s, "fn user_return("), &["disable_all()", "rt_cpu(this_cpu())", "eqs_enter_here()", "report_qs()", "restore("]);
    let at = s.find("impl Drop for TrapBoundary").expect("TrapBoundary's drop moved");
    let drop = &s[at..at + s[at..].find("\n}\n").expect("end of the impl")];
    assert!(drop.contains("user_return()") && !drop.contains("this_cpu()"), "the drop decides outside the window:\n{drop}");
}

#[test]
fn irq_enable_tests_the_hart_and_writes_its_file_under_a_mask() {
    let s = read("crates/core/irq/src/irqchip.rs");
    in_order(&body(&s, "pub fn enable_irq("), &["is_aia()", "imsic_set(hart, irq, true)"]);
    in_order(&body(&s, "pub fn disable_irq("), &["is_aia()", "imsic_set(hart, irq, false)"]);
    in_order(&body(&s, "fn imsic_set("), &["disable_all()", "hart_id()", "MSI_PENDING.set_own(hart, irq, on, imsic_write)", "restore("]);
    in_order(&body(&s, "pub fn msi_ipi_work("), &["disable_all()", "drain(azos_arch::ARCH.hart_id()", "restore("]);
    in_order(&body(&s, "fn imsic_write("), &["imsic::enable(id)", "imsic::disable(id)"]);
}

#[test]
fn the_riscv_shootdown_flushes_and_reads_its_hart_in_one_window() {
    let s = read("arch/riscv/src/tlb.rs");
    in_order(
        &body(&s, "pub fn shootdown("),
        &["disable_all()", "flush_here(", "hart_id()", "restore(", "mark_space_stale(", "remote_sfence_vma"],
    );
    in_order(&body(&s, "pub fn flush_here("), &["read_satp()", "sfence_vma"]);
    let a = read("arch/riscv/src/api_impl.rs");
    for sig in ["fn flush_tlb_all(", "fn flush_tlb_page("] {
        in_order(&body(&a, sig), &["disable_all()", "sfence_vma", "mark_all_stale(crate::cpu::hart_id())", "restore("]);
    }
}

/// A CPU is named to the shootdown only once its LAPIC takes the IPI: a request sent before is lost, and its sender waits with the lock.
/// **Mutation.** Publish the root in the resume assembly, or join before the interrupt controller: red.
#[test]
fn returning_cpu_joins_when_reachable() {
    let resume = read("kernel/src/entry/x86_64/resume.rs");
    assert!(!resume.contains("AZOS_HART_CR3"), "the resume assembly publishes the root");
    in_order(&resume, &["azos_cpu_resume_restore:", "movq %rax, %cr3", "fn resume_hook(", "secondary_hw_init(cpu)"]);
    in_order(&body(&read("kernel/src/boot/smp.rs"), "fn secondary_hw_init("), &["secondary_irq_init(", "secondary_tlb_online("]);
    let entry = read("kernel/src/entry/x86_64/arch_entry.rs");
    in_order(&body(&entry, "fn secondary_tlb_online("), &["tlb::join(cpu)"]);
    in_order(&body(&entry, "fn secondary_irq_init("), &["apic::init_local(cpu)"]);
    in_order(&body(&read("arch/x86_64/src/tlb.rs"), "pub fn join("), &["publish(cpu, ", "flush_all()"]);
}

/// A refused stop: shootdowns skipped the CPU while it read as gone.
/// **Mutation.** Publish without the flush: red.
#[test]
fn refused_stop_flushes_after_publishing() {
    let x86 = read("arch/x86_64/src/platform_impl.rs");
    in_order(&body(&x86, "fn tlb_return("), &["tlb::stay(cpu, word)"]);
    in_order(&body(&read("arch/x86_64/src/tlb.rs"), "pub fn stay("), &["publish(cpu, cr3)", "flush_all()"]);
    in_order(&body(&read("arch/riscv/src/platform_impl.rs"), "fn tlb_return("), &["publish(cpu, word)", "sfence_vma()"]);
}

#[test]
fn the_x86_shootdown_flushes_and_reads_its_cpu_in_one_window() {
    let s = read("arch/x86_64/src/tlb.rs");
    in_order(
        &body(&s, "pub fn shootdown("),
        &["disable_all()", "percpu_id()", "do_local", "restore(", "mark_space_stale(", "remote("],
    );
    in_order(&body(&s, "pub fn shootdown_kernel("), &["disable_all()", "percpu_id()", "do_local(", "restore(", "remote("]);
    // The request lock's wait serves the CPU it runs on (`serve_waiting`, the
    // lock waiters' hook too), read per call under a mask (`serve_here`).
    in_order(&body(&s, "fn remote("), &["request_in(", "run_request(there", "no_preempt(", "serve_waiting()"]);
    in_order(&body(&s, "fn run_request("), &["disable_all()", "post(", "send(mask)", "restore(", "serve_waiting()"]);
    in_order(&body(&s, "fn serve_here("), &["disable_all()", "percpu_id()", "serve_with(here", "restore("]);
    let l = read("arch/x86_64/src/api_impl.rs");
    in_order(&body(&l, "fn flush_tlb_all("), &["disable_all()", "flush_all()", "mark_all_stale(self.hart_id())", "restore("]);
    in_order(
        &body(&read("arch/x86_64/src/ext/hv/mod.rs"), "fn stage2_flush("),
        &["disable_all()", "vcpu::flush(vmid, crate::cpu::percpu_id()", "restore("],
    );
}

/// `Cpu::halt` is called with interrupts on (`secondary_tlb_online`, the per-CPU area and the overflow stack at boot): a tick would
/// run the scheduler on a hart that was stopped.
/// **Mutation.** Wait without the mask on one ISA: red.
#[test]
fn halt_masks_before_it_waits() {
    in_order(&body(&read("arch/riscv/src/api_impl.rs"), "fn halt(&self)"), &["disable_all()", "write_sie(0)", "loop", "wfi()"]);
    in_order(&body(&read("arch/aarch64/src/api_impl.rs"), "fn halt(&self)"), &["disable_all()", "disarm()", "loop", "wfi()"]);
    in_order(&body(&read("arch/x86_64/src/cpu/mod.rs"), "pub fn halt_forever("), &["loop", "cli()", "hlt()"]);
}
