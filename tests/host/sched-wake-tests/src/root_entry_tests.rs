// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A task's first entry to user mode against an ASID rollover, and the exit that leaves its root against a switch, in each
//! place one can come. The ASID table and the question a shootdown asks are the kernel's; the CPU is a model of what a switch
//! does to it.

use crate::root_entry::{leave, settle};
use azos_arch_api::tlb_gen::{harts_scopable, leave_root, SpaceTable};
use std::cell::Cell;

const SPACE: usize = 0x8_0123;
const OTHER: usize = 0x8_0456;

struct Cpu {
    table: SpaceTable<16, 1>,
    /// The generation this CPU's translations are of.
    gen: Cell<u32>,
    /// The ASID in its root register.
    live: Cell<u16>,
    irqs: Cell<bool>,
}

impl Cpu {
    fn new() -> Self {
        let cpu = Cpu { table: SpaceTable::new(), gen: Cell::new(0), live: Cell::new(0), irqs: Cell::new(true) };
        assert!(cpu.table.assign(SPACE, 7));
        cpu.load();
        cpu
    }

    /// What a switch to the task does: the ASID its space owns now, in the generation of now.
    fn load(&self) -> usize {
        if self.table.asid_of(SPACE) == 0 {
            assert!(self.table.assign(SPACE, 2));
        }
        self.live.set(self.table.asid_of(SPACE));
        self.gen.set(self.table.generation());
        usize::from(self.live.get())
    }

    /// With interrupts on, the task can lose the CPU here. Another space's start rolls the ASIDs over, and the task comes back.
    fn strike(&self) {
        if self.irqs.get() {
            self.table.reset(self.table.generation() + 1);
            assert!(self.table.assign(OTHER, 1));
            self.load();
        }
    }

    /// Does the shootdown of a page of the space reach what this CPU holds for it?
    fn told(&self) -> bool {
        let asid = self.table.asid_of(SPACE);
        let scoped = asid != 0 && harts_scopable(|_| self.gen.get(), self.table.generation(), 1);
        !scoped || asid == self.live.get()
    }
}

/// Mutant `entry-root-before-mask`: interrupts go off after the look. Mutant `entry-root-as-handed`: the word given is loaded.
#[test]
fn first_entry_survives_rollover() {
    const PLACES: usize = 6;
    for struck in 0..PLACES {
        let cpu = Cpu::new();
        let word = usize::from(cpu.live.get());
        let at = |place| if place == struck { cpu.strike() };
        at(0);
        let loaded = settle(
            word,
            || {
                at(1);
                cpu.irqs.set(false);
                at(2);
            },
            |_| {
                at(3);
                let word = cpu.load();
                at(4);
                word
            },
        );
        at(5);
        // The return to user mode writes the register once more.
        cpu.live.set(loaded as u16);
        assert!(!cpu.irqs.get(), "the task can lose the CPU between the look and user mode");
        assert!(cpu.told(), "a rollover in place {struck}: user mode runs under an ASID no shootdown names");
    }
}

#[test]
fn zero_root_loads_nothing() {
    let masked = Cell::new(false);
    assert_eq!(settle(0, || masked.set(true), |_| panic!("0 is no root to load")), 0);
    assert!(masked.get(), "the entry runs with interrupts off all the same");
}

/// Every first entry settles the root it was handed, and an exec's return loads none: a switch since the exec has loaded the
/// task's own word. Mutants `entry-root-unsettled`, `exec-root-reloaded`.
#[test]
fn handed_root_is_settled() {
    let code = |src: &str| src.lines().map(|l| l.split("//").next().unwrap_or("").trim()).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("\n");
    let p = code(include_str!("../../../../crates/core/sched/src/process.rs"));
    let barrier = "crate::asid::enter_user_barrier();\n";
    assert_eq!(p.matches(barrier).count(), 4, "two entries, each written twice for the three ISAs");
    assert_eq!(p.matches(&format!("{barrier}let satp = crate::asid::enter_user_root(satp);\n")).count(), 4, "an entry loads the root as it was handed over");
    for (isa, trap) in [
        ("aarch64", include_str!("../../../../kernel/src/entry/aarch64/trap.rs")),
        ("riscv64", include_str!("../../../../kernel/src/entry/riscv64/trap.rs")),
        ("x86_64", include_str!("../../../../kernel/src/entry/x86_64/trap.rs")),
    ] {
        let t = code(trap);
        let from = &t[t.find("fn exec_enter(").expect("the exec hand-off")..];
        let body = &from[..from[1..].find("\nfn ").map_or(from.len(), |n| n + 1)];
        // The root names the image whose FPU state starts; nothing else in the hand-off may read it.
        let rest = body.replace("fp::start_image(ctx.satp, ctx.entry);", "");
        assert!(!rest.contains("satp") && body.contains(";\n0\n}\n"), "{isa}: the return loads the root of the hand-off");
    }
}

const KERNEL: usize = 0;
const MINE: usize = 0x8_0123;
const THEIRS: usize = 0x8_0456;

/// Two CPUs, what each publishes for shootdowns and what its root register holds; one task that ends.
struct Pair {
    published: [Cell<usize>; 2],
    live: [Cell<usize>; 2],
    here: Cell<usize>,
    irqs: Cell<bool>,
}

impl Pair {
    fn new(irqs: bool) -> Self {
        Pair {
            published: [Cell::new(MINE), Cell::new(KERNEL)],
            live: [Cell::new(MINE), Cell::new(KERNEL)],
            here: Cell::new(0),
            irqs: Cell::new(irqs),
        }
    }

    fn switch(&self, cpu: usize, root: usize) {
        self.published[cpu].set(root);
        self.live[cpu].set(root);
    }

    /// With interrupts on, the task loses its CPU to another process and goes on where it is taken. Its slot names the
    /// kernel root since before the exit began to leave its own.
    fn strike(&self) {
        if self.irqs.get() {
            self.switch(self.here.get(), THEIRS);
            self.here.set(1 - self.here.get());
            self.switch(self.here.get(), KERNEL);
        }
    }
}

/// After the exit has left its root, a shootdown of any space finds every CPU that runs it, and no CPU is on the dead one.
/// Mutants `exit-root-unmasked`, `exit-root-mask-dropped-early`.
#[test]
fn exit_leaves_on_one_cpu() {
    const PLACES: usize = 7;
    for irqs in [true, false] {
        for struck in 0..PLACES {
            let m = Pair::new(irqs);
            let at = |place| if place == struck { m.strike() };
            at(0);
            leave(
                || {
                    at(1);
                    let was = m.irqs.replace(false);
                    at(2);
                    was
                },
                || {
                    let cpu = m.here.get();
                    at(3);
                    m.published[cpu].set(KERNEL);
                    at(4);
                    m.live[m.here.get()].set(KERNEL);
                    at(5);
                },
                |was| m.irqs.set(was),
            );
            at(6);
            for cpu in 0..2 {
                assert_eq!(m.published[cpu].get(), m.live[cpu].get(), "a switch in place {struck}: CPU {cpu} publishes a root it does not run");
                assert_ne!(m.live[cpu].get(), MINE, "a switch in place {struck}: CPU {cpu} is on the root of the task that ended");
            }
            assert_eq!(m.irqs.get(), irqs, "the exit goes on as it came");
        }
    }
}

/// A shooter that unmaps a page of the root this CPU leaves, in each place: it asks the CPU, or the CPU is off the root.
/// Mutant `leave-publishes-first`.
#[test]
fn leaving_cpu_answers_until_off() {
    for struck in 0..5 {
        let (published, live) = (Cell::new(MINE), Cell::new(MINE));
        let at = |place| {
            if place == struck {
                assert!(published.get() == MINE || live.get() != MINE, "place {struck}: the page is freed under a CPU on its root");
            }
        };
        at(0);
        leave_root(
            || {
                at(1);
                live.set(KERNEL);
                at(2);
            },
            || {
                published.set(KERNEL);
                at(3);
            },
        );
        at(4);
        assert_eq!((published.get(), live.get()), (KERNEL, KERNEL));
    }
}

/// Mutants `rv-leave-enters`, `x86-leave-enters`, `a64-leave-enters`: the ISA leaves a root as it enters one.
#[test]
fn each_isa_leaves_in_order() {
    // From the signature to the brace that closes it, at the signature's own indentation.
    let after = |src: &str, sig: &str| {
        let at = src.find(sig).unwrap_or_else(|| panic!("`{sig}` moved"));
        let indent = &src[src[..at].rfind('\n').map_or(0, |n| n + 1)..at];
        src[at..at + src[at..].find(&format!("\n{indent}}}\n")).expect("its end")].to_string()
    };
    let rv = after(include_str!("../../../../arch/riscv/src/platform_impl.rs"), "fn leave_user_root_local(");
    assert!(rv.contains("cpu::leave_satp(word)"));
    let x86 = after(include_str!("../../../../arch/x86_64/src/platform_impl.rs"), "fn leave_user_root_local(");
    assert!(x86.contains("tlb::leave_word("));
    for (isa, body, load) in [
        ("riscv64", include_str!("../../../../arch/riscv/src/cpu/mod.rs"), ("pub(crate) fn leave_satp(","leave_root(|| load_satp(val), ||")),
        ("x86_64", include_str!("../../../../arch/x86_64/src/tlb.rs"), ("pub fn leave_word(", "leave_root(|| mmu::cpu::write_cr3(")),
        ("aarch64", include_str!("../../../../arch/aarch64/src/platform_impl.rs"), ("fn leave_user_root_local(", "|| crate::sysregs::install_ttbr0_flush_local(published),")),
    ] {
        let b = after(body, load.0);
        let (l, p) = (b.find(load.1), b.rfind("publish("));
        assert!(b.contains("leave_root(") && l.is_some() && l < p, "{isa}: the root is published before the register is written");
    }
}
