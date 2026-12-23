// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for `crates/core/sched/src/timeprot.rs`, the real file: which
//! switch is protected, what the record says ran, the pad, and the group a
//! child Domain inherits. The flush and the clock are closures, the seams
//! `asid::tp_protect` fills with `Cpu::time_protect` and `Cpu::now_ticks`.

use std::cell::Cell;

use azos_arch_api::qos::mech::{BRANCH, L1D, LLC, PAD};

use crate::domain;
use crate::domain_tests::serial;
use crate::timeprot::{barrier, barrier_from, mechanisms, runs_user_code, needs_barrier, pad, pad_ticks, protect, record_once, switch_in, Ctx, Held, Last, LastUser, Policy};

const fn held(group: u32, partition: u16, isolated: bool) -> Held {
    Held { group, partition, isolated }
}

#[test]
fn protection_survives_unprotected_switches() {
    let last = Last::new();
    let (a, b) = (held(0x11, 0, false), held(0x22, 0, false));
    assert_eq!(last.enter(0, a), None, "nothing held yet");
    assert_eq!(last.enter(0, held(0, 0, false)), None, "an unprotected Domain is not protected from");
    assert_eq!(last.enter(0, b), Some(a), "A, idle, B: A's state is still in the core");
    assert_eq!(last.enter(0, b), None, "the same group");
    assert_eq!(last.enter(1, a), None, "another hart holds nothing of B");
    assert_eq!(last.enter(0, a), Some(b));
}

#[test]
fn mechanisms_name_what_ran() {
    let (p1, p2) = (held(1, 1, true), held(2, 2, true));
    assert_eq!(mechanisms(L1D | BRANCH, p1, p2, true), L1D | BRANCH | LLC | PAD);
    assert_eq!(mechanisms(0, p1, held(2, 1, true), false), 0, "one partition shared");
    assert_eq!(mechanisms(0, p1, held(2, 2, false), false), 0, "one not isolated");
    assert_eq!(mechanisms(0xF0, p1, p1, false), 0, "only flush bits come from the flush");
}

#[test]
fn pad_holds_or_counts_overrun() {
    let t = Cell::new(5u64);
    let tick = || {
        let v = t.get();
        t.set(v + 1);
        v
    };
    assert!(!pad(0, 0, tick), "no pad configured");
    assert!(pad(0, 10, tick));
    assert!(t.get() > 10, "spun to the end");
    t.set(20);
    assert!(!pad(0, 10, tick), "already past it: an overrun");
    assert_eq!(pad_ticks(1, 1_000_000_000), 1);
    assert_eq!(pad_ticks(1, 10_000_000), 1, "rounded up");
    assert_eq!(pad_ticks(1_000, 24_000_000), 24);
}

#[test]
fn protect_runs_flush_and_pad() {
    let asked = Cell::new(0u8);
    let ran = protect(held(1, 0, false), held(2, 0, false), 0, || 0, |m| {
        asked.set(m);
        m & BRANCH
    });
    assert_eq!(asked.get(), L1D, "the branch barrier has its own path");
    assert_eq!(ran, 0, "the record names what the CPU ran, not what was asked");
    assert_eq!(protect(held(1, 0, false), held(2, 0, false), 0, || 0, |_| 0), 0, "none");
}

#[test]
fn record_once_per_mechanism_set() {
    let _s = serial();
    let d = domain::create().unwrap();
    let (from, to) = (held(0x11, 0, false), held(d, 0, false));
    let before = records(d);
    assert!(record_once(d, from, to, BRANCH), "the first switch that ran it");
    assert!(!record_once(d, from, to, BRANCH), "not on every switch");
    assert!(record_once(d, from, to, 0), "\"none\" is a set of its own");
    assert_eq!(records(d).len(), before.len() + 2);
    let mine: Vec<_> = records(d).into_iter().skip(before.len()).collect();
    assert_eq!(mine, [(0, [0x11, d as u64, BRANCH as u64]), (3, [0x11, d as u64, 0])], "Admit with the set, Deny with none");
    while domain::live(d) != 0 {
        domain::leave(d);
    }
}

#[test]
fn child_inherits_protection_group() {
    let _s = serial();
    let a = domain::create().unwrap();
    assert_eq!(domain::tp_group(a), domain::NONE);
    domain::set_time_protection(a, true);
    domain::set_isolated(a, true);
    assert_eq!(domain::tp_group(a), a);
    let c = domain::create_child(a).unwrap();
    assert_eq!(domain::tp_group(c), c, "the child is protected, as a Domain of its own");
    assert!(domain::isolated(c), "and as isolated as its creator");
    domain::set_time_protection(c, false);
    assert_eq!(domain::tp_group(c), domain::NONE, "its own row decides");
    for k in [c, a] {
        while domain::live(k) != 0 {
            domain::leave(k);
        }
    }
}

/// The `time-protection` records of subject `d` in the ring: (verdict, numbers).
fn records(d: u32) -> Vec<(u8, [u64; 3])> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == azos_decision::Rule::TimeProtection as u8 && r.subject == d {
            v.push((r.verdict, r.n));
        }
    });
    v
}

/// Kconfig `TIME_PROTECTION` off: an opted-in Domain arms nothing; on, it
/// arms the switch path (gate rows for both values).
#[test]
fn armed_needs_kconfig_opt_in() {
    let _s = serial();
    assert!(!crate::timeprot::armed() || crate::timeprot::ON);
    let d = domain::create().unwrap();
    domain::set_time_protection(d, true);
    assert_eq!(crate::timeprot::armed(), crate::timeprot::ON);
    while domain::live(d) != 0 {
        domain::leave(d);
    }
}

const fn ctx(domain: u32, group: u32, trust: u8) -> Ctx {
    Ctx { domain, group, trust }
}

#[test]
fn barrier_decision_table() {
    use Policy::*;
    let none = ctx(domain::NONE, domain::NONE, domain::TRUST_NONE);
    let (a, b) = (ctx(0x11, 0x11, 0), ctx(0x22, 0x22, 0));
    let (u, v) = (ctx(0x33, domain::NONE, 7), ctx(0x44, domain::NONE, 7));
    let t = ctx(0x55, domain::NONE, 0);
    let rows = [
        (Never, a, b, false),
        (OptIn, a, b, true),
        (OptIn, a, t, false),
        (OptIn, t, a, false),
        (OptIn, none, a, false),
        (Trust, a, t, false),
        (Trust, a, u, true),
        (Trust, u, a, true),
        (Trust, u, v, false),
        (Trust, none, a, true),
        (Trust, a, none, true),
        (All, a, t, true),
        (All, u, v, true),
        (All, none, a, true),
        (All, a, none, true),
    ];
    for (p, from, to, want) in rows {
        assert_eq!(needs_barrier(p, from, to), want, "{p:?} {from:?} -> {to:?}");
    }
    for p in [Never, OptIn, Trust, All] {
        assert!(!needs_barrier(p, a, a), "{p:?}: the same Domain");
        assert!(!needs_barrier(p, none, none), "{p:?}: no Domain twice");
    }
}

#[test]
fn barrier_is_symmetric() {
    use Policy::*;
    let (a, u) = (ctx(0x11, 0x11, 0), ctx(0x33, domain::NONE, 7));
    for p in [Never, OptIn, Trust, All] {
        assert_eq!(needs_barrier(p, a, u), needs_barrier(p, u, a), "{p:?}");
    }
}

#[test]
fn kernel_task_keeps_last_user() {
    let last = LastUser::new();
    let (a, b) = (ctx(0x11, 0x11, 0), ctx(0x22, 0x22, 0));
    assert_eq!(switch_in(&last, Policy::All, 0, true, a.domain), None, "the first Domain on the hart");
    assert_eq!(switch_in(&last, Policy::All, 0, false, domain::NONE), None, "a kernel thread owes nothing");
    assert_eq!(last.held_domain(0), Some(0x11), "and leaves A held");
    assert_eq!(switch_in(&last, Policy::All, 0, false, b.domain), None, "a kernel task of B's Domain neither");
    assert_eq!(last.held_domain(0), Some(0x11));
    let (prev, next) = switch_in(&last, Policy::All, 0, true, b.domain).expect("A, kernel thread, B pays");
    assert_eq!(prev.domain, 0x11, "against A, not against the kernel thread");
    assert_eq!(next.domain, 0x22);
    assert_eq!(last.held_domain(1), None, "per hart");
    assert_eq!(last.enter(usize::MAX, a), None, "out of range");
}

#[test]
fn kernel_words_are_not_user() {
    assert!(!runs_user_code(0, 0x80), "no address space");
    assert!(!runs_user_code(0x80, 0x80), "the kernel root");
    assert!(runs_user_code(0x81, 0x80), "a user root");
}

#[test]
fn barrier_from_applies_policy() {
    let (a, b) = (ctx(0x11, 0x11, 0), ctx(0x22, 0x22, 0));
    let last = LastUser::new();
    assert_eq!(barrier_from(&last, Policy::All, 0, a), None, "first Domain on the hart");
    assert_eq!(barrier_from(&last, Policy::Never, 0, b), None, "never");
    assert_eq!(barrier_from(&last, Policy::All, 0, a), Some(b), "the held one moved to B even when nothing ran");
    assert_eq!(barrier_from(&last, Policy::All, 0, a), None, "same Domain");
}

#[test]
fn opt_out_keeps_held() {
    let last = LastUser::new();
    let (a, t, b) = (ctx(0x11, 0x11, 0), ctx(0x33, domain::NONE, 0), ctx(0x22, 0x22, 0));
    assert_eq!(barrier_from(&last, Policy::OptIn, 0, a), None);
    assert_eq!(barrier_from(&last, Policy::OptIn, 0, t), None, "a Domain that did not opt in owes nothing");
    assert_eq!(last.held_domain(0), Some(0x11), "and does not replace A");
    assert_eq!(barrier_from(&last, Policy::OptIn, 0, b), Some(a), "A, T, B still protects A from B");
    let last = LastUser::new();
    assert_eq!(barrier_from(&last, Policy::Trust, 0, a), None);
    assert_eq!(barrier_from(&last, Policy::Trust, 0, t), None, "same class");
    assert_eq!(last.held_domain(0), Some(0x33), "Trust and All hold every user Domain");
}

#[test]
fn user_entry_barrier() {
    let src = include_str!("../../../../crates/core/sched/src/process.rs");
    for sig in ["pub unsafe fn sret_to_user(", "pub unsafe fn sret_to_user_forked("] {
        let mut targets = Vec::new();
        for (at, _) in src.match_indices(sig) {
            let body = &src[at..at + src[at..].find("\n}\n").expect("its end")];
            if body.contains("todo!") {
                continue;
            }
            targets.push(src[..at].lines().next_back().expect("target guard"));
            let first = body.lines().nth(1).expect("a body").trim();
            assert_eq!(first, "crate::asid::enter_user_barrier();", "{sig} runs the barrier first");
        }
        assert_eq!(targets, [
            r#"#[cfg(target_arch = "riscv64")]"#,
            r#"#[cfg(all(target_os = "none", any(target_arch = "aarch64", target_arch = "x86_64")))]"#,
        ], "{sig} must cover all three ISAs");
    }
    let asid = include_str!("../../../../crates/core/sched/src/asid.rs");
    let at = asid.find("pub fn enter_user_barrier").expect("enter_user_barrier");
    let body = &asid[at..at + asid[at..].find("\n}\n").unwrap()];
    assert!(body.find("disable_all").unwrap() < body.find("switch_in").unwrap(), "interrupts off before the held Domain moves");
}

#[test]
fn user_entry_symbols_match() {
    let src = include_str!("../../../../crates/core/sched/src/process.rs");
    for (arch, kernel) in [
        ("aarch64", include_str!("../../../../kernel/src/entry/aarch64/trap.rs")),
        ("x86_64", include_str!("../../../../kernel/src/entry/x86_64/trap.rs")),
    ] {
        let guard = format!("#[cfg(all(target_arch = \"{arch}\", target_os = \"none\"))]\nunsafe extern \"C\" {{");
        let (_, bindings) = src.split_once(guard.as_str()).expect("ISA entry declarations");
        let (bindings, _) = bindings.split_once("\n}").expect("end of extern block");
        for name in ["enter_user", "enter_user_forked"] {
            let binding = format!("#[link_name = \"{arch}_{name}\"]\n    fn {name}(");
            assert!(bindings.contains(binding.as_str()), "{arch} {name} must call its own entry");
            let export = format!("pub unsafe extern \"C\" fn {arch}_{name}(");
            assert!(kernel.contains(export.as_str()), "missing {arch} {name} implementation");
        }
    }
}

#[test]
fn barrier_runs_branch_only() {
    let _s = serial();
    let d = domain::create().unwrap();
    let asked = Cell::new(0u8);
    let (a, b) = (ctx(0x11, 0x11, 0), ctx(d, domain::NONE, 0));
    let before = records(d).len();
    assert_eq!(barrier(a, b, |m| { asked.set(m); 0xFF }), BRANCH, "only the branch bit is the barrier's");
    assert_eq!(asked.get(), BRANCH, "L1D is not asked for");
    assert_eq!(barrier(a, b, |_| 0), 0, "a CPU with none: a declared gap");
    let mine: Vec<_> = records(d).into_iter().skip(before).collect();
    assert_eq!(mine, [(0, [0x11, d as u64, BRANCH as u64]), (3, [0x11, d as u64, 0])]);
    while domain::live(d) != 0 {
        domain::leave(d);
    }
}

#[test]
fn trust_class_is_inherited() {
    let _s = serial();
    let a = domain::create().unwrap();
    assert_eq!(domain::trust_of(a), 0, "a Domain with no label is class 0");
    assert!(domain::set_trust(a, 7));
    assert!(!domain::set_trust(a, domain::TRUST_NONE), "the reserved class");
    assert_eq!(domain::trust_of(domain::NONE), domain::TRUST_NONE);
    let c = domain::create_child(a).unwrap();
    assert_eq!(domain::trust_of(c), 7, "a fork does not launder the label");
    assert!(domain::set_trust(c, 0));
    assert_eq!(domain::trust_of(c), 0);
    assert_eq!(domain::trust_of(a), 7);
    domain::set_time_protection(a, true);
    assert_eq!(domain::trust_of(a), 7, "other flags leave the class");
    for k in [c, a] {
        while domain::live(k) != 0 {
            domain::leave(k);
        }
    }
}

/// An exec makes no switch: the hart still holds the last protected Domain, and has not seen the one that just became protected. The
/// questions `asid::install_exec_root` asks for it owe both mechanisms, once. That file needs the CPU, so that it asks them, with
/// interrupts off, is read from its source. Mutants `exec-first-slice-unflushed`, `exec-first-slice-unbarriered`.
#[test]
fn exec_into_protected_owes_both() {
    let _s = serial();
    let (z, d) = (domain::create().unwrap(), domain::create().unwrap());
    domain::set_time_protection(z, true);
    let (last, users) = (Last::new(), LastUser::new());
    let group = |k| held(domain::tp_group(k), 0, false);
    let user = |k| switch_in(&users, Policy::OptIn, 0, true, k);
    assert_eq!((last.enter(0, group(z)), user(z)), (None, None));
    assert_eq!((last.enter(0, group(d)), user(d)), (None, None), "a plain Domain switches in and leaves Z held");
    domain::set_time_protection(d, true);
    assert_eq!(last.enter(0, group(d)), Some(group(z)), "Z's caches");
    assert_eq!(user(d), Some((Ctx::of(z), Ctx::of(d))), "Z's predictors");
    assert_eq!((last.enter(0, group(d)), user(d)), (None, None), "the switch after it owes nothing");
    let asid = include_str!("../../../../crates/core/sched/src/asid.rs");
    let exec = asid.split_once("pub fn install_exec_root(").unwrap().1.split_once("\n}\n").unwrap().0;
    let steps = ["ARCH.disable_all()", "tp_protect(domain)", "&tp::LAST_USER, tp::POLICY", "run_barrier(prev, next)", "ARCH.restore(irq)"];
    assert!(steps.map(|s| exec.find(s).unwrap_or_else(|| panic!("`{s}` left install_exec_root"))).is_sorted());
    for k in [d, z] {
        while domain::live(k) != 0 {
            domain::leave(k);
        }
    }
}
