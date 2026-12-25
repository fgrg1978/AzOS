// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The CPU count and online mask of the vDSO data page, and the Domain's label in the per-task page.

use super::harness::serial;
use azos_abi::vdso::*;
use azos_sched::domain;

fn page(phys: usize, off: usize) -> usize {
    azos_mm::addr::phys_to_virt(phys) + off
}

fn data_u32(off: usize) -> u32 {
    // SAFETY: the data page `vdso_init` allocated; every offset asked is inside it.
    unsafe { core::ptr::read_volatile(page(azos_mm::vdso::vdso_phys(), off) as *const u32) }
}

fn read_mask(out: &mut [u64]) -> usize {
    online_mask(data_u32, out)
}

/// A machine of more than 64 CPUs is published whole, and a reader with less room is told what it misses. A CPU that
/// goes leaves the mask, and the page's seqlock is closed after each change.
#[test]
fn mask_holds_128_cpus() {
    let _g = serial();
    azos_mm::vdso::vdso_init();
    azos_mm::vdso::shim_publish_cpus(100, [u64::MAX, (1 << 36) - 1]);
    let mut all = [u64::MAX; 4];
    assert_eq!((read_mask(&mut all), all), (2, [u64::MAX, (1 << 36) - 1, 0, 0]));
    assert_eq!(data_u32(VDSO_NCPU_OFFSET), 100);
    let mut one = [0u64; 1];
    assert_eq!((read_mask(&mut one), one), (2, [u64::MAX]), "a prefix, and it says so");
    azos_mm::vdso::shim_publish_cpus(100, [u64::MAX, 1]);
    assert_eq!((read_mask(&mut all), all[1]), (2, 1));
    assert_eq!(data_u32(VDSO_SEQ_OFFSET) & 1, 0);
}

/// The kernel's publication carries the possible count and the online CPUs of the moment.
#[test]
fn cpus_follow_hotplug() {
    let _g = serial();
    azos_mm::vdso::vdso_init();
    let before = azos_percpu::possible();
    let n = 3.min(azos_percpu::NR_CPUS);
    azos_percpu::set_possible(&azos_percpu::CpuMask::first_n(n));
    let mut mask = [0u64; 1];
    for (cpu, on, want) in [(0, true, 1), (1, true, 3), (0, false, 2), (1, false, 0)] {
        assert!(azos_percpu::set_cpu_online(cpu, on));
        azos_mm::vdso::vdso_publish_cpus();
        assert_eq!((read_mask(&mut mask), mask[0]), (azos_percpu::MASK_WORDS, want), "cpu {cpu} online {on}");
    }
    assert_eq!(data_u32(VDSO_NCPU_OFFSET) as usize, n);
    azos_percpu::set_possible(&before);
}

/// A Domain that takes the slot of an ended one gets another label, a thread's page carries its Domain's, and the page
/// of the slot's next owner does not keep the last one's.
#[test]
fn label_is_never_reused() {
    let _g = serial();
    let first = domain::create().unwrap();
    let old = domain::launch_id(first);
    assert_ne!(old, 0);
    assert!(domain::leave(first));
    assert_eq!(domain::launch_id(first), old, "it is still the ended Domain's");
    assert_eq!(domain::launch_id(domain::NONE), 0);
    let heir = domain::create().unwrap();
    assert_eq!(domain::index(heir), domain::index(first), "the slot is taken again");
    let label = domain::launch_id(heir);
    assert!(label > old, "{label} after {old}");
    let on_page = |phys: usize| {
        // SAFETY: a page the slot's claim allocated; the offset is inside it.
        unsafe { core::ptr::read_volatile(page(phys, VTP_DOMAIN_LABEL) as *const u64) }
    };
    const TID: u32 = 0x7e53_0001;
    let c = azos_mm::vdso::task_page_claim(1, TID).unwrap();
    azos_mm::vdso::task_page_set_label(1, TID, label);
    azos_mm::vdso::task_page_set_label(1, TID + 1, old);
    assert_eq!(on_page(c.phys), label, "only the owner's label");
    let top_on = |phys: usize| {
        // SAFETY: as `on_page`.
        unsafe { core::ptr::read_volatile(page(phys, azos_abi::vdso::VTP_USER_VA_TOP) as *const u64) }
    };
    azos_mm::vdso::task_page_set_va_top(1, TID, 1 << 47);
    azos_mm::vdso::task_page_set_va_top(1, TID + 1, 1 << 56);
    assert_eq!(top_on(c.phys), 1 << 47, "only the owner's ceiling");
    let d = azos_mm::vdso::task_page_claim(1, TID + 2).unwrap();
    assert_eq!(on_page(d.phys), 0);
    assert_eq!(domain::launch_id(first), old, "and its heir's is another");
    assert!(domain::leave(heir));
}

/// **The publication carries the task's call count to its page,** and only the owner's: the next one replaces it.
///
/// **Canary** `vdso-syscalls-unpublished-canary`: the publisher leaves the word unwritten.
#[test]
fn calls_reach_the_task_page() {
    let _g = serial();
    const TID: u32 = 0x7e53_0010;
    let c = azos_mm::vdso::task_page_claim(2, TID).unwrap();
    let publish = |tid: u32, syscalls: u64| {
        azos_mm::vdso::task_page_publish(
            &azos_mm::vdso::TaskFacts { idx: 2, tid, cpu_delta: 0, switches_voluntary: 0, switches_preempted: 0, syscalls, ready_site: 0, now: 1 },
            &|_, _, _| azos_mm::vdso::SlotUpdate::Unchanged,
        );
    };
    let word = || {
        // SAFETY: a page the slot's claim allocated; the offset is inside it.
        unsafe { core::ptr::read_volatile(page(c.phys, VTP_SYSCALLS) as *const u64) }
    };
    assert_eq!(word(), 0, "nothing before the first publication");
    publish(TID, 41);
    assert_eq!(word(), 41);
    publish(TID, 42);
    assert_eq!(word(), 42);
    publish(TID + 1, 99);
    assert_eq!(word(), 42, "another owner's facts are not this page's");
}

/// The writer of the task page orders its odd sequence before its fields: the claim is an acquire, which does not order its own store, and
/// a reader on another CPU would take new fields for the old, even sequence.
///
/// Mutant `task-page-odd-unfenced`.
#[test]
fn task_page_claim_is_fenced() {
    let src = include_str!("../../../../crates/core/mm/src/vdso.rs");
    let code: String = src.lines().map(|l| l.split("//").next().unwrap()).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect();
    let body = &code[code.find("pubfntask_page_publish(").expect("task_page_publish")..];
    let at = |s: &str| body.find(s).unwrap_or_else(|| panic!("task_page_publish lost `{s}`"));
    let (claim, fence) = (at("page.seq.compare_exchange(seq,seq.wrapping_add(1)"), at("fence(Ordering::Release);"));
    assert!(claim < fence && fence < at("page.cpu_time.fetch_add("), "in another order");
}
