// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The clock pages of KVM and Hyper-V (`ext/pv.rs`), laid out word by word as the hypervisor writes them.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::pv::{hypervisor, moved, offers_clock, offers_tlb_flush, rate, Hypervisor, Steal, FLUSH_TLB, PREEMPTED};

const KVM: Hypervisor = Hypervisor::Kvm(0x4000_0000);
const STABLE: u32 = 1 << 8;

fn page(words: &[u32]) -> Vec<AtomicU32> {
    words.iter().map(|&w| AtomicU32::new(w)).collect()
}

/// The multiplier and shift KVM picks for `hz` (`kvm_get_time_scale`): the multiplier's top bit set.
fn kvm_page(hz: u64, flags: u32) -> Vec<AtomicU32> {
    let (mut mul, mut shift) = ((1_000_000_000u128 << 32) / u128::from(hz), 0i8);
    while mul >= 1 << 32 {
        (mul, shift) = (mul >> 1, shift + 1);
    }
    while mul < 1 << 31 {
        (mul, shift) = (mul << 1, shift - 1);
    }
    page(&[2, 0, 0x1000, 0, 77, 0, mul as u32, shift as u8 as u32 | flags])
}

fn close(got: Option<u64>, hz: u64) -> bool {
    got.is_some_and(|g| !moved(hz, g))
}

// covers: CONFIG_X86_PV_CLOCK test
#[test]
fn kvm_rate_within_one_ppm() {
    for hz in [1_000_000_000, 999_999_999, 2_400_000_000, 3_187_201_000, 5_700_000_000, 800_000_000] {
        assert!(close(rate(KVM, &kvm_page(hz, STABLE)), hz), "{hz}: {:?}", rate(KVM, &kvm_page(hz, STABLE)));
    }
}

/// **Canary** `pvclock-unstable-trusted-canary`: the scale is taken.
#[test]
fn kvm_scale_needs_stable_flag() {
    assert_eq!(rate(KVM, &kvm_page(2_400_000_000, 0)), None);
    assert_eq!(rate(KVM, &kvm_page(2_400_000_000, 1 << 9)), None, "GUEST_STOPPED is not the stable flag");
}

#[test]
fn hyperv_rate_from_its_scale() {
    let of = |hz: u64, seq: u32| {
        let scale = ((10_000_000u128 << 64) / u128::from(hz)) as u64;
        page(&[seq, 0, scale as u32, (scale >> 32) as u32, 5, 0])
    };
    assert!(close(rate(Hypervisor::HyperV, &of(2_100_000_000, 1)), 2_100_000_000));
    // The sequence has no odd state: any value but 0 is a page.
    assert!(close(rate(Hypervisor::HyperV, &of(2_100_000_000, 3)), 2_100_000_000));
}

/// Sequence 0 is Hyper-V's "do not use the page", version 0 a KVM page nobody wrote.
#[test]
fn unwritten_page_has_no_rate() {
    let p = kvm_page(2_400_000_000, STABLE);
    p[0].store(0, Ordering::Relaxed);
    assert_eq!(rate(KVM, &p), None);
    assert_eq!(rate(Hypervisor::HyperV, &page(&[0, 0, 0, 1 << 24, 0, 0])), None);
    assert_eq!(rate(KVM, &page(&[2, 0, 0, 0, 0, 0, 0, STABLE])), None, "no multiplier");
    assert_eq!(rate(KVM, &page(&[2, 0, 0, 0, 0, 0, 1 << 31, 0x40 | STABLE])), None, "a shift past the word");
}

/// The host rewrites the page between two rates while a reader reads: it sees one or the other, never the multiplier of one with
/// the shift of the other.
#[test]
fn torn_page_is_read_again() {
    let p = kvm_page(3_000_000_000, STABLE);
    p[0].store(3, Ordering::Relaxed);
    assert_eq!(rate(KVM, &p), None, "a write that never ends");
    let (a, b) = (kvm_page(3_000_000_000, STABLE), kvm_page(700_000_000, STABLE));
    let (p, stop) = (kvm_page(3_000_000_000, STABLE), AtomicBool::new(false));
    std::thread::scope(|s| {
        s.spawn(|| {
            let mut version = 2;
            for round in 0.. {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                p[0].store(version + 1, Ordering::SeqCst);
                for i in [6, 7] {
                    let from = if round % 2 == 0 { &b } else { &a };
                    p[i].store(from[i].load(Ordering::Relaxed), Ordering::SeqCst);
                    std::thread::yield_now();
                }
                version += 2;
                p[0].store(version, Ordering::SeqCst);
            }
        });
        let bad = (0..20_000).filter_map(|_| rate(KVM, &p)).find(|&hz| !close(Some(hz), 3_000_000_000) && !close(Some(hz), 700_000_000));
        stop.store(true, Ordering::Relaxed);
        assert_eq!(bad, None);
    });
}

fn leaves(at: u32, name: &'static [u8; 12], eax: [(u32, u32); 2]) -> impl Fn(u32) -> (u32, u32, u32, u32) {
    move |leaf| {
        let w = |i: usize| u32::from_le_bytes(name[i..i + 4].try_into().unwrap());
        if leaf == at {
            return (at + 5, w(0), w(4), w(8));
        }
        (eax.iter().find(|e| e.0 == leaf).map_or(0, |e| e.1), 0, 0, 0)
    }
}

#[test]
fn hypervisors_by_their_leaves() {
    let both = 1 << 3 | 1 << 24;
    let kvm = leaves(0x4000_0100, b"KVMKVMKVM\0\0\0", [(0x4000_0101, both), (0, 0)]);
    assert_eq!(hypervisor(&kvm), Some(Hypervisor::Kvm(0x4000_0100)));
    assert!(offers_clock(Hypervisor::Kvm(0x4000_0100), &kvm));
    let old = leaves(0x4000_0000, b"KVMKVMKVM\0\0\0", [(0x4000_0001, 1 << 3), (0, 0)]);
    assert!(!offers_clock(KVM, &old), "without the stable bit the flag in the page means nothing");
    let hv = leaves(0x4000_0000, b"Microsoft Hv", [(0x4000_0003, 1 << 9), (0, 0)]);
    assert_eq!(hypervisor(&hv), Some(Hypervisor::HyperV));
    assert!(offers_clock(Hypervisor::HyperV, &hv));
    assert_eq!(hypervisor(leaves(0x4000_0000, b"TCGTCGTCGTCG", [(0, 0); 2])), None);
}

/// The host takes a virtual CPU off and puts it back, as KVM does (`record_steal_time`): it swaps the byte out and flushes what it says.
/// **Canary** `pv-tlb-skip-without-flag-canary`: the stale entry survives.
// covers: CONFIG_X86_PV_TLB_FLUSH test
#[test]
fn preempted_cpu_flushed_on_entry() {
    let cpu = Steal::new();
    let mut stale = true;
    assert!(!cpu.flush_on_entry(), "it runs: it has to be asked");
    cpu.preempted.store(PREEMPTED, Ordering::SeqCst);
    assert!(cpu.flush_on_entry());
    if cpu.preempted.swap(0, Ordering::SeqCst) & FLUSH_TLB != 0 {
        stale = false;
    }
    assert!(!stale, "back on its processor with a translation the shootdown took away");
    assert!(!cpu.flush_on_entry());
}

/// Two shootdowns meet one preempted CPU: both may leave it to the host.
#[test]
fn second_shootdown_keeps_the_mark() {
    let cpu = Steal::new();
    cpu.preempted.store(PREEMPTED, Ordering::SeqCst);
    assert!(cpu.flush_on_entry() && cpu.flush_on_entry());
    assert_eq!(cpu.preempted.load(Ordering::SeqCst), PREEMPTED | FLUSH_TLB);
}

#[test]
fn tlb_flush_needs_both_features() {
    let with = |eax: u32, edx: u32| move |_: u32| (eax, 0, 0, edx);
    assert!(offers_tlb_flush(KVM, with(1 << 5 | 1 << 9, 0)));
    assert!(!offers_tlb_flush(KVM, with(1 << 9, 0)), "no record to mark");
    assert!(!offers_tlb_flush(KVM, with(1 << 5, 0)));
    assert!(!offers_tlb_flush(KVM, with(1 << 5 | 1 << 9, 1)), "a processor per virtual CPU");
    assert!(!offers_tlb_flush(Hypervisor::HyperV, with(1 << 5 | 1 << 9, 0)));
}
