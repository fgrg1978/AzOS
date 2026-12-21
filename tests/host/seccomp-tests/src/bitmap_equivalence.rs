// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The bitmap verdict against the linear scan it replaced (
//! round 8: `verdict_for` was a scan of `allowed[..count]` on every filtered
//! syscall; it is now one bit of a bitmap `allow` builds).
//!
//! **Exhaustive, not sampled.** Every filter the kernel can install — each
//! `IMAGE_PROFILES` row, each role profile, the disabled filter, an enabled
//! empty one (the scheduler's fail-closed deny-all is built that way) — plus
//! synthetic ones that reach the two edges of the representation (entries past
//! the bitmap, and a filter that overflowed `SYSCALL_FILTER_MAX`), each with
//! audit off and on, asked about every `u16` number (a superset of
//! `0..=max_syscall + 64`) and a set of numbers past `u16::MAX`. The reference
//! is the old `verdict_for` body kept verbatim under `#[cfg(test)]`
//! (`SyscallFilter::verdict_for_linear_scan_reference`).
//!
//! **Canary.** In `SyscallFilter::allow`, set bit `(n ^ 1) & 31` instead of
//! `n & 31`: the first profile checked fails, naming itself, its audit mode
//! and the number.

use crate::filter::{FilterVerdict, SyscallFilter, SYSCALL_FILTER_BITMAP_BITS, SYSCALL_FILTER_MAX};
use crate::seccomp::*;

/// Numbers past `u16::MAX`: the first one, low-16-bit aliases of listed
/// and unlisted numbers, and the widest.
const WIDE: &[u64] = &[
    u16::MAX as u64 + 1,
    65_536 + 1,
    65_536 + 172,
    65_536 + 1_000,
    1 << 32,
    (1 << 32) + 172,
    u64::MAX - 1,
    u64::MAX,
];

/// Every filter to compare, named for the failure message.
fn filters() -> Vec<(String, SyscallFilter)> {
    let mut v: Vec<(String, SyscallFilter)> = Vec::new();
    for p in IMAGE_PROFILES {
        v.push((format!("image {}", p.image), image_filter(p)));
    }
    for id in [PROFILE_UNRESTRICTED, PROFILE_MINIMAL] {
        v.push((format!("role profile {id}"), profile_to_filter(id).expect("known profile")));
    }
    v.push(("disabled".into(), SyscallFilter::disabled()));
    let mut deny_all = SyscallFilter::disabled();
    deny_all.enabled = true;
    v.push(("enabled, empty (deny-all)".into(), deny_all));
    // Entries on both sides of the bitmap bound and at the ends of u16.
    let mut edges = SyscallFilter::disabled();
    edges.enabled = true;
    let b = SYSCALL_FILTER_BITMAP_BITS as u16;
    for n in [0, 1, 31, 32, 63, 64, 580, 582, 599, 600, b - 1, b, b + 1, 9_999, u16::MAX - 1, u16::MAX] {
        edges.allow(n);
    }
    v.push(("synthetic: bitmap and u16 edges".into(), edges));
    // Filled past capacity: the dropped entries (in range and wide) must
    // stay denied in both representations.
    let mut full = SyscallFilter::disabled();
    full.enabled = true;
    for n in 0..SYSCALL_FILTER_MAX as u16 {
        full.allow(n * 7);
    }
    for n in [5u16, 600, b + 5] {
        full.allow(n);
    }
    v.push(("synthetic: overflowed past SYSCALL_FILTER_MAX".into(), full));
    v
}

#[test]
fn the_bitmap_verdict_is_the_linear_scan_verdict_for_every_filter_and_number() {
    let slot = crate::filter::SlotFilter::disabled();
    let mut checked = 0u64;
    for (name, base) in filters() {
        for audit in [false, true] {
            let mut f = base;
            f.audit = audit;
            slot.store(&f);
            assert_eq!(slot.snapshot(), f, "{name}, audit={audit}: slot round trip");
            for key in (0..=32).chain([u16::MAX]) {
                assert_eq!(slot.iface_verdict(key), f.iface_verdict(key), "{name}, key={key}");
            }
            for kind in (0..=16).chain([u8::MAX]) {
                for class in (0..=16).chain([u8::MAX]) {
                    assert_eq!(slot.op_verdict(kind, class), f.op_verdict(kind, class), "{name}, kind={kind}, class={class}");
                }
            }
            let nums = (0..=u16::MAX as u64).chain(WIDE.iter().copied());
            for n in nums {
                let want = f.verdict_for_linear_scan_reference(n);
                let got = f.verdict_for(n);
                assert_eq!(slot.verdict_for(n), want, "{name}, audit={audit}: slot syscall {n}");
                assert_eq!(got, want, "{name}, audit={audit}: syscall {n}: bitmap {got:?}, scan {want:?}");
                if n <= u16::MAX as u64 {
                    let listed = want == FilterVerdict::Allow;
                    assert_eq!(f.is_allowed(n as u16), listed, "{name}, audit={audit}: is_allowed({n})");
                }
                checked += 1;
            }
        }
    }
    // Not vacuous: every row, the two role profiles and the four others,
    // twice, over 65,536 + WIDE numbers each.
    let rows = IMAGE_PROFILES.len() as u64 + 2 + 4;
    assert_eq!(checked, rows * 2 * (65_536 + WIDE.len() as u64));
}

#[test]
fn forced_stop_denies_syscalls() {
    let slot = crate::filter::SlotFilter::disabled();
    for enabled in [false, true] {
        let mut f = SyscallFilter::disabled();
        f.enabled = enabled;
        f.audit = true;
        f.allow(17);
        f.allow(u16::MAX);
        f.allow_iface(31);
        f.allow_op(0xf700);
        slot.store(&f);
        slot.force_stop();
        for n in [17, 18, u64::from(u16::MAX)] {
            assert_eq!(slot.verdict_for(n), FilterVerdict::Deny);
        }
        f.enabled = true;
        f.audit = false;
        f.count = 0;
        f.bits.fill(0);
        assert_eq!(slot.snapshot(), f);
    }
}

/// The two representations hold the same set: bit `n` is set exactly for
/// the listed `n` below the bound. The equivalence above implies it for
/// the verdict; this names the entry when it breaks.
#[test]
fn every_profile_bitmap_is_exactly_its_list() {
    for (name, f) in filters() {
        for n in 0..SYSCALL_FILTER_BITMAP_BITS {
            let bit = (f.bits[n / 32] >> (n % 32)) & 1 != 0;
            let listed = f.allowed[..f.count as usize].contains(&(n as u16));
            assert_eq!(bit, listed, "{name}: syscall {n}: bit {bit}, list {listed}");
        }
    }
}

/// Fork copies the filter by value and exec keeps or installs one whole;
/// neither recomputes the bitmap, so a copy must carry it. `activate_profile`
/// and `install_image_profile` go through the test's stand-in slot, which
/// stores the struct the kernel's `TASKS[idx].syscall_filter = f` does.
#[test]
fn installing_and_copying_carry_the_bitmap() {
    use crate::scheduler;
    let _g = crate::activation::fresh();
    assert_eq!(activate_profile(PROFILE_MINIMAL), 0);
    let installed = scheduler::current_syscall_filter();
    let want = profile_to_filter(PROFILE_MINIMAL).unwrap();
    assert_eq!(installed.bits, want.bits, "activate_profile installed another bitmap");
    let child = installed; // `sys_fork_impl`: the parent's filter, by value
    for n in 0..=u16::MAX {
        assert_eq!(child.verdict(n), want.verdict_for_linear_scan_reference(n as u64), "fork copy, {n}");
    }
    scheduler::reset_for_test();
    let row = &IMAGE_PROFILES[0];
    assert_eq!(install_image_profile(row), 0);
    assert_eq!(scheduler::current_syscall_filter().bits, image_filter(row).bits, "{}", row.image);
    scheduler::reset_for_test();
}
