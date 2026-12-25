// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::filter::{SyscallFilter, TaskInit, SYSCALL_FILTER_MAX};

/// The default a task is born with — and the reason the creation-order
/// bug fixed alongside this suite mattered at all.
///
/// A disabled filter is not "deny all pending configuration"; it is
/// "allow everything". Any window in which a task meant to be confined
/// carries this value is a window in which it is unconfined.
#[test]
fn a_disabled_filter_allows_everything() {
    let f = SyscallFilter::disabled();
    for n in [0u16, 3, 23, 430, 65535] {
        assert!(f.is_allowed(n), "disabled filter must allow {n}");
    }
}

#[test]
fn an_enabled_filter_allows_only_what_it_lists() {
    let mut f = SyscallFilter::disabled();
    f.enabled = true;
    f.allow(23);
    f.allow(3);
    assert!(f.is_allowed(23));
    assert!(f.is_allowed(3));
    assert!(!f.is_allowed(24), "24 was never listed");
    assert!(!f.is_allowed(0), "0 is not a free pass");
}

/// Host keys go past 31. Canary `filter-iface-one-word`: key 32 is written over key 0, and 33 lets key 1 through.
#[test]
fn iface_33_not_iface_1() {
    use crate::filter::{FilterVerdict, FILTER_IFACE_KEYS};
    let mut f = SyscallFilter::disabled();
    f.enabled = true;
    f.allow_iface(33);
    f.allow_iface(FILTER_IFACE_KEYS);
    for key in 0..=FILTER_IFACE_KEYS {
        assert_eq!(f.iface_listed(key), key == 33, "key {key}");
        assert_eq!(f.iface_verdict(key) == FilterVerdict::Allow, key == 33, "key {key}");
    }
}

/// `allow()` drops silently once the array is full. For a **whitelist**
/// that is the safe direction — a dropped entry is a denied syscall, not
/// a granted one — but only because the guard is there at all.
///
/// Canary: delete the `if (self.count as usize) < SYSCALL_FILTER_MAX`
/// guard and this test does not merely fail, it panics on an
/// out-of-bounds write to `allowed[32]`. Under the kernel's profile
/// (`panic = "abort"`) that panic is a board reset, reachable from a task
/// asking for a large profile.
#[test]
fn allow_past_capacity_fails_closed_and_stays_in_bounds() {
    let mut f = SyscallFilter::disabled();
    f.enabled = true;
    for n in 0..SYSCALL_FILTER_MAX {
        f.allow(1000 + n as u16);
    }
    assert_eq!(f.count as usize, SYSCALL_FILTER_MAX);
    f.allow(9999);
    assert_eq!(f.count as usize, SYSCALL_FILTER_MAX, "count must not grow past the array");
    assert!(!f.is_allowed(9999), "an entry that did not fit must be DENIED, not granted");
    assert!(f.is_allowed(1000), "entries that did fit are unaffected");
}

/// `count` bounds the scan, not the array length: stale entries left in
/// `allowed[]` beyond `count` must not grant anything.
#[test]
fn entries_past_count_are_not_consulted() {
    let mut f = SyscallFilter::disabled();
    f.enabled = true;
    f.allow(23);
    // Plant a value the way a reused slot's leftovers would sit there.
    f.allowed[5] = 430;
    assert!(!f.is_allowed(430), "only the first `count` entries are the whitelist");
}

/// The contract every legacy creation path relies on: a default
/// `TaskInit` changes nothing about the task it creates.
#[test]
fn a_default_task_init_asks_for_no_change() {
    let i = TaskInit::default();
    assert!(i.syscall_filter.is_none());
    assert!(i.class_raw.is_none());
}

/// The verdict the dispatcher asks gives the list check's answer for every
/// number, and audit mode changes only a refusal, into a recorded pass.
///
/// **Canary.** Return `Allow` for an unlisted call in audit mode: the second
/// loop reads `Allow` where it wants `Audit`. Build `disabled()` with
/// `audit: true`: the first loop reads `Audit` where it wants `Deny`.
#[test]
fn the_verdict_agrees_with_the_list_and_audit_only_turns_deny_into_audit() {
    use crate::filter::FilterVerdict;
    let mut f = SyscallFilter::disabled();
    f.enabled = true;
    for n in [3u16, 23, 430, 999] {
        f.allow(n);
    }
    for n in 0..2000u16 {
        let want = if f.is_allowed(n) { FilterVerdict::Allow } else { FilterVerdict::Deny };
        assert_eq!(f.verdict(n), want, "enforcing, syscall {n}");
    }
    f.audit = true;
    for n in 0..2000u16 {
        let want = if f.is_allowed(n) { FilterVerdict::Allow } else { FilterVerdict::Audit };
        assert_eq!(f.verdict(n), want, "audit mode, syscall {n}");
    }
}

/// A number past `u16::MAX` is refused by a filter in force, audit mode
/// included, and never compared by its low 16 bits: `65536 + 23` must not
/// pass as the listed 23. With no filter in force it is the dispatcher's
/// default arm that answers, as for every other number.
///
/// **Canary.** Drop the `num > u16::MAX` check from `verdict_for`: 65559
/// reads `Allow`.
#[test]
fn a_number_past_u16_is_refused_never_aliased() {
    use crate::filter::FilterVerdict;
    let alias = 65_536u64 + 23;
    let mut f = SyscallFilter::disabled();
    assert_eq!(f.verdict_for(alias), FilterVerdict::Allow, "no filter in force");
    f.enabled = true;
    f.allow(23);
    assert_eq!(f.verdict_for(23), FilterVerdict::Allow);
    assert_eq!(f.verdict_for(alias), FilterVerdict::Deny, "enforcing: 65559 aliased 23");
    assert_eq!(f.verdict_for(u64::MAX), FilterVerdict::Deny);
    f.audit = true;
    assert_eq!(f.verdict_for(24), FilterVerdict::Audit);
    assert_eq!(f.verdict_for(alias), FilterVerdict::Deny, "audit mode: 65559 aliased 23");
    assert_eq!(f.verdict_for(65_536 + 24), FilterVerdict::Deny, "audit mode lets no wide number through");
}

/// A filter that is off allows everything, whatever its audit byte says:
/// audit mode exists only inside a filter that is on.
///
/// **Canary.** Test `audit` before `enabled` in `verdict`: `Audit` for every
/// number.
#[test]
fn a_disabled_filter_allows_everything_even_marked_audit() {
    use crate::filter::FilterVerdict;
    let mut f = SyscallFilter::disabled();
    f.audit = true;
    for n in [0u16, 3, 999, u16::MAX] {
        assert_eq!(f.verdict(n), FilterVerdict::Allow, "syscall {n}");
    }
}

/// The list scan that is left — numbers at or past the bitmap, which no
/// real syscall is — is bounded by the array whatever `count` says, so a
/// corrupted count cannot make the dispatcher read past the filter.
///
/// **Changed with the bitmap.** This used to plant `77` straight
/// into `allowed[63]` and expect `Allow`. A number below
/// `SYSCALL_FILTER_BITMAP_BITS` is now answered from the bitmap, which only
/// `allow` writes, so a planted list entry grants nothing there (the
/// second half below checks that). The clamp still guards the scan, so the
/// planted number is now one the bitmap does not cover.
///
/// **Canary.** Drop `.min(SYSCALL_FILTER_MAX)` from `listed_past_bitmap`:
/// slicing `allowed[..255]` panics.
#[test]
fn a_count_past_the_array_scans_only_the_array() {
    use crate::filter::{FilterVerdict, SYSCALL_FILTER_BITMAP_BITS};
    let wide = SYSCALL_FILTER_BITMAP_BITS as u16 + 77;
    let mut f = SyscallFilter::disabled();
    f.enabled = true;
    f.allowed[SYSCALL_FILTER_MAX - 1] = wide;
    f.count = u8::MAX;
    assert_eq!(f.verdict(wide), FilterVerdict::Allow);
    assert_eq!(f.verdict(wide + 1), FilterVerdict::Deny);
    // Below the bitmap bound only `allow` grants: a list entry written
    // around it is not a grant.
    f.allowed[SYSCALL_FILTER_MAX - 2] = 77;
    assert_eq!(f.verdict(77), FilterVerdict::Deny);
    assert!(!f.is_allowed(77));
}

/// `audit` took the tail padding and `bits` was appended after it: every
/// original field is where it was (offsets 0/2/130/131, measured on the
/// unmodified `filter.rs`), and the struct grew by exactly the 80 bytes
/// of the 640-bit bitmap, 132 → 212. `filter.rs` asserts size and offsets at
/// compile time for the kernel as well.
///
/// The list grew from 64 to 96 entries (`SYSCALL_FILTER_MAX`), so
/// `count`/`audit`/`bits` each moved by 64 and the struct is 276 bytes.
///
/// The length is `CONFIG_SYSCALL_FILTER_MAX` (default 128), so
/// the offsets are written as functions of it, independently of the
/// constants `filter.rs` derives: `count` after the list, `audit` the
/// next byte, `bits` at the next 4-byte boundary, 84 bytes of bitmap.
#[test]
fn the_audit_byte_and_the_bitmap_moved_nothing() {
    use core::mem::{offset_of, size_of};
    let n = azos_limits::SYSCALL_FILTER_MAX;
    assert_eq!(SYSCALL_FILTER_MAX, n, "the filter reads its length from Kconfig");
    let count = 2 + 2 * n;
    let bits = (count + 2).next_multiple_of(4);
    assert_eq!(offset_of!(SyscallFilter, enabled), 0);
    assert_eq!(offset_of!(SyscallFilter, allowed), 2);
    assert_eq!(offset_of!(SyscallFilter, count), count);
    assert_eq!(offset_of!(SyscallFilter, audit), count + 1);
    assert_eq!(offset_of!(SyscallFilter, bits), bits);
    // The interface words (kernel-hosted endpoints the image may call) are
    // appended after the bitmap: the other fields did not move.
    assert_eq!(offset_of!(SyscallFilter, ifaces), bits + 84);
    // The op classes (16 bits per kind) follow the interface words.
    assert_eq!(offset_of!(SyscallFilter, ops), bits + 84 + 8);
    assert_eq!(size_of::<SyscallFilter>(), bits + 84 + 8 + 2 * azos_abi::invoke::OP_KINDS);
    if n == 128 {
        assert_eq!(size_of::<SyscallFilter>(), 384, "the default's size, named in filter.rs");
    }
}
