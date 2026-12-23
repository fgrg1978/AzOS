// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The online hart set and stranded-hart computation.

use super::hart_set;

/// One word: the tests below name CPUs by its bits.
type Set = azos_percpu::CpuSet<1, 64>;
const HART_MASK_BITS: usize = 64;

fn mark_alive(mask: u64, hart: usize) -> u64 {
    hart_set::mark_alive(Set::from_low(mask), hart).low_word()
}
fn online_prefix(alive: u64, n: usize) -> usize {
    hart_set::online_prefix(Set::from_low(alive), n)
}
fn stranded(alive: u64, n: usize) -> u64 {
    hart_set::stranded(Set::from_low(alive), n).low_word()
}

/// The accounting `wake_harts` used before this tanda, reproduced so the
/// tests can show exactly where it diverges — and where it does not.
fn legacy_online(num_cpus: usize, boot: usize, started: &[bool]) -> usize {
    let mut online = 1; // "boot hart is already running" — i.e. slot 0
    let mut prefix_intact = true;
    for hart in 0..num_cpus {
        if hart == boot {
            continue;
        }
        if started[hart] {
            if prefix_intact {
                online += 1;
            }
        } else {
            prefix_intact = false;
        }
    }
    online
}

/// What `wake_harts` computes now, from the same inputs.
fn current_online(num_cpus: usize, boot: usize, started: &[bool]) -> usize {
    let mut alive = mark_alive(0, boot);
    for hart in 0..num_cpus {
        if hart == boot {
            continue;
        }
        if started[hart] {
            alive = mark_alive(alive, hart);
        }
    }
    online_prefix(alive, num_cpus)
}

/// True when every hart in `0..online` is actually running — the single
/// property `find_best_cpu` and `rebalance_from_offline_cpus` rely on.
fn prefix_is_honest(online: usize, boot: usize, started: &[bool]) -> bool {
    (0..online).all(|h| h == boot || started[h])
}

fn all_patterns(num_cpus: usize) -> Vec<Vec<bool>> {
    (0..(1u32 << num_cpus))
        .map(|bits| (0..num_cpus).map(|h| bits & (1 << h) != 0).collect())
        .collect()
}

// ── The regression, stated as the concrete measured case ────────────

#[test]
fn boot_hart_two_with_hart_zero_dead_used_to_claim_hart_zero_was_alive() {
    // Boot hart 2 was measured in QEMU virt. Harts 1
    // and 3 start, hart 0 does not.
    let started = [false, true, false, true]; // index 2 unused: it is the boot hart
    assert_eq!(legacy_online(4, 2, &started), 1);
    assert!(!prefix_is_honest(1, 2, &started), "legacy published a dead hart 0");

    assert_eq!(current_online(4, 2, &started), 0);
    assert!(prefix_is_honest(0, 2, &started));
}

#[test]
fn boot_hart_two_with_a_hole_used_to_publish_the_dead_hart() {
    // Hart 0 starts, hart 1 fails, hart 3 starts, boot hart is 2.
    let started = [true, false, false, true];
    assert_eq!(legacy_online(4, 2, &started), 2); // claims harts 0 and 1
    assert!(!prefix_is_honest(2, 2, &started), "legacy published dead hart 1");

    assert_eq!(current_online(4, 2, &started), 1); // only hart 0
    assert!(prefix_is_honest(1, 2, &started));
}

#[test]
fn boot_hart_two_with_everything_up_was_already_correct() {
    // The honest half of the answer: with no hart_start failure the old
    // seed happened to land on the right number, which is why this never
    // showed up in a normal boot.
    let started = [true, true, false, true];
    assert_eq!(legacy_online(4, 2, &started), 4);
    assert_eq!(current_online(4, 2, &started), 4);
}

#[test]
fn with_boot_hart_zero_nothing_changed_at_all() {
    // Exhaustive over every start/fail pattern for 1..=4 harts: the fix
    // must not move the value on the configuration the kernel has always
    // actually run.
    for num_cpus in 1..=4 {
        for mut started in all_patterns(num_cpus) {
            started[0] = true; // the boot hart is running by definition
            assert_eq!(
                legacy_online(num_cpus, 0, &started),
                current_online(num_cpus, 0, &started),
                "num_cpus={} started={:?}",
                num_cpus,
                started
            );
        }
    }
}

#[test]
fn the_published_prefix_is_honest_for_every_boot_hart_and_pattern() {
    // The property, checked exhaustively rather than argued: for any boot
    // hart and any failure pattern, every hart below the published value
    // is running. The legacy accounting violates this (see below), which
    // is what makes it a bug and not a stale comment.
    let mut legacy_violations = 0;
    for num_cpus in 1..=4 {
        for boot in 0..num_cpus {
            for mut started in all_patterns(num_cpus) {
                started[boot] = true;
                let now = current_online(num_cpus, boot, &started);
                assert!(
                    prefix_is_honest(now, boot, &started),
                    "num_cpus={} boot={} started={:?} online={}",
                    num_cpus, boot, started, now
                );
                if !prefix_is_honest(legacy_online(num_cpus, boot, &started), boot, &started) {
                    legacy_violations += 1;
                }
            }
        }
    }
    assert!(
        legacy_violations > 0,
        "if the legacy accounting never lied, this whole change is cosmetic"
    );
}

#[test]
fn every_legacy_violation_needs_both_a_nonzero_boot_hart_and_a_failure() {
    // The precise scope of the bug, so the report does not overstate it.
    for num_cpus in 1..=4 {
        for boot in 0..num_cpus {
            for mut started in all_patterns(num_cpus) {
                started[boot] = true;
                let legacy = legacy_online(num_cpus, boot, &started);
                if !prefix_is_honest(legacy, boot, &started) {
                    assert_ne!(boot, 0, "a boot hart of 0 never produced a dishonest prefix");
                    assert!(
                        started.iter().any(|&s| !s),
                        "a run with no hart_start failure never produced a dishonest prefix"
                    );
                }
            }
        }
    }
}

// ── Prefix / stranded semantics ─────────────────────────────────────

#[test]
fn a_live_hart_past_a_hole_is_excluded_and_reported() {
    let alive = 0b1011u64; // harts 0,1,3 up; hart 2 dead
    assert_eq!(online_prefix(alive, 4), 2);
    assert_eq!(stranded(alive, 4), 0b1000);
}

#[test]
fn nothing_is_stranded_when_the_set_is_already_a_prefix() {
    assert_eq!(stranded(0b1111, 4), 0);
    assert_eq!(stranded(0b0011, 4), 0);
    assert_eq!(stranded(0b0000, 4), 0);
}

#[test]
fn harts_past_num_cpus_are_not_counted() {
    // A boot hart id above the DTB's cpu count sets a bit outside the
    // range; it must not inflate the prefix.
    assert_eq!(online_prefix(0b1111_1111, 4), 4);
    assert_eq!(stranded(0b1111_0011, 4), 0);
}

#[test]
fn a_dead_hart_zero_publishes_zero_rather_than_a_comfortable_one() {
    // Clamping to 1 would assert hart 0 is alive when it is not. Both
    // consumers guard the zero case; a lie has no guard.
    assert_eq!(online_prefix(0b1110, 4), 0);
}

// ── Nothing here may panic ──────────────────────────────────────────

#[test]
fn out_of_range_hart_ids_do_not_shift_overflow() {
    // `1u64 << 64` is an overflow panic under overflow-checks, i.e. a
    // board reset, and num_cpus comes from the DTB.
    assert_eq!(mark_alive(0, HART_MASK_BITS), 0);
    assert_eq!(mark_alive(0, HART_MASK_BITS + 1), 0);
    assert_eq!(mark_alive(0, usize::MAX), 0);
    assert_eq!(mark_alive(0b101, 12345), 0b101);
}

#[test]
fn an_absurd_cpu_count_saturates_at_the_mask_width() {
    assert_eq!(online_prefix(u64::MAX, usize::MAX), HART_MASK_BITS);
    assert_eq!(online_prefix(u64::MAX, HART_MASK_BITS), HART_MASK_BITS);
    assert_eq!(stranded(u64::MAX, usize::MAX), 0);
    assert_eq!(stranded(u64::MAX - 1, usize::MAX), u64::MAX - 1);
}

#[test]
fn the_boundary_bit_is_representable() {
    let alive = mark_alive(0, HART_MASK_BITS - 1);
    assert_eq!(alive, 1u64 << (HART_MASK_BITS - 1));
    assert_eq!(online_prefix(alive, HART_MASK_BITS), 0);
    assert_eq!(stranded(alive, HART_MASK_BITS), alive);
}

#[test]
fn cpu_past_31_stays_parked() {
    use super::hart_set::has;
    assert!(has(1 << 40, 40), "a parked CPU above 31 reads as not parked");
    assert!(has(1 << 31, 31));
    assert!(!has(0, 40));
    assert!(!has(u64::MAX, HART_MASK_BITS), "past the mask is never a member");
    assert!(!has(u64::MAX, usize::MAX));
}
