// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_crypto::{entropy::Pool, jitter::batch, sha256::sha256};

const SAMPLES: usize = 2048;

// One clock interval per walk. Intervals of at least 32 ticks finish in one step.
fn clock(mut interval: impl FnMut(usize) -> u64) -> impl FnMut() -> u64 {
    let mut tick = u64::MAX - 16;
    let mut reads = 0;
    move || {
        if reads % 2 == 1 {
            tick = tick.wrapping_add(interval(reads / 2));
        }
        reads += 1;
        tick
    }
}

fn noise() -> impl FnMut() -> u64 {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut tick = 0u64;
    move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        tick = tick.wrapping_add(1 + (state & 3));
        tick
    }
}

#[test]
fn deadline_cuts_a_jitter_batch() {
    let mut tick = 0;
    let (_, credit) = azos_crypto::jitter::batch_until(|| {
        tick += 1;
        assert!(tick <= 21, "sampler continued past the deadline");
        tick
    }, || 0, true, Some(21));
    assert_eq!((tick, credit), (21, 0));
}

#[test]
fn stalled_clock_voids_batch() {
    let noisy = 1024;
    let mut reads = 0;
    let mut now = clock(|i| if i < noisy { 32 + (i % 2) as u64 } else { 0 });
    let (_, credit) = batch(|| {
        reads += 1;
        assert!(reads <= 2 * noisy + 1 + (1 << 16), "sampler exceeded its step bound");
        now()
    }, true);
    assert_eq!(credit, 0);
}

#[test]
fn smooth_timings_earn_nothing() {
    for power in 0..=2 {
        let intervals = |i: usize| 32 + (i as u64).pow(power);
        let (digest, credit) = batch(clock(intervals), true);
        let raw: Vec<u8> = (0..SAMPLES)
            .flat_map(|i| ((intervals(i) << 20) | 1).to_le_bytes())
            .collect();
        assert_eq!(digest, sha256(&raw), "degree {power}");
        assert_eq!(credit, 0, "degree {power}");
    }
}

// A clock of a few MHz: every window is the same 32 ticks and one step.
#[test]
fn slow_clock_credits_core_cycles() {
    let credit = |cycles: &mut dyn FnMut() -> u64| azos_crypto::jitter::batch_until(clock(|_| 32), cycles, true, None).1;
    assert_eq!(credit(&mut || 7), 0, "a core with no counter adds nothing");
    let mut core = noise();
    assert!(credit(&mut core) >= 16);
}

#[test]
fn repetition_cutoff_voids_batch() {
    for (run, fails) in [(160, false), (161, true)] {
        let now = clock(|i| {
            if (512..512 + run).contains(&i) { 40 } else { 32 + (i % 2) as u64 }
        });
        let (_, credit) = batch(now, true);
        assert_eq!(credit == 0, fails, "run of {run}");
    }
}

#[test]
fn noisy_batch_credit_seeds_pool() {
    let mut credited_pool = Pool::new();
    let mut mixed_pool = Pool::new();
    let mut credited_clock = noise();
    let mut mixed_clock = noise();
    let mut previous = [0; 32];
    for _ in 0..2 {
        let (digest, credit) = batch(&mut credited_clock, true);
        let (mixed, zero) = batch(&mut mixed_clock, false);
        assert!((24..=31).contains(&credit), "healthy batch credited {credit} bytes");
        assert_eq!(zero, 0);
        assert_eq!(digest, mixed);
        assert_ne!(digest, previous);
        previous = digest;
        credited_pool.mix(&digest, credit);
        mixed_pool.mix(&mixed, zero);
    }
    assert!(credited_pool.seeded());
    assert!(!mixed_pool.seeded());
}

#[test]
fn credit_requires_board_assessment() {
    let status = std::process::Command::new("python3")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../.."))
        .args(["-c", r#"
import kconfiglib
k = kconfiglib.Kconfig(warn=False)
assessed, credit, mix, off = (k.syms['ENTROPY_JITTER_' + name] for name in
                              ('ASSESSED', 'SOURCE_CREDIT', 'SOURCE_MIX', 'SOURCE_OFF'))
assert assessed.str_value == 'n' and mix.str_value == 'y'
credit.set_value(2)
assert credit.str_value == 'n' and mix.str_value == 'y'
credit.choice.unset_value()
assessed.set_value(2)
assert credit.str_value == 'y'
for alternative in (mix, off):
    alternative.set_value(2)
    assert alternative.str_value == 'y' and credit.str_value == 'n'
"#])
        .status()
        .expect("run the build's Kconfig resolver");
    assert!(status.success());
}
