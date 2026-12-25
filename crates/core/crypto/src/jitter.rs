// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Timing samples from a bounded memory walk, conditioned for the boot entropy pool.

use crate::sha256::Sha256;

const BATCH: usize = 2048;
const WINDOW_TICKS: u64 = 32;
const MAX_STEPS: u64 = 1 << 16;
const SAMPLES_PER_BYTE: usize = 64;
// SP 800-90B repetition count cutoff for H = 1/8 bit and alpha = 2^-20.
const RCT_CUTOFF: usize = 161;

#[derive(Default)]
struct Health {
    previous: u64,
    first_diff: u64,
    second_diff: u64,
    run: usize,
    good: usize,
    failed: bool,
}

impl Health {
    fn observe(&mut self, sample: u64, index: usize) {
        let first = sample.wrapping_sub(self.previous);
        let second = first.wrapping_sub(self.first_diff);
        let third = second.wrapping_sub(self.second_diff);
        self.run = if first == 0 { self.run + 1 } else { 1 };
        self.failed |= self.run >= RCT_CUTOFF;
        if index >= 3 && first != 0 && second != 0 && third != 0 {
            self.good += 1;
        }
        (self.previous, self.first_diff, self.second_diff) = (sample, first, second);
    }
}

/// The core's cycles over the window go above the clock's ticks and the steps: a clock slower than the core sees
/// the same count of ticks every time.
fn sample(now: &mut impl FnMut() -> u64, cycles: &mut impl FnMut() -> u64, mem: &mut [u64; 64], deadline: Option<u64>)
    -> (u64, bool)
{
    let from = cycles();
    let start = now();
    let mut tick = start;
    let mut index = 0;
    let mut steps = 0;
    while tick.wrapping_sub(start) < WINDOW_TICKS && steps < MAX_STEPS {
        if deadline.is_some_and(|end| tick >= end) { return (0, false); }
        mem[index] = mem[index].rotate_left(7) ^ tick ^ steps;
        index = core::hint::black_box(mem[index]) as usize & (mem.len() - 1);
        steps += 1;
        tick = now();
    }
    let elapsed = tick.wrapping_sub(start);
    let spent = cycles().wrapping_sub(from);
    ((spent << 40) ^ (elapsed << 20) ^ steps, elapsed >= WINDOW_TICKS && deadline.is_none_or(|end| tick < end))
}

/// Hash the raw samples. Credit one byte per 64 passing samples when the
/// board assessment permits credit. A timeout or repetition failure voids
/// the whole batch, including samples that passed before the failure.
pub fn batch(now: impl FnMut() -> u64, allow_credit: bool) -> ([u8; 32], usize) {
    batch_until(now, || 0, allow_credit, None)
}

/// A batch interrupted by the boot clock's deadline earns no credit. `cycles` is the core's own counter, a constant where it has none.
pub fn batch_until(mut now: impl FnMut() -> u64, mut cycles: impl FnMut() -> u64, allow_credit: bool, deadline: Option<u64>)
    -> ([u8; 32], usize)
{
    let mut mem = [0; 64];
    let mut health = Health::default();
    let mut hash = Sha256::new();
    for index in 0..BATCH {
        let (raw, complete) = sample(&mut now, &mut cycles, &mut mem, deadline);
        hash.update(&raw.to_le_bytes());
        if !complete {
            return (hash.finalize(), 0);
        }
        health.observe(raw, index);
    }
    let credit = if allow_credit && !health.failed { health.good / SAMPLES_PER_BYTE } else { 0 };
    (hash.finalize(), credit)
}
