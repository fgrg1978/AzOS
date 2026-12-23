// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `malloc-st`, `malloc-mt`, `malloc-xfree` and `malloc-big`: the same allocation traffic on AzOS and on Linux, from one source.
//!
//! `std::alloc::System` is what differs: on `*-unknown-azos` it is `azos_ualloc` (size classes, checksummed headers, quarantine, a per-thread cache for small chunks), on Linux with glibc it is `malloc`. The threads, the clock, the channel and the checks are `std`'s on both.
//!
//! Build for Linux: `cargo build --release` on a Linux host (glibc), or with `--target <isa>-unknown-linux-gnu`. Build for AzOS: with the SDK (`tools/build/sdk_cargo.py`, `--manifest-path userspace/bench/mallocbench/Cargo.toml`).
//!
//! One line per lane: `[MALLOCBENCH] <side> <lane> = <ns> ns/op (threads=N ops=M)`; `ns/op` is the wall time of the window over the pairs one thread made, so a lane that scales reads the same as `malloc-st`.
#![forbid(unsafe_code)]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

#[cfg(target_os = "azos")]
const SIDE: &str = "azos";
#[cfg(not(target_os = "azos"))]
const SIDE: &str = "linux";

/// Allocate-then-free pairs one thread makes per window.
const PAIRS: usize = 64_000;
/// Blocks held at once, freed in a scrambled order.
const LIVE: usize = 32;
/// Threads of the multi-thread lanes, fewer when the machine has fewer CPUs.
const THREADS: usize = 4;
/// Blocks of `malloc-xfree` in flight between the two threads.
const IN_FLIGHT: usize = 64;

/// Sizes that fit the per-thread cache (every slot up to 1 KiB) and sizes that do not.
const SMALL: [usize; 10] = [16, 24, 32, 48, 64, 96, 128, 256, 512, 1024];
const BIG: [usize; 6] = [2048, 4096, 8192, 16384, 32768, 65536];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn block(len: usize, tag: u8) -> Vec<u8> {
    let mut v = vec![tag; len];
    v[len - 1] = !tag;
    v
}

/// A block is what it was written as: the first and last byte, and under the canary not even that.
fn intact(v: &[u8], tag: u8) -> bool {
    let first = if cfg!(feature = "malloc-corrupt-canary") { tag.wrapping_add(1) } else { v[0] };
    first == tag && v[v.len() - 1] == !tag
}

/// `PAIRS` allocations of sizes from `sizes`, `LIVE` held at a time and freed in the order a PRNG gives. `None`: a block changed.
fn churn(seed: u64, sizes: &[usize]) -> Option<()> {
    let mut rng = Rng(seed | 1);
    let mut held: Vec<Option<(Vec<u8>, u8)>> = (0..LIVE).map(|_| None).collect();
    for i in 0..PAIRS {
        let slot = (rng.next() as usize) % LIVE;
        if let Some((old, tag)) = held[slot].take() {
            if !intact(&old, tag) {
                return None;
            }
        }
        let tag = (i as u8) | 1;
        held[slot] = Some((block(sizes[(rng.next() as usize) % sizes.len()], tag), tag));
    }
    for (old, tag) in held.into_iter().flatten() {
        if !intact(&old, tag) {
            return None;
        }
    }
    Some(())
}

fn print(lane: &str, ns: u128, threads: usize, ops: usize) {
    println!("[MALLOCBENCH] {SIDE} {lane} = {ns} ns/op (threads={threads} ops={ops})");
}

fn refused(lane: &str, why: &str) {
    println!("[MALLOCBENCH] {SIDE} {lane}: {why}, no number");
}

/// `threads` threads each run [`churn`] on their own blocks; the window opens when all are ready and closes when the last is done.
fn churn_lane(lane: &str, threads: usize, sizes: &'static [usize]) {
    let gate = Arc::new(Barrier::new(threads + 1));
    let workers: Vec<_> = (0..threads)
        .map(|t| {
            let gate = Arc::clone(&gate);
            thread::spawn(move || {
                gate.wait();
                churn(0x9e37_79b9_7f4a_7c15 ^ (t as u64 + 1), sizes)
            })
        })
        .collect();
    gate.wait();
    let t0 = Instant::now();
    let results: Vec<_> = workers.into_iter().map(|w| w.join()).collect();
    let elapsed = t0.elapsed().as_nanos();
    if results.iter().any(|r| !matches!(r, Ok(Some(())))) {
        refused(lane, "a block changed or a thread failed");
        return;
    }
    print(lane, elapsed / PAIRS as u128, threads, PAIRS * threads);
}

/// One thread allocates and a second frees: every chunk is freed by a thread other than the one that took it.
fn xfree_lane() {
    let (tx, rx) = sync_channel::<(Vec<u8>, u8)>(IN_FLIGHT);
    let gate = Arc::new(Barrier::new(3));
    let producer = {
        let gate = Arc::clone(&gate);
        thread::spawn(move || {
            let mut rng = Rng(0x2545_f491_4f6c_dd1d);
            gate.wait();
            for i in 0..PAIRS {
                let tag = (i as u8) | 1;
                if tx.send((block(SMALL[(rng.next() as usize) % SMALL.len()], tag), tag)).is_err() {
                    return;
                }
            }
        })
    };
    let consumer = {
        let gate = Arc::clone(&gate);
        thread::spawn(move || {
            gate.wait();
            let mut freed = 0usize;
            for (v, tag) in rx {
                if !intact(&v, tag) {
                    return None;
                }
                freed += 1;
            }
            Some(freed)
        })
    };
    gate.wait();
    let t0 = Instant::now();
    let _ = producer.join();
    let freed = consumer.join();
    let elapsed = t0.elapsed().as_nanos();
    match freed {
        Ok(Some(n)) if n == PAIRS => print("malloc-xfree", elapsed / PAIRS as u128, 2, PAIRS),
        Ok(Some(_)) => refused("malloc-xfree", "blocks were lost"),
        _ => refused("malloc-xfree", "a block changed or a thread failed"),
    }
}

fn main() {
    let cpus = thread::available_parallelism().map_or(1, |n| n.get());
    let threads = THREADS.min(cpus);
    println!("[MALLOCBENCH] side={SIDE} start cpus={cpus}");
    churn_lane("malloc-st", 1, &SMALL);
    if threads < 2 {
        refused("malloc-mt", "fewer than 2 CPUs");
        refused("malloc-xfree", "fewer than 2 CPUs");
        refused("malloc-big", "fewer than 2 CPUs");
    } else {
        churn_lane("malloc-mt", threads, &SMALL);
        xfree_lane();
        churn_lane("malloc-big", threads, &BIG);
    }
    println!("[MALLOCBENCH] side={SIDE} done");
}
