// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Draw costs for the pool, a per-CPU slot and a process slot, without transport time.
//! Run with `make host-test SUITE=crypto-tests TEST_ARGS="--lib -- --ignored --nocapture --exact rng_bench::rng_bench"`.

use azos_crng::user::{Env, Rekey, StartSeed, State};
use azos_crng::KEY_BYTES;
use azos_crypto::entropy::{Pool, SEED_BYTES};
use azos_crypto::rng::{Env as KEnv, Rng, Slot};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

fn ns_per_byte(total: usize, f: &mut dyn FnMut()) -> f64 {
    let t = Instant::now();
    f();
    t.elapsed().as_nanos() as f64 / total as f64
}

thread_local! {
    static CPU: Cell<usize> = const { Cell::new(0) };
}

fn cpu() -> usize {
    CPU.with(Cell::get)
}
fn publish(_: u64, _: bool) {}

fn env(cpus: usize, tick_ms: &'static AtomicU64) -> &'static KEnv {
    let slots: &'static [Slot] = Box::leak((0..cpus).map(|_| Slot::new()).collect::<Vec<_>>().into_boxed_slice());
    Box::leak(Box::new(KEnv { cpu, tick_ms, publish, slots }))
}

struct Process<'a> {
    kernel: &'a Rng,
    env: &'static KEnv,
    generation: u64,
}

impl Env for Process<'_> {
    fn generation(&self) -> u64 { self.generation }
    fn start_seed(&mut self) -> Option<StartSeed> { None }
    fn rekey(&mut self, key: &mut [u8; KEY_BYTES]) -> Result<(), Rekey> {
        self.kernel.draw(Some(self.env), key, true).then_some(()).ok_or(Rekey::NotReady)
    }
}

#[test]
#[ignore]
fn rng_bench() {
    const TOTAL: usize = 4 << 20;
    println!("bytes/call | HMAC-DRBG pool | kernel slot | process slot | process rekey + draw [ns/byte]");
    for chunk in [16usize, 32, 48, 256, 4096] {
        let calls = TOTAL / chunk;
        let mut buf = vec![0u8; chunk];

        let mut pool = Pool::new();
        pool.mix(&[1; SEED_BYTES], usize::MAX);
        let old = ns_per_byte(calls * chunk, &mut || {
            for _ in 0..calls {
                for part in buf.chunks_mut(48) {
                    assert!(pool.fill(std::hint::black_box(part)));
                }
            }
        });

        let env = env(1, Box::leak(Box::new(AtomicU64::new(0))));
        let rng = Rng::new();
        rng.mix(Some(env), &[2; SEED_BYTES], SEED_BYTES);
        let kern = ns_per_byte(calls * chunk, &mut || {
            for _ in 0..calls {
                assert!(rng.draw(Some(env), std::hint::black_box(&mut buf), true));
            }
        });

        let state = State::new();
        let mut process = Process { kernel: &rng, env, generation: 1 };
        state.fill(&mut process, &mut buf, true).unwrap();
        let mut measure = |rekey: bool| ns_per_byte(calls * chunk, &mut || {
            for _ in 0..calls {
                if rekey { process.generation += 1; }
                assert!(state.fill(&mut process, std::hint::black_box(&mut buf), true).unwrap());
            }
        });
        let slot = measure(false);
        let rekey = measure(true);
        println!("{chunk:>10} | {old:>14.2} | {kern:>11.2} | {slot:>12.2} | {rekey:>20.2}");
    }
}

/// Four threads, one slot each, the clock word advanced every millisecond by a thread of its own as the kernel's
/// tick does: the draws share no lock, so the throughput should scale with the threads.
#[test]
#[ignore]
fn rng_bench_four_cpus() {
    const CALLS: usize = 2_000_000;
    const CHUNK: usize = 48;
    let tick: &'static AtomicU64 = Box::leak(Box::new(AtomicU64::new(0)));
    let env = env(4, tick);
    let rng = Rng::new();
    rng.mix(Some(env), &[2; SEED_BYTES], SEED_BYTES);
    let stop = std::sync::atomic::AtomicBool::new(false);
    println!("threads | kernel facade, {CHUNK} bytes a call   [ns per byte, per thread]");
    for threads in [1usize, 2, 4] {
        let t0 = Instant::now();
        std::thread::scope(|sc| {
            sc.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    tick.store(t0.elapsed().as_millis() as u64, Ordering::Relaxed);
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            });
            let hs: Vec<_> = (0..threads)
                .map(|c| {
                    let rng = &rng;
                    sc.spawn(move || {
                        CPU.with(|x| x.set(c));
                        let mut buf = [0u8; CHUNK];
                        let t = Instant::now();
                        for _ in 0..CALLS {
                            assert!(rng.draw(Some(env), &mut buf, true));
                        }
                        t.elapsed().as_nanos() as f64 / (CALLS * CHUNK) as f64
                    })
                })
                .collect();
            let per: Vec<f64> = hs.into_iter().map(|h| h.join().unwrap()).collect();
            stop.store(true, Ordering::Relaxed);
            println!("{threads:>7} | {:>10.2}", per.iter().sum::<f64>() / per.len() as f64);
        });
        stop.store(false, Ordering::Relaxed);
    }
}
