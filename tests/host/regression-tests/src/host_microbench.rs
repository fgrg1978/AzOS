// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host microbenchmarks of pure-logic kernel functions, printed as `[HOST-UBENCH]` lines for `parse_wcet`.

use core::time::Duration;
use std::hint::black_box;
use std::time::Instant;

// The kernel's companion_protocol, included by path.
#[expect(dead_code, clippy::all, reason = "The timing harness measures only the companion frame hot path")]
#[path = "../../../../crates/domains/robot/behavior/src/companion_protocol.rs"]
mod companion_protocol_src;

/// Inner iterations per sample: about 100 µs on a 2024-era host, so clock jitter amortises and 100 samples finish in about 10 ms.
const INNER_ITERS: u32 = 1000;

/// Outer samples. min, max and avg across these dampen a single noisy sample.
const OUTER_SAMPLES: u32 = 100;

/// `(min_ns, max_ns, avg_ns)` per iteration of `body`.
fn measure<F: FnMut()>(name: &str, mut body: F) -> (u64, u64, u64) {
    let mut min_ns = u64::MAX;
    let mut max_ns = 0u64;
    let mut total_ns = 0u64;

    for _ in 0..OUTER_SAMPLES {
        let t0 = Instant::now();
        for _ in 0..INNER_ITERS {
            body();
        }
        let elapsed = t0.elapsed();
        let per_iter_ns = elapsed.as_nanos() as u64 / INNER_ITERS as u64;
        if per_iter_ns < min_ns { min_ns = per_iter_ns; }
        if per_iter_ns > max_ns { max_ns = per_iter_ns; }
        total_ns += per_iter_ns;
    }
    let avg_ns = total_ns / OUTER_SAMPLES as u64;

    // Same shape as a kernel `[WCET]` line, so `parse_wcet` can ingest it.
    println!(
        "[HOST-UBENCH] {} min={}ns max={}ns avg={}ns samples={}",
        name, min_ns, max_ns, avg_ns, OUTER_SAMPLES,
    );
    (min_ns, max_ns, avg_ns)
}

/// Timer-read overhead. A per-op result below this is resolution noise.
fn measure_timer_floor() -> u64 {
    let mut min_ns = u64::MAX;
    for _ in 0..OUTER_SAMPLES {
        let t0 = Instant::now();
        let _ = Instant::now().duration_since(t0);
        let elapsed = t0.elapsed().as_nanos() as u64;
        if elapsed < min_ns { min_ns = elapsed; }
    }
    min_ns
}

/// Asserts on the minimum: the max is one preemption. Skipped when `AZOS_UBENCH_NO_CEILING` is set, because coverage inflates that minimum 20-125x.
/// Uninstrumented runs sit 70-140x under the 5000-10000 ns limits, so these catch a catastrophic regression and nothing subtler.
fn ceiling(name: &str, min_ns: u64, limit_ns: u64) {
    if std::env::var_os("AZOS_UBENCH_NO_CEILING").is_some() {
        println!("[HOST-UBENCH] {name}: ceiling skipped (instrumented build)");
        return;
    }
    assert!(
        min_ns < limit_ns,
        "{name}: {min_ns}ns per iteration exceeds the {limit_ns}ns ceiling. \
         This is the MINIMUM across {OUTER_SAMPLES} samples, so it is not host \
         noise -- something got genuinely slower.",
    );
}

#[test]
fn bench_crc8() {
    let payload = [0x12u8; 64];
    let (min, _max, _avg) = measure("crc8_64B", || {
        // black_box keeps an unused call from being optimised away. Without it a release build reports 0 ns.
        black_box(companion_protocol_src::crc8(black_box(&payload)));
    });
    ceiling("crc8_64B", min, 5_000);
}

fn rng_draw(name: &str, out: &mut [u8]) -> u64 {
    let slot = azos_crypto::rng::Slot::new();
    let key = [0x5au8; 32];
    assert!(slot.install(&key, 1));
    let (min, _max, _avg) = measure(name, || match slot.subkey(1) {
        Ok(sub) => {
            sub.expand(&mut *out);
            black_box(&mut *out);
        }
        Err(_) => {
            slot.install(&key, 1);
        }
    });
    min
}

#[test]
fn bench_rng_draw() {
    let min16 = rng_draw("rng_draw_16B", &mut [0u8; 16]);
    let min48 = rng_draw("rng_draw_48B", &mut [0u8; 48]);
    ceiling("rng_draw_16B", min16, 500);
    if std::env::var_os("AZOS_UBENCH_NO_CEILING").is_none() {
        // A draw of at most 32 B hands out the subkey itself: one ChaCha block against 48 B's two.
        assert!(min16 * 5 < min48 * 4, "rng_draw_16B {min16}ns is not under 4/5 of rng_draw_48B {min48}ns: the short path is gone");
    }
}

#[test]
fn bench_build_parse_packet_roundtrip() {
    let payload = [0x42u8; 32];
    let mut frame = [0u8; 256];
    let (min, _max, _avg) = measure("build_parse_packet_32B", || {
        let n = black_box(companion_protocol_src::build_packet(
            0x01, black_box(&payload), &mut frame,
        ));
        black_box(companion_protocol_src::parse_packet(black_box(&frame[..n])));
    });
    ceiling("build_parse_roundtrip", min, 10_000);
}

#[test]
fn bench_parse_packet_only() {
    let payload = [0x42u8; 32];
    let mut frame = [0u8; 256];
    let n = companion_protocol_src::build_packet(0x01, &payload, &mut frame);
    let frame_slice = &frame[..n];

    let (min, _max, _avg) = measure("parse_packet_32B", || {
        black_box(companion_protocol_src::parse_packet(black_box(frame_slice)));
    });
    ceiling("parse_packet_32B", min, 5_000);
}

#[test]
fn bench_timer_floor_diagnostic() {
    let floor_ns = measure_timer_floor();
    println!("[HOST-UBENCH] timer_floor min={}ns", floor_ns);
    ceiling("timer_floor", floor_ns, 10_000);
}

#[test]
fn companion_protocol_src_path_is_intact() {
    let _ = companion_protocol_src::crc8;
    let _ = companion_protocol_src::build_packet;
    let _ = companion_protocol_src::parse_packet;
}

const _: Duration = Duration::from_nanos(1);  // silence unused-import
