// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Encode/decode on the kernel-companion hot path. Contention-free baseline against the `#[wcet(50_us)]` distribution of `parse_packet`.

use azos_bench::{BenchResult, report, best_of};
use azos_wcet::read_cycles;
use azos_behavior::companion_protocol as bp;

fn bench_crc8_64b(iters: u64) -> BenchResult {
    let data = [0x42u8; bp::SENSOR_PAYLOAD_SIZE];

    let start = read_cycles();
    for _ in 0..iters {
        let _ = core::hint::black_box(bp::crc8(&data));
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

fn bench_build_packet_64b(iters: u64) -> BenchResult {
    let payload = [0x42u8; bp::SENSOR_PAYLOAD_SIZE];
    // header(5) + payload + crc(1)
    let mut out = [0u8; bp::SENSOR_PAYLOAD_SIZE + 6];

    let start = read_cycles();
    for _ in 0..iters {
        let _ = bp::build_packet(bp::PKT_SENSOR, &payload, &mut out);
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

/// The frame is built outside the timed loop so this measures parse, not build.
fn bench_parse_packet_64b(iters: u64) -> BenchResult {
    let payload = [0x42u8; bp::SENSOR_PAYLOAD_SIZE];
    let mut frame = [0u8; bp::SENSOR_PAYLOAD_SIZE + 6];
    let n = bp::build_packet(bp::PKT_SENSOR, &payload, &mut frame);

    let start = read_cycles();
    for _ in 0..iters {
        let _ = core::hint::black_box(bp::parse_packet(&frame[..n]));
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

fn bench_encode_sensor_packet(iters: u64) -> BenchResult {
    let mut buf = [0u8; bp::SENSOR_PAYLOAD_SIZE];

    let start = read_cycles();
    for _ in 0..iters {
        bp::encode_sensor_packet(
            &mut buf,
            0,
            [0i32; 3],
            [0i32; 3],
            0,
            0, 0,
            0, 0,
            0, 0,
            0,
        );
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

pub fn run(iters: u64) -> u32 {
    let mut n = 0u32;
    report("protocol.crc8_64B",            &best_of(|| bench_crc8_64b(iters)));            n += 1;
    report("protocol.build_packet_64B",    &best_of(|| bench_build_packet_64b(iters)));    n += 1;
    report("protocol.parse_packet_64B",    &best_of(|| bench_parse_packet_64b(iters)));    n += 1;
    report("protocol.encode_sensor_packet", &best_of(|| bench_encode_sensor_packet(iters))); n += 1;
    n
}
