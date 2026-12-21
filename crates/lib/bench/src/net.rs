// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ARP cache lookup and insert. IP send allocates an ethernet frame and writes a virtio descriptor, so it is not pure CPU.
//! TCP loopback needs a server task already listening.

use crate::{BenchResult, report, best_of};
use azos_wcet::read_cycles;
use azos_net::{arp, ip, ethernet};

// RFC 5737 TEST-NET-1, an address guaranteed not to be anybody's.
// Under SLIRP, `10.0.2.2` is the gateway and the companion server.
const TEST_IP: [u8; 4] = [192, 0, 2, 99];
const TEST_MAC: [u8; 6] = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];

// `arp::ArpCache` is public for this: same structure, same code, on the bench's own stack. A benchmark must not mutate the machine it measures.
pub fn bench_arp_lookup_hit(iters: u64) -> BenchResult {
    let mut cache = arp::ArpCache::new();
    cache.insert(TEST_IP, TEST_MAC);

    let start = read_cycles();
    for _ in 0..iters {
        let _ = cache.get(&TEST_IP);
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

pub fn bench_arp_lookup_miss(iters: u64) -> BenchResult {
    // IP guaranteed-absent: TEST_NET (192.0.2/24) per RFC 5737.
    let absent: [u8; 4] = [192, 0, 2, 1];
    // Empty on purpose. The live table's entry count moves between boots, so its scan is not a fixed cost.
    let cache = arp::ArpCache::new();

    let start = read_cycles();
    for _ in 0..iters {
        let _ = cache.get(&absent);
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

pub fn bench_arp_insert(iters: u64) -> BenchResult {
    let mut cache = arp::ArpCache::new();
    let start = read_cycles();
    for i in 0..iters {
        // Vary the IP so this exercises LRU eviction over time. TEST-NET-1, on the bench's own cache.
        let ip: [u8; 4] = [192, 0, 2, ((i & 0xFF) as u8)];
        cache.insert(ip, TEST_MAC);
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

/// Internet checksum (RFC 1071) over a 20-byte IP header.
pub fn bench_ip_checksum_20B(iters: u64) -> BenchResult {
    let data = [0x42u8; 20];

    let start = read_cycles();
    for _ in 0..iters {
        let _ = core::hint::black_box(ip::checksum(&data));
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

pub fn bench_ip_checksum_1500B(iters: u64) -> BenchResult {
    let data = [0x42u8; ip::ETH_MTU];

    let start = read_cycles();
    for _ in 0..iters {
        let _ = core::hint::black_box(ip::checksum(&data));
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

pub fn bench_ip_build_header(iters: u64) -> BenchResult {
    let mut buf = [0u8; 20];
    let src = [10, 0, 2, 15];
    let dst = [10, 0, 2, 2];

    let start = read_cycles();
    for _ in 0..iters {
        ip::build_header(&mut buf, ip::IP_PROTO_UDP, &src, &dst, 64);
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

pub fn bench_ip_pseudo_checksum(iters: u64) -> BenchResult {
    let src = [10, 0, 2, 15];
    let dst = [10, 0, 2, 2];

    let start = read_cycles();
    for _ in 0..iters {
        let _ = core::hint::black_box(
            ip::pseudo_checksum(&src, &dst, ip::IP_PROTO_TCP, 64),
        );
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

pub fn bench_ethernet_build_64B(iters: u64) -> BenchResult {
    let payload = [0x42u8; 64];
    let mut out = [0u8; ethernet::EthHdr::SIZE + 64];
    let dst = [0xAAu8; 6];
    let src = [0xBBu8; 6];

    let start = read_cycles();
    for _ in 0..iters {
        let _ = ethernet::build(&mut out, &dst, &src, ethernet::ETH_TYPE_IP, &payload);
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

pub fn bench_ethernet_parse(iters: u64) -> BenchResult {
    let payload = [0x42u8; 64];
    let mut frame = [0u8; ethernet::EthHdr::SIZE + 64];
    let _ = ethernet::build(&mut frame, &[0xAAu8; 6], &[0xBBu8; 6],
                            ethernet::ETH_TYPE_IP, &payload);

    let start = read_cycles();
    for _ in 0..iters {
        let _ = core::hint::black_box(ethernet::parse(&frame));
    }
    let end = read_cycles();
    BenchResult::from_total(start, end, iters)
}

pub fn run(iters: u64) -> u32 {
    let mut n = 0u32;
    report("net.arp_lookup_hit",   &best_of(|| bench_arp_lookup_hit(iters)));   n += 1;
    report("net.arp_lookup_miss",  &best_of(|| bench_arp_lookup_miss(iters)));  n += 1;
    report("net.arp_insert",       &best_of(|| bench_arp_insert(iters)));       n += 1;
    report("net.ip_checksum_20B",  &best_of(|| bench_ip_checksum_20B(iters)));  n += 1;
    report("net.ip_checksum_1500B", &best_of(|| bench_ip_checksum_1500B(iters))); n += 1;
    report("net.ip_build_header",  &best_of(|| bench_ip_build_header(iters)));  n += 1;
    report("net.ip_pseudo_checksum", &best_of(|| bench_ip_pseudo_checksum(iters))); n += 1;
    report("net.ethernet_build_64B", &best_of(|| bench_ethernet_build_64B(iters))); n += 1;
    report("net.ethernet_parse",   &best_of(|| bench_ethernet_parse(iters)));   n += 1;
    n
}
