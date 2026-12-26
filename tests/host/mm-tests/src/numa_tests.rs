// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Free lists per memory node: a request is served from its node, falls to the nearest node that has frames, and no block spans two nodes.
//! Canary `numa-node-ignored-canary`: the request names no node. Canary `numa-node-unchecked-canary`: a node number the build has no list for is believed. Canary `numa-merge-across-canary`: buddies of two nodes merge.

use super::buddy::{Buddy, ANY_NODE};
use super::buddy_tests::{fx, Fx};
use super::frame::{Pfn, F_FREE, F_RESERVED};
use super::numa::{CpuDomains, NodeIndex, NodeMap, MAX_NODES};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

const NODE: usize = 256;

/// Three nodes of 256 frames. Node 1 is near node 0 (12) and node 2 far (32); from node 2, node 1 is nearer (20).
fn map3() -> NodeMap {
    let mut m = NodeMap::new();
    for n in 0..3 {
        assert!(m.add(n * NODE, (n + 1) * NODE, n as u32));
    }
    for (a, b, d) in [(0, 1, 12), (1, 0, 12), (0, 2, 32), (2, 0, 32), (1, 2, 20), (2, 1, 20)] {
        m.set_distance(a, b, d);
    }
    m.finish();
    m
}

fn world(map: NodeMap, frames: usize) -> (Fx, Buddy) {
    let f = fx(0, frames, F_FREE);
    let b = Buddy::new();
    b.set_nodes(map);
    b.release_range(&f.t, Pfn(0), Pfn(frames));
    (f, b)
}

fn node_of(pfn: Pfn) -> usize {
    pfn.0 / NODE
}

#[test]
fn node_request_served_there() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let (f, b) = world(map3(), 3 * NODE);
    for want in [2usize, 1, 0, 2] {
        let p = b.alloc_node(&f.t, 0, want as u32).expect("a frame");
        assert_eq!(node_of(p), want, "the frame {} is on node {}", p.0, node_of(p));
    }
    assert_eq!(b.node_free_frames(2), NODE - 2);
    assert_eq!(b.node_free_frames(1), NODE - 1);
    assert_eq!(b.node_free_frames(0), NODE - 1);
    let big = b.alloc_node(&f.t, 5, 1).expect("a 32-frame block");
    assert_eq!(node_of(big), 1);
}

#[test]
fn full_node_falls_to_nearest() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let (f, b) = world(map3(), 3 * NODE);
    for _ in 0..NODE {
        assert_eq!(node_of(b.alloc_node(&f.t, 0, 0).unwrap()), 0);
    }
    assert_eq!(b.node_free_frames(0), 0);
    let near = b.alloc_node(&f.t, 0, 0).expect("node 0 is dry");
    assert_eq!(node_of(near), 1, "node 1 is at 12 from node 0, node 2 at 32");
    let (f, b) = world(map3(), 3 * NODE);
    for _ in 0..NODE {
        b.alloc_node(&f.t, 0, 2).unwrap();
    }
    assert_eq!(node_of(b.alloc_node(&f.t, 0, 2).unwrap()), 1, "from node 2 the nearer node is 1 (20), not 0 (32)");
    for _ in 0..NODE - 1 {
        b.alloc_node(&f.t, 0, 2).unwrap();
    }
    assert_eq!(node_of(b.alloc_node(&f.t, 0, 2).unwrap()), 0, "then the last one");
    for _ in 0..NODE - 1 {
        assert!(b.alloc_node(&f.t, 0, 2).is_some());
    }
    assert!(b.alloc_node(&f.t, 0, 2).is_none(), "every node is dry");
}

#[test]
fn one_node_costs_nothing() {
    let frames = 4 * NODE;
    let (fa, a) = world(NodeMap::new(), frames);
    let (fb, b) = world(NodeMap::new(), frames);
    for k in 0..40 {
        let x = a.alloc(&fa.t, k % 4).map(|p| p.0);
        // A node the map does not use is served as any node.
        let y = b.alloc_node(&fb.t, k % 4, if k % 2 == 0 { ANY_NODE } else { 5 }).map(|p| p.0);
        assert_eq!(x, y, "request {k}");
    }
    assert_eq!(a.node_free_frames(0), a.free_frames(), "everything is on node 0");
    assert_eq!(b.node_free_frames(0), b.free_frames());
}

#[test]
fn no_block_spans_two_nodes() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let mut m = NodeMap::new();
    assert!(m.add(0, 96, 0));
    assert!(m.add(96, 192, 1));
    m.finish();
    let (f, b) = world(m, 192);
    assert_eq!(b.blocks(7), 0, "192 frames in two halves of 96 do not make a 128-frame block");
    assert_eq!(b.node_free_frames(0), 96);
    assert_eq!(b.node_free_frames(1), 96);
    let first = b.alloc_node(&f.t, 6, 0).expect("64 frames");
    assert_eq!(first.0, 0);
    let second = b.alloc_node(&f.t, 6, 0).expect("node 0 has 32 left: the next block is node 1's");
    assert!(second.0 >= 128, "the 64-frame block at 64 would cross frame 96: got {}", second.0);
    for p in [first, second] {
        for i in 0..64 {
            f.t.get(Pfn(p.0 + i)).unwrap().flags.store(F_FREE, Relaxed);
        }
        b.release(&f.t, p, 6);
    }
    assert_eq!(b.blocks(7), 0, "freed again, still no block across the edge");
    assert_eq!(b.node_free_frames(0) + b.node_free_frames(1), 192);
}

#[test]
fn bad_firmware_node_is_zero() {
    assert_eq!(NodeMap::clamp(MAX_NODES as u32 + 3), 0, "a node the lists do not have is node 0");
    assert_eq!(NodeMap::clamp(u32::MAX), 0);
    let mut m = NodeMap::new();
    assert!(m.add(100, 200, 999));
    m.finish();
    assert_eq!(m.node_of(150), 0, "a malformed node number cannot index past the lists");
    assert_eq!(m.nodes(), 1);
}

#[test]
fn nearest_first_ties_by_number() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let m = map3();
    let order = |from: usize| (0..3).map(|i| m.visit(from, i).unwrap()).collect::<Vec<_>>();
    assert_eq!(order(0), [0, 1, 2]);
    assert_eq!(order(2), [2, 1, 0]);
    assert_eq!(m.visit(0, 3), None);
}

const PS: u64 = azos_arch::PAGE_SIZE as u64;

#[test]
fn sparse_domains_get_dense_nodes() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let mut m = NodeMap::new();
    assert!(m.add_region(0, 0, 16 * PS));
    assert!(m.add_region(8, 16 * PS, 16 * PS));
    assert!(m.add_region(5, 32 * PS, 16 * PS));
    assert!(m.add_region(8, 48 * PS, 16 * PS));
    m.finish();
    assert_eq!([m.node_of(3), m.node_of(20), m.node_of(40), m.node_of(60)], [0, 1, 2, 1], "domains 0, 8, 5 are nodes 0, 1, 2 in the order they appear");
    assert_eq!(m.nodes(), 3);
}

#[test]
fn domain_distances_follow_nodes() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let mut m = NodeMap::new();
    for (d, i) in [(0u32, 0u64), (8, 1), (4, 2)] {
        assert!(m.add_region(d, i * 16 * PS, 16 * PS));
    }
    // Domain 4 is nearer to 8 than to 0; 0 and 8 are far; a domain the machine does not have, and a value under 10, change nothing.
    for (a, b, d) in [(0, 8, 40), (8, 0, 40), (0, 4, 30), (4, 0, 30), (8, 4, 15), (4, 8, 15), (0, 99, 11), (0, 8, 3)] {
        m.set_domain_distance(a, b, d);
    }
    m.finish();
    let order = |from: usize| (0..3).map(|i| m.visit(from, i).unwrap()).collect::<Vec<_>>();
    assert_eq!(order(0), [0, 2, 1], "node 2 (domain 4) is at 30, node 1 (domain 8) at 40");
    assert_eq!(order(2), [2, 1, 0]);
}

#[test]
fn region_edges_round_inward() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let mut m = NodeMap::new();
    assert!(m.add_region(0, 0, 4 * PS));
    assert!(m.add_region(1, 4 * PS + PS / 2, 3 * PS), "frames 5, 6 lie wholly inside");
    m.finish();
    assert_eq!([m.node_of(4), m.node_of(5), m.node_of(6), m.node_of(7)], [0, 1, 1, 0], "the half frame at either end is not the node's");
    assert!(!m.add_region(0, u64::MAX - PS, 3 * PS), "a span that wraps is refused");
}

#[test]
fn holes_between_nodes_are_gaps() {
    let mut m = NodeMap::new();
    assert!(m.add(0x100, 0x200, 0));
    assert!(m.add(0x300, 0x400, 0));
    assert!(m.add(0x380, 0x500, 0));
    m.finish();
    let mut gaps = Vec::new();
    m.gaps(0xF0, 0x520, |a, b| gaps.push((a, b)));
    assert_eq!(gaps, [(0xF0, 0x100), (0x200, 0x300), (0x500, 0x520)]);
    let mut none = Vec::new();
    m.gaps(0x120, 0x1F0, |a, b| none.push((a, b)));
    assert!(none.is_empty(), "a span inside one range has no gap");
    let mut all = Vec::new();
    NodeMap::new().gaps(10, 20, |a, b| all.push((a, b)));
    assert_eq!(all, [(10, 20)], "a map with no range covers nothing");
}

/// Canary `numa-one-lock-canary`: an allocation on node 1 waits while node 0's lock is held.
#[test]
fn nodes_have_their_own_lock() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let (f, b) = world(map3(), 3 * NODE);
    let got = b.hold(0, || {
        std::thread::scope(|s| {
            let (tx, rx) = std::sync::mpsc::channel();
            let (fr, br) = (&f, &b);
            s.spawn(move || {
                tx.send(br.alloc_node(&fr.t, 0, 1).map(|p| p.0)).ok();
            });
            rx.recv_timeout(std::time::Duration::from_secs(3))
        })
    });
    let p = got.expect("node 1 waited for node 0's lock").expect("a frame");
    assert_eq!(node_of(Pfn(p)), 1);
}

#[test]
fn nodes_run_in_parallel() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let (f, b) = world(map3(), 3 * NODE);
    let held: Vec<AtomicBool> = (0..3 * NODE).map(|_| AtomicBool::new(false)).collect();
    std::thread::scope(|s| {
        for node in 0..3usize {
            let (f, b, held) = (&f, &b, &held);
            s.spawn(move || {
                let mut live: Vec<(usize, usize)> = Vec::new();
                let mut x: u64 = 0x9E37_79B9_7F4A_7C15 ^ node as u64;
                for _ in 0..4000 {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    if live.is_empty() || x % 100 < 55 {
                        let order = (x >> 40) as usize % 4;
                        if let Some(p) = b.alloc_node(&f.t, order, node as u32) {
                            for i in p.0..p.0 + (1 << order) {
                                assert!(!held[i].swap(true, Relaxed), "frame {i} handed out twice");
                            }
                            live.push((p.0, order));
                        }
                    } else {
                        let (p, order) = live.swap_remove((x >> 20) as usize % live.len());
                        for i in p..p + (1 << order) {
                            held[i].store(false, Relaxed);
                            f.t.at(i).flags.store(F_FREE, Relaxed);
                        }
                        b.release(&f.t, Pfn(p), order);
                    }
                }
                for (p, order) in live {
                    for i in p..p + (1 << order) {
                        held[i].store(false, Relaxed);
                        f.t.at(i).flags.store(F_FREE, Relaxed);
                    }
                    b.release(&f.t, Pfn(p), order);
                }
            });
        }
    });
    for n in 0..3 {
        assert_eq!(b.node_free_frames(n), NODE, "node {n} lost frames");
    }
    assert_eq!(b.free_frames(), 3 * NODE);
    assert_eq!(b.frozen_total(|n| n), 3 * NODE, "the locked total and the counters agree");
}

/// Canary `pcp-refill-canary`: a batch is one frame short. The in-flight count follows the frames through every node they come from.
#[test]
fn chains_cross_node_edges() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let (f, b) = world(map3(), 3 * NODE);
    for _ in 0..NODE - 2 {
        b.alloc_node(&f.t, 0, 0).unwrap();
    }
    let inflight = AtomicUsize::new(0);
    let c = b.take_chain(&f.t, 8, &inflight, 0);
    assert_eq!(c.len(), 8);
    assert_eq!(inflight.load(Relaxed), 8, "counted under each node's lock");
    assert_eq!(b.node_free_frames(0), 0);
    assert_eq!(b.node_free_frames(1), NODE - 6, "two frames from node 0, the other six from the nearest node");
    assert_eq!(b.frozen_total(|n| n + inflight.load(Relaxed)), 3 * NODE - (NODE - 2), "no frame is in neither place");
    b.release_chain(&f.t, c, &inflight, 8);
    assert_eq!(inflight.load(Relaxed), 0);
    assert_eq!(b.node_free_frames(0), 2);
    assert_eq!(b.node_free_frames(1), NODE);
}

#[test]
fn runs_end_at_node_edges() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let idx = NodeIndex::new();
    idx.publish(&map3());
    assert_eq!(idx.run_end(0, 3 * NODE), NODE);
    assert_eq!(idx.run_end(10, 3 * NODE), NODE);
    assert_eq!(idx.run_end(NODE, 2 * NODE + 5), 2 * NODE);
    assert_eq!(idx.run_end(2 * NODE, 3 * NODE), 3 * NODE);
    assert_eq!(idx.run_end(5, 20), 20, "a span inside one node is one run");
    assert_eq!(idx.node_of(NODE + 3), 1);
    assert_eq!(idx.visit(2, 1), Some(1), "from node 2 the nearest is node 1");
}

#[test]
fn carve_names_what_it_takes() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let (f, b) = world(map3(), 3 * NODE);
    let mut got = Vec::new();
    b.carve(&f.t, Pfn(NODE - 4), Pfn(NODE + 4), |p| got.push(p.0));
    got.sort_unstable();
    assert_eq!(got, (NODE - 4..NODE + 4).collect::<Vec<_>>(), "the frames of both nodes, no more");
    for &p in &got {
        assert_eq!(f.t.get(Pfn(p)).unwrap().state(), F_RESERVED);
    }
    assert_eq!(b.node_free_frames(0), NODE - 4, "the rest of the block stayed on node 0");
    assert_eq!(b.node_free_frames(1), NODE - 4);
    let mut again = Vec::new();
    b.carve(&f.t, Pfn(NODE - 4), Pfn(NODE + 4), |p| again.push(p.0));
    assert!(again.is_empty(), "a reserved frame is not named twice");
}

/// Canary `numa-home-ignored-canary`: the search starts at node 0.
#[test]
fn chains_start_at_home_node() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let (f, b) = world(map3(), 3 * NODE);
    let inflight = AtomicUsize::new(0);
    let c = b.take_chain(&f.t, 8, &inflight, 2);
    assert_eq!(c.len(), 8);
    assert_eq!(b.node_free_frames(2), NODE - 8, "every frame came off node 2");
    assert_eq!(b.node_free_frames(0), NODE);
    b.release_chain(&f.t, c, &inflight, 8);
    let c = b.take_chain(&f.t, 4, &inflight, MAX_NODES + 5);
    assert_eq!(b.node_free_frames(0), NODE - 4, "a node the map does not use is node 0");
    b.release_chain(&f.t, c, &inflight, 4);
    assert_eq!(b.free_frames(), 3 * NODE);
}

/// Canary `numa-home-ignored-canary`. The tail of the block goes back to its own node's lists.
#[test]
fn runs_start_at_home_node() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let (f, b) = world(map3(), 3 * NODE);
    let p = b.alloc_run(&f.t, 5, 0, 1).expect("room on node 1");
    assert_eq!(node_of(p), 1);
    assert_eq!(b.node_free_frames(1), NODE - 5, "the 3 frames of the order-3 block past the run are listed again");
    assert_eq!(b.node_free_frames(0), NODE);
    for i in 0..5 {
        assert_ne!(f.t.get(Pfn(p.0 + i)).unwrap().state(), F_FREE, "frame {i} of the run is not free");
    }
    for i in 5..8 {
        assert_eq!(f.t.get(Pfn(p.0 + i)).unwrap().state(), F_FREE, "frame {i} past the run is free");
    }
}

/// Canary `numa-freeze-ignored-canary`: an allocation on another node runs while the total is read.
#[test]
fn total_holds_other_nodes_off() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let (f, b) = world(map3(), 3 * NODE);
    let (blocked, total, ran) = std::thread::scope(|s| {
        let (tx, rx) = std::sync::mpsc::channel();
        let (fr, br) = (&f, &b);
        let (blocked, total) = b.frozen_total(|n| {
            s.spawn(move || {
                tx.send(br.alloc_node(&fr.t, 0, 2).is_some()).ok();
            });
            (rx.recv_timeout(std::time::Duration::from_millis(300)).is_err(), n)
        });
        (blocked, total, rx.recv_timeout(std::time::Duration::from_secs(3)))
    });
    assert!(blocked, "an allocation ran while the total was read");
    assert_eq!(total, 3 * NODE);
    assert_eq!(ran, Ok(true), "the allocation did not run once the read was done");
}

/// A total that waits for node 0's lock holds no other node's operation off: the freeze exists only once the reader owns node 0.
#[test]
fn waiting_total_holds_nothing_off() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let (f, b) = world(map3(), 3 * NODE);
    let (ran, total) = std::thread::scope(|s| {
        let (tx, rx) = std::sync::mpsc::channel();
        let (fr, br) = (&f, &b);
        let (reader, ran) = b.hold(0, || {
            let reader = s.spawn(move || br.frozen_total(|n| n));
            std::thread::sleep(std::time::Duration::from_millis(200));
            s.spawn(move || {
                tx.send(br.alloc_node(&fr.t, 0, 1).is_some()).ok();
            });
            (reader, rx.recv_timeout(std::time::Duration::from_secs(2)))
        });
        (ran, reader.join().unwrap())
    });
    assert_eq!(ran, Ok(true), "an allocation waited for a total that did not own node 0 yet");
    assert_eq!(total, 3 * NODE - 1);
}

/// Two totals read one after another never leave the lists shut: an operation on another node gets its turn.
#[test]
fn totals_take_turns() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let (f, b) = world(map3(), 3 * NODE);
    let stop = AtomicBool::new(false);
    let ops = std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                while !stop.load(Relaxed) {
                    b.frozen_total(|n| n);
                }
            });
        }
        let start = std::time::Instant::now();
        let mut ops = 0;
        while ops < 200 && start.elapsed() < std::time::Duration::from_secs(10) {
            let p = b.alloc_node(&f.t, 0, 1).expect("a frame on node 1");
            f.t.get(p).unwrap().flags.store(F_FREE, Relaxed);
            b.release(&f.t, p, 0);
            ops += 1;
        }
        stop.store(true, Relaxed);
        ops
    });
    assert_eq!(ops, 200, "operations on node 1 starved while totals were read");
    assert_eq!(b.free_frames(), 3 * NODE);
}

fn three_domains() -> NodeMap {
    let mut m = NodeMap::new();
    assert!(m.add_region(0, 0, 16 * PS));
    assert!(m.add_region(8, 16 * PS, 16 * PS));
    assert!(m.add_region(5, 32 * PS, 16 * PS));
    m.finish();
    m
}

/// Canary `numa-cpu-id-ignored-canary`: a CPU is looked up by its own number, not by the id the firmware gave it.
#[test]
fn cpus_follow_firmware_ids() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let m = three_domains();
    assert_eq!([m.node_of_domain(0), m.node_of_domain(8), m.node_of_domain(5), m.node_of_domain(9)], [Some(0), Some(1), Some(2), None]);
    // x86: sparse APIC ids; a domain with no memory and an id the table lacks.
    let mut t = CpuDomains::new();
    for (id, d) in [(0u64, 0u32), (2, 0), (4, 8), (0x100, 5), (6, 9)] {
        t.add(id, d);
    }
    let mut put = [usize::MAX; 6];
    let ids = [(0usize, 0u64), (1, 2), (2, 4), (3, 0x100), (4, 6), (5, 0x180)];
    let placed = t.place(&m, ids.into_iter(), |cpu, node| put[cpu] = node);
    assert_eq!(put, [0, 0, 1, 2, usize::MAX, usize::MAX], "the CPUs no domain with memory places are left alone");
    assert_eq!(placed, 4);
    // aarch64: MPIDR affinity keys wider than 32 bits.
    let mut t = CpuDomains::new();
    for (id, d) in [(0x0u64, 5u32), (0x1_0100, 8)] {
        t.add(id, d);
    }
    let mut put = [usize::MAX; 2];
    assert_eq!(t.place(&m, [(0usize, 0u64), (1, 0x1_0100)].into_iter(), |cpu, node| put[cpu] = node), 2);
    assert_eq!(put, [2, 1]);
}

#[test]
fn cpu_table_counts_drops() {
    let mut t = CpuDomains::new();
    t.add(7, 1);
    t.add(7, 2);
    assert_eq!((t.domain_of(7), t.len()), (Some(1), 1), "an id already placed keeps its first domain");
    for id in 100..100 + azos_limits::NR_CPUS as u64 {
        t.add(id, 0);
    }
    assert_eq!(t.len(), azos_limits::NR_CPUS);
    assert_eq!(t.dropped, 1, "an id past the table is counted");
    assert_eq!(t.entries().next(), Some((7, 1)));
}

fn give_back(f: &Fx, b: &Buddy, p: Pfn, frames: usize, order: usize) {
    for i in 0..frames {
        f.t.get(Pfn(p.0 + i)).unwrap().flags.store(F_FREE, Relaxed);
    }
    b.release(&f.t, p, order);
}

/// Canary `numa-limit-ignored-canary`: the limit is not looked at. A run below a limit comes from the node that starts lowest, whatever node the caller is on.
#[test]
fn runs_below_a_limit() {
    host_needs!(MAX_NODES >= 3, "CONFIG_PMM_MAX_NODES=8");
    let (f, b) = world(map3(), 3 * NODE);
    let p = b.alloc_run_below(&f.t, 4, 0, 600).expect("room under the limit");
    assert_eq!(node_of(p), 0, "the lowest node first, not node 2");
    give_back(&f, &b, p, 4, 2);
    let low = b.alloc_run_below(&f.t, 4, 0, NODE).expect("node 0 holds frames under its own end");
    assert!(low.0 + 4 <= NODE);
    give_back(&f, &b, low, 4, 2);
    // Node 0 emptied: a limit inside node 1 gets node 1's low block, a limit below node 1 gets nothing.
    let all0 = b.alloc_node(&f.t, 8, 0).expect("node 0 whole");
    assert_eq!(node_of(all0), 0);
    assert_eq!(b.alloc_run_below(&f.t, 4, 0, NODE), None, "nothing under the end of node 0 is free");
    assert_eq!(b.alloc_run_below(&f.t, 4, 0, NODE + 2), None, "a block that would end past the limit is not taken");
    let mid = b.alloc_run_below(&f.t, 4, 0, NODE + 4).expect("a block that ends at the limit");
    assert_eq!(mid.0, NODE);
    give_back(&f, &b, mid, 4, 2);
    give_back(&f, &b, all0, NODE, 8);
    assert_eq!(b.free_frames(), 3 * NODE);
}

/// A walk that gave up on a crowded list would starve the larger orders: more high blocks than one lock hold looks at, on the smallest order, and one low block on a larger one.
#[test]
fn crowded_order_keeps_larger_ones() {
    let total = 4096 + 64;
    let f = fx(0, total, F_RESERVED);
    let b = Buddy::new();
    let mut m = NodeMap::new();
    m.finish();
    b.set_nodes(m);
    for pfn in (64..total).step_by(2) {
        f.t.get(Pfn(pfn)).unwrap().flags.store(F_FREE, Relaxed);
        b.release(&f.t, Pfn(pfn), 0);
    }
    for pfn in 8..16 {
        f.t.get(Pfn(pfn)).unwrap().flags.store(F_FREE, Relaxed);
    }
    b.release(&f.t, Pfn(8), 3);
    assert!(b.blocks(0) > 1024, "more high blocks than a hold looks at");
    let p = b.alloc_run_below(&f.t, 1, 0, 64).expect("the low block on the larger order");
    assert_eq!(p.0, 8);
    assert_eq!(b.alloc_run_below(&f.t, 1, 0, 8), None, "nothing free ends under frame 8");
}
