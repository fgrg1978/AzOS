// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Managed affinity: where each queue's vector lands as CPUs go, come back and are isolated.

use azos_irq::managed::{housekeeping, Settled, Table, Vector};
use azos_percpu::CpuMask;
use std::cell::RefCell;

thread_local! {
    /// What the devices were told, in order: the vector and its CPU.
    static TOLD: RefCell<Vec<(u32, Option<u32>)>> = const { RefCell::new(Vec::new()) };
}

fn point(arg: u32, cpu: Option<u32>) -> bool {
    TOLD.with(|t| t.borrow_mut().push((arg, cpu)));
    true
}

fn refuse(_arg: u32, _cpu: Option<u32>) -> bool {
    false
}

fn mask(cpus: &[usize]) -> CpuMask {
    let mut m = CpuMask::EMPTY;
    cpus.iter().for_each(|&c| assert!(m.set(c), "the build has no CPU {c}"));
    m
}

/// `n` vectors of device 1, vector `i` at home on CPU `i % cpus`.
fn table(n: u32, cpus: u32) -> Table<8> {
    let mut t = Table::new();
    for i in 0..n {
        assert!(t.add(Vector { desc: 100 + i, device: 1, home: i % cpus, arg: i, point }, i % cpus));
    }
    t
}

fn at(t: &Table<8>) -> Vec<Option<u32>> {
    (0..8).filter_map(|i| t.at(100 + i)).collect()
}

/// Eight vectors on four CPUs, two of them isolated: four each on the other two.
///
/// **Canary.** `managed-irq-isolated-canary`: the isolated CPUs keep theirs.
#[test]
fn isolated_cpus_take_no_vector() {
    let mut t = table(8, 4);
    let allowed = housekeeping(&mask(&[0, 1, 2, 3]), &mask(&[2, 3]), None);
    assert_eq!(t.settle(&allowed, |_, _, _| {}), Settled { moved: 4, shut: 0, refused: 0 });
    let on = at(&t);
    assert_eq!([0, 1, 2, 3].map(|c| on.iter().filter(|a| **a == Some(c)).count()), [4, 4, 0, 0]);
}

/// A CPU that stops gives its vector to another one of the device, and takes it back when it returns; nothing else moves.
///
/// Mutation: answer the first CPU of the pool in `place` whatever the turn, or leave out the test of the home.
#[test]
fn vector_follows_its_cpu() {
    let mut t = table(4, 4);
    let all = mask(&[0, 1, 2, 3]);
    let mut left = Vec::new();
    let down = housekeeping(&all, &CpuMask::EMPTY, Some(2));
    assert_eq!(t.settle(&down, |v, from, to| left.push((v.arg, from, to))).moved, 1);
    assert_eq!(left, [(2, Some(2), Some(0))]);
    assert_eq!(t.settle(&down, |_, _, _| panic!("moved twice")), Settled::default());
    let two = housekeeping(&mask(&[0, 1, 3]), &CpuMask::EMPTY, Some(3));
    assert_eq!(t.settle(&two, |_, _, _| {}).moved, 1);
    assert_eq!(at(&t), [Some(0), Some(1), Some(0), Some(1)], "the displaced ones take turns");
    assert_eq!(t.settle(&all, |_, _, _| {}).moved, 2);
    assert_eq!(at(&t), [Some(0), Some(1), Some(2), Some(3)]);
}

/// With no CPU of its device left, a vector is shut and never put on an isolated one or on another device's; it opens when one returns.
///
/// Mutation: fall back to any allowed CPU when the pool is empty.
#[test]
fn no_cpu_left_shuts_it() {
    TOLD.with(|t| t.borrow_mut().clear());
    let mut t = table(2, 2);
    assert!(t.add(Vector { desc: 107, device: 2, home: 3, arg: 9, point }, 3));
    let allowed = housekeeping(&mask(&[0, 1, 3]), &mask(&[0, 1]), None);
    assert_eq!(t.settle(&allowed, |_, _, _| {}), Settled { moved: 0, shut: 2, refused: 0 });
    assert_eq!(at(&t), [None, None, Some(3)]);
    assert_eq!(t.settle(&mask(&[0, 1, 3]), |_, _, _| {}).moved, 2);
    let told = TOLD.with(|t| t.borrow().clone());
    assert_eq!(told, [(0, None), (1, None), (0, Some(0)), (1, Some(1))]);
}

/// A device that will not change keeps its vector where it is, and says so; a full table takes no more.
#[test]
fn refused_vector_stays() {
    let mut t = Table::<1>::new();
    let v = Vector { desc: 1, device: 1, home: 1, arg: 0, point: refuse };
    assert!(t.add(v, 0));
    assert!(!t.add(v, 0));
    assert_eq!(t.settle(&mask(&[0, 1]), |_, _, _| panic!("it did not move")), Settled { moved: 0, shut: 0, refused: 1 });
    assert_eq!(t.at(1), Some(Some(0)));
}
