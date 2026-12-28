// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `numa_scan`: the memory nodes' `numa-node-id` and the `/distance-map`, on trees built node by node.

use azos_dtb::{numa_scan, NumaItem, NumaScan};

struct Fdt {
    st: Vec<u8>,
    strs: Vec<u8>,
}

fn be(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_be_bytes()).collect()
}

impl Fdt {
    fn new() -> Fdt {
        let mut f = Fdt { st: Vec::new(), strs: Vec::new() };
        f.begin("");
        f
    }
    fn pad(&mut self) {
        while self.st.len() % 4 != 0 {
            self.st.push(0);
        }
    }
    fn begin(&mut self, name: &str) {
        self.st.extend_from_slice(&1u32.to_be_bytes());
        self.st.extend_from_slice(name.as_bytes());
        self.st.push(0);
        self.pad();
    }
    fn end(&mut self) {
        self.st.extend_from_slice(&2u32.to_be_bytes());
    }
    fn prop(&mut self, name: &str, val: &[u8]) {
        let at = self.strs.len() as u32;
        self.strs.extend_from_slice(name.as_bytes());
        self.strs.push(0);
        self.st.extend_from_slice(&3u32.to_be_bytes());
        self.st.extend_from_slice(&(val.len() as u32).to_be_bytes());
        self.st.extend_from_slice(&at.to_be_bytes());
        self.st.extend_from_slice(val);
        self.pad();
    }
    fn cells(&mut self, ac: u32, sc: u32) {
        self.prop("#address-cells", &be(&[ac]));
        self.prop("#size-cells", &be(&[sc]));
    }
    fn memory(&mut self, name: &str, reg: &[u32], node: Option<u32>) {
        self.begin(name);
        self.prop("device_type", b"memory\0");
        self.prop("reg", &be(reg));
        if let Some(n) = node {
            self.prop("numa-node-id", &be(&[n]));
        }
        self.end();
    }
    fn finish(mut self) -> Vec<u8> {
        self.end();
        self.st.extend_from_slice(&9u32.to_be_bytes());
        let total = 56 + self.st.len() + self.strs.len();
        let mut b = Vec::new();
        for w in [0xd00d_feedu32, total as u32, 56, 56 + self.st.len() as u32, 40, 17, 16, 0, self.strs.len() as u32, self.st.len() as u32] {
            b.extend_from_slice(&w.to_be_bytes());
        }
        b.extend_from_slice(&[0; 16]);
        b.extend_from_slice(&self.st);
        b.extend_from_slice(&self.strs);
        b
    }
}

fn scan(blob: &[u8]) -> Option<(NumaScan, Vec<NumaItem>)> {
    let mut items = Vec::new();
    let s = numa_scan(azos_dtb::check(blob).ok()?, &mut |i| items.push(i))?;
    Some((s, items))
}

fn mem(base: u64, len: u64, domain: u32) -> NumaItem {
    NumaItem::Memory { base, len, domain }
}

fn dist(from: u32, to: u32, distance: u32) -> NumaItem {
    NumaItem::Distance { from, to, distance }
}

#[test]
fn nodes_and_distances_are_read() {
    let mut f = Fdt::new();
    f.cells(2, 2);
    f.memory("memory@0", &[0, 0, 0, 0x8000_0000], Some(0));
    f.memory("memory@80000000", &[0, 0x8000_0000, 0, 0x8000_0000], Some(1));
    f.begin("distance-map");
    f.prop("compatible", b"numa-distance-map-v1\0");
    f.prop("distance-matrix", &be(&[0, 0, 10, 0, 1, 20, 1, 0, 20, 1, 1, 10]));
    f.end();
    let (s, items) = scan(&f.finish()).expect("a whole tree");
    assert!(s.complete());
    assert_eq!(items, [mem(0, 0x8000_0000, 0), mem(0x8000_0000, 0x8000_0000, 1), dist(0, 0, 10), dist(0, 1, 20), dist(1, 0, 20), dist(1, 1, 10)]);
}

#[test]
fn memory_node_without_id() {
    let mut f = Fdt::new();
    f.cells(1, 1);
    f.memory("memory@0", &[0, 0x4000_0000], Some(0));
    f.memory("memory@40000000", &[0x4000_0000, 0x4000_0000], None);
    let (s, items) = scan(&f.finish()).expect("a whole tree");
    assert_eq!((s.memory_nodes, s.with_domain), (2, 1));
    assert!(!s.complete(), "a tree where only some nodes name their domain places nothing");
    assert_eq!(items, [mem(0, 0x4000_0000, 0)]);
}

#[test]
fn tree_without_ids_not_numa() {
    let mut f = Fdt::new();
    f.cells(2, 1);
    f.memory("memory@0", &[0, 0, 0x8000_0000], None);
    let (s, items) = scan(&f.finish()).expect("a whole tree");
    assert!(!s.complete() && items.is_empty());
}

#[test]
fn several_entries_in_one_node() {
    let mut f = Fdt::new();
    f.cells(2, 2);
    f.memory("memory@0", &[0, 0, 0, 0x1000_0000, 1, 0, 0, 0x2000_0000], Some(3));
    let (_, items) = scan(&f.finish()).expect("a whole tree");
    assert_eq!(items, [mem(0, 0x1000_0000, 3), mem(1 << 32, 0x2000_0000, 3)]);
}

#[test]
fn cells_default_to_two_one() {
    let mut f = Fdt::new();
    f.memory("memory@0", &[0, 0x8000_0000, 0x4000_0000], Some(2));
    let (_, items) = scan(&f.finish()).expect("a whole tree");
    assert_eq!(items, [mem(0x8000_0000, 0x4000_0000, 2)]);
}

#[test]
fn torn_entries_are_refused() {
    let mut f = Fdt::new();
    f.cells(2, 2);
    f.memory("memory@0", &[0, 0, 0, 0x1000_0000, 1, 0, 0], Some(0));
    assert!(scan(&f.finish()).is_none(), "a reg that ends inside an entry");
    let mut f = Fdt::new();
    f.cells(2, 2);
    f.begin("distance-map");
    f.prop("distance-matrix", &be(&[0, 1, 20, 1, 0]));
    f.end();
    assert!(scan(&f.finish()).is_none(), "a matrix that ends inside a triple");
    let mut f = Fdt::new();
    f.cells(3, 1);
    f.memory("memory@0", &[0, 0, 0, 0x1000], Some(0));
    assert!(scan(&f.finish()).is_none(), "cells the reader has no decoder for");
}

#[test]
fn damaged_blob_is_refused() {
    let mut f = Fdt::new();
    f.cells(2, 2);
    f.memory("memory@0", &[0, 0, 0, 0x1000_0000], Some(0));
    let mut b = f.finish();
    b[0] = 0;
    assert!(scan(&b).is_none());
    let mut f = Fdt::new();
    f.cells(2, 2);
    f.memory("memory@0", &[0, 0, 0, 0x1000_0000], Some(0));
    let b = f.finish();
    assert!(scan(&[]).is_none());
    assert!(scan(&b[..b.len() - 8]).is_none(), "a blob shorter than its totalsize");
}

fn cpu(reg: u64, domain: u32) -> NumaItem {
    NumaItem::Cpu { reg, domain }
}

impl Fdt {
    fn cpu(&mut self, name: &str, reg: &[u32], node: Option<u32>) {
        self.begin(name);
        self.prop("device_type", b"cpu\0");
        self.prop("reg", &be(reg));
        if let Some(n) = node {
            self.prop("numa-node-id", &be(&[n]));
        }
        self.end();
    }
}

#[test]
fn cpus_follow_their_reg_width() {
    // riscv64: one cell, sparse hart ids.
    let mut f = Fdt::new();
    f.cells(2, 2);
    f.memory("memory@0", &[0, 0, 0, 0x8000_0000], Some(0));
    f.begin("cpus");
    f.cells(1, 0);
    f.cpu("cpu@1", &[1], Some(0));
    f.cpu("cpu@5", &[5], Some(3));
    f.cpu("cpu@7", &[7], None);
    f.end();
    let (_, items) = scan(&f.finish()).expect("a whole tree");
    assert_eq!(items, [mem(0, 0x8000_0000, 0), cpu(1, 0), cpu(5, 3)], "a CPU with no numa-node-id is not reported");
    // aarch64: two cells, the MPIDR affinity fields.
    let mut f = Fdt::new();
    f.cells(2, 2);
    f.memory("memory@0", &[0, 0, 0, 0x8000_0000], Some(0));
    f.begin("cpus");
    f.cells(2, 0);
    f.cpu("cpu@0", &[0, 0x0], Some(0));
    f.cpu("cpu@10100", &[0, 0x0001_0100], Some(1));
    f.end();
    let (_, items) = scan(&f.finish()).expect("a whole tree");
    assert_eq!(items, [mem(0, 0x8000_0000, 0), cpu(0, 0), cpu(0x1_0100, 1)]);
}

#[test]
fn torn_cpu_reg_refused() {
    let mut f = Fdt::new();
    f.cells(2, 2);
    f.begin("cpus");
    f.cells(2, 0);
    f.cpu("cpu@0", &[0], Some(0));
    f.end();
    assert!(scan(&f.finish()).is_none(), "a one-cell reg under two address cells");
    let mut f = Fdt::new();
    f.begin("cpus");
    f.cells(3, 0);
    f.cpu("cpu@0", &[0, 0, 0], Some(0));
    f.end();
    assert!(scan(&f.finish()).is_none(), "an address of three cells");
}
