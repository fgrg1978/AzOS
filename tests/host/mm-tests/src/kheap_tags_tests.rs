// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The heap's memory tags against a model of the CPU's tag memory: which tag a block gets, what a free does to it, and what a stale pointer meets.

use core::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use super::kheap_tags::{is_tagged, round, tag_of, Tags, TagOps, GRANULE};
use super::addr::untag;

const PAGE: usize = azos_arch::PAGE_SIZE;
const BASE: usize = 0x4000_0000;

/// Tag memory as a map from granule address to tag. `set` takes the lowest tag that is allowed, so a rule that is missing shows at once.
struct Model {
    on: bool,
    mem: RefCell<BTreeMap<usize, u8>>,
    reads: RefCell<Vec<usize>>,
    fault: Cell<bool>,
}

impl Model {
    fn new(on: bool) -> Self {
        Self { on, mem: RefCell::new(BTreeMap::new()), reads: RefCell::new(Vec::new()), fault: Cell::new(false) }
    }
    fn tag_at(&self, a: usize) -> u8 {
        *self.mem.borrow().get(&a).unwrap_or(&0)
    }
}

impl TagOps for &Model {
    fn on(&self) -> bool { self.on }
    fn load(&self, p: *const u8) -> u8 {
        self.reads.borrow_mut().push(p as usize);
        self.tag_at(p as usize)
    }
    fn set(&self, p: *mut u8, len: usize, avoid: u16) -> *mut u8 {
        let t = (1..=14u8).find(|t| avoid & (1 << t) == 0).expect("a tag is left");
        let mut a = p as usize;
        while a < p as usize + len {
            self.mem.borrow_mut().insert(a, t);
            a += GRANULE;
        }
        (((p as usize) & !(0xF << 56)) | ((t as usize) << 56)) as *mut u8
    }
    fn async_fault(&self) -> bool { self.fault.replace(false) }
}

fn block(i: usize, size: usize) -> *mut u8 {
    (BASE + i * round(size)) as *mut u8
}

#[test]
fn a_new_block_is_tagged() {
    let m = Model::new(true);
    let t = Tags::new(&m);
    let q = t.on_alloc(block(0, 40), 40);
    assert!(is_tagged(q as usize), "the pointer carries a tag");
    let tag = tag_of(q as usize);
    assert!((1..=14).contains(&tag), "tags 0 and 15 are never handed out");
    assert_eq!(untag(q as usize), BASE);
    assert_eq!(m.tag_at(BASE + 32), tag, "the last granule of the 48 bytes is tagged");
    assert_eq!(m.tag_at(BASE + 48), 0, "the next granule is not");
}

#[test]
fn free_retags_the_block() {
    let m = Model::new(true);
    let t = Tags::new(&m);
    let q = t.on_alloc(block(0, 64), 64);
    let old = tag_of(q as usize);
    let back = t.on_free(q, 64);
    assert_eq!(back as usize, BASE, "the allocator gets the pointer without the tag");
    let now = m.tag_at(BASE);
    assert_ne!(now, old, "a stale pointer no longer matches the memory");
    assert_ne!(now, 0, "and the block is not back to untouched memory");
}

#[test]
fn neighbours_never_share_a_tag() {
    let m = Model::new(true);
    let t = Tags::new(&m);
    let tags: Vec<u8> = (0..16).map(|i| tag_of(t.on_alloc(block(i, 32), 32) as usize)).collect();
    for w in tags.windows(2) {
        assert_ne!(w[0], w[1], "two blocks side by side hold one tag: {:?}", tags);
    }
}

#[test]
fn no_block_keeps_its_tag() {
    let m = Model::new(true);
    let t = Tags::new(&m);
    let mut seen = Vec::new();
    for _ in 0..8 {
        let q = t.on_alloc(block(0, 16), 16);
        let tag = tag_of(q as usize);
        assert_ne!(seen.last().copied(), Some(tag), "the new tag differs from the one the granule held");
        seen.push(tag);
        t.on_free(q, 16);
        seen.push(m.tag_at(BASE));
    }
}

#[test]
#[should_panic(expected = "stale pointer")]
fn a_double_free_is_found() {
    let m = Model::new(true);
    let t = Tags::new(&m);
    let q = t.on_alloc(block(0, 64), 64);
    t.on_free(q, 64);
    t.on_free(q, 64);
}

#[test]
fn an_untagged_free_is_unchecked() {
    let m = Model::new(true);
    let t = Tags::new(&m);
    let p = block(3, 64);
    assert_eq!(t.on_free(p, 64), p);
    assert!(m.mem.borrow().is_empty(), "no tag was written");
    assert!(m.reads.borrow().is_empty(), "no tag was read");
}

#[test]
fn page_edge_reads_no_neighbour() {
    let m = Model::new(true);
    let t = Tags::new(&m);
    let start = (BASE + PAGE) as *mut u8;
    t.on_alloc(start, 64);
    assert!(!m.reads.borrow().contains(&(BASE + PAGE - GRANULE)), "the granule before the page is another page's");
    let end = (BASE + 2 * PAGE - 64) as *mut u8;
    m.reads.borrow_mut().clear();
    t.on_alloc(end, 64);
    assert!(!m.reads.borrow().contains(&(BASE + 2 * PAGE)), "the granule after the page is another page's");
}

#[test]
fn tags_off_leave_blocks_alone() {
    let m = Model::new(false);
    let t = Tags::new(&m);
    let p = block(0, 64);
    assert_eq!(t.on_alloc(p, 64), p);
    assert!(m.mem.borrow().is_empty());
}

#[test]
#[should_panic(expected = "asynchronous tag-check fault")]
fn an_async_fault_is_found() {
    let m = Model::new(true);
    let t = Tags::new(&m);
    let q = t.on_alloc(block(0, 64), 64);
    m.fault.set(true);
    t.on_free(q, 64);
}

#[test]
fn a_quiet_poll_passes() {
    let m = Model::new(true);
    Tags::new(&m).poll();
}

#[test]
fn requests_round_to_granules() {
    assert_eq!((round(1), round(16), round(17), round(40)), (16, 16, 32, 48));
}
