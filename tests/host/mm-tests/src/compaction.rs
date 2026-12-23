// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Compaction over the real allocator and a model of the holders: which block is chosen, what is never moved, and the order of a move.

use super::addr::PhysAddr;
use super::compact::{self, Candidate, Landed, Pages};
use super::frame::{Pfn, F_ALLOCATED, F_PINNED, F_RESERVED};
use super::pmm;
use azos_arch::mmu::PAGE_SIZE;
use std::collections::BTreeMap;

const MEGA: usize = 2 * 1024 * 1024;
const PAGES: usize = 1024;
/// A block of the model: 64 frames, so the arena holds sixteen.
const BLOCK: usize = 64;

fn leak_arena() -> usize {
    let raw = vec![0u8; PAGES * PAGE_SIZE + MEGA].leak();
    (raw.as_ptr() as usize + MEGA - 1) & !(MEGA - 1)
}

fn serial() -> std::sync::MutexGuard<'static, ()> {
    super::PMM_SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Every frame the allocator will give is taken, then every one in the first four blocks but `keep` is given back.
/// No block is whole: the first holds the descriptors, the next three each hold a kept frame. The rest stays taken.
fn fragmented(keep: &[usize]) -> (usize, BTreeMap<usize, PhysAddr>) {
    let base = leak_arena();
    assert!(pmm::init(base, PAGES * PAGE_SIZE, base));
    let mut taken = BTreeMap::new();
    while let Ok(p) = pmm::alloc_page() {
        taken.insert((p.as_usize() - base) / PAGE_SIZE, p);
    }
    let idxs: Vec<usize> = taken.keys().copied().collect();
    for i in idxs {
        if i < 4 * BLOCK && !keep.contains(&i) {
            pmm::free_page(taken.remove(&i).unwrap());
        }
    }
    (base, taken)
}

fn phys(base: usize, idx: usize) -> usize {
    base + idx * PAGE_SIZE
}

#[derive(Default)]
struct Model {
    /// Frames some holder maps and can be asked to move.
    holds: Vec<usize>,
    refuse: Vec<usize>,
    events: Vec<&'static str>,
    lifted: Vec<usize>,
    landed: BTreeMap<usize, usize>,
    /// Another CPU: after this frame lands, the owner of `victim` frees it (`spare` frames go on top of the free cache) ...
    after_a: Option<usize>,
    victim: usize,
    spare: Vec<usize>,
    /// ... and after this one lands, some other task is given `victim`.
    after_b: Option<usize>,
    reused: bool,
}

impl Model {
    fn other_cpu_frees(&mut self) {
        pmm::free_page(PhysAddr::new(self.victim));
        for &s in &self.spare {
            pmm::free_page(PhysAddr::new(s));
        }
    }

    fn other_task_allocates(&mut self) {
        let mut others = Vec::new();
        for _ in 0..4 * PAGES {
            let Ok(p) = pmm::alloc_page() else { break };
            if p.as_usize() == self.victim {
                self.reused = true;
                break;
            }
            others.push(p);
        }
        for p in others {
            pmm::free_page(p);
        }
    }
}

impl Pages for Model {
    fn census(&mut self, _blocks: &[Candidate], _pages: usize) {}

    fn holders(&self, base: Pfn, pages: usize) -> usize {
        let (lo, hi) = (base.0 * PAGE_SIZE, (base.0 + pages) * PAGE_SIZE);
        self.holds.iter().filter(|&&f| f >= lo && f < hi).count()
    }

    fn lift(&mut self, frame: PhysAddr) -> bool {
        if self.refuse.contains(&frame.as_usize()) {
            return false;
        }
        self.events.push("lift");
        self.lifted.push(frame.as_usize());
        true
    }

    fn shoot(&mut self, _frame: PhysAddr) {
        self.events.push("shoot");
    }

    fn copy(&mut self, from: PhysAddr, to: PhysAddr) {
        self.events.push("copy");
        crate::pmm::copy_frame(from, to);
    }

    fn land(&mut self, frame: PhysAddr, to: PhysAddr) -> Landed {
        self.events.push("land");
        self.landed.insert(frame.as_usize(), to.as_usize());
        if self.after_a == Some(frame.as_usize()) {
            self.other_cpu_frees();
        }
        if self.after_b == Some(frame.as_usize()) {
            self.other_task_allocates();
        }
        Landed::Moved
    }

    fn undo(&mut self, _frame: PhysAddr) {
        self.events.push("undo");
    }
}

fn write(frame: usize, byte: u8) {
    // SAFETY: a frame of the leaked arena, allocated to this test.
    unsafe { core::ptr::write_bytes(super::addr::phys_to_virt(frame) as *mut u8, byte, PAGE_SIZE) };
}

fn read(frame: usize) -> (u8, u8) {
    // SAFETY: as above.
    let s = unsafe { core::slice::from_raw_parts(super::addr::phys_to_virt(frame) as *const u8, PAGE_SIZE) };
    (s[0], s[PAGE_SIZE - 1])
}

fn whole_block() -> Result<PhysAddr, azos_common::error::KernelError> {
    pmm::alloc_contiguous_aligned(BLOCK, BLOCK * PAGE_SIZE)
}

#[test]
fn compaction_frees_aligned_block() {
    let _g = serial();
    let keep = [BLOCK + 5, BLOCK + 20, BLOCK + 40, 2 * BLOCK + 7, 3 * BLOCK + 9];
    let (base, _held) = fragmented(&keep);
    assert!(whole_block().is_err(), "every block holds a used frame: no aligned run is free");

    let scan = compact::scan(Pfn(base / PAGE_SIZE), 4, BLOCK, BLOCK);
    let used: Vec<usize> = scan.list().iter().map(|c| c.used).collect();
    assert_eq!(used, vec![1, 1, 3], "the block with the fewest used frames comes first, the one with the descriptors not at all");

    let mine = [BLOCK + 5, BLOCK + 20, BLOCK + 40];
    let mut m = Model { holds: mine.iter().map(|&i| phys(base, i)).collect(), ..Model::default() };
    for (n, &i) in mine.iter().enumerate() {
        write(phys(base, i), 0x40 + n as u8);
    }
    let free = pmm::free_pages();
    let (tried, cleared) = (compact::blocks_tried(), compact::blocks_cleared());
    let r = compact::run(&mut m, &scan, BLOCK, BLOCK);
    assert_eq!((compact::blocks_tried() - tried, compact::blocks_cleared() - cleared), (3, 1), "three blocks looked at, one made whole");
    assert_eq!((r.blocks, r.moved), (1, 3), "only the block whose every used frame has a holder was cleared");
    assert_eq!(pmm::free_pages(), free, "three frames were taken for the copies and the three old ones are free");

    for (n, &i) in mine.iter().enumerate() {
        let to = m.landed[&phys(base, i)];
        assert!(to < phys(base, BLOCK) || to >= phys(base, 2 * BLOCK), "the page left the block");
        assert_eq!(read(to), (0x40 + n as u8, 0x40 + n as u8), "the contents came along");
    }
    let got = whole_block().expect("the cleared block is free as one aligned run");
    assert_eq!(got.as_usize(), phys(base, BLOCK));
}

#[test]
fn pinned_frame_never_moved() {
    let _g = serial();
    let (base, _held) = fragmented(&[BLOCK + 5, BLOCK + 20, BLOCK + 40]);
    let pinned = phys(base, BLOCK + 40);
    assert!(pmm::set_frame_modifier(pinned, F_PINNED, true));
    let scan = compact::scan(Pfn(base / PAGE_SIZE), 4, BLOCK, BLOCK);
    let mut m = Model { holds: [BLOCK + 5, BLOCK + 20, BLOCK + 40].iter().map(|&i| phys(base, i)).collect(), ..Model::default() };
    let r = compact::run(&mut m, &scan, BLOCK, BLOCK);
    assert_eq!((r.blocks, r.moved), (0, 0));
    assert!(m.lifted.is_empty(), "no frame of a block with a pinned one was lifted: {:?}", m.lifted);
    assert_eq!(pmm::frame_state(pinned), Some(F_ALLOCATED | F_PINNED));
    assert_ne!(whole_block().ok().map(|p| p.as_usize()), Some(phys(base, BLOCK)), "the block holding it is not whole");
}

#[test]
fn migration_shoots_before_copy() {
    let _g = serial();
    let (base, _held) = fragmented(&[BLOCK + 5]);
    let scan = compact::scan(Pfn(base / PAGE_SIZE), 4, BLOCK, BLOCK);
    let mut m = Model { holds: vec![phys(base, BLOCK + 5)], ..Model::default() };
    let r = compact::run(&mut m, &scan, BLOCK, BLOCK);
    assert_eq!(r.moved, 1);
    assert_eq!(m.events, vec!["lift", "shoot", "copy", "land"], "the old frame is read only after every CPU dropped it");
}

#[test]
fn frame_freed_midway_stays_out() {
    let _g = serial();
    let keep = [BLOCK + 5, BLOCK + 20, BLOCK + 40];
    let (base, mut held) = fragmented(&keep);
    let spare: Vec<usize> = (4 * BLOCK..4 * BLOCK + 3).map(|i| held.remove(&i).unwrap().as_usize()).collect();
    let scan = compact::scan(Pfn(base / PAGE_SIZE), 4, BLOCK, BLOCK);
    let mut m = Model {
        holds: keep.iter().map(|&i| phys(base, i)).collect(),
        after_a: Some(phys(base, BLOCK + 5)),
        victim: phys(base, BLOCK + 20),
        spare,
        after_b: Some(phys(base, BLOCK + 40)),
        ..Model::default()
    };
    let r = compact::run(&mut m, &scan, BLOCK, BLOCK);
    assert_eq!(r.blocks, 0, "a frame its owner freed and another task took is not the pass's to give back");
    if m.reused {
        assert_eq!(pmm::frame_state(m.victim), Some(F_ALLOCATED), "the frame is in use by the task that took it");
    }
    assert!(m.events.contains(&"land"), "the pass moved the first frame before the other CPU acted");
}

#[test]
fn refused_lift_restores_block() {
    let _g = serial();
    let keep = [BLOCK + 5, BLOCK + 20, BLOCK + 40, 2 * BLOCK + 7, 3 * BLOCK + 9];
    let (base, _held) = fragmented(&keep);
    let scan = compact::scan(Pfn(base / PAGE_SIZE), 4, BLOCK, BLOCK);
    let holds: Vec<usize> = keep[..3].iter().map(|&i| phys(base, i)).collect();
    let mut m = Model { holds: holds.clone(), refuse: vec![holds[2]], ..Model::default() };
    let free = pmm::free_pages();
    let r = compact::run(&mut m, &scan, BLOCK, BLOCK);
    assert_eq!((r.blocks, r.moved), (0, 2), "a block given up counts no block but its copies are charged");
    assert_eq!(pmm::free_pages(), free, "the frames taken off the lists and the old ones of the pages already moved are back");
    for i in BLOCK..2 * BLOCK {
        let state = pmm::frame_state(phys(base, i)).unwrap();
        assert_eq!(state & F_RESERVED, 0, "frame {i} is still held back");
    }
    assert!(whole_block().is_err());
}

#[test]
fn budget_stops_a_block() {
    let _g = serial();
    let keep = [BLOCK + 5, BLOCK + 20, BLOCK + 40];
    let (base, _held) = fragmented(&keep);
    let scan = compact::scan(Pfn(base / PAGE_SIZE), 4, BLOCK, BLOCK);
    let mut m = Model { holds: keep.iter().map(|&i| phys(base, i)).collect(), ..Model::default() };
    let r = compact::run(&mut m, &scan, BLOCK, 2);
    assert_eq!((r.blocks, r.moved), (0, 0), "a block of three does not start on a budget of two");
    assert!(m.events.is_empty());
}

#[test]
fn compaction_wanted_when_scattered() {
    assert!(compact::wanted(3 * BLOCK, 0, BLOCK));
    assert!(compact::wanted(3 * BLOCK, compact::SPARE_BLOCKS - 1, BLOCK));
    assert!(!compact::wanted(3 * BLOCK, compact::SPARE_BLOCKS, BLOCK), "enough whole blocks");
    assert!(!compact::wanted(2 * BLOCK, 0, BLOCK), "too few free frames to make blocks of");
}
