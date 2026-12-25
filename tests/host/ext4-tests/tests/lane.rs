// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The server's reads through one ring window, against a kernel that ends entries late.

#[path = "../../../../userspace/services/ext4d/src/gather.rs"]
mod gather;
#[path = "../../../../userspace/services/ext4d/src/lane.rs"]
mod lane;

use gather::Gather;
use lane::{completion, Completion, Naps, Port, Rings};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

const LEN: usize = 512;
const WAIT: u64 = 4;
const NEVER: u32 = u32::MAX;

#[derive(Clone, Copy)]
struct Entry {
    sector: u64,
    len: usize,
    tag: u64,
    /// Naps from the pass that takes it to its end.
    naps: u32,
}

/// The bytes land in the window when the entry ends, just before its completion, as `reap_parked` writes them.
struct Kernel {
    window: Vec<u8>,
    submitted: VecDeque<Entry>,
    parked: Vec<Entry>,
    completions: VecDeque<(u64, i32)>,
    /// Naps the disk takes for each read, in order; the last one repeats.
    disk: VecDeque<u32>,
    refused_enters: u32,
    naps: u64,
    queued: u32,
}

fn sector_bytes(sector: u64, len: usize) -> Vec<u8> {
    vec![sector as u8; len]
}

impl Kernel {
    fn end(&mut self, i: usize) {
        let e = self.parked.remove(i);
        self.window[..e.len].copy_from_slice(&sector_bytes(e.sector, e.len));
        self.completions.push_back((e.tag, e.len as i32));
    }

    /// The newest entry ends first: a later parked entry may sit in an earlier slot.
    fn end_due(&mut self) {
        while let Some(i) = self.parked.iter().rposition(|e| e.naps == 0) {
            self.end(i);
        }
    }
}

#[derive(Clone)]
struct Fake(Rc<RefCell<Kernel>>);

impl Port for Fake {
    fn window(&self) -> usize {
        self.0.borrow().window.len()
    }
    fn queue(&self, sector: u64, len: usize, tag: u64) -> bool {
        let mut k = self.0.borrow_mut();
        let naps = if k.disk.len() > 1 { k.disk.pop_front().unwrap() } else { k.disk[0] };
        k.submitted.push_back(Entry { sector, len, tag, naps });
        k.queued += 1;
        true
    }
    fn untaken(&self) -> bool {
        !self.0.borrow().submitted.is_empty()
    }
    fn enter(&self, each: &mut dyn FnMut(u64, i32)) -> bool {
        let done = {
            let mut k = self.0.borrow_mut();
            if k.refused_enters > 0 {
                k.refused_enters -= 1;
                return false;
            }
            while let Some(e) = k.submitted.pop_front() {
                k.parked.push(e);
            }
            k.end_due();
            std::mem::take(&mut k.completions)
        };
        done.into_iter().for_each(|(tag, r)| each(tag, r));
        true
    }
    fn pop(&self) -> Option<(u64, i32)> {
        self.0.borrow_mut().completions.pop_front()
    }
    /// The worst moment: every entry still parked ends as the window is read.
    fn copy(&self, skip: usize, out: &mut [u8]) {
        let mut k = self.0.borrow_mut();
        while !k.parked.is_empty() {
            k.end(0);
        }
        out.copy_from_slice(&k.window[skip..skip + out.len()]);
    }
}

impl Naps for Fake {
    fn nap(&mut self, idle: u32) -> bool {
        if u64::from(idle) >= WAIT {
            return false;
        }
        let mut k = self.0.borrow_mut();
        k.naps += 1;
        assert!(k.naps < 10_000, "a read never gives up");
        for e in k.parked.iter_mut().filter(|e| e.naps != NEVER) {
            e.naps -= 1;
        }
        k.end_due();
        true
    }
}

type Lane = Gather<Rings<Fake, Fake>>;

fn lane_over(disk: &[u32]) -> (Lane, Rc<RefCell<Kernel>>) {
    let k = Rc::new(RefCell::new(Kernel {
        window: vec![0; 2048],
        submitted: VecDeque::new(),
        parked: vec![],
        completions: VecDeque::new(),
        disk: disk.iter().copied().collect(),
        refused_enters: 0,
        naps: 0,
        queued: 0,
    }));
    (Gather::new(Rings::new(Fake(k.clone()), Fake(k.clone()))), k)
}

/// One read: its bytes when it was served, and the naps it took.
fn read(lane: &mut Lane, k: &RefCell<Kernel>, sector: u64) -> (Option<Vec<u8>>, u64) {
    let before = k.borrow().naps;
    let mut buf = vec![0xEE; LEN];
    let served = lane.read(sector * LEN as u64, &mut buf).is_ok();
    let naps = k.borrow().naps - before;
    (served.then_some(buf), naps)
}

/// Two reads as slow as each other's worst: no sector is answered with another's bytes, and no read waits longer than its own wait.
#[test]
fn late_read_spares_the_next() {
    for first in 0..=3 * WAIT as u32 {
        for second in 0..=2 * WAIT as u32 {
            let (mut lane, k) = lane_over(&[first, second, 0]);
            for sector in 1..=8u64 {
                let (got, naps) = read(&mut lane, &k, sector);
                assert!(naps <= WAIT, "{first}/{second}: sector {sector} waited {naps}");
                match got {
                    Some(bytes) => assert_eq!(bytes, sector_bytes(sector, LEN), "{first}/{second}: sector {sector}"),
                    None => assert!(sector < 8, "{first}/{second}: the disk is back and the read still fails"),
                }
            }
        }
    }
}

#[test]
fn dead_disk_waits_are_bounded() {
    let (mut lane, k) = lane_over(&[NEVER]);
    for sector in 1..=50 {
        assert_eq!(read(&mut lane, &k, sector), (None, WAIT));
    }
    assert_eq!(k.borrow().queued, 1, "nothing is queued behind an entry that never ends");
}

/// A refused enter leaves the entry queued: it is run and ended before the window is lent again.
#[test]
fn untaken_entry_ends_first() {
    let (mut lane, k) = lane_over(&[2, 0]);
    k.borrow_mut().refused_enters = 2;
    assert_eq!(read(&mut lane, &k, 1), (None, 0));
    assert_eq!(read(&mut lane, &k, 2), (None, 0), "still refused");
    assert_eq!(k.borrow().queued, 1);
    assert_eq!(read(&mut lane, &k, 3), (Some(sector_bytes(3, LEN)), 2));
}

/// Taken as the next entry's, a late completion would answer every later read with the one before it.
/// **Canary.** `stale-completion-canary`.
#[test]
fn a_late_completion_is_dropped() {
    assert_eq!(completion(8, 7, 512), Completion::Stale);
    assert_eq!(completion(8, 8, 1024), Completion::Mine(1024));
    assert_eq!(completion(8, 9, 0), Completion::Stray, "a tag not yet given");
}
