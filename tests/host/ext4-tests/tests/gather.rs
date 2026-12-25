// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ext4d's reads split over rings, against lanes that answer in any order, late, or never.

#[path = "../../../../userspace/services/ext4d/src/gather.rs"]
mod gather;

use azos_ext4::IoError;
use gather::{Gather, Lanes, Pool, LANES, SECTOR};
use std::cell::Cell;
use std::rc::Rc;

const ROOM: usize = 2048;

struct Fake {
    medium: Vec<u8>,
    lanes: usize,
    /// The request in flight: first byte, length, and how many polls until it answers.
    asked: [Option<(usize, usize, u32)>; LANES],
    window: [Vec<u8>; LANES],
    /// Polls the next request takes, by lane.
    slow: [u32; LANES],
    bad_sector: Option<usize>,
    /// Pauses before giving up.
    patience: u32,
    requests: usize,
    most_at_once: usize,
}

impl Fake {
    fn new(lanes: usize) -> Gather<Fake> {
        Gather::new(Fake {
            medium: (0..64 * SECTOR as u32).map(|i| (i.wrapping_mul(31) ^ (i >> 9)) as u8).collect(),
            lanes,
            asked: [None; LANES],
            window: std::array::from_fn(|_| vec![0xEE; ROOM]),
            slow: [0; LANES],
            bad_sector: None,
            patience: 50,
            requests: 0,
            most_at_once: 0,
        })
    }
}

impl Lanes for Fake {
    fn count(&self) -> usize {
        self.lanes
    }
    fn room(&self) -> usize {
        ROOM
    }
    fn start(&mut self, lane: usize, sector: u64, len: usize) -> bool {
        assert!(len > 0 && len % SECTOR == 0 && len <= ROOM, "{len} bytes");
        assert!(self.asked[lane].is_none(), "lane {lane} was asked while it owes an answer");
        self.asked[lane] = Some((sector as usize * SECTOR, len, self.slow[lane]));
        self.requests += 1;
        self.most_at_once = self.most_at_once.max(self.asked.iter().flatten().count());
        true
    }
    fn poll(&mut self, lane: usize) -> Option<Result<(), IoError>> {
        let (at, len, polls) = self.asked[lane]?;
        if polls > 0 {
            self.asked[lane] = Some((at, len, polls - 1));
            return None;
        }
        self.asked[lane] = None;
        if self.bad_sector.is_some_and(|s| (at..at + len).contains(&(s * SECTOR))) {
            return Some(Err(IoError));
        }
        self.window[lane][..len].copy_from_slice(&self.medium[at..at + len]);
        Some(Ok(()))
    }
    fn take(&mut self, lane: usize, skip: usize, out: &mut [u8]) {
        out.copy_from_slice(&self.window[lane][skip..skip + out.len()]);
    }
    fn pause(&mut self, idle: u32) -> bool {
        idle < self.patience
    }
}

#[test]
fn pieces_land_in_any_order() {
    for lanes in 1..=LANES {
        for slow in [[0, 0, 0, 0], [9, 0, 4, 1], [0, 7, 3, 12], [5, 5, 5, 0]] {
            for (off, len) in [(0, 64 * SECTOR), (0, 1), (511, 2), (700, 9000), (2048, 4096), (3, 0), (64 * SECTOR - 5, 5)] {
                let mut g = Fake::new(lanes);
                g.lanes.slow = slow;
                let mut buf = vec![0u8; len];
                assert_eq!(g.read(off as u64, &mut buf), Ok(()));
                assert!(buf == g.lanes.medium[off..off + len], "{lanes} lanes, {slow:?}: {len} bytes from {off}");
            }
        }
    }
}

#[test]
fn every_lane_is_in_use() {
    let mut g = Fake::new(LANES);
    g.lanes.slow = [3; LANES];
    g.read(0, &mut vec![0u8; 16 * 1024]).unwrap();
    assert_eq!((g.lanes.requests, g.lanes.most_at_once), (8, LANES));
}

#[test]
fn bad_sector_fails_read() {
    let mut g = Fake::new(LANES);
    for bad in 0..32 {
        g.lanes.bad_sector = Some(bad);
        g.lanes.slow = [bad as u32 % 5, 2, 0, 3];
        assert_eq!(g.read(0, &mut vec![0u8; 32 * SECTOR]), Err(IoError), "sector {bad}");
        // Nothing of it is left behind.
        g.lanes.bad_sector = None;
        let mut buf = vec![0u8; 8192];
        assert_eq!(g.read(100, &mut buf), Ok(()));
        assert!(buf == g.lanes.medium[100..100 + 8192], "after sector {bad}");
    }
}

/// A read gives up on a slow lane. Its answer, which comes later, is not the next read's.
/// **Canary** `owed-lane-reused-canary`: the lane is asked again while the device still writes its buffer.
#[test]
fn late_answer_is_not_next() {
    let mut g = Fake::new(2);
    g.lanes.slow = [200, 0, 0, 0];
    assert_eq!(g.read(0, &mut [0u8; 4096]), Err(IoError), "the first lane never answered in time");
    g.lanes.slow = [0; LANES];
    for off in [8192, 12288, 5000] {
        let mut buf = vec![0u8; 4096];
        assert_eq!(g.read(off as u64, &mut buf), Ok(()), "the other lane serves");
        assert!(buf == g.lanes.medium[off..off + 4096]);
    }
    // With one lane, the read waits for the answer owed first.
    let mut g = Fake::new(1);
    g.lanes.slow[0] = 60;
    assert_eq!(g.read(0, &mut [0u8; 512]), Err(IoError));
    g.lanes.slow[0] = 0;
    let mut buf = [0u8; 512];
    assert_eq!(g.read(1024, &mut buf), Ok(()));
    assert!(buf == g.lanes.medium[1024..1536]);
}

/// One ring of a table that counts the free ones, given back when dropped.
struct Slot(Rc<Cell<usize>>);

impl Slot {
    fn take(free: &Rc<Cell<usize>>) -> Option<Slot> {
        free.set(free.get().checked_sub(1)?);
        Some(Slot(free.clone()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

/// A long read borrows the other lanes only when the table has a ring to spare after them, and gives every one back.
/// **Canary** `ring-pool-greedy-canary`: with exactly enough free, the next service finds none.
#[test]
fn a_short_pool_is_left() {
    for others in 0..8 {
        let free = Rc::new(Cell::new(1 + others));
        let mut pool = Pool::new(Slot::take(&free).unwrap());
        assert_eq!((pool.count(), free.get()), (1, others));
        // Asked at every piece of the read: the answer of the first one stands.
        for _ in 0..3 {
            pool.widen(|| Slot::take(&free));
            let wide = others >= LANES;
            assert_eq!((pool.count(), free.get()), if wide { (LANES, others - (LANES - 1)) } else { (1, others) }, "{others} free");
        }
        pool.narrow();
        assert_eq!((pool.count(), free.get()), (1, others), "all given back");
    }
    // A table that was short may not be at the next long read.
    let free = Rc::new(Cell::new(1));
    let mut pool = Pool::new(Slot::take(&free).unwrap());
    pool.widen(|| Slot::take(&free));
    pool.narrow();
    free.set(LANES);
    pool.widen(|| Slot::take(&free));
    assert_eq!(pool.count(), LANES);
}

/// A lane given back while it owed an answer owes nothing when it is borrowed again.
#[test]
fn a_returned_lane_owes_nothing() {
    let mut g = Fake::new(2);
    g.lanes.slow = [0, 200, 0, 0];
    assert_eq!(g.read(0, &mut [0u8; 4096]), Err(IoError));
    // The second ring is closed, and another one takes its place.
    g.lanes.asked[1] = None;
    g.narrowed();
    g.lanes.slow = [0; LANES];
    g.lanes.most_at_once = 0;
    let mut buf = vec![0u8; 4096];
    assert_eq!(g.read(0, &mut buf), Ok(()));
    assert!(buf == g.lanes.medium[..4096]);
    assert_eq!(g.lanes.most_at_once, 2, "both lanes are in use again");
}
