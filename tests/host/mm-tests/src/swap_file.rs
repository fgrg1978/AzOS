// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::swap::{
    slots_for, swap_detach, swap_grow, swap_hold, swap_in, swap_out_storm, swap_read, swap_reattach, swap_release, swap_trim, DetachError, Policy, Run, RunMap,
    Stop, Swap, SwapDev, SwapError, SwapRecord, GROW_SLOTS, SECTOR, SHRINK_POLLS,
};
use super::swap_extents::{self, AttachError, Bounds, Extents, Grant, RunIo, RunsDev};
use super::zpool::{Backing, Codec, Error, Fetched, Lookup, Packed, Pool};
use azos_arch_api::PAGE_SIZE;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

const SEG: usize = 4 * PAGE_SIZE;
/// Three growth steps: room to grow twice and to shrink.
const SWF: usize = 3 * GROW_SLOTS;
const SEG_SECTORS: u64 = (SEG / SECTOR) as u64;

type PF = Pool<Heap, 1024, 2048, 4, 8, SEG, 0, SWF, 8, 0>;
/// Two resident segments, to run into the ceiling.
type PT = Pool<Heap, 1024, 2048, 2, 8, SEG, 0, SWF, 8, 0>;
type SF = Swap<'static, SWF, SEG>;

struct Heap;

impl Backing for Heap {
    fn alloc(&self, bytes: usize) -> Option<&'static mut [u8]> {
        Some(super::zpool_rows::segment(bytes))
    }
    fn free(&self, seg: &'static mut [u8]) {
        super::zpool_rows::drop_segment(seg);
    }
}

/// A swap file: `limit` sectors of medium, `len` of them the area now; every
/// request asserts it lies inside the area.
struct Flex {
    bytes: RefCell<Vec<u8>>,
    len: Cell<u64>,
    limit: Cell<u64>,
    elastic: bool,
    /// The length of every resize taken, in sectors; and the refused ones.
    resizes: RefCell<Vec<u64>>,
    refused: Cell<u32>,
    writes: Cell<u32>,
    on_discard: RefCell<Option<Box<dyn FnOnce()>>>,
}

impl Flex {
    fn new(elastic: bool, slots: usize, limit_slots: usize) -> &'static Flex {
        Box::leak(Box::new(Flex {
            bytes: RefCell::new(vec![0; SWF * SEG]),
            len: Cell::new(slots as u64 * SEG_SECTORS),
            limit: Cell::new(limit_slots as u64 * SEG_SECTORS),
            elastic,
            resizes: RefCell::new(Vec::new()),
            refused: Cell::new(0),
            writes: Cell::new(0),
            on_discard: RefCell::new(None),
        }))
    }

    fn check(&self, sector: u64, bytes: usize) {
        let end = sector + (bytes / SECTOR) as u64;
        assert!(end <= self.len.get(), "I/O to sector {end}, the area has {}", self.len.get());
    }
}

impl SwapDev for Flex {
    fn write(&self, sector: u64, buf: &[u8]) -> Result<(), ()> {
        self.check(sector, buf.len());
        self.writes.set(self.writes.get() + 1);
        let at = sector as usize * SECTOR;
        self.bytes.borrow_mut()[at..at + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    fn read(&self, sector: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.check(sector, buf.len());
        let at = sector as usize * SECTOR;
        buf.copy_from_slice(&self.bytes.borrow()[at..at + buf.len()]);
        Ok(())
    }
    fn discard(&self, sector: u64, sectors: u32) -> Result<(), ()> {
        self.check(sector, sectors as usize * SECTOR);
        let hook = self.on_discard.borrow_mut().take();
        if let Some(h) = hook {
            h();
        }
        let at = sector as usize * SECTOR;
        self.bytes.borrow_mut()[at..at + sectors as usize * SECTOR].fill(0);
        Ok(())
    }
    fn resizable(&self) -> bool {
        self.elastic
    }
    fn resize(&self, sectors: u64) -> Result<(), ()> {
        if sectors > self.limit.get() {
            self.refused.set(self.refused.get() + 1);
            return Err(());
        }
        self.resizes.borrow_mut().push(sectors);
        self.len.set(sectors);
        Ok(())
    }
}

fn pinned(_: usize) -> bool {
    false
}
fn record(_: &SwapRecord) {}
fn tamper(_: usize) {}

const KEY: [u8; 16] = *b"zpool test key 1";
const SKEY: [u8; 32] = *b"swap test boot key, 32 bytes....";

fn page(seed: u32) -> Vec<u8> {
    let mut p = vec![0u8; PAGE_SIZE];
    for (i, c) in p.chunks_exact_mut(4).enumerate() {
        let w: u32 = match i % 8 {
            0 => 0x4000_0000 + (i as u32 / 8 % 4) * 8 + seed * 0x1_0000,
            3 => (i as u32 / 8 % 3) + seed,
            _ => 0,
        };
        c.copy_from_slice(&w.to_le_bytes());
    }
    p
}

/// The pool, the swap state and the area, with the locks the swap loops want.
struct Rig<T> {
    pool: Rc<RefCell<T>>,
    swap: Rc<RefCell<SF>>,
    dev: &'static Flex,
}

macro_rules! rig_impl {
    ($(#[$attr:meta])* $t:ty) => {
        $(#[$attr])*
        impl Rig<$t> {
            /// An area of `slots` slots to start with, on a medium of `limit` slots.
            fn new(slots: usize, limit: usize) -> Self {
                let dev = Flex::new(true, slots, limit);
                Self::on(dev)
            }

            fn on(dev: &'static Flex) -> Self {
                let mut pool = <$t>::new(Heap);
                // The slots are the area's length: what the file holds now.
                assert!(pool.swap_attach(slots_for(dev.len.get(), SEG, SWF)));
                let swap = Swap::new(dev, Policy { pinned, record, tamper }, &SKEY).expect("memory for the records");
                Rig { pool: Rc::new(RefCell::new(pool)), swap: Rc::new(RefCell::new(swap)), dev }
            }

            /// The same pool and medium, with the swap state built on `area`, which reaches the medium.
            fn over(area: &'static dyn SwapDev, medium: &'static Flex, slots: usize) -> Self {
                let mut pool = <$t>::new(Heap);
                assert!(pool.swap_attach(slots));
                let swap = Swap::new(area, Policy { pinned, record, tamper }, &SKEY).expect("memory for the records");
                Rig { pool: Rc::new(RefCell::new(pool)), swap: Rc::new(RefCell::new(swap)), dev: medium }
            }

            fn store(&self, obj: u64, pg: u64, seed: u32) {
                let p = page(seed);
                let mut scratch = vec![0u8; PAGE_SIZE];
                let codec = Codec::new(&KEY, 75);
                match codec.pack(&p, &mut scratch).unwrap() {
                    Packed::Blob { len, nonce } => {
                        self.pool.borrow_mut().insert_blob(1, obj, pg, nonce, &scratch[..len]).unwrap()
                    }
                    other => panic!("test page did not compress: {other:?}"),
                }
            }

            fn segments(&self) -> usize {
                self.pool.borrow().stats().segments
            }

            /// Add one full segment of `obj`'s pages: the first page is 0.
            fn fill_one_segment(&self, obj: u64) {
                self.store(obj, 0, 0);
                let start = self.segments();
                let mut n = 1u64;
                loop {
                    self.store(obj, n, n as u32);
                    if self.segments() > start {
                        assert!(self.pool.borrow_mut().remove(obj, n));
                        return;
                    }
                    n += 1;
                }
            }

            fn storm(&self, max: u32) -> Result<SwapRecord, SwapError> {
                swap_out_storm(&*self.pool, &*self.swap, &Heap, false, max, &|| false)
            }

            fn restore(&self, obj: u64) -> Result<(), SwapError> {
                let sw = self.pool.borrow().swapped(obj, 0).expect("the segment is on swap");
                swap_in(&*self.pool, &*self.swap, &Heap, &sw)
            }

            fn slots(&self) -> super::zpool::SwapSlots {
                self.pool.borrow().swap_slots()
            }

            fn trim(&self) -> Option<usize> {
                swap_trim(&*self.pool, &*self.swap)
            }

            /// Passes with nothing moving, up to the one before the area may shrink.
            fn idle(&self) {
                for _ in 1..SHRINK_POLLS {
                    assert_eq!(self.trim(), None);
                }
            }
        }
    };
}
rig_impl!(PF);
rig_impl!(
    #[expect(dead_code, reason = "the tight pool fixture only drives the prebuilt swap area")]
    PT
);


fn run(lba: u64, sectors: u32) -> Run {
    Run { lba, sectors }
}

#[test]
fn a_request_is_cut_along_the_runs() {
    let mut m = RunMap::<4>::new();
    assert!(m.set_iter([run(1000, 8), run(5000, 4), run(200, 16)].into_iter()));
    assert_eq!(m.sectors(), 28);
    // Inside the first run, a request that would cross: cut at the end of the run.
    assert_eq!(m.piece(0, 100), Some(run(1000, 8)));
    assert_eq!(m.piece(6, 5), Some(run(1006, 2)));
    // Starting on a boundary.
    assert_eq!(m.piece(8, 4), Some(run(5000, 4)));
    assert_eq!(m.piece(12, 100), Some(run(200, 16)));
    // Short of the end of the run: the request's own length.
    assert_eq!(m.piece(13, 3), Some(run(201, 3)));
    // Past the map.
    assert_eq!(m.piece(28, 1), None);
    // Walking a segment-sized request piece by piece covers it once, in order.
    let (mut at, mut seen) = (3u64, Vec::new());
    while at < 25 {
        let p = m.piece(at, (25 - at) as u32).unwrap();
        seen.push(p);
        at += p.sectors as u64;
    }
    assert_eq!(seen, [run(1003, 5), run(5000, 4), run(200, 13)]);
}

#[test]
fn a_map_that_does_not_fit_or_has_an_empty_run_keeps_what_it_had() {
    let mut m = RunMap::<2>::new();
    assert!(m.set_iter([run(10, 4)].into_iter()));
    assert!(!m.set_iter([run(1, 1), run(2, 1), run(3, 1)].into_iter()), "three runs in a map of two");
    assert!(!m.set_iter([run(1, 1), run(2, 0)].into_iter()), "an empty run");
    assert_eq!(m.sectors(), 4);
    assert_eq!(m.piece(0, 4), Some(run(10, 4)));
    // A shorter file replaces it whole.
    assert!(m.set_iter([run(30, 2)].into_iter()));
    assert_eq!(m.sectors(), 2);
    assert_eq!(m.piece(2, 1), None);
}


#[test]
fn a_storm_with_no_free_slot_grows_the_area() {
    let rig = Rig::<PF>::new(1, SWF);
    rig.fill_one_segment(10);
    rig.fill_one_segment(11);
    let rec = rig.storm(2).unwrap();
    assert_eq!(rec.segments, 2, "{rec:?}");
    let want = (1 + GROW_SLOTS).min(SWF);
    assert_eq!(rig.slots().cap, want, "one step, whole segments");
    assert_eq!(rig.dev.resizes.borrow().as_slice(), &[want as u64 * SEG_SECTORS], "the medium grew once, to match");
    assert_eq!(rig.swap.borrow().stats().grown, 1);
    // What was written to the grown part comes back.
    rig.restore(11).unwrap();
    rig.restore(10).unwrap();
}

#[test]
fn the_area_is_never_asked_for_a_slot_the_medium_lacks() {
    // The device asserts every request lies inside the area it was resized to;
    // slot 1 is only written because the medium grew first.
    let rig = Rig::<PF>::new(1, SWF);
    rig.fill_one_segment(10);
    rig.fill_one_segment(11);
    rig.storm(2).unwrap();
    assert!(rig.dev.len.get() >= 2 * SEG_SECTORS);
    assert_eq!(rig.dev.writes.get(), 2);
}

#[test]
fn a_medium_with_less_room_gives_a_shorter_step_then_stops() {
    // Room for three slots: a step of GROW_SLOTS is refused, halved until it fits.
    let rig = Rig::<PF>::new(1, 3);
    for obj in 10..13 {
        rig.fill_one_segment(obj);
    }
    let rec = rig.storm(3).unwrap();
    assert_eq!(rec.segments, 3, "{rec:?}");
    assert_eq!(rig.slots().cap, 3);
    assert_eq!(rig.dev.len.get(), 3 * SEG_SECTORS);
    // A fourth: no slot, and the medium has no room for one more.
    rig.fill_one_segment(13);
    let refused = rig.dev.refused.get();
    let rec = rig.storm(1).unwrap();
    assert_eq!((rec.segments, rec.stop), (0, Stop::AreaFull));
    assert!(rig.dev.refused.get() > refused, "the medium was asked and said no");
    assert_eq!(rig.slots().cap, 3, "the slots did not move");
    // And space that comes back is used on the next storm.
    rig.dev.limit.set(SWF as u64 * SEG_SECTORS);
    let rec = rig.storm(1).unwrap();
    assert_eq!(rec.segments, 1, "{rec:?}");
}

#[test]
fn a_partition_does_not_grow() {
    let dev = Flex::new(false, 1, SWF);
    let rig = Rig::<PF>::on(dev);
    rig.fill_one_segment(10);
    rig.fill_one_segment(11);
    let rec = rig.storm(2).unwrap();
    assert_eq!((rec.segments, rec.stop), (1, Stop::AreaFull));
    assert!(dev.resizes.borrow().is_empty());
    assert_eq!(swap_grow::<PF, _, _, SWF, SEG>(&*rig.pool, &*rig.swap), Err(SwapError::Pool(Error::Full)));
    assert_eq!(rig.trim(), None);
}

#[test]
fn a_restore_never_grows_the_area() {
    // The medium can give more, but the restore that meets the ceiling is
    // not the place to ask the filesystem for it (it may hold its locks).
    let dev = Flex::new(true, 1, 1);
    let rig = Rig::<PT>::on(dev);
    rig.fill_one_segment(10);
    rig.storm(1).unwrap();
    assert_eq!(rig.slots().free, 0, "one slot, used; the medium had no room to grow after it");
    // Two resident segments fill the ceiling.
    rig.fill_one_segment(11);
    rig.store(12, 0, 12);
    assert_eq!(rig.segments(), 2);
    dev.limit.set(SWF as u64 * SEG_SECTORS);
    assert_eq!(rig.restore(10), Err(SwapError::Pool(Error::Full)), "no slot to write the segment in the way to");
    assert!(dev.resizes.borrow().is_empty(), "and nothing was asked of the medium");
    // The storm does grow it, and then the restore finds its room.
    let rec = rig.storm(1).unwrap();
    assert_eq!(rec.segments, 1, "{rec:?}");
    assert!(rig.slots().cap > 1);
    rig.restore(10).unwrap();
}

/// Page `pg` of `obj` read out of its segment on the area, which stays there.
fn read_alone(rig: &Rig<PT>, obj: u64, pg: u64) -> Result<Vec<u8>, SwapError> {
    let sw = rig.pool.borrow().swapped(obj, pg).expect("its segment is on swap");
    let mut bytes = vec![0u8; PAGE_SIZE];
    let found = swap_read(&*rig.pool, &*rig.swap, &sw, |p: &PT, img: &[u8]| p.fetch_parked(&sw, img, obj, pg, None, &mut bytes))?;
    let Some(Lookup::Page(Fetched::Blob { len, nonce }, ..)) = found else { panic!("page {pg} is not in its segment") };
    let mut out = vec![0u8; PAGE_SIZE];
    Codec::new(&KEY, 75).unpack(nonce, len, &mut bytes, &mut out).expect("the page's own bytes");
    Ok(out)
}

/// **The pool and the area are both full, and a program reads its own pages again.** There is no way to bring the segment back:
/// each page is read out of it, nothing else moves, and the area's slot is free once the last one left.
/// Mutants `swap-read-refused-when-full`, `swap-read-wrong-page`.
#[test]
fn kept_pages_read_when_full() {
    let rig = Rig::<PT>::on(Flex::new(true, 1, 1));
    let _ = rig.swap.borrow_mut().set_reader(Some(super::zpool_rows::segment(SEG)));
    rig.fill_one_segment(10);
    rig.storm(1).unwrap();
    rig.fill_one_segment(11);
    rig.store(12, 0, 12);
    assert_eq!((rig.segments(), rig.slots().free), (2, 0), "no room on either side");
    let refused = rig.restore(10).unwrap_err();
    assert_eq!(refused, SwapError::Pool(Error::Full));
    assert!(refused.page_is_there(), "the page is not lost for that");
    let written = rig.dev.writes.get();
    let mut pg = 0;
    while rig.pool.borrow().swapped(10, pg).is_some() {
        assert_eq!((rig.segments(), rig.slots().free), (2, 0), "before page {pg}");
        assert!(read_alone(&rig, 10, pg).unwrap() == page(pg as u32), "page {pg} is what was stored");
        assert!(rig.pool.borrow_mut().remove(10, pg));
        pg += 1;
    }
    assert!(pg > 1, "a segment holds more than one page");
    assert_eq!((rig.segments(), rig.slots().free, rig.dev.writes.get()), (2, 1, written), "the last page freed the slot");
}

#[test]
fn a_storm_leaves_a_free_slot_for_the_restore_that_needs_one() {
    let rig = Rig::<PF>::new(1, SWF);
    rig.fill_one_segment(10);
    let rec = rig.storm(1).unwrap();
    assert_eq!(rec.segments, 1);
    assert!(rig.slots().free >= 1, "the slot just filled was the last: the area grew after the write");
}


/// `GROW_SLOTS + 1` segments swapped out, in slots `0..=GROW_SLOTS`: the area
/// has grown to two steps. The object of the segment in slot `i` is `100 + i`.
fn grown_area() -> Rig<PF> {
    let rig = Rig::<PF>::new(GROW_SLOTS, SWF);
    for i in 0..=GROW_SLOTS as u64 {
        rig.fill_one_segment(100 + i);
        assert_eq!(rig.storm(1).unwrap().segments, 1);
    }
    assert_eq!(rig.slots().cap, 2 * GROW_SLOTS);
    assert_eq!(rig.slots().top, GROW_SLOTS + 1);
    rig
}

#[test]
fn a_parked_segment_in_the_tail_keeps_the_tail() {
    let rig = grown_area();
    // Everything but the segment in slot GROW_SLOTS comes back (its pages leave).
    for i in 0..GROW_SLOTS as u64 {
        assert!(rig.pool.borrow_mut().remove_obj(100 + i) > 0);
    }
    assert_eq!(rig.slots().top, GROW_SLOTS + 1);
    rig.idle();
    assert_eq!(rig.trim(), None, "the highest parked slot is in the second step");
    assert_eq!(rig.slots().cap, 2 * GROW_SLOTS);
    assert_eq!(rig.dev.len.get(), 2 * GROW_SLOTS as u64 * SEG_SECTORS);
    // It is still readable after the refused shrink.
    rig.restore(100 + GROW_SLOTS as u64).unwrap();
}

#[test]
fn the_tail_is_given_back_only_after_the_idle_passes() {
    let rig = grown_area();
    for i in 0..=GROW_SLOTS as u64 {
        assert!(rig.pool.borrow_mut().remove_obj(100 + i) > 0);
    }
    assert_eq!(rig.slots().top, 0);
    rig.idle();
    assert_eq!(rig.dev.len.get(), 2 * GROW_SLOTS as u64 * SEG_SECTORS, "not yet");
    // The pass that makes it SHRINK_POLLS in a row.
    assert_eq!(rig.trim(), Some(GROW_SLOTS), "down to one step, not to nothing");
    assert_eq!(rig.slots().cap, GROW_SLOTS);
    assert_eq!(rig.dev.len.get(), GROW_SLOTS as u64 * SEG_SECTORS);
    assert_eq!(rig.swap.borrow().stats().shrunk, 1);
    // One step is the least it keeps.
    assert_eq!(rig.trim(), None);
    // And a storm uses the shorter area as before (and grows it again when it must).
    for i in 0..=GROW_SLOTS as u64 {
        rig.fill_one_segment(200 + i);
        assert_eq!(rig.storm(1).unwrap().segments, 1);
    }
    assert_eq!(rig.slots().cap, 2 * GROW_SLOTS);
}

#[test]
fn traffic_restarts_the_idle_count() {
    let rig = grown_area();
    for i in 0..GROW_SLOTS as u64 {
        assert!(rig.pool.borrow_mut().remove_obj(100 + i) > 0);
    }
    rig.idle();
    // A restore of the segment in the tail is traffic (and empties the tail).
    rig.restore(100 + GROW_SLOTS as u64).unwrap();
    assert!(rig.pool.borrow_mut().remove_obj(100 + GROW_SLOTS as u64) > 0);
    rig.idle();
    assert_eq!(rig.trim(), Some(GROW_SLOTS));
}

#[test]
fn a_discard_still_on_a_tail_slot_keeps_the_tail() {
    let rig = grown_area();
    for i in 0..GROW_SLOTS as u64 {
        assert!(rig.pool.borrow_mut().remove_obj(100 + i) > 0);
    }
    // During the discard of the tail slot the restore freed, the area may not
    // be cut: the medium would be told about sectors the filesystem has taken back.
    let (pool, swap) = (rig.pool.clone(), rig.swap.clone());
    let answers = Rc::new(RefCell::new(Vec::new()));
    let a = answers.clone();
    *rig.dev.on_discard.borrow_mut() = Some(Box::new(move || {
        for _ in 0..SHRINK_POLLS {
            a.borrow_mut().push(swap_trim(&*pool, &*swap));
        }
    }));
    rig.restore(100 + GROW_SLOTS as u64).unwrap();
    assert_eq!(rig.slots().top, 0, "its pages are in the pool again: the slot is free");
    assert_eq!(answers.borrow().len(), SHRINK_POLLS as usize, "the discard ran");
    assert!(answers.borrow().iter().all(|r| r.is_none()), "{:?}", answers.borrow());
    assert_eq!(rig.dev.len.get(), 2 * GROW_SLOTS as u64 * SEG_SECTORS);
    // The discard is over: the tail goes.
    assert_eq!(rig.trim(), Some(GROW_SLOTS));
}

#[test]
fn a_slot_with_a_parked_segment_is_not_cut_off() {
    // The books refuse on their own, whatever the caller computed.
    let rig = grown_area();
    assert!(!rig.pool.borrow_mut().swap_set_cap(GROW_SLOTS), "a segment is parked in slot {GROW_SLOTS}");
    assert!(rig.pool.borrow_mut().swap_set_cap(GROW_SLOTS + 1), "down to just past it is fine");
    assert_eq!(rig.slots().cap, GROW_SLOTS + 1);
    assert!(rig.pool.borrow_mut().swap_set_cap(SWF + 5), "a grow past the table is clamped to it");
    assert_eq!(rig.slots().cap, SWF);
    rig.restore(100 + GROW_SLOTS as u64).unwrap();
}

#[test]
fn a_segment_leaving_keeps_the_area_as_it_is() {
    // The pool refuses a shrink while a segment is between its pick and its commit.
    let rig = grown_area();
    for i in 0..=GROW_SLOTS as u64 {
        assert!(rig.pool.borrow_mut().remove_obj(100 + i) > 0);
    }
    rig.fill_one_segment(300);
    let pick = rig.pool.borrow_mut().swap_pick(&|_| false).unwrap();
    assert!(!rig.pool.borrow_mut().swap_set_cap(GROW_SLOTS), "a segment is leaving");
    rig.pool.borrow_mut().swap_abort(&pick);
    assert!(rig.pool.borrow_mut().swap_set_cap(GROW_SLOTS));
    assert!(!rig.pool.borrow_mut().swap_set_cap(0), "never none");
}

/// The medium's sectors are the device's: a run's `lba` is a sector of the medium.
struct Raw(&'static Flex);

/// The number of the disk under [`Raw`].
const DISK: u32 = 7;

impl RunIo for Raw {
    fn disk(&self) -> Option<u32> {
        Some(DISK)
    }
    fn write(&self, lba: u64, sectors: u32, buf: &[u8]) -> Result<(), ()> {
        assert_eq!(buf.len(), sectors as usize * SECTOR);
        self.0.write(lba, buf)
    }
    fn read(&self, lba: u64, sectors: u32, buf: &mut [u8]) -> Result<(), ()> {
        assert_eq!(buf.len(), sectors as usize * SECTOR);
        self.0.read(lba, buf)
    }
    fn discard(&self, lba: u64, sectors: u32) -> Result<(), ()> {
        self.0.discard(lba, sectors)
    }
}

/// The object an azvol mount hands over, with a count of the times it was given back.
struct Object {
    volume: u8,
    disk: u32,
    bounds: Bounds,
    runs: Vec<Run>,
}

impl Extents for Object {
    fn volume(&self) -> u8 {
        self.volume
    }
    fn disk(&self) -> u32 {
        self.disk
    }
    fn bounds(&self) -> Bounds {
        self.bounds
    }
    fn runs(&self, out: &mut [Run]) -> Result<usize, ()> {
        if self.runs.len() > out.len() {
            return Err(());
        }
        out[..self.runs.len()].copy_from_slice(&self.runs);
        Ok(self.runs.len())
    }
}

const PART_START: u64 = 1000;
const PART_SECTORS: u64 = 8192;

fn bounds() -> Bounds {
    Bounds { device_sectors: PART_START + PART_SECTORS + 500, part_start: PART_START, part_sectors: PART_SECTORS }
}

/// One volume (row 3) whose extents are two runs of the partition, a segment slot's worth each.
fn object() -> Object {
    Object { volume: 3, disk: DISK, bounds: bounds(), runs: vec![run(PART_START + 64, SEG_SECTORS as u32 * 2), run(PART_START + 4096, SEG_SECTORS as u32 * 2)] }
}

/// A medium whose first sectors the area never touches: the runs sit at `PART_START`.
fn medium() -> &'static Flex {
    Flex::new(false, 0, 0).grown_to(bounds().device_sectors)
}

impl Flex {
    fn grown_to(&'static self, sectors: u64) -> &'static Flex {
        self.bytes.borrow_mut().resize(sectors as usize * SECTOR, 0);
        self.len.set(sectors);
        self
    }
}

type Area = RunsDev<4, Raw>;

fn area(m: &'static Flex) -> &'static Area {
    Box::leak(Box::new(RunsDev::new(Raw(m))))
}

#[test]
fn swap_needs_the_capability() {
    let a = area(medium());
    assert_eq!(swap_extents::load(None, &object(), a), Err(AttachError::NoAuthority));
    assert_eq!(a.sectors(), 0, "nothing was loaded");
    assert_eq!(swap_extents::load(Some(&Grant::for_volume(3)), &object(), a), Ok(4 * SEG_SECTORS));
}

/// The extents are sectors of one disk. An area that writes another would write over whatever is there.
/// **Canary** `swap-other-disk-canary`: nobody looks.
#[test]
fn extents_of_another_disk_refused() {
    let a = area(medium());
    let other = Object { disk: DISK + 1, ..object() };
    assert_eq!(swap_extents::load(Some(&Grant::for_volume(3)), &other, a), Err(AttachError::OtherDisk));
    assert_eq!(a.sectors(), 0, "nothing was loaded");
}

#[test]
fn attach_without_authority_refused() {
    let a = area(medium());
    assert_eq!(swap_extents::load(Some(&Grant::for_volume(4)), &object(), a), Err(AttachError::NoAuthority), "a grant for another volume");
    assert_eq!(a.sectors(), 0);
}

#[test]
fn extent_past_partition_refused() {
    let b = bounds();
    let ok = [run(PART_START, 8), run(PART_START + 8, 8)];
    assert_eq!(swap_extents::validate(&ok, &b), Ok(16));
    assert_eq!(swap_extents::validate(&[run(PART_START - 1, 8)], &b), Err(AttachError::OutOfBounds), "starts before the partition");
    assert_eq!(swap_extents::validate(&[run(PART_START + PART_SECTORS - 4, 8)], &b), Err(AttachError::OutOfBounds), "ends past it");
    assert_eq!(swap_extents::validate(&[run(u64::MAX - 2, 8)], &b), Err(AttachError::OutOfBounds), "wraps");
    assert_eq!(swap_extents::validate(&[run(PART_START, 0)], &b), Err(AttachError::Empty));
    assert_eq!(swap_extents::validate(&[], &b), Err(AttachError::Empty));
    assert_eq!(swap_extents::validate(&[run(PART_START, 8), run(PART_START + 4, 8)], &b), Err(AttachError::Overlap));
    let past_device = Bounds { device_sectors: PART_START + PART_SECTORS - 1, ..b };
    assert_eq!(swap_extents::validate(&ok, &past_device), Err(AttachError::OutOfBounds), "a partition longer than the device");
}

/// Attached on `a`, with the pool and swap state over it.
fn attached(m: &'static Flex, a: &'static Area) -> Rig<PF> {
    swap_extents::load(Some(&Grant::for_volume(3)), &object(), a).unwrap();
    Rig::<PF>::over(a, m, 4)
}

/// The scheme of `swap.rs`, for a block written as the first of an attach: the keystream of `key`, counter 1.
fn first_counter(key: &[u8; 32], buf: &mut [u8]) {
    let e = azos_crypto::hkdf::hmac_sha256(key, &[b"azos swap enc"]);
    let mut k = [0u8; 16];
    k.copy_from_slice(&e[..16]);
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&1u64.to_le_bytes());
    azos_crypto::aes::Aes128::new(&k).ctr_encrypt(&n, buf).unwrap();
}

#[test]
fn attach_draws_fresh_key() {
    const SECOND: [u8; 32] = *b"the second attach draws another.";
    let m = medium();
    let a = area(m);
    let rig = attached(m, a);
    let first_slot = |m: &Flex| m.bytes.borrow()[(PART_START as usize + 64) * SECTOR..][..SEG].to_vec();
    rig.fill_one_segment(7);
    assert!(rig.storm(1).unwrap().paid());
    let before = first_slot(m);
    let mut plain = before.clone();
    first_counter(&SKEY, &mut plain);
    rig.restore(7).unwrap();
    swap_detach(&*rig.pool, &*rig.swap, &|| true, &|| {}).unwrap();
    swap_extents::load(Some(&Grant::for_volume(3)), &object(), a).unwrap();
    let draws = Cell::new(0u32);
    let draw = |k: &mut [u8; 32]| {
        draws.set(draws.get() + 1);
        *k = SECOND;
        true
    };
    assert_eq!(swap_reattach(&*rig.pool, &*rig.swap, a, 4 * SEG_SECTORS, &draw), Ok(4));
    assert_eq!(draws.get(), 1, "one draw for one attach");
    m.bytes.borrow_mut().fill(0);
    assert!(rig.storm(1).unwrap().paid());
    let after = first_slot(m);
    let mut again = after.clone();
    first_counter(&SECOND, &mut again);
    assert_eq!(again, plain, "the block opens under the key of the second attach");
    assert_ne!(after, before, "the same block under the same slot and counter reads differently under another key");
}

#[test]
fn detach_releases_the_freeze() {
    let m = medium();
    let a = area(m);
    let rig = attached(m, a);
    let released = Cell::new(0u32);
    rig.fill_one_segment(7);
    assert!(rig.storm(1).unwrap().paid());
    assert_eq!(swap_detach(&*rig.pool, &*rig.swap, &|| true, &|| released.set(released.get() + 1)), Err(DetachError::InUse), "a parked segment is not left behind");
    assert_eq!(released.get(), 0);
    rig.restore(7).unwrap();
    assert_eq!(swap_detach(&*rig.pool, &*rig.swap, &|| true, &|| released.set(released.get() + 1)), Ok(()));
    assert_eq!(released.get(), 1);
    assert_eq!(swap_detach(&*rig.pool, &*rig.swap, &|| true, &|| released.set(released.get() + 1)), Err(DetachError::NotAttached));
    assert_eq!(released.get(), 1, "given back once");
    rig.fill_one_segment(8);
    let r = rig.storm(1).unwrap();
    assert!(!r.paid() && r.stop == Stop::NoSwap, "no segment is written once the area is gone: {r:?}");
}

#[test]
fn detach_drains_before_unfreeze() {
    let m = medium();
    let a = area(m);
    let rig = attached(m, a);
    rig.fill_one_segment(7);
    assert!(rig.storm(1).unwrap().paid());
    let released = Rc::new(Cell::new(false));
    let waited = Rc::new(Cell::new(false));
    let (pool, swap) = (rig.pool.clone(), rig.swap.clone());
    let (rel, wai) = (released.clone(), waited.clone());
    // The discard that follows a restore runs inside its step: the step is on the medium, and a detach starts there.
    *m.on_discard.borrow_mut() = Some(Box::new(move || {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            swap_detach(&*pool, &*swap, &|| {
                wai.set(true);
                panic!("the step is still on the medium");
            }, &|| rel.set(true))
        }));
    }));
    rig.restore(7).unwrap();
    assert!(waited.get(), "the detach waited for the step");
    assert!(!released.get(), "the extents were not given back under a step on the medium");
}

/// A wait that `idle` ends leaves the area attached with its writes on, and the next detach may try again.
/// **Canary** `swap-detach-waits-forever-canary`: the answer of `idle` is not looked at. **Canary** `swap-detach-stays-closing-canary`: the writes stay stopped.
#[test]
fn give_up_keeps_the_area() {
    let m = medium();
    let a = area(m);
    let rig = attached(m, a);
    rig.fill_one_segment(7);
    assert!(rig.storm(1).unwrap().paid());
    let released = Rc::new(Cell::new(0u32));
    let looks = Rc::new(Cell::new(0u32));
    let answers = Rc::new(RefCell::new(Vec::new()));
    let (pool, swap, rel, lk, ans) = (rig.pool.clone(), rig.swap.clone(), released.clone(), looks.clone(), answers.clone());
    *m.on_discard.borrow_mut() = Some(Box::new(move || {
        let idle = || {
            lk.set(lk.get() + 1);
            assert!(lk.get() < 50, "the wait went on after idle said stop");
            lk.get() < 3
        };
        let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| swap_detach(&*pool, &*swap, &idle, &|| rel.set(rel.get() + 1))));
        let second = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| swap_detach(&*pool, &*swap, &|| false, &|| rel.set(rel.get() + 1))));
        ans.borrow_mut().extend([first.ok(), second.ok()]);
    }));
    rig.restore(7).unwrap();
    assert_eq!(*answers.borrow(), [Some(Err(DetachError::Draining)), Some(Err(DetachError::Draining))], "ended, and again: it is still attached");
    assert_eq!(looks.get(), 3, "idle was asked until it said stop");
    assert_eq!(released.get(), 0, "the extents stayed");
    rig.fill_one_segment(8);
    assert!(rig.storm(1).unwrap().paid(), "the writes are on again");
    rig.restore(8).unwrap();
    assert_eq!(swap_detach(&*rig.pool, &*rig.swap, &|| true, &|| released.set(released.get() + 1)), Ok(()));
}

/// The cipher key does not outlive the area.
/// **Canary** `swap-detach-keeps-key-canary`: only the tag key is wiped.
#[test]
fn detach_wipes_the_cipher() {
    let rig = Rig::<PF>::new(1, SWF);
    let before = rig.swap.borrow().__cipher_probe_for_tests();
    swap_detach(&*rig.pool, &*rig.swap, &|| true, &|| {}).unwrap();
    let after = rig.swap.borrow().__cipher_probe_for_tests();
    let mut zero_key = [0u8; 16];
    azos_crypto::aes::Aes128::new(&[0u8; 16]).encrypt_block(&mut zero_key);
    assert_ne!(before, after);
    assert_eq!(after, zero_key, "the old key is replaced by nothing");
}

/// While the area is held for a suspend nothing reaches the medium: a storm stops, a page-in is told `Busy`, and a release lets both go on.
/// **Canary** `swap-hold-lets-steps-in-canary`: the hold is not looked at by a step.
#[test]
fn held_area_takes_no_step() {
    let rig = Rig::<PF>::new(2, SWF);
    rig.fill_one_segment(10);
    assert!(rig.storm(1).unwrap().paid());
    assert!(swap_hold(&*rig.swap, &|| true), "no step is on the medium");
    let writes = rig.dev.writes.get();
    rig.fill_one_segment(11);
    assert_eq!(rig.storm(1).map(|r| r.segments), Err(SwapError::Busy), "no segment is written while held");
    assert_eq!(rig.restore(10), Err(SwapError::Busy), "a page-in waits");
    assert_eq!(rig.dev.writes.get(), writes, "the medium was not written");
    swap_release(&*rig.swap);
    rig.restore(10).unwrap();
    assert!(rig.storm(1).unwrap().paid(), "released: the writes go on");
}

/// A hold waits for the steps on the medium and gives up when `idle` says so, leaving the area free.
/// **Canary** `swap-hold-no-drain-canary`: the hold does not wait for them.
#[test]
fn hold_waits_for_the_medium() {
    let m = medium();
    let a = area(m);
    let rig = attached(m, a);
    rig.fill_one_segment(7);
    assert!(rig.storm(1).unwrap().paid());
    let waited = Rc::new(Cell::new(0u32));
    let held = Rc::new(RefCell::new(None));
    let (swap, w, h) = (rig.swap.clone(), waited.clone(), held.clone());
    *m.on_discard.borrow_mut() = Some(Box::new(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            swap_hold(&*swap, &|| {
                w.set(w.get() + 1);
                false
            })
        }));
        *h.borrow_mut() = Some(r.ok());
    }));
    rig.restore(7).unwrap();
    assert_eq!(*held.borrow(), Some(Some(false)), "the restore was on the medium: the hold gave up");
    assert_eq!(waited.get(), 1, "and looked once");
    rig.fill_one_segment(8);
    assert!(rig.storm(1).unwrap().paid(), "a hold that gave up holds nothing");
}

/// A page still out is looked for before any step is stopped, so the page-in below, which has to write a segment first, is never refused for a detach that was going to fail.
/// **Canary** `swap-detach-closes-first-canary`: the writing steps stop first and the detach waits for the restore it is inside of.
#[test]
fn detach_looks_before_it_stops() {
    let dev = Flex::new(true, SWF, SWF);
    let rig = Rig::<PT>::on(dev);
    rig.fill_one_segment(10);
    rig.storm(1).unwrap();
    rig.fill_one_segment(20);
    rig.storm(1).unwrap();
    rig.fill_one_segment(11);
    rig.store(12, 0, 12);
    assert_eq!(rig.segments(), 2, "the pool is full: coming back needs a segment written first");
    let waited = Rc::new(Cell::new(false));
    let answer = Rc::new(RefCell::new(None));
    let (pool, swap, w, a) = (rig.pool.clone(), rig.swap.clone(), waited.clone(), answer.clone());
    *dev.on_discard.borrow_mut() = Some(Box::new(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            swap_detach(&*pool, &*swap, &|| {
                w.set(true);
                panic!("the restore is still on the medium");
            }, &|| {})
        }));
        *a.borrow_mut() = Some(r.ok());
    }));
    rig.restore(10).unwrap();
    assert_eq!(*answer.borrow(), Some(Some(Err(DetachError::InUse))), "a page is out: refused at once");
    assert!(!waited.get(), "nothing was stopped, so there was nothing to wait for");
    rig.restore(20).expect("the writes were never stopped: the page comes back");
}

/// A medium whose side grows in two runs and refuses past a size; it notes the length it was told was current.
struct Growing {
    room: u64,
    told: &'static Cell<u64>,
}

impl RunIo for Growing {
    fn disk(&self) -> Option<u32> {
        Some(0)
    }
    const RESIZABLE: bool = true;

    fn write(&self, _lba: u64, _sectors: u32, _buf: &[u8]) -> Result<(), ()> {
        Ok(())
    }
    fn read(&self, _lba: u64, _sectors: u32, _buf: &mut [u8]) -> Result<(), ()> {
        Ok(())
    }
    fn discard(&self, _lba: u64, _sectors: u32) -> Result<(), ()> {
        Ok(())
    }
    fn resize(&self, before: u64, sectors: u64, load: &dyn Fn(&[Run]) -> bool) -> Result<(), ()> {
        self.told.set(before);
        if sectors > self.room {
            return Err(());
        }
        let half = sectors as u32 / 2;
        load(&[run(100, half), run(900, sectors as u32 - half)]).then_some(()).ok_or(())
    }
}

#[test]
fn resize_follows_the_medium() {
    let told: &'static Cell<u64> = Box::leak(Box::new(Cell::new(0)));
    let a: RunsDev<2, Growing> = RunsDev::new(Growing { room: 64, told });
    assert!(a.resizable());
    assert_eq!(a.resize(8), Ok(()));
    assert_eq!(a.sectors(), 8);
    assert_eq!(a.resize(4), Ok(()));
    assert_eq!(a.sectors(), 4);
    assert_eq!(a.resize(128), Err(()), "the medium has no room");
    assert_eq!(a.sectors(), 4, "a refused step leaves the map as it was");
    assert_eq!(told.get(), 4, "the medium is told the length now");
}

#[test]
fn resize_refused_by_the_map() {
    let a: RunsDev<1, Growing> = RunsDev::new(Growing { room: 64, told: Box::leak(Box::new(Cell::new(0))) });
    assert_eq!(a.resize(8), Err(()), "two runs do not fit a map of one");
    assert_eq!(a.sectors(), 0);
    let fixed: Area = RunsDev::new(Raw(medium()));
    assert!(!fixed.resizable(), "fixed extents do not resize");
    assert_eq!(fixed.resize(8), Err(()));
}
