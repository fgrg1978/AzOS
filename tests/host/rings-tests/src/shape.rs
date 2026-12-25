// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a ring handle refuses to be made from.

use azos_rings::region::trace::{region_bytes, region_init, TraceProducer, POLICY_DROP, TS_TIMEBASE};
use azos_rings::region::{
    RingCap, Scatter, ScatterStream, SharedMap, SharedWords, SpscBytes, SpscRing, SpscSlots, SpscStream, MAP_ALIGN, RING_GEOM_CAP,
    RING_GEOM_SLOT_BYTES, RING_SLOTS, SCATTER_MAX,
};
use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

const PAGE: usize = 4096;

#[repr(C, align(64))]
struct Mem([u8; PAGE]);

fn page() -> SharedMap<'static> {
    let mem = Box::leak(Box::new(Mem([0; PAGE])));
    // SAFETY: leaked, and only the atomics and the rings of one test touch it.
    unsafe { SharedMap::from_mapping(mem.0.as_mut_ptr() as usize, PAGE) }.unwrap()
}

fn cut(len: usize) -> SharedMap<'static> {
    page().part(0, len).unwrap()
}

/// Only its answer is used: nothing is made from a map at `base`.
fn taken(base: usize, len: usize) -> bool {
    // SAFETY: the map is dropped here, so nothing is read or written there.
    unsafe { SharedMap::from_mapping(base, len) }.is_some()
}

#[test]
fn map_refuses_a_bad_base() {
    assert!(taken(PAGE, PAGE), "the control");
    assert!(!taken(0, PAGE), "null");
    for off in [1, 4, 8, MAP_ALIGN / 2] {
        assert!(!taken(PAGE + off, PAGE), "{off} past a line");
    }
}

#[test]
fn map_refuses_address_wrap() {
    let last = usize::MAX - (MAP_ALIGN - 1);
    assert!(taken(last, MAP_ALIGN - 1), "the control");
    assert!(!taken(last, 2 * MAP_ALIGN));
}

#[test]
fn part_stays_inside_its_map() {
    let map = page();
    let half = map.part(PAGE / 2, PAGE / 2).expect("the second half");
    assert_eq!((half.base(), half.len()), (map.base() + PAGE / 2, PAGE / 2));
    assert!(map.part(PAGE / 2, PAGE / 2 + 1).is_none(), "a byte past the end");
    assert!(map.part(MAP_ALIGN, usize::MAX).is_none(), "the end wraps");
    assert!(map.part(8, 64).is_none(), "not on a line");
}

#[test]
fn words_need_their_whole_length() {
    let whole: Option<SharedWords<'_, 128>> = cut(128).words();
    whole.expect("the control").word::<AtomicU32, 124>().store(1, Ordering::Relaxed);
    let short: Option<SharedWords<'_, 128>> = cut(127).words();
    assert!(short.is_none());
    let at = |off| -> Option<SharedWords<'_, 64>> { cut(128).words_at(off) };
    assert!(at(64).is_some() && at(8).is_some());
    for off in [4, 65, 72, 136, usize::MAX & !7] {
        assert!(at(off).is_none(), "64 bytes from {off}");
    }
}

/// Mutants `ring-cells-past-map` and `ring-cells-misaligned`.
#[test]
fn cells_stay_inside_their_map() {
    let map = cut(128);
    let last = map.cells::<AtomicU32>(120, 2).expect("the control");
    last[1].store(7, Ordering::Relaxed);
    let head: SharedWords<'_, 128> = map.words().unwrap();
    assert_eq!(head.word::<AtomicU32, 124>().load(Ordering::Relaxed), 7);
    assert!(map.cells::<AtomicU32>(120, 3).is_none(), "a word past the end");
    assert!(map.cells::<AtomicU32>(2, 1).is_none(), "off its words");
    assert!(map.cells::<AtomicU8>(0, usize::MAX).is_none() && map.cells::<AtomicU32>(8, usize::MAX / 4).is_none(), "the end wraps");
}

/// Rings of 2 slots of one word, a line apart from the second line.
#[test]
fn ring_index_is_checked() {
    const STRIDE: usize = 320;
    let lines: SharedWords<'_, { 64 + 3 * STRIDE }> = page().words().unwrap();
    let ring = |i| lines.slots::<1, 64, STRIDE, 3, 2>(i);
    assert_eq!((ring(0).base(), ring(2).base(), ring(2).cap()), (lines.base() + 64, lines.base() + 64 + 2 * STRIDE, 2));
    assert!(std::panic::catch_unwind(|| ring(3)).is_err(), "a fourth ring");
}

#[test]
fn largest_ring_fits_its_memory() {
    let most = |len| RingCap::largest(len, 32).map(RingCap::get);
    assert_eq!([most(RING_SLOTS + 64), most(RING_SLOTS + 127), most(RING_SLOTS + 128), most(PAGE)], [Some(2), Some(2), Some(4), Some(64)]);
    assert_eq!([most(0), most(RING_SLOTS), most(RING_SLOTS + 63)], [None; 3]);
    for len in [RING_SLOTS + 64, PAGE] {
        assert!(SpscSlots::<4>::with_cap(cut(len), RingCap::largest(len, 32).unwrap()).is_some());
    }
}

#[test]
fn scatter_ring_stays_inside_frames() {
    let frames = [page().base(), page().base()];
    // SAFETY: two leaked pages that only this test's ring touches.
    let of = |page: usize, frames: &[usize]| unsafe { Scatter::new(page, frames) };
    let two = of(PAGE, &frames).expect("the control");
    assert!(ScatterStream::new(two, 4096).is_some());
    assert!(ScatterStream::new(two, 8192).is_none(), "the header takes room");
    assert!(ScatterStream::new(two, 3).is_none());
    assert!(of(PAGE, &[]).is_none() && of(PAGE, &[0]).is_none() && of(3000, &frames).is_none());
    assert!(of(PAGE, &[frames[0]; SCATTER_MAX + 1]).is_none());
}

#[test]
fn ring_refuses_a_bad_shape() {
    for cap in [0, 3, 12, u32::MAX] {
        assert!(SpscRing::new(page(), cap).is_none(), "{cap} slots");
        assert!(SpscSlots::<4>::new(page(), cap).is_none(), "{cap} slots of 4 words");
        assert!(SpscStream::new(page(), cap).is_none(), "{cap} bytes");
    }
    let (ring, slots, stream) = (SpscRing::bytes(8), SpscSlots::<4>::bytes(8), SpscStream::bytes(16));
    assert_eq!((ring, slots, stream), (RING_SLOTS + 64, RING_SLOTS + 256, RING_SLOTS + 16));
    assert!(SpscRing::new(cut(ring), 8).is_some() && SpscRing::new(cut(ring - 1), 8).is_none());
    assert!(SpscSlots::<4>::new(cut(slots), 8).is_some() && SpscSlots::<4>::new(cut(slots - 1), 8).is_none());
    assert!(SpscStream::new(cut(stream), 16).is_some() && SpscStream::new(cut(stream - 1), 16).is_none());
}

#[test]
fn bytes_ring_refuses_bad_slots() {
    assert!(SpscBytes::new(page(), 4, 64).is_some(), "the control");
    assert!(SpscBytes::new(page(), 3, 64).is_none(), "3 slots");
    assert!(SpscBytes::new(page(), 4, 60).is_none(), "a slot header off its words");
    for slot in [0, 8, 16] {
        assert!(SpscBytes::new(page(), 4, slot).is_none(), "no room for a payload in {slot}");
    }
    let bytes = SpscBytes::bytes(4, 64);
    assert!(SpscBytes::new(cut(bytes), 4, 64).is_some() && SpscBytes::new(cut(bytes - 1), 4, 64).is_none());
}

/// The other side writes the header, so its numbers pass the same checks.
#[test]
fn bytes_header_is_not_trusted() {
    let map = page();
    let head: SharedWords<'_, RING_SLOTS> = map.words().unwrap();
    let says = |cap: u32, slot: u32| {
        head.word::<AtomicU32, RING_GEOM_CAP>().store(cap, Ordering::Relaxed);
        head.word::<AtomicU32, RING_GEOM_SLOT_BYTES>().store(slot, Ordering::Relaxed);
        SpscBytes::from_header(map).map(|r| (r.cap(), r.slot_bytes()))
    };
    assert_eq!(says(4, 64), Some((4, 64)));
    for (cap, slot) in [(0, 64), (3, 64), (4, 0), (4, 60), (4, 16), (64, 64), (1 << 31, u32::MAX - 7)] {
        assert_eq!(says(cap, slot), None, "{cap} slots of {slot}");
    }
}

#[test]
fn trace_ring_stays_inside_map() {
    let bytes = region_bytes(2, 4);
    assert!(TraceProducer::attach(cut(bytes), 1, 4).is_some(), "the control");
    assert!(TraceProducer::attach(cut(bytes), 2, 4).is_none(), "a third ring");
    assert!(TraceProducer::attach(cut(bytes - 1), 1, 4).is_none(), "a byte short");
    assert!(TraceProducer::attach(cut(bytes), 0, 3).is_none(), "3 entries");
}

#[test]
#[should_panic(expected = "past its mapping")]
fn trace_init_refuses_short_map() {
    region_init(cut(region_bytes(2, 4) - 1), 2, 4, POLICY_DROP, 1, TS_TIMEBASE, 0);
}
