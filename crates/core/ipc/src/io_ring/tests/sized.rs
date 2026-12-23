// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

const N: u32 = 256;

/// A ring's arrays as ring 3 finds them: from the page's `Geometry` and nothing else.
struct User {
    base: *mut u8,
    geo: Geometry,
}

impl User {
    fn of(phys: usize) -> Self {
        // SAFETY: `phys` is this test's live ring.
        Self { base: phys as *mut u8, geo: unsafe { (*(phys as *mut IoRing)).geometry } }
    }
    fn word(&self, off: u32) -> &AtomicU32 {
        // SAFETY: an offset of the ring's own geometry, inside its run.
        unsafe { &*self.base.add(off as usize).cast() }
    }
    fn publish(&self, e: SqEntry) {
        let tail = self.word(self.geo.sq_tail_off).load(Ordering::Acquire);
        let at = self.geo.sq_off + (tail & (self.geo.sq_entries - 1)) * core::mem::size_of::<SqEntry>() as u32;
        // SAFETY: as `word`.
        unsafe { self.base.add(at as usize).cast::<SqEntry>().write(e) };
        self.word(self.geo.sq_tail_off).store(tail.wrapping_add(1), Ordering::Release);
    }
    /// The tags of the completions waiting, taken.
    fn take(&self) -> Vec<u64> {
        let (head, tail) = (self.word(self.geo.cq_head_off), self.word(self.geo.cq_tail_off).load(Ordering::Acquire));
        let from = head.load(Ordering::Acquire);
        let at = |k: u32| self.geo.cq_off + (k & (self.geo.cq_entries - 1)) * core::mem::size_of::<CqEntry>() as u32;
        // SAFETY: as `word`.
        let tags = (0..tail.wrapping_sub(from))
            .map(|k| unsafe { self.base.add(at(from.wrapping_add(k)) as usize).cast::<CqEntry>().read() }.user_data)
            .collect();
        head.store(tail, Ordering::Release);
        tags
    }
}

fn served(n: u32) -> bool {
    n <= azos_limits::IORING_SQ_MAX as u32
}

/// `(slot, page)` of a ring of `N` entries, owned by [`OWNER`].
fn sized_ring() -> (u32, usize) {
    let geo = ring_geometry(N as u64).expect("served");
    let (_, r, phys, _) = io_ring_create_cap_ref(OWNER, &geo).expect("create");
    (LAYOUT.idx(r), phys as usize)
}

/// **A size is a power of two from the default to the ceiling of the build**, and nothing else.
///
/// **Canary.** Drop the power-of-two test of `Geometry::sized`: 48 is laid out.
#[test]
fn odd_ring_sizes_are_refused() {
    let max = azos_limits::IORING_SQ_MAX as u64;
    for bad in [1, 16, 31, 33, 48, 2047, max * 2, 1 << 20, (1 << 32) + 32, u64::MAX] {
        assert_eq!(ring_geometry(bad), None, "{bad} entries");
    }
    for ok in [0, 32] {
        assert_eq!(ring_geometry(ok), Some(RING_GEOMETRY), "{ok}: the one page of the constants");
    }
    for n in (5..=15).map(|b| 1u32 << b).filter(|&n| served(n)) {
        let g = ring_geometry(n as u64).expect("a size this build serves");
        assert!(g.fits(), "{n}: {g:?}");
        assert_eq!((g.sq_entries, g.cq_entries), (n, if n == 32 { 32 } else { 2 * n }));
        assert_eq!(g.map_len as usize % azos_arch::PAGE_SIZE, 0);
    }
}

/// **Every page of a sized ring is charged to its owner and comes back**, through a destroy and
/// through the owner's exit.
///
/// **Canary.** Charge one page in `charge_ring` whatever the size: the first row.
#[test]
fn sized_ring_pages_are_charged() {
    if !served(N) { return; }
    let _g = setup();
    cap_store::reset(OWNER);
    let pages = ring_pages(&ring_geometry(N as u64).unwrap()) as u32;
    assert!(pages > 1);
    let (charged, used) = (azos_sched::shim_charged(OWNER), azos_mm::shim_pages_in_use());
    let (id, _) = sized_ring();
    assert_eq!(azos_sched::shim_charged(OWNER), charged + pages);
    assert_eq!(azos_mm::shim_pages_in_use(), used + pages as usize);
    assert!(io_ring_destroy(id));
    assert_eq!((azos_sched::shim_charged(OWNER), azos_mm::shim_pages_in_use()), (charged, used), "destroyed");
    let _ = sized_ring();
    io_ring_release_all(OWNER);
    assert_eq!((azos_sched::shim_charged(OWNER), azos_mm::shim_pages_in_use()), (charged, used), "the owner's exit");
}

/// **Every page of a ring of any size comes from the ring zone**: the default page, a sized ring and
/// the largest the build serves when the shim pool holds it.
///
/// **Canary.** Take a ring of more than one page with `alloc_contiguous` in `create_core`: the sized rows.
#[test]
fn ring_pages_come_from_zone() {
    let _g = setup();
    cap_store::reset(OWNER);
    let max = azos_limits::IORING_SQ_MAX as u64;
    for n in [0, N as u64, max] {
        let Some(geo) = ring_geometry(n) else { continue };
        let pages = ring_pages(&geo);
        if pages + azos_mm::shim_pages_in_use() > azos_mm::SHIM_PAGES { continue; }
        let zoned = azos_mm::shim_ring_zone_pages();
        let (_, r, _, _) = io_ring_create_cap_ref(OWNER, &geo).expect("create");
        assert_eq!(azos_mm::shim_ring_zone_pages(), zoned + pages, "{n} entries, {pages} pages");
        assert!(io_ring_destroy(LAYOUT.idx(r)));
    }
}

/// **No completion is lost or written outside, whatever is parked and however late the consumer
/// is**: with nobody reading, two full queues run, the third stops, and it goes on once the
/// completions are read. The parked entries keep their slots all along.
///
/// **Canaries.** As many completions as submissions in `Geometry::sized`: the second queue stops. Count
/// no parked entry in `room`: the timers' completions have nowhere to go.
#[test]
fn full_sized_ring_loses_nothing() {
    if !served(N) { return; }
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    cap_store::reset(OWNER);
    NOW_NS.store(100, AOrd::SeqCst);
    let (id, phys) = sized_ring();
    let user = User::of(phys);
    let parked = (RING_MAX_PARKED as u32).min(4);
    for t in 0..parked {
        user.publish(tagged(sqe(OP_TIMER, 500, 0, 0, 0, 0), 0x7000 + t as u64));
    }
    assert_eq!(io_ring_submit(id), 0, "parked");
    let room = 2 * N - parked;
    let mut sent = 0u64;
    for want in [N, room - N] {
        for _ in 0..N.min(want) {
            user.publish(tagged(sqe(OP_NOP, 0, 0, 0, 0, 0), sent));
            sent += 1;
        }
        assert_eq!(io_ring_submit(id), want as i32);
    }
    user.publish(tagged(sqe(OP_NOP, 0, 0, 0, 0, 0), sent));
    assert_eq!(io_ring_submit(id), IO_ERR_CQ_FULL, "the parked entries' slots are not for others");
    NOW_NS.store(500, AOrd::SeqCst);
    assert_eq!(io_ring_submit(id), parked as i32, "the timers complete into the slots they kept");
    let got = user.take();
    let want: Vec<u64> = (0..sent).chain((0..parked).map(|t| 0x7000 + t as u64)).collect();
    assert_eq!(got, want, "in order, each once");
    assert_eq!(io_ring_submit(id), 1);
    assert_eq!(user.take(), vec![sent]);
    assert!(io_ring_destroy(id));
}

/// **The kernel lays the ring out by its own copy of the size**: a page whose `Geometry` ring 3
/// rewrote is run where the kernel put it.
///
/// **Canary.** Build `View::of` from the page's `geometry`: the entry is read from the wrong place.
#[test]
fn rewritten_geometry_is_ignored() {
    if !served(N) { return; }
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    cap_store::reset(OWNER);
    let (id, phys) = sized_ring();
    let user = User::of(phys);
    // SAFETY: this test's live ring page, between passes.
    unsafe { (*(phys as *mut IoRing)).geometry = Geometry { sq_off: 64, cq_off: 1 << 30, sq_entries: 1 << 31, ..user.geo } };
    user.publish(tagged(sqe(OP_NOP, 0, 0, 0, 0, 0), 9));
    assert_eq!(io_ring_submit(id), 1);
    assert_eq!(user.take(), vec![9]);
    assert!(io_ring_destroy(id));
}
