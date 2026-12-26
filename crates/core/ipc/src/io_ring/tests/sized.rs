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
    host_needs!(served(N), "CONFIG_IORING_SQ_MAX=256");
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
    host_needs!(served(N), "CONFIG_IORING_SQ_MAX=256");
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
    host_needs!(served(N), "CONFIG_IORING_SQ_MAX=256");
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

const FILE: u32 = 0x11;
/// The task that runs the worker's passes.
const WK: u32 = 77;
/// Entries of the long ring: three turns.
const LONG: u32 = 3 * TURN;

/// The one-page ring whose owner hands a file entry off while the first entry of the long ring runs.
static ARRIVES: Mutex<Option<(u32, usize)>> = Mutex::new(None);

fn hook_other_arrives(o: u32, c: u64, p: azos_abi::fs::Place, w: bool, b: SharedWindow<'_>) -> OpResult {
    let ring = ARRIVES.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some((id, phys)) = ring {
        azos_sched::shim_set_current(OTHER, 0);
        // SAFETY: `phys` is this test's live ring, and no pass is on it.
        unsafe { queue(phys, sqe(OP_FILE_WRITE, FILE, 0, 8, 0, 0)) };
        assert_eq!(io_ring_submit(id), 0, "the entry is the worker's");
        azos_sched::shim_set_current(WK, 0);
    }
    hook_file_io(o, c, p, w, b)
}

/// A ring of [`OWNER`] with [`LONG`] file writes handed to the worker: `(slot, its page as ring 3 sees it)`.
fn long_ring() -> (u32, User) {
    cap_store::reset(OWNER);
    azos_sched::shim_set_current(OWNER, 0);
    let (id, phys) = sized_ring();
    let user = User::of(phys);
    for k in 0..LONG {
        user.publish(tagged(sqe(OP_FILE_WRITE, FILE, 0, 8, 0, 0), k as u64));
    }
    MAY_BLOCK.store(false, AOrd::SeqCst);
    assert_eq!(io_ring_submit(id), 0, "the entries are the worker's");
    (id, user)
}

/// Where in what the worker ran the first entry of [`OTHER`] was.
fn turn_of_other() -> Option<usize> {
    io_seen().iter().position(|e| e.0 == OTHER)
}

/// **A long ring keeps the worker from another one for one turn**: from a more urgent owner's, and from an equal's, which has had
/// fewer turns. Nothing of the long ring is lost or run twice.
///
/// Mutants `ring-worker-runs-it-all`, `ring-worker-turn-forgets`, `ring-worker-turn-by-slot`.
#[test]
fn long_ring_gives_way() {
    static OPS: IoRingOps = IoRingOps { file_io: hook_other_arrives, ..TEST_OPS };
    host_needs!(served(N) && LONG <= N, "CONFIG_IORING_SQ_MAX=256");
    for urge in [1, crate::lend::NONE] {
        let _g = setup();
        io_ring_register_ops(&OPS);
        crate::lend::fake::install();
        let (_, user) = long_ring();
        crate::lend::fake::set_slot_urge(OTHER as usize, urge);
        azos_sched::shim_set_current(OTHER, 0);
        *ARRIVES.lock().unwrap() = Some(io_ring_create(OTHER as usize).unwrap());
        azos_sched::shim_set_current(WK, 0);
        assert_eq!(io_ring_worker_pass(), 2, "urge {urge}: two rings");
        assert_eq!(turn_of_other(), Some(TURN as usize), "urge {urge}: the other ring waited for the long one");
        assert_eq!(user.take(), (0..LONG as u64).collect::<Vec<_>>(), "urge {urge}");
        assert_eq!(crate::lend::fake::live(), 0, "urge {urge}: a lend outlived the ring's last turn");
    }
}

/// The long ring, and how many more entries its owner submits, one as each of its entries runs.
static GROWS: Mutex<Option<(u32, usize, u32)>> = Mutex::new(None);

fn hook_long_grows(o: u32, c: u64, p: azos_abi::fs::Place, w: bool, b: SharedWindow<'_>) -> OpResult {
    if let Some((id, phys, more)) = GROWS.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        if o == OWNER && *more > 0 {
            *more -= 1;
            User::of(*phys).publish(tagged(sqe(OP_FILE_WRITE, FILE, 0, 8, 0, 0), 0x9000));
            assert_eq!(io_ring_submit_ref(OWNER, io_ring_ref(*id).expect("live")), Ok(0), "the ring is in the worker's hands");
        }
    }
    hook_file_io(o, c, p, w, b)
}

/// **An urgent owner that submits without end holds the worker for what it owed when the sweep came to it.** The rest is owed to
/// the next sweep, after the fair owner's ring.
///
/// Mutants `ring-worker-goal-moves`, `ring-worker-drops-later-debt`.
#[test]
fn growing_ring_ends_its_sweep() {
    static OPS: IoRingOps = IoRingOps { file_io: hook_long_grows, ..TEST_OPS };
    host_needs!(served(N) && LONG <= N, "CONFIG_IORING_SQ_MAX=256");
    for more in [10, LONG] {
        let _g = setup();
        io_ring_register_ops(&OPS);
        crate::lend::fake::install();
        crate::lend::fake::set_slot_urge(OWNER as usize, 1);
        let (id, user) = long_ring();
        let phys = user.base as usize;
        azos_sched::shim_set_current(OTHER, 0);
        let (other, page) = io_ring_create(OTHER as usize).unwrap();
        // SAFETY: `page` is this test's live ring, and no pass is on it.
        unsafe { queue(page, sqe(OP_FILE_WRITE, FILE, 0, 8, 0, 0)) };
        assert_eq!(io_ring_submit(other), 0);
        *GROWS.lock().unwrap() = Some((id, phys, more));
        azos_sched::shim_set_current(WK, 0);
        assert_eq!(handoff_sweep(&OPS), 2);
        assert_eq!(turn_of_other(), Some(LONG as usize), "{more} more: the growing ring kept the sweep");
        assert!(HANDOFF[id as usize].load(AOrd::SeqCst), "{more} more: what came later was dropped");
        assert_eq!(handoff_sweep(&OPS), 1);
        assert_eq!(user.take().len() as u32, LONG + more, "{more} more: each entry ran once");
        *GROWS.lock().unwrap() = None;
    }
}
