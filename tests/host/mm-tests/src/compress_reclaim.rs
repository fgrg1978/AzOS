// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::budget::{watermarks_for, NoStorm, PageBudget, StormOutcome, StormRecord};
use super::zpool::{begin_global_storm, drive, fill_page, Backing, Codec, Error, Fetched, Packed, Pool, Reclaimee};
use azos_arch_api::PAGE_SIZE;

const HIGH: u32 = 85;
const LOW: u32 = 65;

struct Heap;

impl Backing for Heap {
    fn alloc(&self, bytes: usize) -> Option<&'static mut [u8]> {
        Some(super::zpool_rows::segment(bytes))
    }
    fn free(&self, seg: &'static mut [u8]) {
        super::zpool_rows::drop_segment(seg);
    }
}

const SEG: usize = 4 * PAGE_SIZE;
/// 64 pages, 4 segments of 4 frames, one Domain slot.
type Roomy = Pool<Heap, 64, 128, 4, 2, SEG, 0>;
/// Four pages: the fifth store finds no room.
type Four = Pool<Heap, 4, 8, 4, 2, SEG, 0>;

const KEY: [u8; 16] = *b"reclaim test key";
const OWN: usize = 1;
const OBJ: u64 = 0x0100_0007;
const P: u32 = PAGE_SIZE as u32;

/// A storm for the Domain's own charge, opened and run as the kernel's pager does.
pub(super) fn run_storm<R: Reclaimee>(
    b: &PageBudget, r: &mut R, locked: bool, rt_hart: bool, max_steps: u32, page_bytes: u32,
) -> Result<StormRecord, NoStorm> {
    b.storm_begin(locked, rt_hart)?;
    drive(b, r, max_steps, u32::MAX, page_bytes)
}

/// The same for system-wide pressure.
fn run_global_storm<R: Reclaimee>(
    b: &PageBudget, r: &mut R, locked: bool, rt_hart: bool, quota: u32, max_steps: u32, page_bytes: u32,
) -> Result<StormRecord, NoStorm> {
    begin_global_storm(b, locked, rt_hart, page_bytes)?;
    drive(b, r, max_steps, quota, page_bytes)
}

fn compressible(seed: u32) -> Vec<u8> {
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

fn noise(seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..PAGE_SIZE)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn budget(limit: u32, low: u32, high: u32, used: u32) -> PageBudget {
    let b = PageBudget::new();
    b.set_limit(limit);
    b.set_watermarks(low, high);
    assert!(b.charge(used));
    b
}

struct Model<Z: PoolOps> {
    pool: Z,
    codec: Codec,
    pages: Vec<Option<Vec<u8>>>,
    /// A page whose mapping cannot be removed (pinned or sealed).
    busy: Vec<bool>,
    hand: usize,
    unmapped: Vec<usize>,
    freed: Vec<usize>,
    kept: Vec<usize>,
}

trait PoolOps {
    fn put(&mut self, pg: u64, packed: Packed, ct: &[u8]) -> Result<u32, Error>;
    fn get(&self, pg: u64, out: &mut [u8]) -> Option<(Fetched, u32)>;
    fn drop_copy(&mut self, pg: u64, gen: u32) -> bool;
    fn held(&self) -> usize;
}

macro_rules! pool_ops {
    ($t:ty) => {
        impl PoolOps for $t {
            fn put(&mut self, pg: u64, packed: Packed, ct: &[u8]) -> Result<u32, Error> {
                match packed {
                    Packed::Fill(w) => self.insert_fill(OWN, OBJ, pg, w).map(|()| 0),
                    Packed::Blob { len, nonce } => {
                        self.insert_blob(OWN, OBJ, pg, nonce, &ct[..len]).map(|()| len as u32 + 8)
                    }
                    Packed::Skip => Err(Error::Incompressible),
                }
            }
            fn get(&self, pg: u64, out: &mut [u8]) -> Option<(Fetched, u32)> {
                self.fetch(OBJ, pg, out)
            }
            fn drop_copy(&mut self, pg: u64, gen: u32) -> bool {
                self.remove_if(OBJ, pg, gen)
            }
            fn held(&self) -> usize {
                self.len()
            }
        }
    };
}
pool_ops!(Roomy);
pool_ops!(Four);

impl<Z: PoolOps> Model<Z> {
    fn new(pool: Z, pages: Vec<Vec<u8>>) -> Self {
        let n = pages.len();
        Model {
            pool,
            codec: Codec::new(&KEY, 75),
            pages: pages.into_iter().map(Some).collect(),
            busy: vec![false; n],
            hand: 0,
            unmapped: vec![],
            freed: vec![],
            kept: vec![],
        }
    }

    fn resident(&self) -> u32 {
        self.pages.iter().filter(|p| p.is_some()).count() as u32
    }

    fn fault(&mut self, b: &PageBudget, i: usize) -> Vec<u8> {
        let mut ct = vec![0u8; PAGE_SIZE];
        let mut page = vec![0u8; PAGE_SIZE];
        let (what, gen) = self.pool.get(i as u64, &mut ct).expect("the page is in the pool");
        match what {
            Fetched::Fill(w) => fill_page(w, &mut page),
            Fetched::Blob { len, nonce } => self.codec.unpack(nonce, len, &mut ct, &mut page).unwrap(),
        }
        assert!(self.pool.drop_copy(i as u64, gen));
        b.charge_restore(1);
        self.pages[i] = Some(page.clone());
        page
    }
}

impl<Z: PoolOps> Reclaimee for Model<Z> {
    type Victim = usize;

    fn next(&mut self) -> Option<usize> {
        while self.hand < self.pages.len() {
            let i = self.hand;
            self.hand += 1;
            if self.pages[i].is_some() {
                return Some(i);
            }
        }
        self.hand = 0;
        None
    }

    fn unmap(&mut self, v: usize) -> bool {
        if self.busy[v] {
            return false;
        }
        self.unmapped.push(v);
        true
    }

    fn store(&mut self, v: usize) -> Result<u32, Error> {
        let mut scratch = vec![0u8; PAGE_SIZE];
        let packed = self.codec.pack(self.pages[v].as_ref().unwrap(), &mut scratch)?;
        self.pool.put(v as u64, packed, &scratch)
    }

    fn free(&mut self, v: usize) {
        self.pages[v] = None;
        self.freed.push(v);
    }

    fn keep(&mut self, v: usize) {
        self.kept.push(v);
    }
}

fn roomy(n: usize) -> Model<Roomy> {
    Model::new(Roomy::new(Heap), (0..n).map(|i| compressible(i as u32)).collect())
}

#[test]
fn crossing_high_reclaims_down_to_low_and_no_further() {
    let b = budget(20, 10, 16, 17);
    let mut m = roomy(17);
    assert!(b.over_high());
    let rec = run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    assert_eq!(b.used(), 10, "down to low");
    assert_eq!(rec.pages, 7);
    assert_eq!(rec.bytes_in, 7 * PAGE_SIZE as u64);
    assert!(rec.bytes_out > 0 && rec.bytes_out < rec.bytes_in, "the pool holds them smaller: {}", rec.bytes_out);
    assert!(rec.paid());
    assert_eq!(rec.fields(), [7, 7 * PAGE_SIZE as u64, rec.bytes_out]);
    assert_eq!(m.resident(), 10);
    assert_eq!(m.pool.held(), 7);
    assert_eq!(m.freed.len(), 7);
    assert!(!b.over_high());
    // Below high now: the next trigger finds nothing to do.
    assert_eq!(run_storm(&b, &mut m, false, false, 1000, P), Err(NoStorm::BelowHigh));
}

#[test]
fn victims_go_in_the_order_the_source_offers_them() {
    let b = budget(20, 10, 16, 17);
    let mut m = roomy(17);
    run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    assert_eq!(m.freed, vec![0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(m.unmapped, m.freed, "each stored page was unmapped first, and only those");
}

#[test]
fn a_domain_below_high_or_without_a_limit_is_left_alone() {
    let unlimited = PageBudget::new();
    assert!(unlimited.charge(1_000_000));
    assert!(!unlimited.over_high());
    let mut m = roomy(8);
    assert_eq!(run_storm(&unlimited, &mut m, false, false, 1000, P), Err(NoStorm::BelowHigh));
    let below = budget(20, 10, 16, 15);
    assert_eq!(run_storm(&below, &mut m, false, false, 1000, P), Err(NoStorm::BelowHigh));
    assert!(m.unmapped.is_empty() && m.pool.held() == 0);
    assert_eq!(watermarks_for(0, HIGH, LOW), (0, 0));
}

#[test]
fn a_locked_domain_and_an_rt_hart_are_never_reclaimed() {
    let b = budget(20, 10, 16, 18);
    let mut m = roomy(18);
    assert_eq!(run_storm(&b, &mut m, true, false, 1000, P), Err(NoStorm::Locked));
    assert_eq!(run_storm(&b, &mut m, false, true, 1000, P), Err(NoStorm::RtHart));
    assert_eq!(run_storm(&b, &mut m, true, true, 1000, P), Err(NoStorm::Locked));
    assert_eq!(b.used(), 18);
    assert!(m.unmapped.is_empty() && m.freed.is_empty() && m.pool.held() == 0);
    // A refusal opens no storm: the gate being open later is not `Busy`.
    assert_eq!(run_storm(&b, &mut m, false, false, 1000, P).unwrap().pages, 8);
}

/// Mutant `storms-not-held`.
#[test]
fn held_domain_opens_no_storm() {
    let b = budget(20, 10, 16, 17);
    let hold = b.hold_storms().expect("no storm is open");
    assert_eq!(b.storm_begin(false, false), Err(NoStorm::Busy));
    assert_eq!(b.storm_begin_global(false, false), Err(NoStorm::Busy));
    assert!(b.storm_end(P).is_none() && b.hold_storms().is_none());
    drop(hold);
    assert_eq!(b.storm_begin(false, false), Ok(()));
    assert!(b.hold_storms().is_none(), "one is open");
    assert!(b.storm_end(P).is_some() && b.hold_storms().is_some());
}

#[test]
fn a_storm_answers_one_record_and_one_storm_runs_at_a_time() {
    let b = budget(20, 10, 16, 17);
    assert_eq!(b.storm_end(P), None, "no storm open");
    assert_eq!(b.storm_begin(false, false), Ok(()));
    assert_eq!(b.storm_begin(false, false), Err(NoStorm::Busy));
    assert_eq!(b.reclaim_target(), 7);
    b.storm_note_stored(100);
    b.storm_note_stored(0);
    b.storm_note_stored(50);
    let rec = b.storm_end(P).unwrap();
    assert_eq!((rec.pages, rec.bytes_out), (3, 150));
    assert_eq!(b.storm_end(P), None, "the record is answered once");
    assert_eq!(b.reclaim_target(), 0, "no storm, no target");
    assert_eq!(b.used(), 14);

    // Two storms through the loop, two records, the second not including the first.
    let b = budget(20, 10, 16, 17);
    let mut m = roomy(17);
    let first = run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    for _ in 0..8 {
        assert!(b.charge(1));
    }
    let more = (0..8).map(|i| compressible(100 + i)).collect::<Vec<_>>();
    let base = m.pages.len();
    m.pages.extend(more.into_iter().map(Some));
    m.busy.resize(base + 8, false);
    let second = run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    assert_eq!(first.pages, 7);
    assert_eq!(second.pages, 8, "18 down to 10: the first storm's seven are not counted again");
    assert_ne!(first.bytes_out, 0);
    assert_eq!(b.used(), 10);
}

#[test]
fn a_new_storm_never_takes_the_closing_storms_counters() {
    use std::sync::atomic::{AtomicU32, Ordering};
    const ROUNDS: u32 = 200_000;
    let b = budget(1000, 10, 16, 17);
    let bad = AtomicU32::new(0);
    let done = AtomicU32::new(0);
    let start = std::sync::Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                start.wait();
                let mut mine = 0;
                while mine < ROUNDS {
                    if b.storm_begin(false, false).is_err() {
                        std::hint::spin_loop();
                        continue;
                    }
                    for _ in 0..3 {
                        b.storm_note_stored(10);
                    }
                    // The charge goes back BEFORE the close, so the Domain is over
                    // `high` the instant the flag drops and the next storm can open
                    // inside the closing call's window.
                    b.charge_restore(3);
                    let rec = b.storm_end(P).unwrap();
                    if rec.fields() != [3, 3 * u64::from(P), 30] {
                        bad.fetch_add(1, Ordering::Relaxed);
                    }
                    mine += 1;
                    done.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    assert_eq!(done.load(Ordering::Relaxed), 4 * ROUNDS);
    assert_eq!(bad.load(Ordering::Relaxed), 0, "a record took another storm's pages");
    assert_eq!(b.storm_end(P), None);
    assert_eq!(b.used(), 17);
}

#[test]
fn incompressible_pages_are_kept_and_the_storm_goes_on() {
    let b = budget(20, 10, 16, 17);
    let mut m = Model::new(Roomy::new(Heap), (0..17).map(|i| noise(i as u64 + 1)).collect());
    let rec = run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    assert_eq!(rec.pages, 0);
    assert!(!rec.paid());
    assert_eq!(rec.outcome(), StormOutcome::Refused);
    assert_eq!(rec.fields(), [0, 0, 0]);
    assert_eq!(b.used(), 17, "nothing was freed, nothing is owed back");
    assert_eq!(m.kept.len(), 17, "it went through every page before giving up");
    assert_eq!(m.unmapped.len(), 17);
    assert!(m.freed.is_empty() && m.pool.held() == 0);
    assert_eq!(m.resident(), 17);
}

/// A mix: the incompressible ones are skipped and the compressible ones still
/// bring the charge down to low.
#[test]
fn skipping_an_incompressible_page_does_not_cost_the_target() {
    let b = budget(20, 10, 16, 17);
    let mut pages: Vec<Vec<u8>> = (0..17).map(|i| compressible(i)).collect();
    for i in [1, 4, 5] {
        pages[i] = noise(i as u64 + 9);
    }
    let mut m = Model::new(Roomy::new(Heap), pages);
    let rec = run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    assert_eq!(b.used(), 10);
    assert_eq!(rec.pages, 7);
    assert_eq!(m.kept, vec![1, 4, 5]);
    assert_eq!(m.freed, vec![0, 2, 3, 6, 7, 8, 9]);
}

/// When the pool has no room the storm stops: every later page would be
/// unmapped (a shoot-down on every hart) for the same answer.
/// A storm that reached no page is not a refusal, whatever kept it from one: a
/// source with nothing to offer, or pages whose mapping cannot be removed.
/// **Canary.** Answer `Refused` for no pages in `StormRecord::outcome`: red.
#[test]
fn a_storm_with_no_candidate_is_not_a_refusal() {
    let b = budget(20, 10, 16, 17);
    let mut m = Model::new(Roomy::new(Heap), Vec::new());
    let rec = run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    assert_eq!((rec.pages, rec.outcome()), (0, StormOutcome::NoCandidate));
    let mut m = Model::new(Roomy::new(Heap), (0..17).map(compressible).collect());
    m.busy.iter_mut().for_each(|b| *b = true);
    let rec = run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    assert_eq!((rec.pages, rec.outcome()), (0, StormOutcome::NoCandidate));
}

/// A candidate the pool has no room for is a refusal though nothing compressed
/// badly: the quota's "no" stays a `Refuse`.
/// **Canary.** Drop `refused = true` in `drive`: this row and
/// `incompressible_pages_are_kept_and_the_storm_goes_on` red.
#[test]
fn a_pool_with_no_room_is_a_refusal() {
    let b = budget(20, 5, 16, 17);
    let mut m = Model::new(Four::new(Heap), (0..17).map(compressible).collect());
    let filled = run_storm(&b, &mut m, false, false, 4, P).unwrap();
    assert_eq!(filled.pages, 4);
    assert!(b.charge(4), "back over the high watermark");
    let rec = run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    assert_eq!((rec.pages, rec.full, rec.outcome()), (0, true, StormOutcome::Refused));
}

#[test]
fn a_full_pool_ends_the_storm_early() {
    let b = budget(20, 5, 16, 17);
    let mut m = Model::new(Four::new(Heap), (0..17).map(|i| compressible(i)).collect());
    let rec = run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    assert_eq!(rec.pages, 4, "the pool holds four");
    assert_eq!(rec.outcome(), StormOutcome::Paid);
    assert_eq!(b.used(), 13);
    assert_eq!(m.unmapped.len(), 5, "the fifth was unmapped, refused, kept: and the storm stopped there");
    assert_eq!(m.kept, vec![4]);
}

/// The pass writes a segment when a storm ends for want of room and asks for
/// compression again. The charge may be under `high` by then and is still over
/// `low`, where a Domain told `warning` waits to be told `normal`: the storm
/// goes on. One that freed nothing does not ask again below `high`.
#[test]
fn a_storm_cut_short_by_a_full_pool_goes_on_below_high() {
    let b = budget(20, 5, 16, 17);
    let mut m = Model::new(Four::new(Heap), (0..17).map(|i| compressible(i)).collect());
    let rec = run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    assert!(rec.full && b.used() < 16 && b.used() > 5, "the storm stops between the marks");
    assert!(b.over_high(), "the rest of the storm is still due");
    assert!(b.storm_begin(false, false).is_ok());
    assert_eq!(b.storm_end(P).map(|r| r.pages), Some(0));
    b.storm_cut_short(false);
    assert!(!b.over_high(), "a storm that freed nothing leaves it to the high mark");
}

/// A Domain that sits over its high mark with nothing a pass took asks the poll for none until its charge, its mark or its
/// pages' aging moves. Canary `reclaim-dry-ignored-canary`: it asks every poll.
#[test]
fn dry_domain_waits_for_change() {
    let b = budget(20, 5, 16, 17);
    assert!(b.wants_pass(), "over high and never found dry");
    b.note_dry();
    assert!(b.over_high() && !b.wants_pass(), "dry at the same charge, mark and aging");
    b.note_aged(7);
    assert!(b.wants_pass(), "aged since: its pages may be cold now");
    b.note_dry();
    assert!(b.charge(1));
    assert!(b.wants_pass(), "charged since");
    b.note_dry();
    b.set_watermarks(5, 15);
    assert!(b.wants_pass(), "a new mark");
    b.note_dry();
    b.set_limit(20);
    b.set_watermarks(5, 15);
    assert!(b.wants_pass(), "a limit declared again forgets the dry pass");
}

/// Passes in ten seconds of polls for a Domain that sits at its mark with nothing to give: one for each aging, not one for each poll.
#[test]
fn dry_domain_pays_per_aging() {
    const POLL: usize = azos_limits::MM_RECLAIM_POLL_MS as usize;
    const AGING: u64 = azos_limits::MM_AGING_INTERVAL_MS as u64;
    let b = budget(20, 5, 16, 17);
    let mut passes = 0;
    for now in (1..=10_000).step_by(POLL) {
        if b.aging_due(now, AGING) {
            b.note_aged(now);
        }
        if b.wants_pass() {
            passes += 1;
            b.note_dry();
        }
    }
    let agings = 10_000u64.div_ceil(AGING.max(POLL as u64));
    assert!((1..=agings).contains(&passes), "{passes} passes for {agings} agings");
}

/// A page whose mapping cannot be removed is passed over; the storm moves to
/// the next one.
#[test]
fn a_busy_page_is_passed_over() {
    let b = budget(20, 10, 16, 17);
    let mut m = roomy(17);
    m.busy[0] = true;
    m.busy[2] = true;
    let rec = run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    assert_eq!(rec.pages, 7);
    assert_eq!(m.freed, vec![1, 3, 4, 5, 6, 7, 8]);
    assert!(m.pages[0].is_some() && m.pages[2].is_some());
    assert!(m.kept.is_empty(), "never unmapped, so nothing to map again");
}

/// With fewer victims than the target the storm takes what there is and says
/// so; the charge stays over `low`.
#[test]
fn a_source_with_nothing_left_ends_the_storm_short_of_low() {
    let b = budget(20, 10, 16, 17);
    let mut m = roomy(17);
    for i in 0..13 {
        m.busy[i] = true;
    }
    let rec = run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    assert_eq!(rec.pages, 4);
    assert_eq!(b.used(), 13);
}

/// A storm holds its hart for a bounded number of candidates.
#[test]
fn max_steps_bounds_a_storm() {
    let b = budget(20, 10, 16, 17);
    let mut m = roomy(17);
    let rec = run_storm(&b, &mut m, false, false, 3, P).unwrap();
    assert_eq!(rec.pages, 3);
    assert_eq!(b.used(), 14);
    // 14 is below high: the bounded storm left the Domain out of pressure.
    assert_eq!(run_storm(&b, &mut m, false, false, 3, P), Err(NoStorm::BelowHigh));
}

/// The fault after a reclaim gets the page back byte for byte, drops the
/// pool's copy, and the page is charged again. Same-filled pages (zero) are
/// among them and cost the pool nothing.
#[test]
fn restore_on_fault_after_reclaim_returns_the_page() {
    let b = budget(20, 10, 16, 17);
    let mut originals: Vec<Vec<u8>> = (0..17).map(|i| compressible(i)).collect();
    originals[2] = vec![0u8; PAGE_SIZE];
    originals[5] = vec![0xA5u8; PAGE_SIZE];
    let mut m = Model::new(Roomy::new(Heap), originals.clone());
    let rec = run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    assert_eq!(rec.pages, 7);
    assert_eq!(m.pool.held(), 7);
    for i in 0..7 {
        assert!(m.pages[i].is_none());
    }
    let used = b.used();
    for i in 0..7 {
        let back = m.fault(&b, i);
        assert!(back == originals[i], "page {i} comes back as it was");
    }
    assert_eq!(m.pool.held(), 0, "each restore dropped its copy");
    assert_eq!(b.used(), used + 7, "and charged its frame");
    assert_eq!(m.resident(), 17);
}

/// A restore cannot be refused: the Domain used the headroom the storm made,
/// so the page's frame takes it past its limit. The charge says so (Critical),
/// the peak follows, an ordinary charge is refused, and the next storm brings
/// the Domain back down.
#[test]
fn a_restore_charges_the_page_again_and_may_overshoot() {
    let b = budget(20, 10, 16, 17);
    let mut m = roomy(17);
    run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    assert_eq!(b.used(), 10);
    assert!(b.charge(10), "the headroom the storm made");
    assert_eq!(b.used(), 20);
    assert!(!b.charge(1));
    m.fault(&b, 0);
    m.fault(&b, 1);
    assert_eq!(b.used(), 22, "over the limit by the two restored frames");
    assert_eq!(b.peak(), 22);
    assert!(b.used() > b.limit());
    assert!(!b.charge(1));
    // Over high: the next storm runs. The hand is at page 7, so its pass takes
    // the ten pages from there on and ends; 12 is under high, and the two
    // restored pages behind the hand wait for the pass after the next trigger.
    let rec = run_storm(&b, &mut m, false, false, 1000, P).unwrap();
    assert_eq!(rec.pages, 10);
    assert_eq!(b.used(), 12);
    assert!(!b.over_high());
    b.charge_restore(0);
    assert_eq!(b.used(), 12, "zero pages is a no-op");
}

/// `over_high` is the high watermark and nothing below it: a charge one page
/// short is not over, the charge at `high` is, and discharging below it is not.
/// A Domain with no marks is never over, whatever it charges.
#[test]
fn over_high_is_exactly_the_high_watermark() {
    let b = budget(20, 10, 16, 0);
    assert!(!b.over_high(), "nothing charged");
    assert!(b.charge(15));
    assert!(!b.over_high());
    assert!(b.charge(1));
    assert!(b.over_high(), "at high, not past it");
    assert!(b.charge(4));
    assert!(b.over_high(), "at the limit");
    b.discharge(20);
    assert!(!b.over_high());
}

/// The watermarks follow the percentages of the limit (the kernel's are
/// Kconfig `MM_RECLAIM_HIGH_PCT` / `MM_RECLAIM_LOW_PCT`, declared by
/// `PageBudget::set_limit_marked`), `low < high` always, and with reclaim off
/// (`high_pct == 0`) there are none.
#[test]
fn watermarks_follow_the_limit() {
    for limit in 1..=2048u32 {
        let (low, high) = watermarks_for(limit, HIGH, LOW);
        assert!(low < high, "limit {limit}: {low} < {high}");
        assert!(high >= 1 && high <= limit);
        assert_eq!(watermarks_for(limit, 0, 0), (0, 0), "reclaim off: no watermark");
    }
    assert_eq!(watermarks_for(1000, HIGH, LOW), (10 * LOW, 10 * HIGH));
}

/// System-wide pressure asks a Domain with no limit for a quota of pages; its own limit would never have.
#[test]
fn global_storm_ignores_own_limit() {
    let b = PageBudget::new();
    assert!(b.charge(17));
    let mut m = roomy(17);
    assert_eq!(run_storm(&b, &mut m, false, false, 1000, P), Err(NoStorm::BelowHigh));
    let rec = run_global_storm(&b, &mut m, false, false, 5, 1000, P).unwrap();
    assert_eq!(rec.pages, 5, "the quota, no more");
    assert_eq!(b.used(), 12);
    assert_eq!(m.freed, vec![0, 1, 2, 3, 4]);
    assert_eq!(b.storm_end(P), None, "the storm is closed");
}

/// The Domain's own `low` still holds: a Domain at or below it is not asked.
#[test]
fn global_storm_keeps_low() {
    let b = budget(20, 10, 16, 12);
    let mut m = roomy(12);
    let rec = run_global_storm(&b, &mut m, false, false, 100, 1000, P).unwrap();
    assert_eq!((rec.pages, b.used()), (2, 10));
    let again = run_global_storm(&b, &mut m, false, false, 100, 1000, P).unwrap();
    assert_eq!(again.pages, 0);
}

#[test]
fn locked_domain_never_picked() {
    let b = PageBudget::new();
    assert!(b.charge(8));
    let mut m = roomy(8);
    assert_eq!(run_global_storm(&b, &mut m, true, false, 4, 1000, P), Err(NoStorm::Locked));
    assert_eq!(run_global_storm(&b, &mut m, false, true, 4, 1000, P), Err(NoStorm::RtHart));
    assert!(m.unmapped.is_empty() && m.freed.is_empty() && m.pool.held() == 0);
    assert_eq!(b.used(), 8);
    assert_eq!(run_global_storm(&b, &mut m, false, false, 4, 1000, P).unwrap().pages, 4, "a refusal opens no storm");
}
