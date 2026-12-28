// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The record substrate (`azos_rings::region::record`): one region, a ring
//! per source, one envelope, one merging reader.

use azos_rings::region::record::{
    format, region_bytes, Envelope, Head, Layout, Merge, OpenError, Read, Region, RingSpec, Step, CLOCK_TIMEBASE, ENV_BYTES,
    HDR_BYTES, VERSION, VERSION_OF,
};
use azos_rings::version::{FormatError, Version};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The reader's test hook is one per process: its tests take turns.
static HOOK: Mutex<()> = Mutex::new(());

const KLOG: u8 = 1;
const DECISION: u8 = 2;
const TELEMETRY: u8 = 3;

#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct Line([u8; 64]);

/// A formatted region of `specs`, and the memory under it.
fn region(specs: &[RingSpec]) -> (Vec<Line>, Region) {
    let bytes = region_bytes(specs);
    let mut mem = vec![Line([0; 64]); bytes.div_ceil(64)];
    let base = mem.as_mut_ptr() as *mut u8;
    // SAFETY: zeroed, 64-aligned, `bytes` long, nobody else uses it.
    let r = unsafe {
        format(base, specs, 1_000_000_000);
        Region::open(base, bytes).unwrap()
    };
    (mem, r)
}

/// The address and length of the memory under a region.
fn mem_base(mem: &[Line]) -> usize {
    mem.as_ptr() as usize
}

fn mem_len(mem: &[Line]) -> usize {
    mem.len() * 64
}

fn three(entries: u32) -> [RingSpec; 3] {
    [
        RingSpec { source: KLOG, format: 0, slot_bytes: 320, entries },
        RingSpec { source: DECISION, format: 0, slot_bytes: 64, entries },
        RingSpec { source: TELEMETRY, format: 0, slot_bytes: 64, entries },
    ]
}

fn put(r: &Region, ring: usize, ts: u64, kind: u16, body: &[u8]) -> u64 {
    // SAFETY: the test owns the region.
    let w = unsafe { r.writer(ring).unwrap() };
    let h = Head { ts, clock: CLOCK_TIMEBASE, kind, len: body.len() as u16, cpu: 0, flags: 0 };
    w.publish(&h, |p| p.bytes(0, body))
}

#[test]
fn empty_merge_reads_nothing() {
    let mut reader = Merge::<32>::EMPTY;
    let mut env = Envelope { seq: 5, ..Envelope::default() };
    let mut buf = [9; 32];
    assert_eq!(reader.region().rings(), 0);
    assert_eq!(reader.cursor(0), 0);
    assert_eq!(reader.next(&mut env, &mut buf), Step::Empty);
    assert_eq!((env.seq, buf), (5, [9; 32]));
}

/// **Canary** `canary-record-cpu-byte`: CPU 0x1234 reads as 0x34.
#[test]
fn envelope_keeps_every_field_whole() {
    let (_m, r) = region(&three(8));
    let h = Head { ts: 9, clock: 0xA1, kind: 0xB2B3, len: 4, cpu: 0x1234, flags: 0xC4 };
    // SAFETY: the test owns the region.
    unsafe { r.writer(1).unwrap() }.publish(&h, |p| p.bytes(0, b"body"));
    let (mut at, mut env, mut buf) = (0, Envelope::default(), [0u8; 32]);
    assert_eq!(r.ring(1).unwrap().read(&mut at, &mut env, &mut buf), Read::Record);
    let want = Envelope { seq: 0, ts: 9, clock: 0xA1, source: DECISION, kind: 0xB2B3, len: 4, cpu: 0x1234, flags: 0xC4 };
    assert_eq!((env, &buf[..4]), (want, &b"body"[..]));
}

#[test]
fn records_of_three_sources_come_out_in_time_order_with_one_reader() {
    let (_m, r) = region(&three(16));
    // Written out of time order across the rings, in order within each (the
    // kernel log line printed first is stamped first).
    put(&r, 2, 30, 7, b"telemetry");
    put(&r, 0, 10, 6, b"klog line");
    put(&r, 1, 20, 3, b"decision");
    put(&r, 0, 40, 6, b"klog again");
    put(&r, 1, 50, 3, b"decision again");
    let mut m = Merge::<288>::oldest(r);
    let (mut env, mut buf) = (Envelope::default(), [0u8; 288]);
    let mut got = Vec::new();
    loop {
        match m.next(&mut env, &mut buf) {
            Step::Record { ring } => {
                assert_eq!(env.source, [KLOG, DECISION, TELEMETRY][ring], "the envelope names its ring's source");
                got.push((env.ts, buf[..env.len as usize].to_vec()));
            }
            Step::Empty => break,
            s => panic!("unexpected {s:?}"),
        }
    }
    let want: Vec<(u64, Vec<u8>)> = [
        (10, &b"klog line"[..]),
        (20, b"decision"),
        (30, b"telemetry"),
        (40, b"klog again"),
        (50, b"decision again"),
    ]
    .iter()
    .map(|(t, b)| (*t, b.to_vec()))
    .collect();
    assert_eq!(got, want, "one reader sees every source, oldest first");
}

#[test]
fn a_lapped_reader_is_told_how_many_records_it_lost() {
    let (_m, r) = region(&three(4));
    for i in 0..10u64 {
        put(&r, 1, i, 0, &i.to_le_bytes());
    }
    let mut m = Merge::<32>::oldest(r);
    // The reader started at the oldest, 6: lap it again.
    for i in 10..13u64 {
        put(&r, 1, i, 0, &i.to_le_bytes());
    }
    let (mut env, mut buf) = (Envelope::default(), [0u8; 32]);
    assert_eq!(m.next(&mut env, &mut buf), Step::Lost { ring: 1, n: 3 }, "6, 7 and 8 were overwritten");
    let mut seen = Vec::new();
    while let Step::Record { .. } = m.next(&mut env, &mut buf) {
        seen.push(env.seq);
    }
    assert_eq!(seen, vec![9, 10, 11, 12]);
    assert_eq!(m.lost(1), 3);
}

#[test]
fn a_record_with_a_stale_sequence_is_dropped_and_counted() {
    let (_m, r) = region(&three(8));
    put(&r, 0, 1, 6, b"before");
    // SAFETY: the test owns the region.
    let w = unsafe { r.writer(0).unwrap() };
    w.publish_stale(&Head { ts: 2, len: 5, ..Head::default() }, |p| p.bytes(0, b"stale"));
    put(&r, 0, 3, 6, b"after");
    let mut m = Merge::<288>::oldest(r);
    let (mut env, mut buf) = (Envelope::default(), [0u8; 288]);
    let mut steps = Vec::new();
    loop {
        match m.next(&mut env, &mut buf) {
            Step::Empty => break,
            Step::Record { .. } => steps.push(buf[..env.len as usize].to_vec()),
            Step::Stale { ring } => {
                assert_eq!(ring, 0);
                steps.push(b"<dropped>".to_vec());
            }
            s => panic!("unexpected {s:?}"),
        }
    }
    assert_eq!(steps, vec![b"before".to_vec(), b"<dropped>".to_vec(), b"after".to_vec()], "the stale record is never handed on");
    assert_eq!(m.stale(0), 1);
}

#[test]
fn a_producer_mid_store_holds_the_merge_back() {
    let (mut mem, r) = region(&three(8));
    // A producer of ring 0 has claimed index 0 and not stored it yet: the
    // head moved, the slot's stamp did not.
    head_word(&mut mem, 0).fetch_add(1, Ordering::Relaxed);
    put(&r, 1, 5, 0, b"newer");
    let mut m = Merge::<32>::oldest(r);
    let (mut env, mut buf) = (Envelope::default(), [0u8; 32]);
    assert_eq!(m.next(&mut env, &mut buf), Step::Pending { ring: 0 }, "nothing is handed out ahead of a record mid-store");
    assert_eq!(m.next(&mut env, &mut buf), Step::Pending { ring: 0 }, "and it stays held while the store lasts");
    m.skip(0);
    assert_eq!(m.next(&mut env, &mut buf), Step::Record { ring: 1 });
    assert_eq!(m.next(&mut env, &mut buf), Step::Empty);
}

/// Ring `i`'s head word: the first word at the offset its descriptor names
/// (the table is at byte 64, a descriptor 16 bytes, the offset its first u32).
fn head_word(mem: &mut [Line], i: usize) -> &'static AtomicU64 {
    let base = mem.as_mut_ptr() as *mut u8;
    // SAFETY: inside the test's region; the head is 8-aligned.
    unsafe {
        let off = core::ptr::read(base.add(64 + i * 16) as *const u32) as usize;
        AtomicU64::from_ptr(base.add(off) as *mut u64)
    }
}

#[test]
fn replay_keeps_every_sequence_number() {
    let (_e, early) = region(&three(4));
    for i in 0..6u64 {
        put(&early, 1, 100 + i, 9, &i.to_le_bytes());
    }
    let (_m, big) = region(&three(16));
    // SAFETY: both regions are the test's; nobody writes either meanwhile.
    let skipped = unsafe { big.writer(1).unwrap().replay(&early.ring(1).unwrap()) };
    assert_eq!(skipped, 2, "0 and 1 had been overwritten in the early ring");
    let ring = big.ring(1).unwrap();
    let (mut env, mut buf) = (Envelope::default(), [0u8; 32]);
    let mut c = ring.oldest();
    for i in 2..6u64 {
        assert_eq!(ring.read(&mut c, &mut env, &mut buf), Read::Record);
        assert_eq!((env.seq, env.ts, env.kind), (i, 100 + i, 9), "the same record under the same sequence");
        assert_eq!(&buf[..8], &i.to_le_bytes());
    }
    assert_eq!(put(&big, 1, 200, 9, b""), 6, "the next record continues the sequence");
}

#[test]
fn replay_keeps_a_stale_record_stale() {
    let (_e, early) = region(&three(4));
    put(&early, 0, 1, 6, b"before");
    // SAFETY: the test owns the region.
    unsafe { early.writer(0).unwrap() }.publish_stale(&Head { ts: 2, len: 5, ..Head::default() }, |p| p.bytes(0, b"stale"));
    put(&early, 0, 3, 6, b"after");
    let (_m, big) = region(&three(16));
    // SAFETY: both regions are the test's; nobody writes either meanwhile.
    unsafe { big.writer(0).unwrap().replay(&early.ring(0).unwrap()) };
    let mut m = Merge::<288>::oldest(big);
    let (mut env, mut buf) = (Envelope::default(), [0u8; 288]);
    let mut steps = Vec::new();
    loop {
        match m.next(&mut env, &mut buf) {
            Step::Empty => break,
            s => steps.push(s),
        }
    }
    assert_eq!(steps, vec![Step::Record { ring: 0 }, Step::Stale { ring: 0 }, Step::Record { ring: 0 }], "dropped and counted after the handover, not a gap");
    assert_eq!(m.stale(0), 1);
}

#[test]
fn a_region_of_another_layout_is_refused() {
    let (mut m, r) = region(&three(8));
    let bytes = region_bytes(&three(8));
    let base = m.as_mut_ptr() as *mut u8;
    // SAFETY: inside the test's region.
    unsafe {
        assert!(Region::open(base, bytes - 1).is_err(), "a ring past the mapping");
        assert!(Region::open(base, 100).is_err(), "shorter than the header");
        *base.add(4) = 9;
        assert!(Region::open(base, bytes).is_err(), "another version");
        *base.add(4) = 1;
        // A slot too small for the envelope.
        core::ptr::write(base.add(64 + 4) as *mut u32, ENV_BYTES as u32);
        assert!(Region::open(base, bytes).is_err());
    }
    let _ = r;
}

/// A region whose last ring is a segment of its own: the segment starts on
/// its boundary, the region's header names the ring where the segment holds
/// it, and the segment alone opens as a region of that one ring, which shows
/// what a writer of the whole region stored. **Canaries**
/// `canary-record-segment-unaligned` (the segment starts where the rings
/// before it end) and `canary-record-segment-unheaded` (no header of its
/// own) turn it red.
#[test]
fn a_split_regions_segment_opens_alone_and_shows_the_writers_records() {
    const ALIGN: usize = 4096;
    const SECURITY: u8 = 4;
    let specs = [three(8)[0], three(8)[1], three(8)[2], RingSpec { source: SECURITY, format: 5, slot_bytes: 256, entries: 8 }];
    let l = Layout { rings: &specs, tail: 3, align: ALIGN };
    assert_eq!(l.tail_offset() % ALIGN, 0, "the segment starts on its boundary");
    assert!(l.tail_offset() >= region_bytes(&specs[..3]), "past the rings before it");
    assert_eq!(l.offset(3), l.tail_offset() + HDR_BYTES, "behind the segment's header");
    assert_eq!(l.bytes(), l.tail_offset() + region_bytes(&specs[3..]));
    let mut mem = vec![Line([0; 64]); (l.bytes() + ALIGN).div_ceil(64)];
    let base = (mem.as_mut_ptr() as usize).next_multiple_of(ALIGN) as *mut u8;
    // SAFETY: zeroed, aligned, `l.bytes()` long inside `mem`, the test's own.
    let (whole, seg) = unsafe {
        l.format(base, 1_000_000_000);
        (Region::open(base, l.bytes()).unwrap(), Region::open(base.add(l.tail_offset()), l.bytes() - l.tail_offset()))
    };
    let seg = seg.expect("the segment alone is a region");
    assert_eq!((whole.rings(), seg.rings()), (4, 1));
    put(&whole, 3, 7, 9, b"sealed");
    put(&whole, 0, 8, 6, b"klog line");
    let ring = seg.ring_of(SECURITY).expect("the segment's ring");
    let (mut c, mut env, mut buf) = (0, Envelope::default(), [0u8; 224]);
    assert_eq!(ring.read(&mut c, &mut env, &mut buf), Read::Record);
    assert_eq!((env.source, env.kind, &buf[..env.len as usize]), (SECURITY, 9, &b"sealed"[..]));
    assert_eq!(ring.read(&mut c, &mut env, &mut buf), Read::Empty, "only its own ring");
    assert!(seg.ring_of(KLOG).is_none());
    assert_eq!(region_bytes(&specs), Layout::flat(&specs).bytes(), "a flat layout is the sequential one");
}

/// A region of a later minor (what a newer kernel maps for an older sink):
/// its version word's high half, the header's and the ring table's reserved
/// bytes set, and a ring of a source this reader does not know. It opens,
/// and every record comes out, the unknown source's under its raw number.
/// **Canary** `canary-record-exact-version`: the minor is refused, red.
#[test]
fn a_later_minor_of_the_region_opens_and_every_ring_reads() {
    const LATER: u8 = 9;
    let mut specs = three(8).to_vec();
    specs.push(RingSpec { source: LATER, format: 0, slot_bytes: 64, entries: 8 });
    let (mut m, _) = region(&specs);
    let bytes = region_bytes(&specs);
    let base = m.as_mut_ptr() as *mut u8;
    assert_eq!(VERSION, 2 | 1 << 16, "the layout's word is 2.1");
    // SAFETY: inside the test's region.
    let r = unsafe {
        core::ptr::write(base.add(4) as *mut u32, (VERSION & 0xFFFF) | 3 << 16);
        for at in 24..64 {
            *base.add(at) = 0xA5;
        }
        for i in 0..specs.len() {
            *base.add(64 + 16 * i + 14) = 0x5A;
        }
        Region::open(base, bytes).expect("a later minor opens")
    };
    put(&r, 3, 5, 77, b"later source");
    put(&r, 0, 10, 6, b"klog line");
    let mut mg = Merge::<288>::oldest(r);
    let (mut env, mut buf) = (Envelope::default(), [0u8; 288]);
    let mut got = Vec::new();
    while let Step::Record { .. } = mg.next(&mut env, &mut buf) {
        got.push((env.source, env.kind, buf[..env.len as usize].to_vec()));
    }
    assert_eq!(got, vec![(LATER, 77, b"later source".to_vec()), (KLOG, 6, b"klog line".to_vec())]);
}

/// A region of another major is refused before its ring table is read, and
/// the refusal names the surface and both versions. **Canary**
/// `canary-record-any-version`: it opens, red.
#[test]
fn a_region_of_a_later_major_is_refused_by_name() {
    let specs = three(8);
    let (mut m, _) = region(&specs);
    let bytes = region_bytes(&specs);
    let base = m.as_mut_ptr() as *mut u8;
    // SAFETY: inside the test's region.
    let got = unsafe {
        core::ptr::write(base.add(4) as *mut u32, 3 | 5 << 16);
        Region::open(base, bytes).map(|_| ())
    };
    let want = FormatError { surface: "records", reader: VERSION_OF, record: Version::new(3, 5) };
    assert_eq!(got, Err(OpenError::Format(want)));
    assert!(want.newer());
    assert_eq!(want.to_string(), "records format 3.5 is newer than this reader's 2.1");
    // SAFETY: as above.
    unsafe {
        core::ptr::write(base.add(4) as *mut u32, 0);
        assert!(matches!(Region::open(base, bytes), Err(OpenError::Format(e)) if !e.newer()), "an older major too");
    }
}

/// A producer that laps the reader between its copy and its re-check (the
/// test hook stands where the race lands): the re-check sees the stamp moved
/// and reports the lap, the mixed copy is never handed on. **Canary**
/// `canary-no-recheck`: the copy is handed on as record 0.
#[test]
fn a_record_overwritten_during_the_copy_is_not_handed_on() {
    static R: std::sync::OnceLock<Region> = std::sync::OnceLock::new();
    let _turn = HOOK.lock().unwrap_or_else(|e| e.into_inner());
    let (mem, r) = region(&three(4));
    let _keep = mem;
    let _ = R.set(r);
    put(&r, 1, 0, 0, b"first");
    let (base, len) = (mem_base(&_keep), mem_len(&_keep));
    azos_rings::region::record::test_hook::set(base, len, || {
        let r = R.get().unwrap();
        for i in 1..=4u64 {
            put(r, 1, i, 0, b"lapper");
        }
    });
    let ring = r.ring(1).unwrap();
    let (mut c, mut env, mut buf) = (0u64, Envelope::default(), [0u8; 32]);
    assert_eq!(ring.read(&mut c, &mut env, &mut buf), Read::Lost(1), "the record under the copy was overwritten");
    assert_eq!(c, 1);
}

/// **The hook is for the region it was set for.** A read of another region
/// (another test of the process, reading all the time) does not take it, and the
/// read of its own region does, once.
///
/// **Canary.** `canary-hook-any-region`: the neighbour's read takes it.
#[test]
fn the_hook_waits_for_its_own_region() {
    static FIRED: AtomicU64 = AtomicU64::new(0);
    let _turn = HOOK.lock().unwrap_or_else(|e| e.into_inner());
    let (mem_a, a) = region(&three(4));
    let (mem_b, b) = region(&three(4));
    put(&a, 1, 0, 0, b"a");
    put(&b, 1, 0, 0, b"b");
    azos_rings::region::record::test_hook::set(mem_base(&mem_a), mem_len(&mem_a), || {
        FIRED.fetch_add(1, Ordering::SeqCst);
    });
    let (mut env, mut buf) = (Envelope::default(), [0u8; 32]);
    for _ in 0..3 {
        let mut c = 0u64;
        assert_eq!(b.ring(1).unwrap().read(&mut c, &mut env, &mut buf), Read::Record);
    }
    assert_eq!(FIRED.load(Ordering::SeqCst), 0, "another region's read took the hook");
    let mut c = 0u64;
    assert_eq!(a.ring(1).unwrap().read(&mut c, &mut env, &mut buf), Read::Record);
    assert_eq!(FIRED.load(Ordering::SeqCst), 1);
    let mut c = 0u64;
    assert_eq!(a.ring(1).unwrap().read(&mut c, &mut env, &mut buf), Read::Record);
    assert_eq!(FIRED.load(Ordering::SeqCst), 1, "once");
    drop((mem_a, mem_b));
}

/// What a pass of `ring` hands out: the sequences read and the ones lost.
fn sweep(r: &Region, ring: usize, mut c: u64) -> (Vec<(u64, Vec<u8>)>, Vec<u64>) {
    let ring = r.ring(ring).unwrap();
    let (mut env, mut buf) = (Envelope::default(), [0u8; 32]);
    let (mut read, mut lost) = (Vec::new(), Vec::new());
    loop {
        match ring.read(&mut c, &mut env, &mut buf) {
            Read::Record => read.push((env.seq, buf[..env.len as usize].to_vec())),
            Read::Lost(n) => lost.extend(c - n..c),
            Read::Empty => return (read, lost),
            s => panic!("unexpected {s:?} at {c}"),
        }
    }
}

/// A producer takes index 0 and stalls before its slot; the ring goes round.
/// **Canary** `canary-record-steal`: it writes over record 4.
#[test]
fn late_producer_keeps_newer_record() {
    let (mut mem, r) = region(&three(4));
    let head = head_word(&mut mem, 1);
    head.store(1, Ordering::Relaxed);
    for i in 1..=4u64 {
        assert_eq!(put(&r, 1, i, 0, &[i as u8]), i);
    }
    // The head as the slow producer found it, so its store starts only now.
    head.store(0, Ordering::Relaxed);
    assert_eq!(put(&r, 1, 0, 0, &[0xee]), 0);
    head.store(5, Ordering::Relaxed);
    let (read, lost) = sweep(&r, 1, 0);
    assert_eq!(read, (1..=4u64).map(|i| (i, vec![i as u8])).collect::<Vec<_>>(), "record 4 stays as it was stored");
    assert_eq!(lost, [0], "the late record is the one lost");
    assert_eq!(r.ring(1).unwrap().lapped(), 1);
}

/// A producer stalls inside its store while two laps go by. **Canaries**
/// `canary-record-steal` (record 4 shares the slot with record 0's late bytes)
/// and `canary-record-void-unmarked` (the reader waits at the dropped index).
#[test]
fn held_slot_is_not_shared() {
    let (_m, r) = region(&three(4));
    // SAFETY: the test owns the region.
    let w = unsafe { r.writer(1).unwrap() };
    let first = w.publish(&Head { ts: 0, len: 2, ..Head::default() }, |p| {
        p.bytes(0, &[0xaa]);
        for i in 1..=5u64 {
            put(&r, 1, i, 0, &[i as u8; 2]);
        }
        let (read, lost) = sweep(&r, 1, 1);
        assert_eq!(read.iter().map(|x| x.0).collect::<Vec<_>>(), [2, 3, 5], "the held slot does not stop the reader");
        assert_eq!(lost, [1, 4], "1 to the lap, 4 to the held slot");
        for i in 6..=8u64 {
            put(&r, 1, i, 0, &[i as u8; 2]);
        }
        p.bytes(1, &[0xaa]);
    });
    assert_eq!(first, 0);
    let (read, lost) = sweep(&r, 1, 5);
    assert_eq!(read, [5u64, 6, 7].map(|i| (i, vec![i as u8; 2])));
    assert_eq!(lost, [8], "still held in the second lap");
    assert_eq!(r.ring(1).unwrap().lapped(), 3, "0, 4 and 8");
    for i in 9..=12u64 {
        put(&r, 1, i, 0, &[i as u8; 2]);
    }
    let (read, lost) = sweep(&r, 1, 9);
    assert_eq!((read.len(), lost.len()), (4, 0), "the slot is free once the slow producer ends");
    assert_eq!(r.ring(1).unwrap().lapped(), 3);
}

/// **Canary** `canary-record-void-unmarked`: the copy waits at index 4.
#[test]
fn replay_keeps_a_dropped_index() {
    let (_e, early) = region(&three(4));
    // SAFETY: the test owns the region.
    unsafe { early.writer(1).unwrap() }.publish(&Head::default(), |_| {
        for i in 1..=5u64 {
            put(&early, 1, i, 0, &[i as u8]);
        }
    });
    let (_m, big) = region(&three(16));
    // SAFETY: both regions are the test's; nobody writes either meanwhile.
    unsafe { big.writer(1).unwrap().replay(&early.ring(1).unwrap()) };
    let (read, lost) = sweep(&big, 1, 2);
    assert_eq!(read.iter().map(|x| x.0).collect::<Vec<_>>(), [2, 3, 5]);
    assert_eq!(lost, [4]);
    assert_eq!(big.ring(1).unwrap().lapped(), 2, "the count crosses the handover");
}

/// The ring table is read when the region opens and not again.
#[test]
fn ring_table_is_read_once() {
    let (mut m, r) = region(&three(8));
    put(&r, 1, 5, 3, b"before");
    // SAFETY: inside the test's region: the three descriptors of the table.
    unsafe { core::ptr::write_bytes((m.as_mut_ptr() as *mut u8).add(64), 0xff, 3 * 16) };
    let ring = r.ring(1).unwrap();
    assert_eq!((ring.source(), ring.entries()), (DECISION, 8));
    assert_eq!(sweep(&r, 1, 0), (vec![(0, b"before".to_vec())], vec![]));
}

/// A payload offset whose end wraps stores nothing: 8 below the payload is the envelope.
#[test]
fn wrapping_payload_offset_stores_nothing() {
    let (_m, r) = region(&three(8));
    // SAFETY: the test owns the region.
    let w = unsafe { r.writer(1).unwrap() };
    w.publish(&Head { ts: 1, kind: 7, len: 8, ..Head::default() }, |p| {
        p.word(0, 1);
        p.word(usize::MAX - 7, u64::MAX);
    });
    let (mut c, mut env, mut buf) = (0u64, Envelope::default(), [0u8; 32]);
    assert_eq!(r.ring(1).unwrap().read(&mut c, &mut env, &mut buf), Read::Record);
    assert_eq!((env.kind, env.len, env.cpu, buf[0]), (7, 8, 0, 1));
}

/// Three producers and one reader: no record is torn, and each one is read or
/// counted lost, exactly once.
#[test]
fn many_producers_one_reader_every_record_whole() {
    stress(64, 3, 20_000);
}

/// The same with more producers than slots, so they lap each other mid-store.
#[test]
fn tiny_ring_laps_tear_nothing() {
    stress(2, 6, 5_000);
}

fn stress(entries: u32, producers: u64, per: u64) {
    let (mem, r) = region(&three(entries));
    let _keep = mem;
    let stop = Arc::new(AtomicBool::new(false));
    // Made before any record exists, so every record is the reader's to see.
    let mut m = Merge::<288>::oldest(r);
    let threads: Vec<_> = (0..producers)
        .map(|p| {
            let r = r;
            std::thread::spawn(move || {
                for i in 0..per {
                    let v = p << 32 | i;
                    // Every byte of the payload says the same value: a torn
                    // record would mix two.
                    let mut body = [0u8; 280];
                    for c in body.chunks_mut(8) {
                        c.copy_from_slice(&v.to_le_bytes());
                    }
                    put(&r, 0, v, p as u16, &body);
                }
            })
        })
        .collect();
    let reader = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let (mut env, mut buf) = (Envelope::default(), [0u8; 288]);
            let (mut read, mut torn, mut skipped, mut pending_at) = (0u64, 0u64, 0u64, (0u64, 0u32));
            loop {
                // Before the read: an empty ring ends the pass only if every
                // producer was done by then.
                let ended = stop.load(Ordering::Acquire);
                match m.next(&mut env, &mut buf) {
                    Step::Record { .. } => {
                        let v = u64::from_le_bytes(buf[..8].try_into().unwrap());
                        if !buf[..280].chunks(8).all(|c| c == v.to_le_bytes()) || env.ts != v {
                            torn += 1;
                        }
                        read += 1;
                    }
                    Step::Pending { ring } => {
                        let c = m.cursor(ring);
                        pending_at = if pending_at.0 == c { (c, pending_at.1 + 1) } else { (c, 1) };
                        // A producer the host descheduled mid-store: the sink
                        // gives up on it and counts it, as `logd` does.
                        if pending_at.1 > 1_000_000 {
                            m.skip(ring);
                            skipped += 1;
                        }
                        // A descheduled producer needs this CPU: give it up now
                        // and then, a spin that never does can take minutes on a
                        // loaded host.
                        if pending_at.1 % 64 == 0 {
                            std::thread::yield_now();
                        } else {
                            std::hint::spin_loop();
                        }
                    }
                    Step::Lost { .. } | Step::Stale { .. } => {}
                    Step::Empty => {
                        if ended {
                            return (read, m.lost(0) + skipped, m.stale(0), torn);
                        }
                    }
                }
            }
        })
    };
    for p in threads {
        p.join().unwrap();
    }
    stop.store(true, Ordering::Release);
    let (read, lost, stale, torn) = reader.join().unwrap();
    let lapped = r.ring(0).unwrap().lapped();
    assert_eq!((torn, stale), (0, 0), "a record of two producers was handed on (lapped {lapped})");
    assert_eq!(read + lost, producers * per, "every record is read or counted lost (read {read} lost {lost} lapped {lapped})");
    assert!(lapped <= lost, "a dropped record is a lost one (lost {lost} lapped {lapped})");
    assert!(read > 0);
}
