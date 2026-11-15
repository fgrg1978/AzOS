// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The auditor contract's SDK (`userspace/lib/audit`) over a security ring
//! laid out by the same code the kernel lays it out with
//! (`azos_rings::region::record`), and over a frozen image of one: the bytes
//! a vendor's auditor built against this version of the contract reads.
//!
//! **Canaries.** `canary-audit-format-unchecked` (the reader opens a ring of
//! any format): `a_ring_of_another_major_is_refused_by_name` red;
//! `canary-audit-unknown-class-drop` (an event of an unknown class is not
//! decoded): `a_later_minor_is_read_and_its_additions_kept` red;
//! `canary-trust-claim-skipped` (an unknown trust claim is read as if it were
//! not there): `an_unknown_trust_claim_is_refused_not_skipped` red.

#![cfg(test)]

#[path = "../../../../userspace/services/audref/src/sink.rs"]
mod sink;
mod audref;

use azos_audit::{decode, Class, FormatError, OpenError, Reader, Record, Step, Version, CONTRACT_VERSION, FORMAT};
use azos_rings::region::record::{Envelope, Head, Layout, Region, RingSpec, CLOCK_TIMEBASE, ENV_BYTES, HDR_BYTES};
use azos_seclog::{kind, Event, Held, Image, Loss, CLASSES, EVENT_HIGH_VALUE, PAYLOAD};

/// The major the ring's descriptor names.
const MAJOR: u8 = FORMAT.major as u8;

const SECURITY: u8 = azos_rings::region::record::SOURCE_SECURITY;
const KLOG: u8 = azos_rings::region::record::SOURCE_KLOG;

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct Page([u8; 4096]);

/// A security segment as the kernel grants it (`MemObj klog.sec`): a region
/// of the one ring, of `entries` slots and records of `format`.
struct Seg {
    _mem: Vec<Page>,
    region: Region,
}

fn spec(format: u8, entries: u32) -> RingSpec {
    RingSpec { source: SECURITY, format, slot_bytes: (ENV_BYTES + PAYLOAD) as u32, entries }
}

fn segment(format: u8, entries: u32) -> Seg {
    let specs = [spec(format, entries)];
    let l = Layout::flat(&specs);
    let mut mem = vec![Page([0; 4096]); l.bytes().div_ceil(4096)];
    let base = mem.as_mut_ptr() as *mut u8;
    // SAFETY: zeroed, aligned, at least `l.bytes()` long, the test's own.
    let region = unsafe {
        l.format(base, 1000);
        Region::open(base, l.bytes()).expect("a record region")
    };
    Seg { _mem: mem, region }
}

impl Seg {
    fn put(&self, kind: u16, payload: &[u8]) -> u64 {
        // SAFETY: the test owns the region.
        let w = unsafe { self.region.writer(0).unwrap() };
        let h = Head { ts: 7, clock: CLOCK_TIMEBASE, kind, len: payload.len() as u16, cpu: 1, flags: 0 };
        w.publish(&h, |p| p.bytes(0, payload))
    }
}

fn event(id: u64, class: azos_seclog::Class) -> Vec<u8> {
    Event { image_hash_prefix: 0xfeed, topology_row_id: 4, parent: 0x21, domain: 0x0003_0009, ..Event::of(id, 9, 3, 1, class, [1, 2, 3]) }
        .encode()
        .to_vec()
}

/// Every record the reader hands out until the ring is empty: `(step,
/// sequence number, kind)`.
fn drain(r: &mut Reader) -> Vec<(Step, u64, u16)> {
    let (mut env, mut p, mut out) = (Envelope::default(), [0u8; PAYLOAD], Vec::new());
    loop {
        match r.next(&mut env, &mut p) {
            Step::Empty => return out,
            s @ Step::Record => out.push((s, env.seq, env.kind)),
            s => out.push((s, 0, 0)),
        }
    }
}

/// Two readers of one ring: each reads every record with its own cursor,
/// and neither moves the other or writes the ring.
#[test]
fn two_readers_each_read_every_record_with_their_own_cursor() {
    let s = segment(MAJOR, 8);
    for i in 0..3 {
        s.put(kind::EVENT, &event(i, azos_seclog::Class::Camera));
    }
    let (mut a, mut b) = (Reader::open(&s.region).unwrap(), Reader::open(&s.region).unwrap());
    assert_eq!(drain(&mut a).iter().map(|r| r.1).collect::<Vec<_>>(), [0, 1, 2]);
    s.put(kind::SEAL, &[0; azos_seclog::Seal::LEN]);
    assert_eq!(drain(&mut a), [(Step::Record, 3, kind::SEAL)]);
    assert_eq!(drain(&mut b).len(), 4, "the other reader is where it was");
    assert_eq!((a.cursor(), b.cursor()), (4, 4));
}

/// A reader the producers lap is told which records it lost and reads on
/// from the oldest one left: its own loss, said once, never hidden.
#[test]
fn a_lapped_reader_is_told_where_and_how_many() {
    let s = segment(MAJOR, 8);
    let mut r = Reader::open(&s.region).unwrap();
    for i in 0..20 {
        s.put(kind::EVENT, &event(i, azos_seclog::Class::Usb));
    }
    let got = drain(&mut r);
    assert_eq!(got[0], (Step::Lapped { from: 0, count: 12 }, 0, 0));
    assert_eq!(got[1..].iter().map(|r| r.1).collect::<Vec<_>>(), (12..20).collect::<Vec<_>>());
}

/// The records' format is named by the ring's descriptor and checked once,
/// when the reader opens: a ring of another major, later or earlier, gives
/// no reader and the refusal names the surface and both versions; a region
/// without a security ring gives none either.
#[test]
fn a_ring_of_another_major_is_refused_by_name() {
    assert_eq!(FORMAT, Version::new(1, 0));
    let refused = |major: u16| Some(OpenError::Format(FormatError { surface: "seclog", reader: FORMAT, record: Version::new(major, 0) }));
    let s = segment(MAJOR + 1, 8);
    assert_eq!(Reader::open(&s.region).err(), refused(2));
    let Some(OpenError::Format(e)) = Reader::open(&s.region).err() else { unreachable!() };
    assert_eq!(e.to_string(), "seclog format 2.0 is newer than this reader's 1.0");
    let s = segment(MAJOR - 1, 8);
    assert_eq!(Reader::open(&s.region).err(), refused(0), "no reader of 0 is kept");
    let s = segment(0, 8);
    assert_eq!(Reader::open(&s.region).err(), refused(0), "an unversioned ring is no security ring of this format");
    let specs = [RingSpec { source: KLOG, format: 0, slot_bytes: 64, entries: 4 }];
    let l = Layout::flat(&specs);
    let mut mem = vec![Page([0; 4096]); 1];
    // SAFETY: zeroed, aligned, long enough, the test's own.
    let region = unsafe {
        l.format(mem.as_mut_ptr() as *mut u8, 1000);
        Region::open(mem.as_ptr() as *const u8, l.bytes()).unwrap()
    };
    assert_eq!(Reader::open(&region).err(), Some(OpenError::NoRing));
}

/// A record a producer claimed and has not finished holds the reader at it;
/// the reader may give up on it and read on.
#[test]
fn an_unfinished_record_holds_the_reader_until_it_skips_it() {
    let s = segment(MAJOR, 8);
    // A producer claimed record 0 and has not stored it: the ring's head (its
    // first word, behind the region's header) moved, the slot's stamp did not.
    // SAFETY: inside the test's region; the head is 8-aligned.
    unsafe { &*(s._mem.as_ptr().cast::<u8>().add(HDR_BYTES) as *const std::sync::atomic::AtomicU64) }
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    s.put(kind::EVENT, &event(1, azos_seclog::Class::Camera));
    let mut r = Reader::open(&s.region).unwrap();
    let (mut env, mut p) = (Envelope::default(), [0u8; PAYLOAD]);
    assert_eq!(r.next(&mut env, &mut p), Step::Pending);
    assert_eq!(r.next(&mut env, &mut p), Step::Pending, "it stays held while the store lasts");
    r.skip();
    assert_eq!((r.next(&mut env, &mut p), env.seq), (Step::Record, 1));
    let mut seen = Vec::new();
    r.scan(&mut |seq, _, _| seen.push(seq));
    assert_eq!(seen, [1], "a pass over the ring passes the unfinished record over");
}

/// What a kernel of a later minor of the same major writes: a class this
/// build does not know (with its high-value flag), a kind it does not know,
/// records with bytes appended, a count in the last class slot. Each is read
/// and kept.
#[test]
fn a_later_minor_is_read_and_its_additions_kept() {
    let mut e = event(5, azos_seclog::Class::Camera);
    e[14] = 30;
    e.extend_from_slice(&[0xaa; 8]);
    match decode(kind::EVENT, &e) {
        Record::Event(ev) => {
            assert_eq!(ev.class, Class::Other(30));
            assert!(ev.high_value() && ev.flags == EVENT_HIGH_VALUE, "the event says it is high value");
            assert_eq!((ev.id, ev.subject, ev.n, ev.topology_row_id, ev.parent, ev.domain), (5, 9, [1, 2, 3], 4, 0x21, 0x0003_0009));
        }
        r => panic!("an event of a later class: {r:?}"),
    }
    e[15] = 0;
    assert!(matches!(decode(kind::EVENT, &e), Record::Event(ev) if !ev.high_value()), "nor when it says it is not");
    assert_eq!(decode(0x40, b"later"), Record::Opaque { kind: 0x40, bytes: b"later" });
    let mut l = vec![0u8; Loss::LEN + 12];
    l[0..8].copy_from_slice(&10u64.to_le_bytes());
    l[8..16].copy_from_slice(&4u64.to_le_bytes());
    l[16 + 4 * 31..16 + 4 * 32].copy_from_slice(&4u32.to_le_bytes());
    l[16 + 4 * CLASSES] = 1;
    match decode(kind::SINK_LOSS, &l) {
        Record::SinkLoss(x) => assert_eq!((x.first, x.count, x.by_class[31], x.sink_alive), (10, 4, 4, true)),
        r => panic!("a sink loss with bytes appended: {r:?}"),
    }
    let mut h = vec![0u8; Held::LEN + 12];
    h[4 * CLASSES..4 * CLASSES + 4].copy_from_slice(&77u32.to_le_bytes());
    h[4 * CLASSES + 4..4 * CLASSES + 8].copy_from_slice(&5u32.to_le_bytes());
    match decode(kind::HELD, &h) {
        Record::Held(x) => assert_eq!(x.subjects[0], (77, 5)),
        r => panic!("a held count with bytes appended: {r:?}"),
    }
    let img = Image { digest: [7; 32], package: [0; 32], basis: 1, topology_row_id: 3 };
    assert_eq!(decode(kind::IMAGE, &img.encode()), Record::Image(img));
    // This build's own records decode as the strict decoders do.
    let ours = event(6, azos_seclog::Class::Microphone);
    assert!(matches!(decode(kind::EVENT, &ours), Record::Event(e) if e.class == Class::Known(azos_seclog::Class::Microphone)));
    let mut loss = Loss { first: 1, count: 2, by_class: [0; CLASSES], sink_alive: false };
    loss.by_class[2] = 2;
    assert_eq!(decode(kind::LOSS, &loss.encode()), Record::Loss(loss));
    assert!(matches!(decode(kind::ANCHOR, &[1, 0, 0]), Record::Opaque { kind: kind::ANCHOR, .. }), "a record too short for its kind is kept, not dropped");
}

/// A trust claim this build does not know is refused and kept, never read as
/// if it were not there: a seal with a flag a later minor adds, a kind
/// marked critical.
#[test]
fn an_unknown_trust_claim_is_refused_not_skipped() {
    let mut seal = [0u8; azos_seclog::Seal::LEN];
    (seal[0], seal[1]) = (azos_seclog::Backend::TpmNv as u8, 0x08);
    assert_eq!(decode(kind::SEAL, &seal), Record::Refused { kind: kind::SEAL, bytes: &seal[..] });
    assert_eq!(decode(kind::CRITICAL | 0x40, b"claim"), Record::Refused { kind: kind::CRITICAL | 0x40, bytes: b"claim" });
}

/// The contract's numbers: what a vendor's auditor compiled against version
/// 1 of the contract relies on. A change here is a new version, not an edit.
#[test]
fn the_contracts_numbers_are_frozen() {
    assert_eq!(CONTRACT_VERSION, 1);
    assert_eq!(FORMAT, Version::new(1, 0));
    assert_eq!(azos_abi::cap::SHM_KLOG_SEC, 0x5354_0011);
    assert_eq!((SECURITY, ENV_BYTES, HDR_BYTES, PAYLOAD), (4, 32, 192, 208));
    assert_eq!(
        [kind::EVENT, kind::ANCHOR, kind::SEAL, kind::LOSS, kind::HELD, kind::SINK_LOSS, kind::IMAGE, kind::CRITICAL],
        [1, 2, 3, 4, 5, 6, 7, 0x8000]
    );
    use azos_seclog::Class as C;
    assert_eq!(
        [C::Microphone, C::Camera, C::Egress, C::CapDenial, C::ImageLoad, C::Update, C::Login, C::Usb, C::Limited, C::Hardening, C::Safety]
            .map(|c| c as u8),
        [1, 2, 4, 5, 6, 7, 9, 10, 11, 12, 13]
    );
    assert_eq!((CLASSES, Event::LEN, Image::LEN, Loss::LEN, Held::LEN, EVENT_HIGH_VALUE), (32, 60, 69, 145, 160, 1));
}

/// The non-zero bytes of a security segment of 4 slots holding one camera
/// event, as version 1 of the contract lays them out: `(offset, bytes)`.
const FROZEN: &[(usize, &[u8])] = &[
    // Region header: "REC1", layout 1, one ring, 1000 ticks a second.
    (0, b"REC1"),
    (4, &[1]),
    (8, &[1]),
    (16, &[0xe8, 0x03]),
    // The ring's descriptor: offset 192, slot 240 bytes, 4 entries, source 4, format 1.
    (64, &[0xc0]),
    (68, &[0xf0]),
    (72, &[4]),
    (76, &[4, 1]),
    // The ring: one record claimed.
    (192, &[1]),
    // Slot 0: stamp 2 (record 0, whole), seq 0, ts 7, clock 0, source 4, kind 1, len 60, cpu 1.
    (256, &[2]),
    (272, &[7]),
    (281, &[4, 1, 0, 60, 0, 1]),
    // The event: id 5, subject 9, rule 3, verdict 1, class 2, flags 1 (high
    // value), n 1 2 3, image 0xfeed, row 4, parent 0x21, Domain 0x0003_0009.
    (288, &[5]),
    (296, &[9, 0, 0, 0, 3, 1, 2, 1]),
    (304, &[1]),
    (312, &[2]),
    (320, &[3]),
    (328, &[0xed, 0xfe]),
    (336, &[4, 0, 0, 0, 0x21, 0, 0, 0, 9, 0, 3]),
];

fn frozen() -> Vec<u8> {
    let mut b = vec![0u8; HDR_BYTES + 64 + 4 * (ENV_BYTES + PAYLOAD)];
    for (at, bytes) in FROZEN {
        b[*at..*at + bytes.len()].copy_from_slice(bytes);
    }
    b
}

/// The frozen image is what this build writes, byte for byte, and what it
/// reads: the contract's layout has not moved under a vendor.
#[test]
fn the_frozen_segment_is_written_and_read_by_this_build() {
    let s = segment(MAJOR, 4);
    s.put(kind::EVENT, &event(5, azos_seclog::Class::Camera));
    let want = frozen();
    // SAFETY: the segment's memory, `want.len()` bytes of it, which the test owns.
    let have = unsafe { core::slice::from_raw_parts(s._mem.as_ptr() as *const u8, want.len()) };
    let first = have.iter().zip(&want).position(|(a, b)| a != b);
    assert_eq!(first, None, "the layout moved at byte {first:?}");
    let mut mem = vec![Page([0; 4096]); 1];
    // SAFETY: a page the test owns, holding the frozen bytes.
    let region = unsafe {
        core::ptr::copy_nonoverlapping(want.as_ptr(), mem.as_mut_ptr() as *mut u8, want.len());
        Region::open(mem.as_ptr() as *const u8, want.len()).expect("the frozen segment opens")
    };
    let mut r = Reader::open(&region).expect("and is of this format");
    let (mut env, mut p) = (Envelope::default(), [0u8; PAYLOAD]);
    assert_eq!(r.next(&mut env, &mut p), Step::Record);
    assert_eq!((env.seq, env.ts, env.kind, env.len, env.cpu), (0, 7, kind::EVENT, 60, 1));
    match decode(env.kind, &p[..env.len as usize]) {
        Record::Event(e) => assert_eq!((e.id, e.class, e.image_hash_prefix), (5, Class::Known(azos_seclog::Class::Camera), 0xfeed)),
        r => panic!("{r:?}"),
    }
}
