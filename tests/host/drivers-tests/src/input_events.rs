// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The input event ring and focus.

use super::events::{attention, console_holds, install, observe, publish, stream_push, Focus, Pushed, FOCUS_BYTES, RING_BYTES};
use super::keymap::{pack, unpack, EV_KEY, EV_REL, RING_CAP};
use azos_input_wire::event::{
    DROPS_OFFSET, FOCUS_OFFSET, STREAM_CAP, STREAM_CONSOLE, STREAM_DROPS_OFFSET, STREAM_OFFSET,
};
use azos_rings::region::{RingSleep, SharedMap, SpscRing, RING_HEAD};
use core::sync::atomic::{AtomicU32, Ordering};

/// The region's reference the test installs, and the wakes the producers
/// asked for: `(obj, offset)` of the last, and how many.
const OBJ: u32 = 0x5157;
static WOKE_AT: AtomicU32 = AtomicU32::new(0);
static WAKES: AtomicU32 = AtomicU32::new(0);
fn waker(obj: u32, off: u32, n: u32) -> u32 {
    assert_eq!((obj, n), (OBJ, 1), "one waiter of the installed region");
    WOKE_AT.store(off, Ordering::SeqCst);
    WAKES.fetch_add(1, Ordering::SeqCst);
    1
}

/// `len` bytes at `base`, leaked by the test.
fn map(base: usize, len: usize) -> SharedMap<'static> {
    // SAFETY: a leaked box, touched by the rings and by the raw words the test writes with nothing running beside it.
    unsafe { SharedMap::from_mapping(base, len) }.unwrap()
}

fn stream_ring(fbase: usize) -> SpscRing<'static> {
    let at = map(fbase, FOCUS_BYTES).part(STREAM_OFFSET, SpscRing::bytes(STREAM_CAP)).unwrap();
    SpscRing::new(at, STREAM_CAP).unwrap()
}

/// The rings, the focus and the keys kept for a trusted code are statics: one test at a time.
pub(super) static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The ring is one static, so the whole life of it is one test.
#[test]
fn published_events_come_out_in_order_and_a_full_ring_refuses_and_counts() {
    let _turn = TURN.lock();
    assert_eq!(publish(pack(EV_REL, 0, 1), true), Pushed::Lost, "no ring yet: the event is lost");
    assert!(console_holds(), "no region yet: the keyboard is the console's");
    // 64-byte aligned memory, as the kernel's frame is.
    #[repr(align(64))]
    struct Mem([u8; RING_BYTES]);
    let mem = Box::leak(Box::new(Mem([0xFF; RING_BYTES])));
    // The focus word's page: a region of its own.
    #[repr(align(64))]
    struct Page([u8; FOCUS_BYTES]);
    let fpage = Box::leak(Box::new(Page([0xFF; FOCUS_BYTES])));
    let fbase = fpage.0.as_mut_ptr() as usize;
    let base = mem.0.as_mut_ptr() as usize;
    let drops = || unsafe { &*((base + DROPS_OFFSET) as *const AtomicU32) }.load(Ordering::Acquire);
    let (whole, page) = (map(base, RING_BYTES), map(fbase, FOCUS_BYTES));
    assert!(!install(map(base, RING_BYTES - 1), Some((OBJ, page)), waker), "a region that misses its counter is refused");
    assert!(!install(whole, Some((OBJ, map(fbase, FOCUS_BYTES - 1))), waker), "a short focus page is refused");
    assert!(install(whole, Some((OBJ, page)), waker));
    assert!(!install(whole, Some((OBJ, page)), waker), "the ring is installed once");
    assert_eq!(drops(), 0, "install zeroes the counter");
    let ring = SpscRing::new(map(base, RING_BYTES), RING_CAP).unwrap();
    for i in 0..RING_CAP {
        assert_eq!(publish(pack(EV_REL, 0, i), true), Pushed::Kept, "slot {i}");
    }
    assert_eq!(drops(), 0);
    assert_eq!(publish(pack(EV_REL, 0, 99), true), Pushed::Lost, "the ring is full: the event is lost");
    assert_eq!(drops(), 1, "and counted where the consumer can see it");
    assert_eq!(publish(pack(EV_REL, 0, 99), true), Pushed::Lost);
    assert_eq!(drops(), 2);
    for i in 0..RING_CAP {
        let (_, w) = ring.try_pop();
        assert_eq!(unpack(w), (EV_REL, 0, i), "slot {i}");
    }
    assert_eq!(ring.len(), 0, "drained");
    assert_eq!(publish(pack(EV_REL, 0, 7), true), Pushed::Kept, "a drained ring takes events again");
    assert_eq!(drops(), 2, "a kept event is not a drop");
    // The consumer sleeps (empty ring announced): the next push owes the
    // wake, once.
    let _ = ring.try_pop();
    assert!(matches!(ring.consumer_sleep(), RingSleep::Wait { .. }));
    assert_eq!(publish(pack(EV_REL, 0, 8), true), Pushed::Wake);
    assert!(publish(pack(EV_REL, 0, 9), true).kept() && !publish(pack(EV_REL, 0, 10), true).wake());

    // The stream, the second ring, on the focus page: it holds exactly what was
    // put in it, in order, counts a full ring in its own counter, and the
    // first ring neither sees it nor is disturbed by it.
    let stream = stream_ring(fbase);
    let sdrops = || unsafe { &*((fbase + STREAM_DROPS_OFFSET) as *const AtomicU32) }.load(Ordering::Acquire);
    let first_len = ring.len();
    // Whatever Kconfig `INPUTD` let `publish` tee above is in it: drain.
    while stream.len() > 0 {
        let _ = stream.try_pop();
    }
    let before = sdrops();
    let page = Focus::new(map(fbase, FOCUS_BYTES)).unwrap();
    for i in 0..STREAM_CAP {
        stream_push(&page, pack(EV_KEY, 30, i));
    }
    assert_eq!(sdrops(), before, "a stream that has room drops nothing");
    stream_push(&page, pack(EV_KEY, 30, 999));
    assert_eq!(sdrops(), before + 1, "a full stream counts the drop where its consumer can see it");
    assert_eq!(drops(), 2, "and not in the first ring's counter");
    assert_eq!(ring.len(), first_len, "the first ring is not touched by the stream");
    for i in 0..STREAM_CAP {
        let (_, w) = stream.try_pop();
        assert_eq!(unpack(w), (EV_KEY, 30, i), "stream slot {i}");
    }
    // `observe` is the stream alone, and only with the switch on.
    let first_len = ring.len();
    observe(pack(EV_KEY, 30, 1), true);
    assert_eq!(ring.len(), first_len, "a key the console took never reaches the first ring");
    assert_eq!(stream.len(), azos_limits::INPUTD as u32);
    // Each region fits the page the kernel makes it in.
    assert!(RING_BYTES <= 4096 && FOCUS_BYTES <= 4096);
    if !azos_limits::INPUTD {
        assert!(console_holds(), "without the input server the keyboard is always the console's");
        return;
    }

    // The stream's words say whether the console was given the event; the
    // first ring's never carry the mark.
    while stream.len() > 0 {
        let _ = stream.try_pop();
    }
    observe(pack(EV_KEY, 30, 1), true);
    observe(pack(EV_KEY, 30, 1), false);
    assert_eq!(stream.try_pop().1, pack(EV_KEY, 30, 1) | STREAM_CONSOLE, "the console's: marked");
    assert_eq!(stream.try_pop().1, pack(EV_KEY, 30, 1), "withheld for a holder: plain");
    while ring.len() > 0 {
        let _ = ring.try_pop();
    }
    assert!(publish(pack(EV_KEY, 42, 1), true).kept());
    assert_eq!(ring.try_pop().1, pack(EV_KEY, 42, 1), "the first ring's copy is plain");
    assert_eq!(stream.try_pop().1, pack(EV_KEY, 42, 1) | STREAM_CONSOLE);

    // The focus word: the input server's decision, read per event; the chord
    // gives the keyboard back to the console without the server.
    let focus = unsafe { &*((fbase + FOCUS_OFFSET) as *const AtomicU32) };
    assert_eq!(focus.load(Ordering::Acquire), 0, "install zeroes the focus word: the console's");
    assert!(console_holds());
    focus.store(7, Ordering::Release);
    assert!(!console_holds(), "generation 7 holds the focus");
    attention();
    assert_eq!(focus.load(Ordering::Acquire), 0);
    assert!(console_holds(), "the chord hands the keyboard back to the console");

    // **Discriminates** the split: the terminal server maps the event region
    // read-write, and whatever it writes there (here: every byte after the
    // first ring's counter, and the whole region at the end of the test) moves
    // neither the decision nor the stream, which only the focus page holds.
    focus.store(7, Ordering::Release);
    let queued = stream.len();
    for i in DROPS_OFFSET + 4..RING_BYTES {
        mem.0[i] = 0;
    }
    assert!(!console_holds(), "the console cannot take the keyboard back through its region");
    assert_eq!(stream.len(), queued, "the stream is not in the region the console maps");

    // **Discriminates** the stream's wake (the input server used to poll it
    // on a timer): a push into a stream whose consumer announced a sleep
    // calls the installed waker once, on the stream's head word; a push
    // with nobody asleep calls nothing.
    assert_eq!(stream.len(), 0);
    let wakes = WAKES.load(Ordering::SeqCst);
    observe(pack(EV_KEY, 30, 1), false);
    assert_eq!(WAKES.load(Ordering::SeqCst), wakes, "nobody announced a sleep: no wake");
    let _ = stream.try_pop();
    let RingSleep::Wait { addr, .. } = stream.consumer_sleep() else { panic!("an empty stream lets its consumer sleep") };
    assert_eq!(addr, fbase + STREAM_OFFSET + RING_HEAD);
    observe(pack(EV_KEY, 30, 0), false);
    assert_eq!(WAKES.load(Ordering::SeqCst), wakes + 1, "the push owes the sleeper a wake");
    assert_eq!(WOKE_AT.load(Ordering::SeqCst) as usize, STREAM_OFFSET + RING_HEAD, "on the word it sleeps on");
    assert!(publish(pack(EV_REL, 0, 1), true).kept());
    assert_eq!(WAKES.load(Ordering::SeqCst), wakes + 1, "the flag was taken: the next push owes nothing");
    // `publish` wakes it too.
    while stream.len() > 0 {
        let _ = stream.try_pop();
    }
    assert!(matches!(stream.consumer_sleep(), RingSleep::Wait { .. }));
    assert!(publish(pack(EV_REL, 0, 2), true).kept());
    assert_eq!(WAKES.load(Ordering::SeqCst), wakes + 2);
    // The whole region rewritten by its other holder: still the holder's.
    mem.0.fill(0);
    assert!(!console_holds(), "no word of the event region is the focus");
    focus.store(0, Ordering::Release);
    assert!(console_holds());
}

/// The event region the terminal server maps read-write holds the first ring
/// and nothing else: every stream write lands on the focus page.
#[test]
fn input_ring_is_driver_written() {
    #[repr(align(64))]
    struct Mem([u8; RING_BYTES]);
    #[repr(align(64))]
    struct Page([u8; FOCUS_BYTES]);
    let region = Box::leak(Box::new(Mem([0xAA; RING_BYTES])));
    let page = Box::leak(Box::new(Page([0; FOCUS_BYTES])));
    let fbase = page.0.as_mut_ptr() as usize;
    assert_eq!(RING_BYTES, DROPS_OFFSET + 64, "the region ends at the first ring's counter line");
    assert!(STREAM_OFFSET + SpscRing::bytes(STREAM_CAP) <= STREAM_DROPS_OFFSET && STREAM_DROPS_OFFSET + 4 <= FOCUS_BYTES);
    stream_ring(fbase).init();
    let page = Focus::new(map(fbase, FOCUS_BYTES)).unwrap();
    for i in 0..=STREAM_CAP {
        stream_push(&page, pack(EV_KEY, 30, i));
    }
    assert!(region.0.iter().all(|&b| b == 0xAA), "no stream write reaches the region the terminal maps");
    let stream = stream_ring(fbase);
    assert_eq!(stream.len(), STREAM_CAP, "the words are on the focus page");
}
