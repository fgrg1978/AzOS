// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The queue-pair table and the one doorbell rule it applies to every backend.
//! [`Wire`] delivers a posted frame only when the doorbell rings, so a frame the rule forgets to announce never
//! arrives.

use crate::net_queue::{batch_begin, batch_begin_all, batch_end, batch_end_all, batch_open, flush, reap_rx, reap_tx, register_usb, submit, tx_room_again, tx_stalled, unregister_usb};
use crate::pci_nic_tests::{kick, kicks};
use azos_drv_api::net::{NetError, NetQueue, TxDoorbell};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// One test at a time may hold the table's USB slot.
static TABLE: Mutex<()> = Mutex::new(());

/// Gives the table's USB slot back when the test ends, even if the test fails.
struct Registered;

impl Drop for Registered {
    fn drop(&mut self) {
        unregister_usb();
    }
}

/// A queue pair whose submission ring holds `depth` frames until `ring` moves them to receive.
struct Wire {
    depth: usize,
    sq: Mutex<Vec<Vec<u8>>>,
    rx: Mutex<VecDeque<Vec<u8>>>,
    rings: AtomicUsize,
    delivered: AtomicUsize,
    /// Receive buffers handed back by `reap_rx` that no doorbell announced.
    rx_unannounced: AtomicUsize,
    /// What it answers to `wakes_poller`.
    announces: bool,
}

impl Wire {
    fn new(depth: usize) -> Wire {
        Wire { depth, sq: Mutex::new(Vec::new()), rx: Mutex::new(VecDeque::new()), rings: AtomicUsize::new(0), delivered: AtomicUsize::new(0), rx_unannounced: AtomicUsize::new(0), announces: false }
    }
}

impl NetQueue for Wire {
    fn is_ready(&self) -> bool {
        true
    }
    fn mac(&self) -> [u8; 6] {
        [2, 0, 0, 0, 0, 9]
    }
    fn post(&self, frame: &[u8]) -> Result<usize, NetError> {
        let mut sq = self.sq.lock().unwrap();
        if sq.len() >= self.depth {
            return Err(NetError::QueueFull);
        }
        sq.push(frame.to_vec());
        Ok(frame.len())
    }
    fn wakes_poller(&self) -> bool {
        self.announces
    }
    fn ring(&self) {
        self.rx_unannounced.store(0, Ordering::SeqCst);
        let mut sq = self.sq.lock().unwrap();
        if sq.is_empty() {
            return;
        }
        self.rings.fetch_add(1, Ordering::SeqCst);
        for f in sq.drain(..) {
            let n = self.delivered.fetch_add(1, Ordering::SeqCst) + 1;
            // Canary: the NIC loses every 100th frame it is given.
            if cfg!(feature = "net-queue-drop-canary") && n % 100 == 0 {
                continue;
            }
            self.rx.lock().unwrap().push_back(f);
        }
    }
    fn reap_rx(&self, max: usize, f: &mut dyn FnMut(&[u8])) -> usize {
        let mut n = 0;
        while n < max {
            let Some(frame) = self.rx.lock().unwrap().pop_front() else { break };
            f(&frame);
            n += 1;
        }
        self.rx_unannounced.fetch_add(n, Ordering::SeqCst);
        n
    }
}

fn tagged(i: usize) -> [u8; 60] {
    let mut f = [0u8; 60];
    f[..8].copy_from_slice(&(i as u64).to_le_bytes());
    f
}

fn drain(nic: usize) -> Vec<u64> {
    let mut seen = Vec::new();
    while reap_rx(nic, 16, &mut |f| seen.push(u64::from_le_bytes(f[..8].try_into().unwrap()))) != 0 {}
    seen
}

/// A thousand frames posted in batches all arrive in order, with one TX doorbell
/// per batch bound and one for any remainder at the end of each burst.
/// Canary: build with `net-queue-drop-canary` (the NIC loses every 100th frame) and the count falls to 990.
/// With `net-queue-no-end-ring`, any remainder is still in the submission ring at batch end.
#[test]
fn every_frame_posted_through_the_table_arrives_in_order_with_few_doorbells() {
    static WIRE: std::sync::OnceLock<Wire> = std::sync::OnceLock::new();
    let _g = TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let wire = WIRE.get_or_init(|| Wire::new(azos_limits::NET_TX_BATCH_MAX as usize + 3));
    let nic = register_usb(wire).expect("a free number");
    let _slot = Registered;
    let mut seen = Vec::new();
    for burst in 0..10 {
        batch_begin(nic);
        for i in 0..100 {
            submit(nic, &tagged(burst * 100 + i)).unwrap();
        }
        batch_end(nic);
        assert!(wire.sq.lock().unwrap().is_empty(), "batch end left frames unannounced");
        seen.extend(drain(nic));
    }
    assert_eq!(seen.len(), 1000, "the NIC must deliver every frame once");
    assert!(seen.iter().copied().eq(0..1000), "every frame, once, in order");
    let rings = wire.rings.load(Ordering::SeqCst);
    let bound = azos_limits::NET_TX_BATCH_MAX as usize;
    assert_eq!(rings, 10 * 100usize.div_ceil(bound), "nonempty TX doorbells across all bursts");
}

/// A frame outside a batch is announced at once, because no flush is coming.
/// Inside a batch, frames below the bound wait until a flush or the end.
/// Canary: drop the `depth == 0` arm of `TxDoorbell::posted` and the first assertion fails.
#[test]
fn a_lone_frame_rings_at_once_a_batched_one_at_the_end_and_flush_does_not_wait() {
    static WIRE: std::sync::OnceLock<Wire> = std::sync::OnceLock::new();
    let _g = TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let wire = WIRE.get_or_init(|| Wire::new(64));
    let nic = register_usb(wire).expect("a free number");
    let _slot = Registered;
    submit(nic, &tagged(1)).unwrap();
    assert_eq!(drain(nic), vec![1], "outside a batch the frame is on its way at once");
    assert_eq!(wire.rx_unannounced.load(Ordering::SeqCst), 0, "outside a batch the buffers a reap handed back are announced");
    batch_begin(nic);
    submit(nic, &tagged(2)).unwrap();
    if azos_limits::NET_TX_BATCH_MAX > 1 {
        assert!(drain(nic).is_empty(), "below the bound it waits");
    }
    flush(nic);
    assert_eq!(drain(nic), vec![2], "a flush point does not wait for the batch");
    assert_ne!(wire.rx_unannounced.load(Ordering::SeqCst), 0, "inside a batch the buffers wait for its end");
    submit(nic, &tagged(3)).unwrap();
    batch_end(nic);
    assert_eq!(wire.rx_unannounced.load(Ordering::SeqCst), 0, "the end of the batch announces them");
    assert_eq!(drain(nic), vec![3]);
}

/// A full submission ring is announced so the device can free it, and the refused
/// frame is `QueueFull`, then accepted once the ring has room.
/// Canary: drop the `QueueFull` arm of `submit` and the ring stays full for good.
#[test]
fn a_full_ring_is_announced_and_the_refused_frame_goes_in_afterwards() {
    static WIRE: std::sync::OnceLock<Wire> = std::sync::OnceLock::new();
    let _g = TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let wire = WIRE.get_or_init(|| Wire::new(2));
    let nic = register_usb(wire).expect("a free number");
    let _slot = Registered;
    batch_begin(nic);
    wire.post(&tagged(1)).unwrap();
    wire.post(&tagged(2)).unwrap();
    assert_eq!(submit(nic, &tagged(3)), Err(NetError::QueueFull));
    assert_eq!(drain(nic), vec![1, 2], "the full ring was announced");
    assert_eq!(submit(nic, &tagged(3)), Ok(60));
    batch_end(nic);
    assert_eq!(drain(nic), vec![3]);
}

/// A pass closes exactly the batches it opened, whatever the table holds when
/// it ends, so an unplugged USB NIC does not leave a batch for the next function.
/// Canary: `net-queue-gated-end` with `net-queue-no-slot-reset` closes only the
/// NICs still in the table, keeps the dead slot's state, and leaves the batch open.
/// Each defence alone still covers this case.
#[test]
fn a_pass_closes_the_batches_it_opened_on_a_nic_that_was_unplugged_meanwhile() {
    static WIRE: std::sync::OnceLock<Wire> = std::sync::OnceLock::new();
    let _g = TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let wire = WIRE.get_or_init(|| Wire::new(8));
    let nic = register_usb(wire).expect("a free number");
    let _slot = Registered;
    let opened = batch_begin_all();
    assert!(batch_open(nic));
    unregister_usb();
    batch_end_all(opened);
    assert!(!batch_open(nic), "the batch of the unplugged NIC was left open");
    assert_eq!(register_usb(wire), Some(nic));
    submit(nic, &tagged(1)).unwrap();
    assert_eq!(drain(nic), vec![1], "a lone frame on the replugged NIC is on its way at once");
}

/// A batch token dropped without `end` (an early return in a send loop) closes
/// the batch itself. Canary: `Drop for TxBatch` doing nothing leaves the batch open.
#[test]
fn a_dropped_batch_token_closes_its_batches() {
    static WIRE: std::sync::OnceLock<Wire> = std::sync::OnceLock::new();
    let _g = TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let wire = WIRE.get_or_init(|| Wire::new(8));
    let nic = register_usb(wire).expect("a free number");
    let _slot = Registered;
    let token = batch_begin_all();
    assert!(batch_open(nic));
    drop(token);
    assert!(!batch_open(nic), "the batch outlived its token");
    submit(nic, &tagged(1)).unwrap();
    assert_eq!(drain(nic), vec![1]);
}

/// A USB slot comes back with no batch open and no frame pending, whatever the
/// previous function left, including a pass that never closed.
/// Canary: `net-queue-no-slot-reset` leaves the state, and the lone frame waits for a batch end that is not coming.
#[test]
fn a_replugged_usb_nic_does_not_inherit_the_batch_of_the_one_before() {
    static WIRE: std::sync::OnceLock<Wire> = std::sync::OnceLock::new();
    let _g = TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let wire = WIRE.get_or_init(|| Wire::new(8));
    let nic = register_usb(wire).expect("a free number");
    let _slot = Registered;
    batch_begin(nic);
    unregister_usb();
    assert_eq!(register_usb(wire), Some(nic));
    assert!(!batch_open(nic));
    submit(nic, &tagged(1)).unwrap();
    assert_eq!(drain(nic), vec![1]);
}

/// A registered USB NIC takes the first free number, calls to that number reach
/// it, a second registration is refused, and after unregister the number names nothing.
/// Drop the `BACKEND_USB` arm of `on_nic!`, or leave the table entry behind in
/// `unregister_usb`, and this fails.
#[test]
fn a_registered_usb_nic_is_reached_by_its_number_until_it_is_gone() {
    static WIRE: std::sync::OnceLock<Wire> = std::sync::OnceLock::new();
    let _g = TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let wire = WIRE.get_or_init(|| Wire::new(8));
    let before = crate::net_queue::count();
    let nic = register_usb(wire).expect("a free number");
    let _slot = Registered;
    assert_eq!(nic, before, "the first free number: nothing already numbered moves");
    assert!(register_usb(wire).is_none(), "one USB NIC at a time");
    assert_eq!(crate::net_queue::count(), before + 1);
    assert_eq!(crate::net_queue::mac(nic), [2, 0, 0, 0, 0, 9]);
    unregister_usb();
    assert_eq!(crate::net_queue::count(), before);
    assert_eq!(submit(nic, &tagged(0)), Err(NetError::NotReady));
    assert_eq!(reap_rx(nic, 4, &mut |_| {}), 0);
    assert_eq!(crate::net_queue::mac(nic), [0u8; 6]);
    assert_eq!(register_usb(wire), Some(nic), "and it can come back");
}

/// The poller has a period only while a NIC that announces nothing is here, whatever came and went since it started, and it is
/// woken when one arrives. Canary `net-queue-global-poll-canary`: a NIC whose task wakes the poller costs the period too.
#[test]
fn poll_period_follows_the_nics() {
    static LOUD: std::sync::OnceLock<Wire> = std::sync::OnceLock::new();
    static MUTE: std::sync::OnceLock<Wire> = std::sync::OnceLock::new();
    let _g = TABLE.lock().unwrap_or_else(|e| e.into_inner());
    crate::net_queue::set_tx_kick(kick);
    let (loud, mute) = (LOUD.get_or_init(|| Wire { announces: true, ..Wire::new(8) }), MUTE.get_or_init(|| Wire::new(8)));
    let _slot = Registered;
    assert!(!crate::net_queue::polled(), "no NIC");
    register_usb(loud).expect("a free number");
    assert!(!crate::net_queue::polled());
    unregister_usb();
    let before = kicks();
    register_usb(mute).expect("a free number");
    assert!(crate::net_queue::polled());
    assert_eq!(kicks(), before + 1, "the poller sleeps on");
    unregister_usb();
    assert!(!crate::net_queue::polled(), "the period outlives the NIC that needed it");
}

/// Outside a batch every frame rings; inside one, only the frame that reaches
/// the bound rings; `end` leaves nothing pending; canary mode rings every frame.
/// Canary: drop the `depth == 0` arm or the `pending >= bound` arm of `TxDoorbell::posted`.
#[test]
fn the_doorbell_rule_rings_outside_a_batch_and_at_the_bound_inside_one() {
    let db = TxDoorbell::new();
    assert!(db.posted(16), "no batch open: ring now");
    db.begin();
    assert!(db.batching());
    assert!(!db.posted(16), "batch open, 1 of 16: wait");
    for _ in 0..14 {
        assert!(!db.posted(16));
    }
    assert!(db.posted(16), "the 16th rings");
    assert!(!db.posted(16), "and the count starts again");
    db.begin();
    db.end();
    assert!(db.batching(), "batches nest");
    db.end();
    assert!(!db.batching());
    db.begin();
    assert!(!db.posted(2), "end cleared the previous batch's pending frame");
    db.set_every_frame(true);
    assert!(db.posted(16), "net-kick-per-frame: ring");
    assert!(!db.batching());
    db.set_every_frame(false);
    db.end();
}

/// The Kconfig relation: a batch fits in the TX ring, two descriptors per frame.
#[test]
fn the_batch_bound_fits_in_the_tx_ring() {
    assert!(azos_limits::NET_TX_BATCH_MAX >= 1);
    assert!(azos_limits::NET_TX_BATCH_MAX <= azos_limits::NET_VIRTIO_TXQ_SIZE / 2);
}

/// A send that finds the ring full wakes the poller once and leaves the NIC stalled; the poller ends the stall, for a NIC that
/// cannot tell when it has room after a millisecond, and says so once.
/// Mutant `nic-stall-silent`: the poller is not woken.
#[test]
fn full_ring_stalls_until_room() {
    static WIRE: std::sync::OnceLock<Wire> = std::sync::OnceLock::new();
    let _g = TABLE.lock().unwrap_or_else(|e| e.into_inner());
    crate::net_queue::set_tx_kick(kick);
    let nic = register_usb(WIRE.get_or_init(|| Wire::new(2))).expect("a free number");
    let _slot = Registered;
    // A refusal another test left on this number.
    crate::net_queue::forget_stall(nic);
    let _ = tx_room_again();
    let before = kicks();
    batch_begin(nic);
    for i in 0..2 {
        submit(nic, &tagged(i)).unwrap();
    }
    assert!(!tx_stalled());
    let t0 = crate::clint::Instant::now();
    assert_eq!(submit(nic, &tagged(2)), Err(NetError::QueueFull));
    assert!(tx_stalled());
    assert_eq!(kicks(), before + 1);
    while tx_stalled() {
        assert!(!tx_room_again());
        let _ = reap_tx();
        crate::clint::yield_now();
        assert!(t0.elapsed().as_secs() < 5, "the stall never ended");
    }
    assert!(t0.elapsed().as_micros() >= 1_000, "retried at once: the poller and the sender take turns for nothing");
    assert!(tx_room_again());
    assert!(!tx_room_again(), "said once");
    batch_end(nic);
}

/// A NIC that a second sender finds full in the moment the poller looks at it.
struct Contended(AtomicUsize);

impl NetQueue for Contended {
    fn mac(&self) -> [u8; 6] {
        [2, 0, 0, 0, 0, 8]
    }
    fn post(&self, _: &[u8]) -> Result<usize, NetError> {
        Err(NetError::QueueFull)
    }
    fn ring(&self) {}
    fn reap_rx(&self, _: usize, _: &mut dyn FnMut(&[u8])) -> usize {
        0
    }
    fn is_ready(&self) -> bool {
        true
    }
    fn tx_room(&self) -> Option<bool> {
        let nic = self.0.load(Ordering::SeqCst);
        assert_eq!(submit(nic, &tagged(1)), Err(NetError::QueueFull));
        Some(true)
    }
}

/// A send refused while the poller looks for room wakes it again: the look may have come before what filled the ring.
/// Mutant `nic-stall-ends-late`: the send takes the stall for one already told.
#[test]
fn refusal_during_look_wakes_again() {
    static NIC: Contended = Contended(AtomicUsize::new(0));
    let _g = TABLE.lock().unwrap_or_else(|e| e.into_inner());
    crate::net_queue::set_tx_kick(kick);
    let nic = register_usb(&NIC).expect("a free number");
    let _slot = Registered;
    NIC.0.store(nic, Ordering::SeqCst);
    assert_eq!(submit(nic, &tagged(0)), Err(NetError::QueueFull));
    let before = kicks();
    let _ = reap_tx();
    assert_eq!(kicks(), before + 1);
    assert!(tx_stalled(), "the second refusal is a stall of its own");
    crate::net_queue::forget_stall(nic);
    let _ = tx_room_again();
}
