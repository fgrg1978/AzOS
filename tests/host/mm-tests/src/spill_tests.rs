// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The path reserve against a fake kernel-memory ledger and a fake stop request: real threads stand in for tasks, and the host
//! wait yields the thread. A wait that never ends fails a timeout here instead of hanging the suite.

use super::budget::KmemClass;
use super::path_reserve::{lease, lease_capped, retire, set_hooks, waiting, LeaseError, SpillLease, SPILL_BYTES, RESERVE_UNITS};
use std::collections::BTreeMap;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Barrier, Mutex, Once};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::{Duration, Instant};

const UNIT: u64 = SPILL_BYTES as u64;
const LONG: Duration = Duration::from_secs(10);
const SHORT: Duration = Duration::from_millis(250);

static LEDGER: Mutex<BTreeMap<u32, (u64, u64)>> = Mutex::new(BTreeMap::new());
static STOPPED: Mutex<Vec<ThreadId>> = Mutex::new(Vec::new());

/// Keys whose refusal would leave a record.
static RECORDED: Mutex<Vec<u32>> = Mutex::new(Vec::new());

fn fake_charge(key: u32, class: KmemClass, bytes: u64) -> bool {
    let ok = fake_try_charge(key, class, bytes);
    if !ok {
        RECORDED.lock().unwrap().push(key);
    }
    ok
}

fn fake_try_charge(key: u32, class: KmemClass, bytes: u64) -> bool {
    assert_eq!(class, KmemClass::PathSpill);
    let mut l = LEDGER.lock().unwrap();
    let e = l.entry(key).or_insert((0, u64::MAX));
    if e.0 + bytes > e.1 {
        return false;
    }
    e.0 += bytes;
    true
}

fn fake_discharge(key: u32, _class: KmemClass, bytes: u64) {
    LEDGER.lock().unwrap().entry(key).or_insert((0, u64::MAX)).0 -= bytes;
}

fn fake_stop() -> bool {
    STOPPED.lock().unwrap().contains(&thread::current().id())
}

fn setup() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| set_hooks(fake_charge, fake_try_charge, fake_discharge, fake_stop));
}

fn used(key: u32) -> u64 {
    LEDGER.lock().unwrap().get(&key).map_or(0, |e| e.0)
}

fn limit(key: u32, bytes: u64) {
    LEDGER.lock().unwrap().entry(key).or_insert((0, u64::MAX)).1 = bytes;
}

fn wait_until(what: &str, cond: impl Fn() -> bool) {
    let end = Instant::now() + LONG;
    while !cond() {
        assert!(Instant::now() < end, "timed out: {what}");
        thread::sleep(Duration::from_millis(2));
    }
}

/// A lease that must come at once; a wait that does not end fails here.
fn get(key: u32, units: usize) -> SpillLease {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(lease_capped(key, units, 3));
    });
    rx.recv_timeout(LONG).expect("the lease neither came nor failed").expect("the lease was refused")
}

/// A task that takes `units`, reports, and keeps them until told to let go.
struct Holder {
    got: mpsc::Receiver<Result<(), LeaseError>>,
    go: mpsc::Sender<()>,
    join: Option<JoinHandle<()>>,
}

fn hold(key: u32, units: usize, cap: usize) -> Holder {
    let (got_tx, got) = mpsc::channel();
    let (go, go_rx) = mpsc::channel::<()>();
    let join = thread::spawn(move || match lease_capped(key, units, cap) {
        Ok(l) => {
            got_tx.send(Ok(())).unwrap();
            let _ = go_rx.recv();
            drop(l);
        }
        Err(e) => got_tx.send(Err(e)).unwrap(),
    });
    Holder { got, go, join: Some(join) }
}

impl Holder {
    fn outcome(&self) -> Result<(), LeaseError> {
        self.got.recv_timeout(LONG).expect("the lease neither came nor failed")
    }

    fn still_waiting(&self) -> bool {
        matches!(self.got.recv_timeout(SHORT), Err(RecvTimeoutError::Timeout))
    }

    fn id(&self) -> ThreadId {
        self.join.as_ref().unwrap().thread().id()
    }

    fn release(mut self) {
        let _ = self.go.send(());
        self.join.take().unwrap().join().unwrap();
    }
}

fn stop(h: &Holder) {
    STOPPED.lock().unwrap().push(h.id());
}

fn unstop(h: &Holder) {
    STOPPED.lock().unwrap().retain(|&t| t != h.id());
}

#[test]
fn no_units_before_first_lease() {
    setup();
    let key = 0x5101;
    assert_eq!(used(key), 0);
    drop(get(key, 0));
    assert_eq!((used(key), waiting(key)), (0, 0), "an empty lease makes nothing");
    let l = get(key, 1);
    assert_eq!(used(key), UNIT, "only the unit asked for is made, not the whole reserve");
    drop(l);
    retire(key);
}

#[test]
fn charge_equals_units_made() {
    setup();
    let key = 0x5102;
    drop(get(key, 2));
    assert_eq!(used(key), 2 * UNIT);
    drop(get(key, 2));
    assert_eq!(used(key), 2 * UNIT, "units kept on the free list are not charged again");
    drop(get(key, 3));
    assert_eq!(used(key), 3 * UNIT, "only the missing unit is made");
    retire(key);
    assert_eq!(used(key), 0);
}

#[test]
fn three_leasers_of_two_finish() {
    setup();
    let key = 0x5103;
    drop(get(key, 3));
    let gate = Arc::new(Barrier::new(3));
    let (done_tx, done) = mpsc::channel();
    for _ in 0..3 {
        let (gate, done_tx) = (gate.clone(), done_tx.clone());
        thread::spawn(move || {
            for _ in 0..100 {
                gate.wait();
                let l = lease_capped(key, 2, 3).unwrap();
                assert_eq!(l.units(), 2);
                thread::yield_now();
                drop(l);
            }
            done_tx.send(()).unwrap();
        });
    }
    for _ in 0..3 {
        done.recv_timeout(Duration::from_secs(60)).expect("leasers of two deadlocked");
    }
    assert_eq!(used(key), 3 * UNIT, "never more than the reserve");
    retire(key);
}

#[test]
fn second_lease_waits_then_runs() {
    setup();
    let key = 0x5104;
    let a = get(key, 3);
    let b = hold(key, 1, 3);
    assert!(b.still_waiting(), "no unit is free");
    drop(a);
    assert_eq!(b.outcome(), Ok(()));
    b.release();
    retire(key);
}

#[test]
fn fifo_big_waiter_goes_first() {
    setup();
    for round in 0..20 {
        let key = 0x5200 + round;
        let a = get(key, 3);
        let big = hold(key, 3, 3);
        wait_until("the big asker in line", || waiting(key) == 1);
        let small = hold(key, 1, 3);
        wait_until("the small asker in line", || waiting(key) == 2);
        drop(a);
        assert_eq!(big.outcome(), Ok(()), "round {round}: the small asker took a unit ahead of the big one");
        assert!(small.still_waiting(), "round {round}: three units are out");
        big.release();
        assert_eq!(small.outcome(), Ok(()));
        small.release();
        retire(key);
    }
}

#[test]
fn released_prefix_reads_zero() {
    setup();
    let key = 0x5105;
    let mut l = get(key, 3);
    l.prefix_mut(0, 100).fill(0xA5);
    l.prefix_mut(1, SPILL_BYTES).fill(0xA5);
    l.prefix_mut(2, 7).fill(0xA5);
    l.prefix_mut(2, 3).fill(0x5A);
    drop(l);
    let l = get(key, 3);
    for i in 0..3 {
        assert!(l.unit(i).iter().all(|&b| b == 0), "unit {i} kept bytes of the last lessee");
    }
    drop(l);
    retire(key);
}

#[test]
fn two_tasks_never_share_bytes() {
    setup();
    let key = 0x5106;
    let (done_tx, done) = mpsc::channel();
    for pat in [0xA1u8, 0xB2] {
        let done_tx = done_tx.clone();
        thread::spawn(move || {
            for round in 0..300 {
                let mut l = lease_capped(key, 1, 3).unwrap();
                assert!(l.unit(0).iter().all(|&b| b == 0), "round {round}: a unit came with the other task's bytes");
                let n = 1 + (round * 37) % SPILL_BYTES;
                l.prefix_mut(0, n).fill(pat);
                thread::yield_now();
                assert!(l.unit(0)[..n].iter().all(|&b| b == pat), "round {round}: another task wrote into this lease");
            }
            done_tx.send(()).unwrap();
        });
    }
    for _ in 0..2 {
        done.recv_timeout(LONG).expect("a task did not finish or failed a check");
    }
    retire(key);
}

#[test]
fn interrupted_wait_takes_nothing() {
    setup();
    let key = 0x5107;
    let a = get(key, 3);
    let b = hold(key, 2, 3);
    wait_until("b in line", || waiting(key) == 1);
    stop(&b);
    assert_eq!(b.outcome(), Err(LeaseError::Interrupted));
    unstop(&b);
    b.release();
    assert_eq!(waiting(key), 0, "an interrupted asker leaves the line");
    drop(a);
    assert_eq!(get(key, 3).units(), 3, "nothing was taken or lost");
    retire(key);
}

#[test]
fn interrupted_head_frees_the_line() {
    setup();
    let key = 0x5108;
    let a = get(key, 3);
    let big = hold(key, 3, 3);
    wait_until("big in line", || waiting(key) == 1);
    let small = hold(key, 1, 3);
    wait_until("small in line", || waiting(key) == 2);
    stop(&big);
    assert_eq!(big.outcome(), Err(LeaseError::Interrupted));
    unstop(&big);
    big.release();
    drop(a);
    assert_eq!(small.outcome(), Ok(()), "the asker behind an interrupted head is never looked at again");
    small.release();
    retire(key);
}

#[test]
fn oversize_request_is_refused() {
    setup();
    let key = 0x5109;
    let h = hold(key, 4, 3);
    assert_eq!(h.outcome(), Err(LeaseError::TooMany));
    h.release();
    let h = hold(key, RESERVE_UNITS + 1, RESERVE_UNITS);
    assert_eq!(h.outcome(), Err(LeaseError::TooMany));
    h.release();
    assert_eq!(used(key), 0);
    let whole = thread::spawn(move || lease(key, RESERVE_UNITS).map(|l| l.units()));
    assert_eq!(whole.join().unwrap(), Ok(RESERVE_UNITS), "the whole reserve can be asked for");
    retire(key);
}

#[test]
fn refused_creation_without_units_errs() {
    setup();
    let key = 0x510A;
    limit(key, 0);
    let h = hold(key, 1, 3);
    assert_eq!(h.outcome(), Err(LeaseError::Unavailable));
    h.release();
    assert_eq!((used(key), waiting(key)), (0, 0));
    retire(key);
}

#[test]
fn refused_creation_waits_for_holder() {
    setup();
    let key = 0x510B;
    limit(key, UNIT);
    let a = get(key, 1);
    let b = hold(key, 1, 3);
    assert!(b.still_waiting(), "the limit refuses a second unit, so it waits for the first");
    drop(a);
    assert_eq!(b.outcome(), Ok(()));
    assert_eq!(used(key), UNIT, "the refused unit left no charge");
    b.release();
    retire(key);
}

#[test]
fn partial_creation_is_unavailable() {
    setup();
    let key = 0x510C;
    limit(key, UNIT);
    let h = hold(key, 2, 3);
    assert_eq!(h.outcome(), Err(LeaseError::Unavailable), "one unit made, none held, two asked for");
    h.release();
    assert_eq!(used(key), UNIT);
    assert_eq!(get(key, 1).units(), 1, "the unit that was made is usable");
    assert_eq!(used(key), UNIT);
    retire(key);
}

#[test]
fn retire_gives_charge_back() {
    setup();
    let key = 0x510D;
    drop(get(key, 2));
    let out = get(key, 1);
    retire(key);
    assert_eq!(used(key), UNIT, "the unit still out stays charged until its lease ends");
    drop(out);
    assert_eq!(used(key), 0);

    let a = get(key, 3);
    let b = hold(key, 1, 3);
    wait_until("b in line", || waiting(key) == 1);
    retire(key);
    assert_eq!(b.outcome(), Err(LeaseError::Unavailable), "the Domain is gone");
    b.release();
    drop(a);
    assert_eq!(used(key), 0);
}

#[test]
fn owner_and_epoch_recorded() {
    setup();
    let key = 0x510E;
    let owners = thread::spawn(move || {
        azos_sync::waitqueue::set_caller_tid(77);
        let (a, b) = (lease_capped(key, 1, 3).unwrap(), lease_capped(key, 1, 3).unwrap());
        (a.owner(), b.owner())
    });
    let (a, b) = owners.join().unwrap();
    assert_eq!((a.0, b.0), (77, 77));
    assert_eq!(b.1, a.1 + 1, "each lease has its own epoch");
    retire(key);
}

/// A path moved out of its unit is charged by its length, outlives the lease and gives its charge back; a ledger that refuses it
/// leaves the unit as it was, and no record: the call is served from the unit.
#[test]
fn copy_outlives_its_unit() {
    setup();
    let key = 0x7D00_0001;
    let mut l = get(key, 1);
    l.prefix_mut(0, 300).fill(b'p');
    let units = used(key);
    let copy = l.copy_out(0, 300).expect("a copy");
    assert_eq!(used(key), units + 300);
    limit(key, units + 300);
    assert!(l.copy_out(0, 1).is_none(), "past the limit");
    assert_eq!((l.unit(0)[299], used(key)), (b'p', units + 300));
    assert!(!RECORDED.lock().unwrap().contains(&key), "a refusal nobody suffered");
    drop(l);
    assert_eq!(copy.bytes(), [b'p'; 300]);
    drop(copy);
    assert_eq!(used(key), units);
}
