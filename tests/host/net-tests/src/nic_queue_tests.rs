// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel receive loop that calls `pass` is not compiled here.

use crate::NET_SERIAL as SERIAL;
use crate::{ip, nic_queue};
use nic_queue::{Refusal, Stamp};
use std::sync::Mutex;

const MAC_A: [u8; 6] = [0x02, 0xAA, 0x00, 0x00, 0x00, 0x01];
const IP_A: [u8; 4] = [10, 1, 0, 2];
const MAC_B: [u8; 6] = [0x02, 0xBB, 0x00, 0x00, 0x00, 0x02];
const IP_B: [u8; 4] = [192, 168, 7, 2];
const COMPANION_ON_B: [u8; 4] = [192, 168, 7, 50];
const COMPANION_ON_A: [u8; 4] = [10, 1, 0, 50];

static SUNK: Mutex<Vec<(u8, Vec<u8>, Stamp)>> = Mutex::new(Vec::new());
static ENDED: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static PEER: Mutex<Option<[u8; 4]>> = Mutex::new(None);

fn sink(ifindex: u8, frame: &[u8], stamp: Stamp) {
    SUNK.lock().unwrap().push((ifindex, frame.to_vec(), stamp));
}

fn end(ifindex: u8) {
    ENDED.lock().unwrap().push(ifindex);
}

fn peer() -> Option<[u8; 4]> {
    *PEER.lock().unwrap()
}

struct Session {
    _g: std::sync::MutexGuard<'static, ()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        nic_queue::reset_for_tests();
        ip::ifaces_reset_for_test();
    }
}

fn begin() -> Session {
    let g = Session { _g: SERIAL.lock().unwrap_or_else(|e| e.into_inner()) };
    azos_drv_irqchip::clint::set_test_time(70_000);
    ip::ifaces_reset_for_test();
    nic_queue::reset_for_tests();
    assert_eq!(ip::iface_attach(0, MAC_A, 1500, [0; 16]), Some(1));
    assert!(ip::iface_configure(1, IP_A, [255, 255, 255, 0], [0; 4]));
    assert_eq!(ip::iface_attach(1, MAC_B, 1500, [0; 16]), Some(2));
    assert!(ip::iface_configure(2, IP_B, [255, 255, 255, 0], [0; 4]));
    SUNK.lock().unwrap().clear();
    ENDED.lock().unwrap().clear();
    *PEER.lock().unwrap() = None;
    nic_queue::set_hooks(sink, end, peer);
    g
}

fn refusals(first: u64) -> Vec<azos_decision::Record> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.seq >= first && r.rule == azos_decision::Rule::NicQueue as u8 {
            v.push(*r);
        }
    });
    v
}

/// Hands out frames in batches of at most `batch`, the way `NetQueue::reap_rx` does.
/// A frame to `dst`, with `tag` in every byte behind it.
fn frame(dst: [u8; 6], tag: u8) -> Vec<u8> {
    let mut f = vec![tag; 60];
    f[..6].copy_from_slice(&dst);
    f
}

struct Nic {
    frames: Vec<Vec<u8>>,
    batch: usize,
    calls: usize,
}

impl Nic {
    fn new(n: usize, batch: usize) -> Nic {
        Nic { frames: (0..n).map(|i| frame([0xFF; 6], i as u8)).collect(), batch, calls: 0 }
    }

    fn recv(&mut self, max: usize, f: &mut dyn FnMut(&[u8])) -> usize {
        self.calls += 1;
        let k = max.min(self.batch).min(self.frames.len());
        for fr in self.frames.drain(..k) {
            f(&fr);
        }
        k
    }
}

#[test]
fn the_verdict_refuses_the_primary_the_link_path_a_missing_queue_and_a_held_one() {
    assert_eq!(nic_queue::verdict(2, 0, true, false, None), Ok(()));
    assert_eq!(nic_queue::verdict(2, 0, false, false, None), Err(Refusal::NoNic));
    assert_eq!(nic_queue::verdict(2, nic_queue::QUEUES_PER_NIC, true, false, None), Err(Refusal::NoQueue));
    assert_eq!(nic_queue::verdict(ip::PRIMARY_IF, 0, true, false, None), Err(Refusal::Primary));
    assert_eq!(nic_queue::verdict(2, 0, true, false, Some(2)), Err(Refusal::LinkPath));
    assert_eq!(nic_queue::verdict(2, 0, true, false, Some(1)), Ok(()), "the link leaves by another interface");
    assert_eq!(nic_queue::verdict(2, 0, true, true, None), Err(Refusal::Taken));
}

/// Canary: drop the `PRIMARY_IF` arm of `verdict` and eth0 is handed over.
#[test]
fn eth1_is_taken_once_and_the_primary_interface_is_refused_and_recorded() {
    let _s = begin();
    assert!(azos_decision::ON, "the decision ring is off: the record assertions would be vacuous");
    let first = azos_decision::total() + 1;
    assert_eq!(nic_queue::take(7, 2, 0), Ok(MAC_B));
    assert!(nic_queue::taken(2) && !nic_queue::taken(1));
    assert_eq!(nic_queue::take(8, 2, 0), Err(Refusal::Taken));
    assert_eq!(nic_queue::take(7, 1, 0), Err(Refusal::Primary));
    assert!(!nic_queue::taken(1), "a refused take takes nothing");
    assert_eq!(nic_queue::take(7, 2, 1), Err(Refusal::NoQueue));
    assert_eq!(nic_queue::take(7, 3, 0), Err(Refusal::NoNic), "no eth2");
    let r = refusals(first);
    assert_eq!(r.len(), 1, "only the refusal that protects the node is recorded: {r:?}");
    assert_eq!((r[0].subject, r[0].n), (7, [1, 0, Refusal::Primary.code()]));
    assert_eq!(r[0].verdict, azos_decision::Verdict::Refuse as u8);
    nic_queue::give_back(2);
    assert!(!nic_queue::taken(2));
    assert_eq!(nic_queue::take(8, 2, 0), Ok(MAC_B), "given back, it can be taken again");
}

/// Canary: drop the `LinkPath` arm, or ask the hook for nothing, and the first take succeeds.
#[test]
fn the_interface_the_link_peer_is_reached_by_is_never_handed_over() {
    let _s = begin();
    let first = azos_decision::total() + 1;
    *PEER.lock().unwrap() = Some(COMPANION_ON_B);
    assert_eq!(ip::route(&COMPANION_ON_B).map(|e| e.ifindex), Some(2), "precondition: the peer is on eth1");
    assert_eq!(nic_queue::take(9, 2, 0), Err(Refusal::LinkPath));
    assert!(!nic_queue::taken(2));
    let r = refusals(first);
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].subject, r[0].n), (9, [2, 0, Refusal::LinkPath.code()]));
    *PEER.lock().unwrap() = Some(COMPANION_ON_A);
    assert_eq!(nic_queue::take(9, 2, 0), Ok(MAC_B), "the link leaves by eth0: eth1 may go");
}

/// Canary `nic-queue-blind-canary`:
/// `pass` ignores the take, answers `None` for eth1 too, and this fails (the
/// stack would get eth1's frames).
#[test]
fn a_taken_queue_goes_to_the_sink_and_the_stack_sees_none_of_it() {
    let _s = begin();
    assert_eq!(nic_queue::take(7, 2, 0), Ok(MAC_B));
    let mut a = Nic::new(3, 4);
    assert_eq!(nic_queue::pass(1, 64, &|| None, &mut |m, f| a.recv(m, f)), None, "eth0 is the stack's");
    assert_eq!(a.calls, 0, "the stack's interface is not drained here");
    let mut b = Nic::new(5, 2);
    assert_eq!(nic_queue::pass(2, 64, &|| None, &mut |m, f| b.recv(m, f)), Some(5));
    let got = SUNK.lock().unwrap().clone();
    assert_eq!(got.len(), 5);
    for (i, (ifx, frame, stamp)) in got.iter().enumerate() {
        assert_eq!((*ifx, frame[6]), (2, i as u8), "in ring order, all on eth1");
        assert!(stamp.ns > 0 && !stamp.hw, "stamped at the driver boundary");
    }
    assert_eq!(*ENDED.lock().unwrap(), vec![2], "one doorbell chance per pass");
    assert!(!nic_queue::stack_may_send(2), "the stack sends nothing by a taken queue");
    assert!(nic_queue::stack_may_send(1));
}

/// The right to a queue is not the right to other hosts' traffic, whatever the NIC lets through.
/// **Canary** `l2-foreign-unicast-canary`.
#[test]
fn queue_holder_sees_no_others() {
    let _s = begin();
    assert_eq!(nic_queue::take(7, 2, 0), Ok(MAC_B));
    let mut b = Nic::new(0, 4);
    b.frames = vec![frame(MAC_B, 1), frame([0x02, 0xCC, 0, 0, 0, 3], 2), frame([0xFF; 6], 3), frame([0x01, 0x1B, 0x19, 0, 0, 0], 4), frame(MAC_A, 5)];
    let before = ip::foreign_l2_drops();
    assert_eq!(nic_queue::pass(2, 64, &|| None, &mut |m, f| b.recv(m, f)), Some(5), "what is dropped was taken off the NIC too");
    let got: Vec<u8> = SUNK.lock().unwrap().iter().map(|(_, f, _)| f[6]).collect();
    assert_eq!(got, [1, 3, 4], "its own address, broadcast and groups");
    assert_eq!(ip::foreign_l2_drops() - before, 2);
}

#[test]
fn a_taken_queue_is_drained_within_the_budget() {
    let _s = begin();
    assert_eq!(nic_queue::take(7, 2, 0), Ok(MAC_B));
    let mut b = Nic::new(10, 3);
    assert_eq!(nic_queue::pass(2, 4, &|| None, &mut |m, f| b.recv(m, f)), Some(4));
    assert_eq!(b.frames.len(), 6);
    nic_queue::give_back(2);
    assert_eq!(nic_queue::pass(2, 4, &|| None, &mut |m, f| b.recv(m, f)), None, "given back: the stack drains it again");
}

/// A frame the NIC stamped goes up with that time; the next one, which it did not, with the kernel's.
#[test]
fn the_nic_stamp_goes_up() {
    let _s = begin();
    assert_eq!(nic_queue::take(7, 2, 0), Ok(MAC_B));
    let mut b = Nic::new(2, 4);
    let left = std::cell::Cell::new(Some(20_000));
    assert_eq!(nic_queue::pass(2, 64, &|| left.take(), &mut |m, f| b.recv(m, f)), Some(2));
    let got: Vec<Stamp> = SUNK.lock().unwrap().iter().map(|(_, _, stamp)| *stamp).collect();
    assert_eq!(got[0], Stamp { ns: 20_000, hw: true });
    assert_eq!(got[1], Stamp { ns: azos_abi::time::ticks_to_ns(70_000, azos_time::TIMER_FREQ), hw: false });
}

/// A NIC that leaves takes the generation of its interface with it: the number stays for the next one.
#[test]
fn replug_bumps_interface_generation() {
    let _s = begin();
    assert_eq!((ip::iface_generation(1), ip::iface_generation(2)), (0, 0));
    assert_eq!(ip::iface_left(1), Some(2));
    assert_eq!((ip::iface_generation(1), ip::iface_generation(2)), (0, 1));
    assert_eq!(ip::iface_attach(1, [0x02, 0xCC, 0, 0, 0, 3], 1500, [0; 16]), Some(2));
    assert_eq!(ip::iface_generation(2), 1, "arriving changes nothing");
    assert_eq!(ip::iface_left(9), None, "no such NIC");
    for _ in 0..2 * azos_abi::nic_queue::GENERATION_SPENT as u32 {
        ip::iface_left(1);
    }
    assert_eq!(ip::iface_generation(2), azos_abi::nic_queue::GENERATION_SPENT, "it never comes round");
    assert_eq!(ip::iface_generation(0), azos_abi::nic_queue::GENERATION_SPENT, "no interface");
}
