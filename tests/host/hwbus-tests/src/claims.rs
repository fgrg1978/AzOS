// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who holds a device's ring-3 claims: one DMA owner per device, the tasks that mapped its registers, and what the other
//! members of an isolation group must show before one task binds the group.

use super::{pci, rules, virtio, Fake, Recorder, ALL};
use azos_hwbus::*;

const A: u64 = 0x1000_2000;

fn three(policy: Policy) -> (Bus, [Handle; 3]) {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let hs = [A, 0x1000_3000, 0x1000_4000].map(|base| bus.add(virtio(2, base), &mut rec).unwrap());
    bus.bind_all(&rules(&[], policy), &mut Fake::with(ALL), &mut rec);
    (bus, hs)
}

fn peers(d: &Device) -> bool {
    d.base != A
}

/// **Mutation.** Dropping the `open_to` test in `claim_dma_window` lets task 8 book; not clearing the owner at zero keeps 7.
#[test]
fn dma_owner_is_one_task() {
    let (mut bus, [a, ..]) = three(Policy::TopologyOnly);
    assert!(bus.claim_dma_window(a, 7).is_some());
    assert_eq!(bus.dma_owner(a), Some(7));
    assert!(bus.claim_dma_window(a, 7).is_some());
    assert_eq!(bus.claim_dma_window(a, 8), None);
    bus.unclaim_dma_window(a);
    assert_eq!(bus.claim_dma_window(a, 8), None, "one booking is still open");
    bus.unclaim_dma_window(a);
    assert_eq!(bus.dma_owner(a), None);
    assert!(bus.claim_dma_window(a, 8).is_some());
}

#[test]
fn peers_untouched_are_open() {
    let (bus, [a, ..]) = three(Policy::TopologyOnly);
    assert_eq!(bus.peers_open_to(a, 7, peers), Ok(false));
}

/// **Mutation.** Dropping `held |= ...` reports no live binding; dropping the `dma.open_to` test accepts task 8.
#[test]
fn peer_dma_held_to_owner() {
    let (mut bus, [a, b, _]) = three(Policy::TopologyOnly);
    bus.claim_dma_window(b, 7).unwrap();
    assert_eq!(bus.peers_open_to(a, 7, peers), Ok(true));
    assert_eq!(bus.peers_open_to(a, 8, peers), Err(PeerRefusal::OtherTask));
}

/// **Mutation.** `Claimant::with` returning `self` never marks two tasks; dropping the `regs.open_to` test accepts task 8.
#[test]
fn peer_mapped_by_other_refused() {
    let (mut bus, [a, b, _]) = three(Policy::TopologyOnly);
    bus.claim_user_window_by(b, 7).unwrap();
    assert_eq!(bus.peers_open_to(a, 7, peers), Ok(false));
    assert_eq!(bus.peers_open_to(a, 8, peers), Err(PeerRefusal::OtherTask));
    bus.claim_user_window_by(b, 8).unwrap();
    assert_eq!(bus.peers_open_to(a, 7, peers), Err(PeerRefusal::OtherTask), "two tasks mapped it");
}

/// **Mutation.** Dropping the `h == except` skip makes the booked device its own peer.
#[test]
fn booked_device_is_no_peer() {
    let (mut bus, [a, ..]) = three(Policy::TopologyOnly);
    bus.claim_user_window_by(a, 3).unwrap();
    bus.claim_user_window_by(a, 4).unwrap();
    assert_eq!(bus.peers_open_to(a, 7, |_| true), Ok(false));
}

/// **Mutation.** Dropping the `user_settled` test accepts a peer a kernel driver owns.
#[test]
fn peer_with_driver_refused() {
    let (bus, [a, ..]) = three(Policy::Auto);
    assert_eq!(bus.get(a).unwrap().state, State::Bound);
    assert_eq!(bus.peers_open_to(a, 7, peers), Err(PeerRefusal::Driver));
}

/// **Mutation.** Not resetting `regs` when the last booking goes keeps task 7 as a holder.
#[test]
fn unclaimed_registers_clear_holder() {
    let (mut bus, [a, b, _]) = three(Policy::TopologyOnly);
    bus.claim_user_window_by(b, 7).unwrap();
    bus.unclaim_user_window(b);
    bus.claim_user_window_by(b, 8).unwrap();
    assert_eq!(bus.peers_open_to(a, 8, peers), Ok(false));
}

/// **Mutation.** Not marking `regs` in `claim_user_ports` lets a peer whose ports a task opened pass.
#[test]
fn peer_with_ports_open_refused() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let a = bus.add(pci(0x1af4, 0x1041, 0x02_0000, 4), &mut rec).unwrap();
    bus.add(pci(0x1af4, 0x1041, 0x02_0000, 5).with_io_bar(0x300, 0x20), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut Fake::with(ALL), &mut rec);
    let peer = |d: &Device| d.pci.device == 5;
    assert_eq!(bus.claim_user_ports(0x300, 0x31f, 7), Ok(()));
    assert_eq!(bus.peers_open_to(a, 8, peer), Err(PeerRefusal::OtherTask));
    assert_eq!(bus.peers_open_to(a, 7, peer), Ok(false), "the task that opened them");
    bus.unclaim_user_ports(0x300, 0x31f);
    assert_eq!(bus.peers_open_to(a, 8, peer), Ok(false));
}

fn grouped(policy: Policy) -> (Bus, [Handle; 3]) {
    let (mut bus, hs) = three(policy);
    bus.set_group_peers(|a, b| a.base != b.base);
    (bus, hs)
}

/// **Mutation.** Dropping the `group_held` test in `claim_user_window_by` lets task 8 map B after task 7 bound A.
#[test]
fn group_registers_after_dma_refused() {
    let (mut bus, [a, b, _]) = grouped(Policy::TopologyOnly);
    bus.claim_dma_window(a, 7).unwrap();
    assert_eq!(bus.claim_user_window_by(b, 8), None);
    assert!(bus.claim_user_window_by(b, 7).is_some(), "the owner maps its other function");
    bus.unclaim_dma_window(a);
    bus.unclaim_user_window(b);
    assert!(bus.claim_user_window_by(b, 8).is_some(), "nobody holds the group any more");
}

/// **Mutation.** Dropping the `group_held` test in `claim_dma_window` lets task 8 bind A after task 7 mapped B.
#[test]
fn group_dma_after_registers_refused() {
    let (mut bus, [a, b, _]) = grouped(Policy::TopologyOnly);
    bus.claim_user_window_by(b, 7).unwrap();
    assert_eq!(bus.claim_dma_window(a, 8), None);
    assert_eq!(bus.claim_user_window_by(a, 8), None);
    assert!(bus.claim_dma_window(a, 7).is_some());
}

/// **Mutation.** `set_group_peers` never read: tasks 7 and 8 then hold peers at once.
#[test]
fn ungrouped_devices_are_independent() {
    let (mut bus, [a, b, _]) = three(Policy::TopologyOnly);
    bus.claim_dma_window(a, 7).unwrap();
    assert!(bus.claim_user_window_by(b, 8).is_some());
}

/// **Mutation.** Dropping the grouped device's own `regs.open_to` test lets task 8 bind DMA while task 7 holds the registers.
#[test]
fn grouped_regs_dma_one_task() {
    let (mut bus, [a, ..]) = grouped(Policy::TopologyOnly);
    bus.claim_user_window_by(a, 7).unwrap();
    assert_eq!(bus.claim_dma_window(a, 8), None);
    assert!(bus.claim_dma_window(a, 7).is_some());
    assert_eq!(bus.claim_user_window_by(a, 8), None, "its DMA is task 7's");
}

/// **Mutation.** Making the own `regs.open_to` test unconditional refuses the restarted driver of a lone device.
#[test]
fn restarted_driver_binds_again() {
    let (mut bus, [a, ..]) = three(Policy::TopologyOnly);
    bus.claim_user_window_by(a, 7).unwrap();
    bus.claim_user_window_by(a, 8).unwrap();
    assert!(bus.claim_dma_window(a, 8).is_some());
}

/// **Mutation.** Skipping the group test in `claim_user_ports` lets task 8 open the ports of a peer task 7 holds.
#[test]
fn group_ports_refused() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let a = bus.add(pci(0x1af4, 0x1041, 0x02_0000, 4).with_window(0x2000_0000, 0x1000), &mut rec).unwrap();
    bus.add(pci(0x1af4, 0x1041, 0x02_0000, 5).with_window(0x2000_1000, 0x1000).with_io_bar(0x300, 0x20), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut Fake::with(ALL), &mut rec);
    bus.set_group_peers(|x, y| x.pci.device != y.pci.device);
    bus.claim_dma_window(a, 7).unwrap();
    assert!(bus.claim_user_ports(0x300, 0x31f, 8).is_err());
    assert_eq!(bus.claim_user_ports(0x300, 0x31f, 7), Ok(()));
}

/// **Mutation.** Ports that name no task would leave a device that task 7 opened out of its own DMA binding.
#[test]
fn ports_holder_binds_dma() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let a = bus.add(pci(0x1af4, 0x1041, 0x02_0000, 5).with_window(0x2000_0000, 0x1000).with_io_bar(0x300, 0x20), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut Fake::with(ALL), &mut rec);
    bus.claim_user_ports(0x300, 0x31f, 7).unwrap();
    assert!(bus.claim_dma_window(a, 7).is_some());
    assert_eq!(bus.claim_dma_window(a, 8), None);
}
