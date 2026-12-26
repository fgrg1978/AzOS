// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who holds a device's ring-3 claims: one DMA owner per device, the tasks that mapped its registers, and what the other
//! members of an isolation group must show before one task binds the group.

use super::{checked_bus, pci, rules, virtio, Fake, Recorder, ALL};
use azos_hwbus::*;

const A: u64 = 0x1000_2000;

fn three(policy: Policy) -> (Bus, [Handle; 3]) {
    let mut bus = checked_bus();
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

/// **Mutation.** Dropping `held |= ...` reports no live binding; dropping the `dma_open_to` test accepts task 8.
#[test]
fn peer_dma_held_to_owner() {
    let (mut bus, [a, b, _]) = three(Policy::TopologyOnly);
    bus.claim_dma_window(b, 7).unwrap();
    assert_eq!(bus.peers_open_to(a, 7, peers), Ok(true));
    assert_eq!(bus.peers_open_to(a, 8, peers), Err(PeerRefusal::OtherTask));
}

/// **Mutation.** `Slot::hold` keeping one holder never marks two tasks; dropping the `regs_open_to` test accepts task 8.
#[test]
fn peer_mapped_by_other_refused() {
    let (mut bus, [a, b, _]) = three(Policy::TopologyOnly);
    bus.claim_user_window_by(b, 7, Part::FIRST).unwrap();
    assert_eq!(bus.peers_open_to(a, 7, peers), Ok(false));
    assert_eq!(bus.peers_open_to(a, 8, peers), Err(PeerRefusal::OtherTask));
    bus.claim_user_window_by(b, 8, Part::FIRST).unwrap();
    assert_eq!(bus.peers_open_to(a, 7, peers), Err(PeerRefusal::OtherTask), "two tasks mapped it");
}

/// **Mutation.** Dropping the `h == except` skip makes the booked device its own peer.
#[test]
fn booked_device_is_no_peer() {
    let (mut bus, [a, ..]) = three(Policy::TopologyOnly);
    bus.claim_user_window_by(a, 3, Part::FIRST).unwrap();
    bus.claim_user_window_by(a, 4, Part::FIRST).unwrap();
    assert_eq!(bus.peers_open_to(a, 7, |_| true), Ok(false));
}

/// **Mutation.** Dropping the `user_settled` test accepts a peer a kernel driver owns.
#[test]
fn peer_with_driver_refused() {
    let (bus, [a, ..]) = three(Policy::Auto);
    assert_eq!(bus.get(a).unwrap().state, State::Bound);
    assert_eq!(bus.peers_open_to(a, 7, peers), Err(PeerRefusal::Driver));
}

/// **Mutation.** Not counting the last booking down keeps task 7 as a holder.
#[test]
fn unclaimed_registers_clear_holder() {
    let (mut bus, [a, b, _]) = three(Policy::TopologyOnly);
    bus.claim_user_window_by(b, 7, Part::FIRST).unwrap();
    bus.unclaim_user_window(b, 7);
    bus.claim_user_window_by(b, 8, Part::FIRST).unwrap();
    assert_eq!(bus.peers_open_to(a, 8, peers), Ok(false));
}

/// **Mutation.** Not calling `hold` in `claim_user_ports` lets a peer whose ports a task opened pass.
#[test]
fn peer_with_ports_open_refused() {
    let mut bus = checked_bus();
    let mut rec = Recorder::default();
    let a = bus.add(pci(0x1af4, 0x1041, 0x02_0000, 4), &mut rec).unwrap();
    bus.add(pci(0x1af4, 0x1041, 0x02_0000, 5).with_io_bar(0x300, 0x20), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut Fake::with(ALL), &mut rec);
    let peer = |d: &Device| d.pci.device == 5;
    assert_eq!(bus.claim_user_ports(0x300, 0x31f, 7), Ok(()));
    assert_eq!(bus.peers_open_to(a, 8, peer), Err(PeerRefusal::OtherTask));
    assert_eq!(bus.peers_open_to(a, 7, peer), Ok(false), "the task that opened them");
    bus.unclaim_user_ports(0x300, 0x31f, 7);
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
    assert_eq!(bus.claim_user_window_by(b, 8, Part::FIRST), Err(PartRefusal::NotRing3));
    assert!(bus.claim_user_window_by(b, 7, Part::FIRST).is_ok(), "the owner maps its other function");
    bus.unclaim_dma_window(a);
    bus.unclaim_user_window(b, 7);
    assert!(bus.claim_user_window_by(b, 8, Part::FIRST).is_ok(), "nobody holds the group any more");
}

/// **Mutation.** Dropping the `group_held` test in `claim_dma_window` lets task 8 bind A after task 7 mapped B.
#[test]
fn group_dma_after_registers_refused() {
    let (mut bus, [a, b, _]) = grouped(Policy::TopologyOnly);
    bus.claim_user_window_by(b, 7, Part::FIRST).unwrap();
    assert_eq!(bus.claim_dma_window(a, 8), None);
    assert_eq!(bus.claim_user_window_by(a, 8, Part::FIRST), Err(PartRefusal::NotRing3));
    assert!(bus.claim_dma_window(a, 7).is_some());
}

/// **Mutation.** `set_group_peers` never read: tasks 7 and 8 then hold peers at once.
#[test]
fn ungrouped_devices_are_independent() {
    let (mut bus, [a, b, _]) = three(Policy::TopologyOnly);
    bus.claim_dma_window(a, 7).unwrap();
    assert!(bus.claim_user_window_by(b, 8, Part::FIRST).is_ok());
}

/// **Mutation.** Dropping the grouped device's own `regs_open_to` test lets task 8 bind DMA while task 7 holds the registers.
#[test]
fn grouped_regs_dma_one_task() {
    let (mut bus, [a, ..]) = grouped(Policy::TopologyOnly);
    bus.claim_user_window_by(a, 7, Part::FIRST).unwrap();
    assert_eq!(bus.claim_dma_window(a, 8), None);
    assert!(bus.claim_dma_window(a, 7).is_some());
    assert_eq!(bus.claim_user_window_by(a, 8, Part::FIRST), Err(PartRefusal::NotRing3), "its DMA is task 7's");
}

/// **Mutation.** Making the own `regs_open_to` test unconditional refuses the restarted driver of a lone device.
#[test]
fn restarted_driver_binds_again() {
    let (mut bus, [a, ..]) = three(Policy::TopologyOnly);
    bus.claim_user_window_by(a, 7, Part::FIRST).unwrap();
    bus.claim_user_window_by(a, 8, Part::FIRST).unwrap();
    assert!(bus.claim_dma_window(a, 8).is_some());
}

/// **Mutation.** Skipping the group test in `claim_user_ports` lets task 8 open the ports of a peer task 7 holds.
#[test]
fn group_ports_refused() {
    let mut bus = checked_bus();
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
    let mut bus = checked_bus();
    let mut rec = Recorder::default();
    let a = bus.add(pci(0x1af4, 0x1041, 0x02_0000, 5).with_window(0x2000_0000, 0x1000).with_io_bar(0x300, 0x20), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut Fake::with(ALL), &mut rec);
    bus.claim_user_ports(0x300, 0x31f, 7).unwrap();
    assert!(bus.claim_dma_window(a, 7).is_some());
    assert_eq!(bus.claim_dma_window(a, 8), None);
}

/// The page that shows a function's configuration space goes to the task that may have its registers, and books them: not
/// before the function is settled, not to a second DMA owner, not for a function or a platform device that has none.
///
/// **Mutation.** Dropping the `user_window` test shows it before the device is ring 3's; dropping `dma_open_to`, to task 8.
#[test]
fn config_page_follows_the_registers() {
    let (mut bus, mut rec) = (checked_bus(), Recorder::default());
    let page = Some(0x9000_0000);
    let shown = bus.add(pci(0x1af4, 0x1044, 0, 1).with_window(0x4000_0000, 0x4000), &mut rec).unwrap();
    let hidden = bus.add(pci(0x1af4, 0x1044, 0, 2).with_window(0x4100_0000, 0x4000), &mut rec).unwrap();
    let slot = bus.add(virtio(4, A).with_config(page), &mut rec).unwrap();
    let dev = bus.get(shown).unwrap().dev;
    assert!(bus.refresh(shown, dev.with_config(page)), "its BARs were placed late");
    assert_eq!(bus.claim_user_config(shown, 7), None, "a driver may still take it");
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut Fake::with(ALL), &mut rec);
    assert_eq!([hidden, slot].map(|h| bus.claim_user_config(h, 7)), [None, None]);
    assert!(bus.claim_dma_window(shown, 7).is_some());
    assert_eq!(bus.claim_user_config(shown, 8), None, "task 7 has its DMA");
    assert_eq!(bus.claim_user_config(shown, 7), page);
    assert!(!bus.refresh(shown, dev), "in use");
}

/// A handle is its slot and the generation of the device in it: the slot's bare number, or another generation, names none.
/// **Canary.** `handle-no-generation-canary`: a handle names whatever its slot has.
#[test]
fn handle_carries_its_generation() {
    let (mut bus, [a, b, _]) = three(Policy::TopologyOnly);
    assert_eq!((bus.at(0), bus.at(1), bus.at(MAX_DEVICES)), (Some(a), Some(b), None));
    assert_eq!((a.index(), b.index()), (0, 1));
    for wrong in [Handle(a.index() as u32), Handle(a.0 + (1 << Handle::INDEX_BITS)), Handle(u32::MAX)] {
        assert!(bus.get(wrong).is_none(), "{wrong:?}");
        assert_eq!(bus.claim_user_window_by(wrong, 7, Part::FIRST), Err(PartRefusal::NotRing3));
    }
    assert!(bus.claim_user_window_by(a, 7, Part::FIRST).is_ok());
}

/// A process that ends gives back what it claimed, so a later process with its number inherits nothing, and a restarted driver
/// of a grouped device binds again. Memory its device may still reach keeps the device. **Canary.** `claims-outlive-canary`.
#[test]
fn claims_end_with_the_process() {
    let (mut bus, [a, b, _]) = three(Policy::TopologyOnly);
    bus.set_group_peers(|x, y| x.base != y.base);
    bus.claim_user_window_by(a, 7, Part::FIRST).unwrap();
    bus.claim_dma_window(a, 7).unwrap();
    bus.claim_user_window_by(b, 7, Part::FIRST).unwrap();
    assert!(bus.claim_user_window_by(b, 8, Part::FIRST).is_err(), "a group peer's");
    bus.release_task(7);
    assert_eq!(bus.claim_dma_window(b, 8), None, "the memory of the first is still out");
    bus.unclaim_dma_window(a);
    assert!(bus.claim_user_window_by(b, 8, Part::FIRST).is_ok() && bus.claim_dma_window(a, 8).is_some());
    bus.release_task(9);
    assert_eq!(bus.dma_owner(a), Some(8), "another process's end is nobody's");
}

/// A device that leaves frees its slot, and the next one there has another handle. While a program still maps its registers or
/// has lent it memory, the slot is nobody's and no device is taken where the old one was. **Canary.**
/// `slot-reused-while-held-canary`: the slot is another device's while the old driver still maps the registers.
#[test]
fn slot_waits_for_its_holder() {
    let (mut bus, [a, b, _]) = three(Policy::TopologyOnly);
    let (mut drv, mut rec) = (Fake::with(ALL), Recorder::default());
    let gone = bus.get(b).unwrap().dev;
    assert_eq!(bus.remove(b, &mut drv, &mut rec), Ok(()));
    assert!(bus.get(b).is_none() && bus.at(b.index()).is_none());
    let again = bus.add(gone, &mut rec).unwrap();
    assert_eq!(again.index(), b.index());
    assert!(again != b && bus.get(b).is_none(), "the old handle names nothing");
    assert_eq!(bus.remove(b, &mut drv, &mut rec), Err(UnbindError::NotBound), "nor removes the new one");

    bus.claim_user_window_by(a, 7, Part::FIRST).unwrap();
    bus.claim_dma_window(a, 7).unwrap();
    assert!(bus.link(again, a));
    let old = bus.get(a).unwrap().dev;
    assert_eq!(bus.remove(a, &mut drv, &mut rec), Ok(()));
    assert_eq!(rec.lines.last().unwrap(), &format!("removed {} held=true", old.name.as_str()));
    assert_eq!(bus.get(a).unwrap().state, State::Leaving);
    assert_eq!(bus.claim_user_window_by(a, 7, Part::FIRST), Err(PartRefusal::NotRing3), "not even its holder");
    assert_eq!(bus.add(old, &mut rec), Err(AddError::Held), "task 7 would see its registers");
    bus.release_task(7);
    assert_eq!(bus.get(a).unwrap().state, State::Leaving, "its memory is still out");
    bus.unclaim_dma_window(a);
    assert!(bus.get(a).is_none());
    let same_place = bus.add(old, &mut rec).unwrap();
    assert_eq!((same_place.index(), bus.window_refusal(same_place)), (a.index(), None));
}

/// Two processes had the device: it is free when both have ended, and not before. One process more than the bus counts is refused.
/// **Mutation.** `release_task` clearing every holder, or none past the first.
#[test]
fn each_holder_is_counted() {
    let (mut bus, [a, ..]) = three(Policy::TopologyOnly);
    let (mut drv, mut rec) = (Fake::with(ALL), Recorder::default());
    let map = |bus: &mut Bus, tid| bus.claim_user_window_by(a, tid, Part::FIRST);
    for tid in 1..=HOLDERS as u32 {
        assert!(map(&mut bus, tid).is_ok() && map(&mut bus, tid).is_ok(), "process {tid}, twice");
    }
    assert_eq!(map(&mut bus, 99), Err(PartRefusal::Crowded));
    bus.release_task(1);
    assert!(map(&mut bus, 99).is_ok(), "a place came free");
    assert_eq!(bus.remove(a, &mut drv, &mut rec), Ok(()));
    for tid in (2..=HOLDERS as u32).chain([99]) {
        assert_eq!(bus.get(a).unwrap().state, State::Leaving, "process {tid} still maps it");
        bus.release_task(tid);
    }
    assert!(bus.get(a).is_none(), "the slot is not lost");
}

/// A map shows whole pages for as long as its process lives, so a device whose registers would lie in one is not taken: nor moved
/// there. **Canary.** `add-under-map-canary`: it is, and the program reaches its registers through the old map.
#[test]
fn no_device_under_a_map() {
    let (mut bus, mut rec) = (checked_bus(), Recorder::default());
    bus.set_user_pages(0x1000, true);
    let nic = |n, base| pci(0x1af4, 0x1041, 0x02_0000, n).with_window(base, 0x100);
    let a = bus.add(nic(1, 0x4000_0000), &mut rec).unwrap();
    let far = bus.add(nic(2, 0x4001_0000), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut Fake::with(ALL), &mut rec);
    bus.claim_user_window_by(a, 7, Part::FIRST).unwrap();
    assert_eq!(bus.add(nic(3, 0x4000_0800), &mut rec), Err(AddError::Held), "the same page");
    assert!(!bus.refresh(far, nic(2, 0x4000_0800)), "nor moved into it");
    assert!(bus.add(nic(3, 0x4000_1000), &mut rec).is_ok(), "the next page");
    bus.release_task(7);
    assert!(bus.add(nic(4, 0x4000_0800), &mut rec).is_ok());
}

/// A line two devices raise outlives one of them: its binding ends with a device only for a process that had that one and none of
/// the others. **Mutation.** End it whoever bound it.
#[test]
fn shared_line_outlives_one_device() {
    let (mut bus, mut rec) = (checked_bus(), Recorder::default());
    let node = |base, irq| Device::dt("n@1", b"vendor,thing\0", base, 0x1000, irq);
    let [a, b, alone] = [(A, 11), (0x1000_3000, 11), (0x1000_4000, 12)].map(|(base, irq)| bus.add(node(base, irq), &mut rec).unwrap());
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut Fake::with(ALL), &mut rec);
    bus.claim_user_window_by(a, 7, Part::FIRST).unwrap();
    bus.claim_user_window_by(b, 8, Part::FIRST).unwrap();
    assert_eq!([a, b, alone].map(|h| bus.line_shared(h)), [true, true, false]);
    assert!(bus.line_ends_with(a, 7) && !bus.line_ends_with(a, 8) && !bus.line_ends_with(a, 9));
    bus.claim_user_window_by(b, 7, Part::FIRST).unwrap();
    assert!(!bus.line_ends_with(a, 7), "it still drives the other one");
    assert!(bus.line_ends_with(alone, 9));
}

/// A kernel driver that will not let go keeps its device. **Mutation.** Leave the bus whatever `unbind` says.
#[test]
fn stuck_driver_keeps_the_device() {
    let (mut bus, [a, ..]) = three(Policy::Auto);
    let mut drv = Fake { stuck: vec!["virtio-blk"], ..Fake::with(ALL) };
    let mut rec = Recorder::default();
    assert_eq!(bus.remove(a, &mut drv, &mut rec), Err(UnbindError::Refused));
    assert_eq!(bus.get(a).unwrap().state, State::Bound);
    drv.stuck.clear();
    assert_eq!(bus.remove(a, &mut drv, &mut rec), Ok(()));
    assert!(bus.get(a).is_none());
}
