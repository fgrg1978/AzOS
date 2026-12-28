// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Host tests for the `QUEUE_NICQ_*` ops (`crates/core/syscall/src/nicq.rs`):
// a NIC queue taken from the stack and run on two rings the program made.
//
// **What is real here.** The entry (`invoke::sys_invoke`) and its dispatch,
// the capability table, the region table (`memobj.rs`, the regions are real
// contiguous host pages), the ring code (`azos_rings`), the rules of who may
// take a queue (`azos_net::nic_queue` over the real interface registry), and
// the futex edge's record of every wake. **What is not.** The NIC: the
// receive pass's turn is `nicq::rx_sink`/`rx_end` called as the pass calls
// them, and a sent frame is the net shim's record (`shim_take_nicq_sent`).
//
// Included inside `mod handlers { .. }`, like `h3_hosts.rs`.

use super::harness::{serial, table_handle, UserHandle};
use azos_abi::cap::CapPerms;
use azos_abi::error::Status;
use azos_abi::invoke::{QUEUE_NICQ_ATTACH, QUEUE_NICQ_DETACH, QUEUE_NICQ_FILTER, QUEUE_NICQ_KICK, INVOKE_REGS};
use azos_abi::nic_queue::{self as nq, Desc};
use azos_caps::cap::targets::NicQueue;
use azos_ipc::memobj::{memobj_create_cap, memobj_page_phys_ref, memobj_release_cap, MemPerms, MemSpec};
use azos_rings::region::{BytesProducer, Publish, RingStep, SharedMap, SlotInfo, SpscBytes, RING_HEAD};
use azos_sched::futex::{shim_take_calls, Key};
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

/// Cap-store pool slot for this file; no other file in this crate binds 43.
const SLOT: usize = 43;
static NEXT_TID: AtomicU32 = AtomicU32::new(0x7e43_0001);

const MAC_A: [u8; 6] = [0x02, 0xAA, 0x00, 0x00, 0x00, 0x01];
const MAC_B: [u8; 6] = [0x02, 0xBB, 0x00, 0x00, 0x00, 0x02];

struct Scene {
    tid: u32,
    _g: super::harness::SerialGuard,
}

impl Drop for Scene {
    fn drop(&mut self) {
        for ifindex in 1..=azos_net::MAX_IFS as u8 {
            crate::nicq::nic_gone(ifindex);
        }
        azos_caps::cap_store::set_cap_event_hook(|_| {});
        azos_ipc::memobj::memobj_release_all(self.tid);
        ipc_task_pool::shim_kill(self.tid);
        azos_net::nic_queue::reset_for_tests();
        azos_net::ip::ifaces_reset_for_test();
    }
}

/// A ring-3 task with eth0 (the primary interface) and eth1 attached, no link
/// peer, no filter.
fn scene() -> Scene {
    let g = serial();
    let tid = NEXT_TID.fetch_add(1, SeqCst);
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    azos_caps::cap_store::set_cap_event_hook(crate::nicq::nicq_cap_event);
    azos_sched::set_current_user_pt(0xBAD0_0000);
    azos_sched::set_current_task_tid(tid);
    azos_sched::scheduler::set_current_syscall_filter(azos_sched::filter::SyscallFilter::disabled());
    azos_net::nic_queue::reset_for_tests();
    azos_net::ip::ifaces_reset_for_test();
    assert_eq!(azos_net::ip::iface_attach(0, MAC_A, 1500, [0; 16]), Some(1));
    assert_eq!(azos_net::ip::iface_attach(1, MAC_B, 1500, [0; 16]), Some(2));
    let _ = azos_net::shim_take_nicq_sent();
    azos_net::shim_nicq_room(usize::MAX);
    shim_take_calls();
    Scene { tid, _g: g }
}

/// The capability for queue `queue` of `ifindex`, with `perms`.
fn queue_cap(s: &Scene, ifindex: u8, queue: u16, perms: CapPerms) -> u64 {
    azos_caps::cap_store::grant::<NicQueue>(s.tid, perms, nq::resource(ifindex, queue)).expect("a handle").raw().user_word(s.tid)
}

/// A ring region the program made: `pages` zero-filled contiguous pages.
/// The handle (every right) and the packed reference.
fn region(s: &Scene, pages: usize) -> (u64, u32) {
    let cap = memobj_create_cap(s.tid, pages, &MemSpec::contig(MemPerms::ReadWrite, false)).expect("a region");
    let r = azos_caps::cap_store::get(s.tid, cap, CapPerms::READ).expect("the capability resolves");
    (cap.raw().user_word(s.tid), r)
}

/// The program's view of the ring in region `r`, from the header the attach
/// wrote.
fn view(r: u32, pages: usize) -> SpscBytes<'static> {
    let phys = memobj_page_phys_ref(r, 0).expect("live").expect("a page");
    let base = azos_mm::addr::phys_to_virt(phys);
    // SAFETY: contiguous pages of the host's memory, there for the process's life, and only the two ends' rings touch them.
    let map = unsafe { SharedMap::from_mapping(base, pages * azos_arch::PAGE_SIZE) }.expect("a region");
    SpscBytes::from_header(map).expect("the attach described the ring")
}

fn invoke(handle: u64, op: u16, w0: u64, w1: u64) -> (i64, [u64; 6]) {
    let mut out = crate::dispatch::SyscallOut::new();
    let rc = crate::invoke::sys_invoke(handle, INVOKE_REGS | op as u64, w0, w1, 0, 0, &mut out);
    (rc, out.regs)
}

/// An attached queue on eth1: the queue handle, and the two regions.
struct Attached {
    q: u64,
    rx: (u64, u32),
    tx: (u64, u32),
}

const PAGES: usize = 2;

fn attach(s: &Scene) -> Attached {
    let q = queue_cap(s, 2, 0, CapPerms::RW);
    let (rx, tx) = (region(s, PAGES), region(s, PAGES));
    let (rc, rep) = invoke(q, QUEUE_NICQ_ATTACH, rx.0, tx.0);
    assert_eq!(rc, 0, "eth1's queue attaches");
    assert_eq!(nq::mac_of_word(rep[0]), MAC_B, "the reply names the interface's MAC");
    assert_eq!((nq::geometry_of_word(rep[1]), rep[2]), ((nq::FRAME_MAX as u32, nq::SLOT_BYTES), nq::STAMP_SW as u64));
    assert_eq!(view(rx.1, PAGES).slot_bytes(), nq::SLOT_BYTES, "the header and the reply say one stride");
    Attached { q, rx, tx }
}

/// Pop one item of the receive ring: its slot header, descriptor and frame.
fn pop(v: &SpscBytes) -> Option<(SlotInfo, Desc, Vec<u8>)> {
    let mut buf = vec![0u8; nq::SLOT_PAYLOAD];
    let (step, info) = v.try_pop(&mut buf);
    if step == RingStep::Blocked {
        return None;
    }
    let n = info.len as usize;
    Some((info, Desc::decode(&buf[..n]).expect("a descriptor"), buf[nq::DESC_BYTES..n].to_vec()))
}

/// The kernel's stamp `ns`.
fn sw(ns: u64) -> azos_net::nic_queue::Stamp {
    azos_net::nic_queue::Stamp { ns, hw: false }
}

/// A frame from `src` of `len` bytes.
fn frame(src: [u8; 6], len: usize, tag: u8) -> Vec<u8> {
    let mut f = vec![tag; len];
    f[..6].copy_from_slice(&[0x01, 0x1B, 0x19, 0, 0, 0]);
    if len >= 12 {
        f[6..12].copy_from_slice(&src);
    }
    f
}

/// A transmit item: the descriptor (`flags`), then the frame.
fn tx_item(flags: u8, f: &[u8]) -> Vec<u8> {
    let mut v = Desc { kind: nq::DESC_TX, flags, ..Desc::default() }.encode().to_vec();
    v.extend_from_slice(f);
    v
}

/// **Discriminates.** The attach takes eth1 from the stack and lays both rings
/// out (the program reads their geometry from the headers); a frame of the
/// queue reaches the receive ring behind an `RX` descriptor flagged as a
/// software stamp, with that stamp; the reader that said it may sleep is rung
/// once, on the receive ring's head word. Canary: drop the `rx_sink` push and
/// the ring stays empty; drop `rx_end`'s wake and no wake is recorded.
#[test]
fn an_attached_queue_delivers_its_frames_stamped_on_the_receive_ring() {
    let s = scene();
    let a = attach(&s);
    assert!(azos_net::nic_queue::taken(2), "the stack no longer has eth1");
    let rx = view(a.rx.1, PAGES);
    assert!(rx.cap() >= 2 && rx.slot_bytes() == crate::nicq::SLOT_BYTES);
    // The program found the ring empty and announced it may sleep.
    assert!(matches!(rx.consumer_sleep(), azos_rings::region::RingSleep::Wait { .. }));
    let f = frame([0x02, 0x99, 0, 0, 0, 9], 60, 0x5A);
    crate::nicq::rx_sink(2, &f, sw(123_456));
    crate::nicq::rx_end(2);
    let (info, d, got) = pop(&rx).expect("the frame is on the ring");
    assert_eq!((d.kind, d.flags, d.tx_seq), (nq::DESC_RX, nq::STAMP_SW, 0));
    assert_eq!((info.acq_ns, info.seq), (123_456, 0));
    assert_eq!(got, f);
    let wakes: Vec<_> = shim_take_calls().into_iter().filter(|c| !c.is_wait).collect();
    assert_eq!(wakes.len(), 1, "one doorbell for the pass");
    assert_eq!(wakes[0].key, Key::Shared { obj: a.rx.1, offset: RING_HEAD as u32 });
    // eth0 is not attached: its frames are nobody's here.
    crate::nicq::rx_sink(1, &f, sw(1));
    assert!(pop(&rx).is_none());
}

/// **Discriminates.** A kick sends what the program pushed: a frame from the
/// interface's MAC leaves, and its stamped completion follows on the receive
/// ring with the transmit slot's sequence number; a frame from another MAC
/// and a frame shorter than an Ethernet header do not leave, the first one's
/// completion says so (`TX_REFUSED`), the second asked for none. Canary:
/// drop the source-MAC check and the foreign frame is sent (two frames on the
/// wire, a stamped completion for it).
#[test]
fn a_kick_sends_the_interfaces_frames_and_refuses_the_others() {
    let s = scene();
    let a = attach(&s);
    let tx = view(a.tx.1, PAGES);
    let mut prod = BytesProducer::new(tx);
    let good = frame(MAC_B, 64, 1);
    let foreign = frame(MAC_A, 64, 2);
    let short = frame(MAC_B, 10, 3);
    prod.push(0, &tx_item(nq::TX_STAMP, &good));
    if tx.cap() >= 4 {
        prod.push(0, &tx_item(nq::TX_STAMP, &foreign));
        prod.push(0, &tx_item(0, &short));
    }
    let (rc, _) = invoke(a.q, QUEUE_NICQ_KICK, 0, 0);
    assert_eq!(rc, 1, "one frame left");
    let sent = azos_net::shim_take_nicq_sent();
    assert_eq!(sent, vec![(2, good.clone())], "only the interface's own frame, by eth1");
    let rx = view(a.rx.1, PAGES);
    let (info, d, f) = pop(&rx).expect("the stamped completion");
    assert_eq!((d.kind, d.flags, d.tx_seq, f.len()), (nq::DESC_TX_DONE, nq::STAMP_SW, 0, 0));
    assert!(info.acq_ns > 0, "the departure stamp");
    if tx.cap() >= 4 {
        let (_, d, _) = pop(&rx).expect("the refused frame's completion");
        assert_eq!((d.kind, d.flags, d.aux, d.tx_seq), (nq::DESC_TX_DONE, nq::TX_REFUSED, nq::REFUSED_SOURCE, 1));
    }
    assert!(pop(&rx).is_none(), "the short frame asked for no completion");
    let (rc, _) = invoke(a.q, QUEUE_NICQ_KICK, 0, 0);
    assert_eq!(rc, 0, "an empty ring sends nothing");
}

/// On a NIC that stamps, the attach says so, a frame it stamped and a departure carry its stamp, and a frame it did not the kernel's.
/// Drop the assignment after the flush and the departure reads as the kernel's.
#[test]
fn nic_stamp_is_told_apart() {
    struct Off;
    impl Drop for Off {
        fn drop(&mut self) {
            azos_net::shim_nicq_left(0);
        }
    }
    let s = scene();
    let _off = Off;
    azos_net::shim_nicq_left(9_000);
    let q = queue_cap(&s, 2, 0, CapPerms::RW);
    let (rxr, txr) = (region(&s, PAGES), region(&s, PAGES));
    let (rc, rep) = invoke(q, QUEUE_NICQ_ATTACH, rxr.0, txr.0);
    assert_eq!((rc, rep[2]), (0, (nq::STAMP_SW | nq::STAMP_HW) as u64));
    let rx = view(rxr.1, PAGES);
    let f = frame(MAC_A, 60, 1);
    crate::nicq::rx_sink(2, &f, azos_net::nic_queue::Stamp { ns: 77, hw: true });
    let (info, d, _) = pop(&rx).expect("the frame");
    assert_eq!((d.flags, info.acq_ns), (nq::STAMP_HW, 77));
    crate::nicq::rx_sink(2, &f, sw(78));
    assert_eq!(pop(&rx).expect("the frame").1.flags, nq::STAMP_SW);

    // One wait a kick: the second frame that wants a stamp has the kernel's.
    let mut prod = BytesProducer::new(view(txr.1, PAGES));
    for tag in 2..4 {
        prod.push(0, &tx_item(nq::TX_STAMP, &frame(MAC_B, 64, tag)));
    }
    assert_eq!(invoke(q, QUEUE_NICQ_KICK, 0, 0).0, 2);
    let (info, d, _) = pop(&rx).expect("the completion");
    assert_eq!((d.kind, d.flags, info.acq_ns), (nq::DESC_TX_DONE, nq::STAMP_HW, 9_000));
    let (_, d, _) = pop(&rx).expect("the second");
    assert_eq!((d.kind, d.flags), (nq::DESC_TX_DONE, nq::STAMP_SW));
    // The kick after may ask again.
    prod.push(0, &tx_item(nq::TX_STAMP, &frame(MAC_B, 64, 4)));
    assert_eq!(invoke(q, QUEUE_NICQ_KICK, 0, 0).0, 1);
    assert_eq!(pop(&rx).expect("the third").1.flags, nq::STAMP_HW);
}

/// **Discriminates.** The frames of one kick share one doorbell, and a frame
/// that asked for its departure stamp leaves at once, ahead of the rest: the
/// NIC sees the batch open, the first frame, the stamped one and its flush,
/// the last frame, the batch close. Canary: drop the batch calls from
/// `kick` (a doorbell per frame), or the flush after a stamped frame (a
/// stamp that names a time the frame did not leave at).
#[test]
fn a_kick_shares_a_doorbell_and_a_stamped_frame_leaves_at_once() {
    let s = scene();
    let a = attach(&s);
    let tx = view(a.tx.1, PAGES);
    assert!(tx.cap() >= 4, "the transmit ring holds {} slots; the row needs 4", tx.cap());
    let mut prod = BytesProducer::new(tx);
    let (f0, f1, f2) = (frame(MAC_B, 64, 1), frame(MAC_B, 64, 2), frame(MAC_B, 64, 3));
    prod.push(0, &tx_item(0, &f0));
    prod.push(0, &tx_item(nq::TX_STAMP, &f1));
    prod.push(0, &tx_item(0, &f2));
    let (rc, _) = invoke(a.q, QUEUE_NICQ_KICK, 0, 0);
    assert_eq!(rc, 3);
    use azos_net::NicqOp::{Batch, Flush, Send};
    assert_eq!(azos_net::shim_take_nicq_log(), vec![Batch(2, true), Send(2, f0), Send(2, f1), Flush(2), Send(2, f2), Batch(2, false)]);
}

/// A NIC with room for two of four frames ends the kick: the other two stay on the ring, in order, and leave with the
/// next one. Canary `nicq-full-nic-drops-canary`: they are taken off and lost.
#[test]
fn full_nic_keeps_the_frames() {
    let s = scene();
    let a = attach(&s);
    let tx = view(a.tx.1, PAGES);
    assert!(tx.cap() >= 4, "the transmit ring holds {} slots; the test needs 4", tx.cap());
    let mut prod = BytesProducer::new(tx);
    let frames: Vec<_> = (0..4).map(|i| frame(MAC_B, 64, i)).collect();
    for f in &frames {
        prod.push(0, &tx_item(nq::TX_STAMP, f));
    }
    azos_net::shim_nicq_room(2);
    assert_eq!((invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, tx.len()), (2, 2), "two left, two wait");
    assert_eq!((invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, tx.len()), (0, 2), "still full");
    let rx = view(a.rx.1, PAGES);
    assert_eq!((pop(&rx).unwrap().1.tx_seq, pop(&rx).unwrap().1.tx_seq), (0, 1));
    assert!(pop(&rx).is_none(), "a waiting frame has no completion yet");
    azos_net::shim_nicq_room(usize::MAX);
    assert_eq!((invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, tx.len()), (2, 0));
    let sent: Vec<_> = azos_net::shim_take_nicq_sent().into_iter().map(|(_, f)| f).collect();
    assert_eq!(sent, frames, "each frame once, in order");
}

/// A transmit descriptor with a kind, flag or field the kernel does not serve does not leave, and is answered with the
/// reason though it asked for no stamp. Canary `nicq-unknown-field-canary`: it leaves as a plain frame.
#[test]
fn unknown_field_is_refused() {
    let s = scene();
    let a = attach(&s);
    let mut prod = BytesProducer::new(view(a.tx.1, PAGES));
    let plain = Desc { kind: nq::DESC_TX, ..Desc::default() };
    let odd = [
        Desc { flags: 16, ..plain },
        Desc { kind: 9, ..plain },
        Desc { aux: 1, ..plain },
        Desc { tx_seq: 7, ..plain },
    ];
    let rx = view(a.rx.1, PAGES);
    for (seq, d) in odd.iter().enumerate() {
        prod.push(0, &[&d.encode()[..], &frame(MAC_B, 64, 1)].concat());
        assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, 0, "{d:?}");
        let (_, got, _) = pop(&rx).expect("an answer");
        assert_eq!(got, Desc { kind: nq::DESC_TX_DONE, flags: nq::TX_REFUSED, aux: nq::REFUSED_FIELD, tx_seq: seq as u32 });
    }
    assert!(azos_net::shim_take_nicq_sent().is_empty());
}

/// A frame longer than the slot states is refused, not sent cut: a slot's stride rounds up past its longest frame.
#[test]
fn long_frame_is_not_cut() {
    let s = scene();
    let a = attach(&s);
    let tx = view(a.tx.1, PAGES);
    assert!(tx.payload_max() > nq::SLOT_PAYLOAD);
    BytesProducer::new(tx).push(0, &tx_item(nq::TX_STAMP, &frame(MAC_B, nq::FRAME_MAX + 1, 1)));
    assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, 0);
    assert!(azos_net::shim_take_nicq_sent().is_empty());
    let (_, d, _) = pop(&view(a.rx.1, PAGES)).expect("the answer");
    assert_eq!((d.flags, d.aux), (nq::TX_REFUSED, nq::REFUSED_LENGTH));
}

static HOOK_TID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static HOOK_RX: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The taker's receive region goes away while its kick is sending, and the
/// receive pass then finds the ring gone and ends the attachment.
fn lose_the_receive_ring() {
    let tid = HOOK_TID.load(SeqCst);
    let rx_cap: azos_caps::cap::Cap<azos_caps::cap::targets::Shm> =
        azos_caps::cap::Cap::from_raw(table_handle(tid, HOOK_RX.load(SeqCst) as u64));
    azos_caps::cap_store::with_table(tid, |t| memobj_release_cap(tid, t, rx_cap)).expect("table").expect("freed");
    crate::nicq::rx_sink(2, &frame(MAC_A, 60, 7), sw(1));
}

/// **Discriminates.** A kick whose queue goes back to the stack in the middle
/// of it (the receive pass found the taker's ring gone) still closes the batch
/// it opened, on the NIC it opened it on: left open, the stack's frames on that
/// NIC would wait for a flush point that is not coming. Canary:
/// `nicq-gated-close-canary` closes only while the queue is taken, and the
/// close is missing from the log.
#[test]
fn a_kick_closes_its_batch_when_the_queue_goes_back_to_the_stack_meanwhile() {
    let s = scene();
    let a = attach(&s);
    let tx = view(a.tx.1, PAGES);
    if tx.cap() < 4 {
        panic!("the transmit ring holds {} slots; the row needs 4", tx.cap());
    }
    let f0 = frame(MAC_B, 64, 1);
    BytesProducer::new(tx).push(0, &tx_item(0, &f0));
    HOOK_TID.store(s.tid, SeqCst);
    HOOK_RX.store(a.rx.0, SeqCst);
    azos_net::shim_on_nicq_send(Some(lose_the_receive_ring));
    let (rc, _) = invoke(a.q, QUEUE_NICQ_KICK, 0, 0);
    azos_net::shim_on_nicq_send(None);
    assert_eq!(rc, 1);
    assert!(!azos_net::nic_queue::taken(2), "the lost ring ended the attachment");
    use azos_net::NicqOp::{Batch, Send};
    assert_eq!(azos_net::shim_take_nicq_log(), vec![Batch(2, true), Send(2, f0), Batch(2, false)]);
}

/// **Discriminates.** The refusals of the attach: the primary interface
/// (`Refused`), a queue the NIC does not have and an interface with no NIC
/// (`NoDevice`), a second attach of a held queue (`Busy`), one region for both
/// rings and a region too small for two slots (`Invalid`), a queue capability
/// without `WRITE` (`CapPerms`) and a receive region the kernel may not write
/// (`CapPerms`). None of them takes anything from the stack.
#[test]
fn the_attach_refuses_the_primary_interface_and_every_malformed_request() {
    let s = scene();
    let (rx, tx) = (region(&s, PAGES), region(&s, PAGES));
    let try_attach = |ifx: u8, q: u16, perms: CapPerms, rx: u64, tx: u64| {
        invoke(queue_cap(&s, ifx, q, perms), QUEUE_NICQ_ATTACH, rx, tx).0
    };
    assert_eq!(try_attach(1, 0, CapPerms::RW, rx.0, tx.0), Status::Refused.to_syscall_ret(), "the primary interface");
    assert!(!azos_net::nic_queue::taken(1));
    assert_eq!(try_attach(2, 1, CapPerms::RW, rx.0, tx.0), Status::NoDevice.to_syscall_ret(), "one queue per NIC");
    assert_eq!(try_attach(3, 0, CapPerms::RW, rx.0, tx.0), Status::NoDevice.to_syscall_ret(), "no eth2");
    assert_eq!(try_attach(2, 0, CapPerms::RW, rx.0, rx.0), Status::Invalid.to_syscall_ret(), "one region for both");
    assert_eq!(try_attach(2, 0, CapPerms::READ, rx.0, tx.0), Status::CapPerms.to_syscall_ret(), "READ takes no queue");
    let ro = azos_caps::cap::objref::grant_packed::<azos_caps::cap::targets::Shm>(s.tid, CapPerms::READ, rx.1)
        .expect("a handle").raw().user_word(s.tid);
    assert_eq!(try_attach(2, 0, CapPerms::RW, ro, tx.0), Status::CapPerms.to_syscall_ret(), "the kernel fills rx");
    assert!(!azos_net::nic_queue::taken(2), "nothing refused took eth1");
    assert_eq!(try_attach(2, 0, CapPerms::RW, rx.0, tx.0), 0);
    let (rx2, tx2) = (region(&s, PAGES), region(&s, PAGES));
    assert_eq!(try_attach(2, 0, CapPerms::RW, rx2.0, tx2.0), Status::Busy.to_syscall_ret(), "held");
}

/// The attachment belongs to the capability table it was made from: another thread of the process kicks and detaches, and a task
/// of another process that holds the same queue finds none.
#[test]
fn sibling_thread_runs_queue() {
    const LEADER: u32 = 0x7e43_8001;
    const LEADER_SLOT: usize = 42;
    let s = scene();
    ipc_task_pool::shim_bind(LEADER, LEADER_SLOT);
    azos_caps::cap_store::reset(LEADER);
    let leaders_cap = || {
        azos_caps::cap_store::grant::<NicQueue>(LEADER, CapPerms::RW, nq::resource(2, 0)).expect("a handle").raw().user_word(LEADER)
    };

    let own = attach(&s);
    let q = leaders_cap();
    azos_sched::set_current_task_tid(LEADER);
    assert_eq!(invoke(q, QUEUE_NICQ_KICK, 0, 0).0, Status::NotFound.to_syscall_ret(), "another process");
    assert_eq!(invoke(q, QUEUE_NICQ_DETACH, 0, 0).0, Status::NotFound.to_syscall_ret(), "another process");
    azos_sched::set_current_task_tid(s.tid);
    assert_eq!(invoke(own.q, QUEUE_NICQ_DETACH, 0, 0).0, 0);

    azos_sched::group::shim_set_member(SLOT, LEADER);
    azos_sched::group::shim_set_member_tid(s.tid);
    let _a = attach(&s);
    let q = leaders_cap();
    azos_sched::set_current_task_tid(LEADER);
    assert_eq!(invoke(q, QUEUE_NICQ_KICK, 0, 0).0, 0, "the ring is empty");
    assert_eq!(invoke(q, QUEUE_NICQ_DETACH, 0, 0).0, 0);
    azos_sched::group::shim_reset();
    assert!(!azos_net::nic_queue::taken(2), "given back");
    azos_caps::cap_store::reset(LEADER);
    ipc_task_pool::shim_kill(LEADER);
    azos_sched::set_current_task_tid(s.tid);
}

/// The attached queue's own capability.
fn revoke_queue(tid: u32, q: u64) {
    azos_caps::cap_store::revoke::<NicQueue>(tid, azos_caps::cap::Cap::from_raw(table_handle(tid, q)));
}

/// Records that `tid`'s attachment ended with its capability.
fn ended_records(tid: u32) -> usize {
    let mut n = 0;
    azos_decision::for_each(|r| {
        n += usize::from(r.rule == azos_decision::Rule::NicQueue as u8 && r.subject == tid && r.n == [2, 0, azos_net::nic_queue::WHY_AUTHORITY_GONE]);
    });
    n
}

/// Revoked, a queue moves no frame either way, and the next received frame gives it back.
/// Mutant `nicq-revoke-ignored`: the frames keep coming.
#[test]
fn revoked_queue_moves_no_frame() {
    let s = scene();
    let a = attach(&s);
    let rx = view(a.rx.1, PAGES);
    crate::nicq::rx_sink(2, &frame(MAC_A, 60, 1), sw(1));
    assert!(pop(&rx).is_some(), "held, the queue delivers");
    BytesProducer::new(view(a.tx.1, PAGES)).push(0, &tx_item(0, &frame(MAC_B, 64, 1)));
    let before = ended_records(s.tid);
    revoke_queue(s.tid, a.q);
    assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, Status::CapStale.to_syscall_ret());
    assert!(azos_net::shim_take_nicq_sent().is_empty());
    crate::nicq::rx_sink(2, &frame(MAC_A, 60, 2), sw(2));
    assert!(pop(&rx).is_none(), "a frame reached the ring after the revoke");
    assert!(!azos_net::nic_queue::taken(2), "back with the stack");
    assert_eq!(ended_records(s.tid), before + 1);
}

/// The thread that attached ended and a task of another Domain has its number: the end of the attachment is not put on it.
/// Mutant `nicq-blames-reissued-number`: it is.
#[test]
fn reissued_number_not_blamed() {
    struct Unbind(u32, azos_sched::domain::Key);
    impl Drop for Unbind {
        fn drop(&mut self) {
            azos_sched::shim_unbind_domain(self.0);
            azos_sched::domain::leave(self.1);
        }
    }
    let s = scene();
    let a = attach(&s);
    let other = azos_sched::domain::create().expect("a Domain");
    assert_ne!(azos_sched::domain::index(other), azos_caps::cap_store::table_slot(s.tid).expect("a table"));
    let before = (ended_records(s.tid), ended_records(0));
    let _u = Unbind(s.tid, other);
    azos_sched::shim_bind_domain(s.tid, other);
    revoke_queue(s.tid, a.q);
    assert_eq!((ended_records(s.tid), ended_records(0)), (before.0, before.1 + 1));
}

/// With no traffic, the network poller's pass gives a revoked queue back. Mutant `nicq-reap-skipped`: it stays taken.
#[test]
fn idle_revoked_queue_goes_back() {
    let s = scene();
    let a = attach(&s);
    crate::nicq::reap();
    assert!(azos_net::nic_queue::taken(2), "a held queue stays");
    revoke_queue(s.tid, a.q);
    crate::nicq::reap();
    assert!(!azos_net::nic_queue::taken(2));
    let b = attach(&s);
    // Handed to another task, the capability takes its authority with it.
    let from = azos_caps::cap_store::table_slot(s.tid).expect("a table");
    crate::nicq::nicq_cap_event(azos_caps::cap_store::CapEvent::Moved {
        from, to: from + 1, kind: azos_abi::cap::ty::NIC_QUEUE, perms: CapPerms::RW, resource: nq::resource(2, 0),
    });
    crate::nicq::reap();
    assert!(!azos_net::nic_queue::taken(2), "moved away");
    let _ = b;
}

fn revoke_mid_kick() {
    revoke_queue(HOOK_TID.load(SeqCst), HOOK_RX.load(SeqCst));
}

/// A revoke stops the kick it lands in: the frame being handed over leaves, the one behind it does not.
/// Mutant `nicq-kick-past-revoke`: both leave.
#[test]
fn revoke_stops_running_kick() {
    let s = scene();
    let a = attach(&s);
    let mut tx = BytesProducer::new(view(a.tx.1, PAGES));
    tx.push(0, &tx_item(0, &frame(MAC_B, 64, 1)));
    tx.push(0, &tx_item(0, &frame(MAC_B, 64, 2)));
    HOOK_TID.store(s.tid, SeqCst);
    HOOK_RX.store(a.q, SeqCst);
    azos_net::shim_on_nicq_send(Some(revoke_mid_kick));
    let (rc, _) = invoke(a.q, QUEUE_NICQ_KICK, 0, 0);
    azos_net::shim_on_nicq_send(None);
    assert_eq!(rc, 1);
    assert_eq!(azos_net::shim_take_nicq_sent().len(), 1);
    assert!(!azos_net::nic_queue::taken(2));
}

/// Another NIC in the interface's place: the old holder's attachment ended with the old one, its capability takes nothing of
/// the new one, and one granted since does. Mutant `nic-generation-kept`: the old capability attaches.
#[test]
fn replaced_nic_makes_queue_stale() {
    let s = scene();
    let a = attach(&s);
    assert_eq!(azos_net::ip::iface_left(1), Some(2));
    crate::nicq::nic_gone(2);
    assert!(!azos_net::nic_queue::taken(2));
    assert_eq!(azos_net::ip::iface_attach(1, [0x02, 0xCC, 0, 0, 0, 3], 1500, [0; 16]), Some(2), "the interface keeps its number");
    assert_eq!(invoke(a.q, QUEUE_NICQ_ATTACH, a.rx.0, a.tx.0).0, Status::CapStale.to_syscall_ret());
    assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, Status::CapStale.to_syscall_ret());
    let fresh = nq::at_generation(nq::resource(2, 0), 1);
    let q = azos_caps::cap_store::grant::<NicQueue>(s.tid, CapPerms::RW, fresh).expect("a handle").raw().user_word(s.tid);
    assert_eq!(invoke(q, QUEUE_NICQ_ATTACH, a.rx.0, a.tx.0).0, 0);
}

static POLLER_WAKES: AtomicU32 = AtomicU32::new(0);

fn count_wake() {
    POLLER_WAKES.fetch_add(1, SeqCst);
}

/// eth1's queue attached with `flags`: the program's end of its transmit ring, and the flags granted.
fn attach_flags(s: &Scene, flags: u64) -> (Attached, BytesProducer<'static>, u64) {
    azos_drv_api::net::set_tx_kick(count_wake);
    let q = queue_cap(s, 2, 0, CapPerms::RW);
    let (rx, tx) = (region(s, PAGES), region(s, PAGES));
    let mut out = crate::dispatch::SyscallOut::new();
    assert_eq!(crate::invoke::sys_invoke(q, INVOKE_REGS | QUEUE_NICQ_ATTACH as u64, rx.0, tx.0, flags, 0, &mut out), 0);
    assert_eq!(out.regs[2] & 0xff, nq::STAMP_SW as u64);
    // `new` would clear the wait the attach announced.
    let prod = BytesProducer::attach(view(tx.1, PAGES));
    (Attached { q, rx, tx }, prod, nq::granted_of_word(out.regs[2]))
}

fn sent_tags() -> Vec<u8> {
    azos_net::shim_take_nicq_sent().into_iter().map(|(_, f)| f[20]).collect()
}

fn item(tag: u8) -> Vec<u8> {
    tx_item(0, &frame(MAC_B, 64, tag))
}

/// Under load the network poller drains the ring and no push asks for a kick; once it sleeps, the next push does.
/// Mutants `nicq-load-not-handed` (the poller is not told) and `nicq-poller-sleeps-silent` (a push after it slept asks for nothing).
/// Mutant `nicq-wakeup-option-reversed`.
// covers: CONFIG_NET_NICQ_NEED_WAKEUP test
#[test]
fn poller_takes_loaded_ring() {
    let s = scene();
    let (a, mut tx, granted) = attach_flags(&s, nq::ATTACH_NEED_WAKEUP);
    assert_eq!(granted, nq::ATTACH_NEED_WAKEUP);
    assert_eq!(tx.push(0, &item(1)), Publish::Wake, "nobody drains it yet");
    assert_eq!(tx.push(0, &item(2)), Publish::Done);
    let wakes = POLLER_WAKES.load(SeqCst);
    assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, 2);
    assert_eq!(POLLER_WAKES.load(SeqCst), wakes + 1, "load is the poller's");
    assert_eq!(tx.push(0, &item(3)), Publish::Done, "no call");
    assert!(crate::nicq::tx_pass());
    assert!(!crate::nicq::tx_pass());
    assert_eq!(sent_tags(), [1, 2, 3]);

    assert!(crate::nicq::tx_sleep());
    assert_eq!(tx.push(0, &item(4)), Publish::Wake);
    assert!(!crate::nicq::tx_sleep(), "it slept over a frame");
    assert!(crate::nicq::tx_pass());
    assert!(crate::nicq::tx_sleep());
    assert_eq!(sent_tags(), [4]);
}

/// A program that sends one frame now and then kicks each time, and the poller sleeps on.
#[test]
fn lone_frames_leave_poller_asleep() {
    let s = scene();
    let (a, mut tx, _) = attach_flags(&s, nq::ATTACH_NEED_WAKEUP);
    let wakes = POLLER_WAKES.load(SeqCst);
    for tag in 1..=3 {
        assert_eq!(tx.push(0, &item(tag)), Publish::Wake);
        assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, 1);
    }
    assert_eq!(POLLER_WAKES.load(SeqCst), wakes);
    assert_eq!(sent_tags(), [1, 2, 3]);
}

/// The slots a full NIC did not take are the poller's: it sleeps until there is room, not on them, and sends them in order.
/// Mutant `nicq-full-ring-spins`: it never sleeps.
#[test]
fn full_nic_leaves_poller_ring() {
    let s = scene();
    let (a, mut tx, _) = attach_flags(&s, nq::ATTACH_NEED_WAKEUP);
    for tag in 1..=3 {
        tx.push(0, &item(tag));
    }
    azos_net::shim_nicq_room(1);
    let wakes = POLLER_WAKES.load(SeqCst);
    assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, 1);
    assert_eq!(POLLER_WAKES.load(SeqCst), wakes + 1);
    assert!(!crate::nicq::tx_pass(), "still full");
    assert!(crate::nicq::tx_sleep(), "the poller spins on a full NIC");
    azos_net::shim_nicq_room(usize::MAX);
    assert!(crate::nicq::tx_pass());
    assert_eq!(sent_tags(), [1, 2, 3]);
}

/// Puts back what the tests of a holder's limits change for the whole process.
struct Limits;

impl Drop for Limits {
    fn drop(&mut self) {
        azos_caps::cap::degraded_set(false);
        azos_caps::cap::set_clock(|| u64::MAX);
    }
}

/// A contained program's frames stay on its ring, though it needs no call to have them sent, and the poller sleeps on them. They
/// leave when containment ends. Mutants `nicq-contained-sends` and `nicq-full-ring-spins`.
#[test]
fn contained_ring_waits() {
    let s = scene();
    let _l = Limits;
    let (a, mut tx, _) = attach_flags(&s, nq::ATTACH_NEED_WAKEUP);
    tx.push(0, &item(1));
    tx.push(0, &item(2));
    assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, 2);
    azos_caps::cap::degraded_set(true);
    assert_eq!(tx.push(0, &item(3)), Publish::Done);
    assert!(!crate::nicq::tx_pass());
    assert!(crate::nicq::tx_sleep(), "the poller spins on a contained ring");
    assert_eq!(sent_tags(), [1, 2]);
    azos_caps::cap::degraded_set(false);
    assert!(crate::nicq::tx_pass());
    assert!(crate::nicq::tx_sleep());
    assert_eq!(sent_tags(), [3]);
}

fn contain() {
    azos_caps::cap::degraded_set(true);
}

/// Containment in the middle of a drain: the frame being handed over is taken off the ring, so it is not sent twice.
#[test]
fn contained_drain_sends_once() {
    let s = scene();
    let _l = Limits;
    let (a, mut tx, _) = attach_flags(&s, nq::ATTACH_NEED_WAKEUP);
    tx.push(0, &item(1));
    tx.push(0, &item(2));
    azos_net::shim_on_nicq_send(Some(contain));
    assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, 1);
    azos_net::shim_on_nicq_send(None);
    azos_caps::cap::degraded_set(false);
    assert!(crate::nicq::tx_pass());
    assert_eq!(sent_tags(), [1, 2]);
}

/// eth1's queue attached with a capability that carries one caveat: the flags granted.
fn attach_narrowed(s: &Scene, kind: u8, arg: u64) -> (Attached, BytesProducer<'static>, u64) {
    let q = super::harness::caveated(s.tid, queue_cap(s, 2, 0, CapPerms::RW), kind, arg);
    let (rx, tx) = (region(s, PAGES), region(s, PAGES));
    let mut out = crate::dispatch::SyscallOut::new();
    assert_eq!(crate::invoke::sys_invoke(q, INVOKE_REGS | QUEUE_NICQ_ATTACH as u64, rx.0, tx.0, nq::ATTACH_NEED_WAKEUP, 0, &mut out), 0);
    let prod = BytesProducer::attach(view(tx.1, PAGES));
    (Attached { q, rx, tx }, prod, nq::granted_of_word(out.regs[2]))
}

/// A deadline stops the queue both ways, with no call of the holder and no event. The capabilities' clock stands before it here, so
/// only the attachment's own look can. Mutants `nicq-expiry-unseen-tx` and `nicq-expiry-unseen-rx`.
#[test]
fn expired_holder_moves_nothing() {
    use azos_caps::cap::caveat::EXPIRY;
    let s = scene();
    let _l = Limits;
    azos_caps::cap::set_clock(|| 1);
    while azos_net::nic_queue::Stamp::of(None).ns < 2 {}
    let before = ended_records(s.tid);
    let (_a, mut tx, granted) = attach_narrowed(&s, EXPIRY, 2);
    assert_eq!(granted, nq::ATTACH_NEED_WAKEUP, "a deadline is one the poller asks for");
    tx.push(0, &item(1));
    assert!(!crate::nicq::tx_pass());
    assert!(sent_tags().is_empty(), "sent past the deadline");
    assert!(!azos_net::nic_queue::taken(2), "back with the stack");
    assert_eq!(ended_records(s.tid), before + 1);

    let (b, _tx, _) = attach_narrowed(&s, EXPIRY, 1_000);
    let rx = view(b.rx.1, PAGES);
    crate::nicq::rx_sink(2, &frame(MAC_A, 60, 1), sw(999));
    assert!(pop(&rx).is_some());
    crate::nicq::rx_sink(2, &frame(MAC_A, 60, 2), sw(1_000));
    assert!(pop(&rx).is_none(), "received past the deadline");
    assert!(!azos_net::nic_queue::taken(2));
}

/// A holder whose every use is counted keeps kicking: the poller sends without the call that would count.
/// Mutant `nicq-quota-polled`: it is granted the poller.
#[test]
fn counted_holder_gets_no_poller() {
    use azos_caps::cap::{caveat, quota};
    let s = scene();
    let _l = Limits;
    azos_caps::cap::set_clock(|| 1);
    let (_a, _tx, granted) = attach_narrowed(&s, caveat::QUOTA, quota::count(9).unwrap());
    assert_eq!(granted, 0);
}

/// Frames nobody may send are not worth the poller's time: the ring goes back to its program, whose next push kicks.
/// Mutant `nicq-refused-ring-spins`: the poller takes the ring for one that only had nothing to send.
#[test]
fn refused_ring_goes_back() {
    let s = scene();
    let (a, mut tx, _) = attach_flags(&s, nq::ATTACH_NEED_WAKEUP);
    tx.push(0, &item(1));
    tx.push(0, &item(2));
    assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, 2);
    let foreign = tx_item(0, &frame(MAC_A, 64, 9));
    assert_eq!(tx.push(0, &foreign), Publish::Done);
    assert!(!crate::nicq::tx_pass());
    let wakes = POLLER_WAKES.load(SeqCst);
    assert_eq!(tx.push(0, &foreign), Publish::Wake, "its own call from here on");
    assert!(crate::nicq::tx_sleep(), "the poller goes round for a frame that cannot leave");
    assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, 0);
    assert_eq!(POLLER_WAKES.load(SeqCst), wakes);
    assert_eq!(tx.push(0, &item(3)), Publish::Wake);
    assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, 1);
    assert_eq!(sent_tags(), [1, 2, 3]);
}

/// Pushes frame `LATE` on the transmit ring of region `HOOK_RX`; its source is eth1's when it is 5, else a stranger's.
fn push_late() {
    let tag = LATE.load(SeqCst) as u8;
    let mac = if tag == 5 { MAC_B } else { MAC_A };
    BytesProducer::attach(view(HOOK_RX.load(SeqCst) as u32, PAGES)).push(0, &tx_item(0, &frame(mac, 64, tag)));
}

static LATE: AtomicU32 = AtomicU32::new(0);

/// A frame that comes after the last look of a drain that only refused goes out with no other push; a second refusal in a row
/// ends the poller's looking. Mutant `nicq-late-frame-forgotten`: the frame waits for the next push.
#[test]
fn late_frame_gets_a_look() {
    let s = scene();
    let (a, mut tx, _) = attach_flags(&s, nq::ATTACH_NEED_WAKEUP);
    HOOK_RX.store(a.tx.1 as _, SeqCst);
    tx.push(0, &item(1));
    tx.push(0, &item(2));
    assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, 2);
    tx.push(0, &tx_item(0, &frame(MAC_A, 64, 9)));
    LATE.store(5, SeqCst);
    azos_net::shim_on_nicq_batch_end(Some(push_late));
    assert!(!crate::nicq::tx_pass());
    LATE.store(9, SeqCst);
    assert!(!crate::nicq::tx_sleep(), "asleep over a good frame");
    assert!(crate::nicq::tx_pass());
    assert_eq!(sent_tags(), [1, 2, 5]);
    // From here on every drain ends with a stranger's frame behind it.
    assert!(!crate::nicq::tx_pass());
    assert!(!crate::nicq::tx_sleep());
    assert!(!crate::nicq::tx_pass());
    let slept = crate::nicq::tx_sleep();
    azos_net::shim_on_nicq_batch_end(None);
    assert!(slept, "the poller goes round for frames that cannot leave");
}

/// A head further ahead than the ring holds is no head: the attachment ends instead of walking slots nobody wrote.
/// Mutant `nicq-forged-head`: it goes on.
#[test]
fn forged_head_ends_attachment() {
    let s = scene();
    let (a, _tx, _) = attach_flags(&s, nq::ATTACH_NEED_WAKEUP);
    let ring = view(a.tx.1, PAGES);
    // SAFETY: the head word of the test's own mapped ring.
    unsafe { (*((ring.base() + RING_HEAD) as *const AtomicU32)).store(ring.cap() + 1, SeqCst) };
    let _ = crate::nicq::tx_pass();
    assert!(!azos_net::nic_queue::taken(2));
    assert!(crate::nicq::tx_sleep());
}

/// No flag, no poller: the ring moves on a kick alone. A flag the kernel does not know is refused.
#[test]
fn attach_flags_are_asked_for() {
    let s = scene();
    let (a, mut tx, granted) = attach_flags(&s, 0);
    assert_eq!(granted, 0);
    assert_eq!(tx.push(0, &item(1)), Publish::Done);
    assert!(!crate::nicq::tx_pass());
    assert!(crate::nicq::tx_sleep());
    assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, 1);
    assert_eq!(invoke(a.q, QUEUE_NICQ_DETACH, 0, 0).0, 0);
    let mut out = crate::dispatch::SyscallOut::new();
    let rc = crate::invoke::sys_invoke(a.q, INVOKE_REGS | QUEUE_NICQ_ATTACH as u64, a.rx.0, a.tx.0, nq::ATTACH_FLAGS + 1, 0, &mut out);
    assert_eq!(rc, Status::Invalid.to_syscall_ret());
}

/// A holder names the groups its queue receives, by the class the topology's row opens and no other capability has. They go with
/// the attachment. Mutant `nicq-groups-outlive-holder`: the next one starts with them.
#[test]
fn filter_names_the_groups() {
    use azos_abi::registry::op_class::queue::FILTER_STEER;
    const PTP: [u8; 6] = [0x01, 0x1B, 0x19, 0, 0, 0];
    let s = scene();
    let a = attach(&s);
    let ask = |q: u64, mac: [u8; 6], join: u64| invoke(q, QUEUE_NICQ_FILTER, nq::mac_word(mac), join).0;
    assert_eq!(ask(a.q, PTP, 1), Status::CapPerms.to_syscall_ret(), "a grant that does not name the class");
    assert_eq!(azos_net::nic_queue::groups(2), None, "every group until one is named");

    let masked = azos_caps::cap_store::grant_op_masked::<NicQueue>(s.tid, CapPerms::RW, nq::resource(2, 0), 0, 0x3ff | 1 << FILTER_STEER)
        .expect("a handle").raw().user_word(s.tid);
    assert_eq!(invoke(masked, QUEUE_NICQ_KICK, 0, 0).0, 0, "the ordinary classes stay open");
    assert_eq!(ask(masked, PTP, 1), 0);
    assert_eq!(ask(masked, PTP, 1), 0, "joined once");
    assert_eq!(azos_net::nic_queue::groups(2).map(|(m, n)| m[..n].to_vec()), Some(vec![PTP]));
    assert_eq!(ask(masked, MAC_A, 1), Status::Invalid.to_syscall_ret(), "no group address");
    assert_eq!(ask(masked, [0xff; 6], 1), Status::Invalid.to_syscall_ret(), "broadcast always comes");
    assert_eq!(ask(masked, PTP, 2), Status::Invalid.to_syscall_ret());
    for k in 1..azos_net::nic_queue::MAX_GROUPS as u8 {
        assert_eq!(ask(masked, [0x01, 0, 0x5e, 0, 0, k], 1), 0);
    }
    assert_eq!(ask(masked, [0x01, 0, 0x5e, 0, 1, 0], 1), Status::TableFull.to_syscall_ret());
    assert_eq!(ask(masked, PTP, 0), 0);
    assert_eq!(ask(masked, PTP, 0), Status::NotFound.to_syscall_ret());

    assert_eq!(invoke(masked, QUEUE_NICQ_DETACH, 0, 0).0, 0);
    assert_eq!(ask(masked, PTP, 1), Status::NotFound.to_syscall_ret(), "no attachment");
    let _b = attach(&s);
    assert_eq!(azos_net::nic_queue::groups(2), None, "the next holder named none");
}

/// **Discriminates.** The attachment ends three ways, and each gives the queue
/// back to the stack: the detach, the owner's exit (its capability table is
/// wiped, `CapEvent::Wiped`), and the receive region going away (the next push
/// finds it gone). Drop the `Wiped` arm of `nicq_cap_event` and the second leg
/// leaves eth1 taken after the exit.
#[test]
fn the_queue_goes_back_to_the_stack_on_detach_exit_and_a_lost_region() {
    let s = scene();
    let a = attach(&s);
    assert_eq!(invoke(a.q, QUEUE_NICQ_DETACH, 0, 0).0, 0);
    assert!(!azos_net::nic_queue::taken(2), "detached");
    assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, Status::NotFound.to_syscall_ret(), "nothing to kick");

    let b = attach(&s);
    azos_caps::cap_store::reset(s.tid);
    crate::nicq::reap();
    assert!(!azos_net::nic_queue::taken(2), "the owner's exit gives it back");
    let _ = b;

    let c = attach(&s);
    let rx_cap: azos_caps::cap::Cap<azos_caps::cap::targets::Shm> =
        azos_caps::cap::Cap::from_raw(table_handle(s.tid, c.rx.0 as u64));
    azos_caps::cap_store::with_table(s.tid, |t| memobj_release_cap(s.tid, t, rx_cap)).expect("table").expect("freed");
    crate::nicq::rx_sink(2, &frame(MAC_A, 60, 7), sw(1));
    assert!(!azos_net::nic_queue::taken(2), "a lost receive ring ends the attachment");
    let _ = c.tx;
}

/// **Discriminates.** A real-time task's attach, kick and detach of a NIC
/// queue go through, as a task that is not real-time's do; the attach takes the
/// queue, the kick sends the frame, and none of them leaves a record.
/// Canary: `rt-socket-open-canary` refuses a real-time task's attach and kick
/// with `RtProxy`.
///
/// **Mutations.** Refuse in `nicq_op` (`rt-socket-open-canary`): the attach row
/// goes red. Test `QUEUE_NICQ_ATTACH` only: the kick row goes red. Record at
/// the attach or the kick: the record counts go red.
#[test]
fn rt_nic_queue_open() {
    struct Realtime(u32);
    impl Drop for Realtime {
        fn drop(&mut self) {
            azos_sched::shim_set_realtime(self.0, false);
            azos_sched::shim_set_guarantee(self.0, false);
            crate::handlers::__cap_deny_limiter_clear_for_tests();
        }
    }
    let records = |tid: u32| {
        let mut n = 0;
        azos_decision::for_each(|r| {
            n += usize::from(r.rule == azos_decision::Rule::CapDenial as u8 && r.subject == tid && r.n[1] == azos_decision::numbers::DenialWhy::RealtimeSocketWait.code());
        });
        n
    };
    let s = scene();
    crate::handlers::__cap_deny_limiter_clear_for_tests();
    let _rt = Realtime(s.tid);
    azos_sched::shim_set_realtime(s.tid, true);
    azos_sched::shim_set_guarantee(s.tid, true);
    let before = records(s.tid);
    let a = attach(&s);
    assert!(azos_net::nic_queue::taken(2), "a real-time attach took the queue");
    BytesProducer::new(view(a.tx.1, PAGES)).push(0, &tx_item(0, &frame(MAC_B, 64, 1)));
    assert_eq!(invoke(a.q, QUEUE_NICQ_KICK, 0, 0).0, 1, "a real-time kick sent the frame");
    assert_eq!(azos_net::shim_take_nicq_sent().len(), 1);
    assert_eq!(invoke(a.q, QUEUE_NICQ_DETACH, 0, 0).0, 0);
    assert_eq!(records(s.tid), before, "no wait, no record");
}
