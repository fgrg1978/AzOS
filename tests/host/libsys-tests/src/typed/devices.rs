// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! The devices (`device`), as shipped, over the same fake kernel.

use super::*;
use azos_abi::call_error::DeviceError;
use azos_abi::cap::{targets, Cap, CapError, CapHandle, CapPerms, CapRef, CapTarget};
use azos_abi::error::Status;
use azos_abi::invoke::*;
use azos_abi::syscall_nr::*;
use azos_rings::region::{Publish, SharedMap, SpscBytes};
use device::{Ack, DmaDir};

fn word<T: CapTarget>(slot: u32) -> azos_abi::cap::HandleWord {
    CapHandle::pack_checked(T::TYPE, 3, (slot) as u32).expect("handle fields fit").to_word()
}

fn kernel(answers: &[isize]) {
    K.with(|k| *k.borrow_mut() = Kernel { answers: answers.iter().copied().collect(), ..Kernel::default() });
}

fn reply(r: [u64; 4]) {
    K.with(|k| k.borrow_mut().reply = Some(r));
}

fn calls() -> Vec<Call> {
    K.with(|k| core::mem::take(&mut k.borrow_mut().calls))
}

fn closed() -> Vec<azos_abi::cap::HandleWord> {
    K.with(|k| core::mem::take(&mut k.borrow_mut().closed))
}

fn ops() -> Vec<u64> {
    calls().iter().filter(|c| c.0 == SYS_INVOKE).map(|c| c.1[1]).collect()
}

/// Looked up by the bus handle as a view of its grant. The window maps through that grant.
/// Dropping it closes nothing. The grant is the task's for its life.
#[test]
fn device_maps_through_its_grant() {
    let dw = word::<targets::Mmio>(4);
    kernel(&[dw as isize, 0, -(Status::CapPerms as isize), -(Status::NotFound as isize)]);
    reply([0x6000_0000, 0x1000, 0, 0]);
    let dev = device::open(0x21).expect("granted");
    assert_eq!(device::mmio_map(&dev, CapPerms::READ).map(|p| p.as_ptr() as usize), Ok(0x6000_0000));
    assert_eq!(device::mmio_map(&dev, CapPerms::RW).err(), Some(DeviceError::Cap(CapError::MissingPerms)));
    assert_eq!(device::open(0x22).err(), Some(DeviceError::NotFound));
    let c = calls();
    assert_eq!(c[0], (SYS_CAP_INFO, [0, CAP_INFO_LOOKUP, targets::Mmio::TYPE.raw() as u64, 0x21, 0, 0]));
    assert_eq!(c[1].1, [dw as u64, DEVICE_MMIO_MAP as u64, CapPerms::READ.bits() as u64, 0, 0, 0]);
    assert_eq!(c[2].1[2], CapPerms::RW.bits() as u64);
    assert_eq!(dev.cap().raw(), dw);
    kernel(&[0]);
    reply([0x6100_0000, 0x40, 0, 0]);
    let part = device::mmio_map_part(&dev, CapPerms::RW, 4, 0x3000, 0x40).map(|(p, n)| (p.as_ptr() as usize, n));
    assert_eq!(part, Ok((0x6100_0000, 0x40)));
    assert_eq!(calls()[0].1[2..], [CapPerms::RW.bits() as u64, 4, 0x3000, 0x40]);
    drop(dev);
    assert!(closed().is_empty(), "a grant is not closed");
}

#[test]
fn a_line_and_a_queue_are_views_of_their_grants() {
    let (lw, qw) = (word::<targets::Irq>(2), word::<targets::NicQueue>(3));
    kernel(&[lw as isize, qw as isize, -(Status::NotFound as isize)]);
    assert_eq!(device::irq(33).map(|l| l.raw()), Ok(lw));
    assert_eq!(device::nicq(0x0100).map(|q| q.raw()), Ok(qw));
    assert_eq!(device::irq(34).err(), Some(DeviceError::NotFound));
    let c = calls();
    assert_eq!(c[0], (SYS_CAP_INFO, [0, CAP_INFO_LOOKUP, targets::Irq::TYPE.raw() as u64, 33, 0, 0]));
    assert_eq!(c[1].1[2], targets::NicQueue::TYPE.raw() as u64);
    assert!(closed().is_empty());
}

/// Binds on the port by the line's handle, the key and the CPU (any when none is asked). The answer is the handle to acknowledge
/// with, closed by its drop; 0 is none, so the line's.
/// Mutant `irq-bind-handle-ignored`: a handle in the answer is dropped.
#[test]
fn message_bind_names_the_function() {
    use azos_abi::syscall_nr::PORT_SRC_MSI;
    let dw = word::<targets::Mmio>(5);
    let port = CapRef::<targets::Port>::from_raw(word::<targets::Port>(3)).unwrap();
    let handles = [word::<targets::Irq>(6), word::<targets::Irq>(7)];
    kernel(&[dw as isize, handles[0] as isize, handles[1] as isize, -(Status::Unsupported as isize), 0]);
    let dev = device::open(0x21).unwrap();
    let bound = [None, Some(2)].map(|cpu| device::msi_bind(&dev, if cpu.is_none() { 3 } else { 0 }, port, 7, cpu).unwrap());
    assert_eq!([bound[0].raw(), bound[1].raw()], handles);
    assert_eq!(device::msi_bind(&dev, 0, port, 7, None).err(), Some(DeviceError::Unsupported));
    assert_eq!(device::msi_unbind(&dev, 3, port), Ok(()));
    let c = calls();
    let words = |src, key, at| [port.raw() as u64, PORT_BIND as u64, src, dw as u64, key, at];
    assert_eq!(c[1].1, words(PORT_SRC_MSI, 7, 3 << 32 | 0xffff_ffff));
    assert_eq!(c[2].1, words(PORT_SRC_MSI, 7, 2));
    assert_eq!(c[4].1, words(PORT_SRC_MSI | PORT_BIND_F_REMOVE, 0, 3 << 32));
}

#[test]
fn wired_bind_returns_ack_handle() {
    let line = CapRef::<targets::Irq>::from_raw(word::<targets::Irq>(2)).unwrap();
    let port = CapRef::<targets::Port>::from_raw(word::<targets::Port>(3)).unwrap();
    let own = word::<targets::Irq>(9);
    kernel(&[own as isize, -(Status::Busy as isize), -(Status::NoDevice as isize), 0, 0, 1, -(Status::CapStale as isize)]);
    let Ok(Some(ack)) = device::irq_bind(line, port, 7, None) else { panic!("the bind answered no handle") };
    assert!(matches!(device::irq_bind(line, port, 7, Some(2)), Err(DeviceError::Taken)));
    assert!(matches!(device::irq_bind(line, port, 7, None), Err(DeviceError::NoDevice)));
    assert_eq!(device::irq_unbind(line, port), Ok(()));
    assert_eq!(device::irq_ack(ack.as_ref()), Ok(Ack::Live));
    assert_eq!(device::irq_ack(ack.as_ref()), Ok(Ack::Held));
    assert_eq!(device::irq_ack(ack.as_ref()), Err(DeviceError::Cap(CapError::Stale)));
    let c = calls();
    assert_eq!(c[0].1, [port.raw() as u64, PORT_BIND as u64, PORT_SRC_IRQ, line.raw() as u64, 7, DEVICE_IRQ_CPU_ANY]);
    assert_eq!(c[1].1[5], 2);
    assert_eq!(c[3].1[2], PORT_SRC_IRQ | PORT_BIND_F_REMOVE);
    assert_eq!(c[4].1[..2], [own as u64, DEVICE_IRQ_ACK as u64]);
    assert!(closed().is_empty(), "a view closes nothing");
    drop(ack);
    assert_eq!(closed(), vec![own], "the binding's handle is the caller's");

    kernel(&[0, port.raw() as isize]);
    assert!(matches!(device::irq_bind(line, port, 7, None), Ok(None)));
    assert!(matches!(device::irq_bind(line, port, 7, None), Err(DeviceError::Invalid)), "a handle of another kind");
}

/// Answers the bus address, the length and the coherence. Unmapped once, by its drop or by an explicit unmap (which also says how it went).
/// **Canary** `dma-unmapped-twice-canary`: the explicit unmap leaves the drop armed, and the binding is unmapped twice.
#[test]
fn a_dma_binding_is_unmapped_exactly_once() {
    let dw = word::<targets::Mmio>(4);
    let shm = Cap::<targets::Shm>::from_raw(word::<targets::Shm>(5)).unwrap();
    // The last answer is for a second unmap, which must not come.
    kernel(&[dw as isize, 0, 0, -(Status::Busy as isize), 0, -(Status::Io as isize), 0]);
    let dev = device::open(0x21).expect("granted");
    reply([0x8000_0000, 0x4000, 1, 0]);
    let m = device::dma_map(&dev, &shm, DmaDir::Bidirectional).expect("bound");
    assert_eq!((m.bus(), m.len(), m.coherent()), (0x8000_0000, 0x4000, true));
    drop(m);
    assert_eq!(device::dma_map(&dev, &shm, DmaDir::FromDevice).err(), Some(DeviceError::Taken));
    let m = device::dma_map(&dev, &shm, DmaDir::ToDevice).expect("bound");
    assert_eq!(device::dma_unmap(m), Err(DeviceError::Io));
    let c: Vec<_> = calls().into_iter().filter(|c| c.0 == SYS_INVOKE).collect();
    let unmaps = c.iter().filter(|c| c.1[1] == DEVICE_DMA_UNMAP as u64).count();
    assert_eq!(unmaps, 2, "two bindings, each unmapped once");
    assert_eq!(c[0].1, [dw as u64, DEVICE_DMA_MAP as u64, shm.raw() as u64, DMA_BIDIRECTIONAL, 0, 0]);
    assert_eq!(c[1].1[..3], [dw as u64, DEVICE_DMA_UNMAP as u64, shm.raw() as u64]);
    assert_eq!(c[3].1[3], DMA_TO_DEVICE);
    let _ = shm.into_raw();
}

/// One contiguous read-write object, mapped and bound. A device that does not snoop is refused and the object goes back (unbound, then released). A free does the same.
#[test]
fn kit_dma_binds_one_object() {
    use azos_drvkit::{Direction, Dma, DmaBuf, DmaError};
    let dw = word::<targets::Mmio>(4);
    let ow = word::<targets::Shm>(9) as isize;
    kernel(&[dw as isize, ow, 0x4000_0000, 0, 0, 0, ow, 0x4000_8000, 0, 0, 0]);
    let dev = device::open(0x21).expect("granted");
    let dma = azos_drvkit::ring3::Ring3Dma::new(device::KitDma { dev: &dev });
    reply([0x8000_0000, 0x2000, 1, 0]);
    let b = dma.alloc(5000, Direction::FromDevice).expect("bound");
    assert_eq!((b.cpu() as usize, b.bus(), b.len()), (0x4000_0000, 0x8000_0000, 5000));
    assert_eq!(dma.free(b), Ok(()));
    reply([0x8000_0000, 0x1000, 0, 0]);
    assert_eq!(dma.alloc(100, Direction::ToDevice).err(), Some(DmaError::NonCoherent));
    let c = calls();
    assert_eq!(c[1], (SYS_MO_CREATE, [2, 1 | SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT, 0, 0, 0, 0]));
    assert_eq!(c[2].0, SYS_MO_MAP);
    assert_eq!(c[3].1[..4], [dw as u64, DEVICE_DMA_MAP as u64, ow as u64, DMA_FROM_DEVICE]);
    assert_eq!(c[4].1[..3], [dw as u64, DEVICE_DMA_UNMAP as u64, ow as u64]);
    assert_eq!(c[5], (SYS_MO_UNMAP, [ow as u64, 0, 0, 0, 0, 0]));
    assert_eq!(c[9].1[1], DEVICE_DMA_UNMAP as u64, "the refused object is unbound");
    assert_eq!(c[10].0, SYS_MO_UNMAP, "and released");
    assert!(closed().is_empty());
}

/// Looked up by its range, then opened. An empty range never traps. Close is one trap, with no second on drop.
/// A range that did not open keeps its grant (another thread may have it open).
#[test]
fn a_port_range_opens_by_its_grant_and_closes_once() {
    let pw = word::<targets::IoPorts>(6);
    kernel(&[pw as isize, 0, 0, -(Status::NotFound as isize), pw as isize, -(Status::NoDevice as isize)]);
    let io = device::ioport_open(0x40, 4).expect("opened");
    assert_eq!(io.bounds(), (0x40, 0x43));
    assert_eq!(device::ioport_close(io), Ok(()));
    assert!(closed().is_empty(), "closed by the call, not again by a drop");
    assert_eq!(device::ioport_open(0x40, 0).err(), Some(DeviceError::Invalid));
    assert_eq!(device::ioport_open(0x60, 1).err(), Some(DeviceError::NotFound));
    assert_eq!(device::ioport_open(0x40, 4).err(), Some(DeviceError::NoDevice));
    assert!(closed().is_empty(), "a range that did not open is not closed");
    let c = calls();
    let range = azos_abi::cap::ioport_range(0x40, 4).unwrap() as u64;
    assert_eq!(c[0], (SYS_CAP_INFO, [0, CAP_INFO_LOOKUP, targets::IoPorts::TYPE.raw() as u64, range, 0, 0]));
    assert_eq!(c[1].1[..2], [pw as u64, DEVICE_IOPORT_ENABLE as u64]);
    assert_eq!(c[2], (SYS_CAP_CLOSE, [pw as u64, 0, 0, 0, 0, 0]));
    assert_eq!(c.len(), 6, "the empty range trapped");
}

/// What a ring of [`SLOTS`] slots takes, in whole pages.
const REGION: usize = 16384;
const SLOTS: u32 = 4;
#[repr(align(64))]
struct Region([u8; REGION]);

/// What the kernel's attach writes at `at`, a [`Region`] the test keeps.
fn lay_ring(at: usize, cap: u32, slot_bytes: u32) {
    // SAFETY: the test's region, which only the rings touch.
    let map = unsafe { SharedMap::from_mapping(at, REGION) }.unwrap();
    SpscBytes::new(map, cap, slot_bytes).unwrap().init();
}

/// Attaches on two mapped rings whose geometry the kernel wrote, and answers the MAC, the frame size and the stamp.
/// Detached before its rings close. The queue's grant stays.
#[test]
fn a_nic_queue_runs_on_its_rings_and_detaches_on_drop() {
    let (mut rx, mut tx) = (Box::new(Region([0; REGION])), Box::new(Region([0; REGION])));
    let (rx_at, tx_at) = (rx.0.as_mut_ptr() as usize, tx.0.as_mut_ptr() as usize);
    for at in [rx_at, tx_at] {
        lay_ring(at, 4, 128);
    }
    let q = CapRef::<targets::NicQueue>::from_raw(word::<targets::NicQueue>(1)).unwrap();
    let (rw, tw) = (word::<targets::Shm>(2), word::<targets::Shm>(3));
    kernel(&[rw as isize, rx_at as isize, tw as isize, tx_at as isize, 0, 3, -(Status::Busy as isize), 2, 0]);
    let mac = [2, 0, 0, 0, 0, 9];
    reply([azos_abi::nic_queue::mac_word(mac), azos_abi::nic_queue::geometry_word(100, 128), azos_abi::nic_queue::STAMP_HW as u64, 0]);
    let rings = device::nicq_attach(q, SLOTS).expect("attached");
    assert_eq!((rings.mac(), rings.frame_max(), rings.stamp()), (mac, 100, azos_abi::nic_queue::STAMP_HW));
    assert_eq!((rings.rx().base(), rings.tx().ring().base(), rings.rx().cap()), (rx_at, tx_at, 4));
    assert_eq!(device::nicq_kick(rings.queue()), Ok(3));
    assert_eq!(device::nicq_kick(rings.queue()), Err(DeviceError::Taken));
    assert_eq!(device::nicq_publish(&rings, Publish::Done), Ok(()), "no flag granted: every push kicks");
    drop(rings);
    let c = calls();
    let pages = azos_abi::nic_queue::ring_bytes(SLOTS).div_ceil(page_size());
    assert!(pages * page_size() <= REGION);
    assert_eq!(c[0], (SYS_MO_CREATE, [pages as u64, 1 | SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT, 0, 0, 0, 0]));
    assert_eq!(c[1], (SYS_MO_MAP, [rw as u64, 0, 0, 0, 0, 0]));
    assert_eq!(c[4].1, [word::<targets::NicQueue>(1) as u64, QUEUE_NICQ_ATTACH as u64, rw as u64, tw as u64, azos_abi::nic_queue::ATTACH_NEED_WAKEUP, 0]);
    assert_eq!(c[8].1[1], QUEUE_NICQ_DETACH as u64);
    assert_eq!(closed(), vec![rw, tw], "detached, then its rings closed, and the queue's grant kept");
}

/// With the ring left to the kernel's poller, a push it did not ask to be woken for is no call, and one that finds it at the
/// ring already is no error. A refused call is made again at the next push, which the ring does not ask for.
/// Mutants `nicq-publish-always-kicks` (each push is a call) and `libsys-kick-forgotten` (the refused one is not made again).
#[test]
fn publish_calls_only_when_asked() {
    let (mut rx, mut tx) = (Box::new(Region([0; REGION])), Box::new(Region([0; REGION])));
    let (rx_at, tx_at) = (rx.0.as_mut_ptr() as usize, tx.0.as_mut_ptr() as usize);
    for at in [rx_at, tx_at] {
        lay_ring(at, 4, 128);
    }
    let q = CapRef::<targets::NicQueue>::from_raw(word::<targets::NicQueue>(1)).unwrap();
    let (rw, tw) = (word::<targets::Shm>(2) as isize, word::<targets::Shm>(3) as isize);
    kernel(&[rw, rx_at as isize, tw, tx_at as isize, 0, 1, -(Status::Busy as isize), -(Status::Contained as isize), 2, 0]);
    use azos_abi::nic_queue::{geometry_word, grant_word, ATTACH_NEED_WAKEUP, STAMP_SW};
    reply([0, geometry_word(100, 128), grant_word(STAMP_SW, ATTACH_NEED_WAKEUP), 0]);
    let rings = device::nicq_attach(q, SLOTS).expect("attached");
    assert_eq!(rings.stamp(), STAMP_SW);
    assert_eq!(device::nicq_publish(&rings, Publish::Done), Ok(()));
    assert_eq!(ops(), vec![QUEUE_NICQ_ATTACH as u64], "the poller has the ring: no call");
    assert_eq!(device::nicq_publish(&rings, Publish::Wake), Ok(()));
    assert_eq!(device::nicq_publish(&rings, Publish::Wake), Ok(()), "another drain sees the push");
    assert!(device::nicq_publish(&rings, Publish::Wake).is_err(), "contained");
    assert_eq!(device::nicq_publish(&rings, Publish::Done), Ok(()));
    assert_eq!(ops().last(), Some(&(QUEUE_NICQ_KICK as u64)), "the frames wait for ever");
    assert_eq!(device::nicq_publish(&rings, Publish::Done), Ok(()));
    drop(rings);
}

/// A header whose slots are not the size the reply states is no ring of the kernel's: detached and refused.
#[test]
fn attach_checks_the_stride() {
    let (mut rx, mut tx) = (Box::new(Region([0; REGION])), Box::new(Region([0; REGION])));
    let (rx_at, tx_at) = (rx.0.as_mut_ptr() as usize, tx.0.as_mut_ptr() as usize);
    lay_ring(rx_at, 4, 128);
    lay_ring(tx_at, 2, 256);
    let q = CapRef::<targets::NicQueue>::from_raw(word::<targets::NicQueue>(1)).unwrap();
    let (rw, tw) = (word::<targets::Shm>(2) as isize, word::<targets::Shm>(3) as isize);
    kernel(&[rw, rx_at as isize, tw, tx_at as isize, 0, 0]);
    reply([0, azos_abi::nic_queue::geometry_word(100, 128), 0, 0]);
    assert_eq!(device::nicq_attach(q, SLOTS).err(), Some(DeviceError::Invalid));
    assert_eq!(ops(), vec![QUEUE_NICQ_ATTACH as u64, QUEUE_NICQ_DETACH as u64]);
}

/// Closes the regions, keeps the queue's grant and detaches nothing. A capability refusal is named.
#[test]
fn a_refused_attach_gives_everything_back() {
    let q = CapRef::<targets::NicQueue>::from_raw(word::<targets::NicQueue>(1)).unwrap();
    let (rw, tw) = (word::<targets::Shm>(2) as isize, word::<targets::Shm>(3) as isize);
    kernel(&[rw, 0x1000, tw, 0x2000, -(Status::CapPerms as isize)]);
    assert_eq!(device::nicq_attach(q, SLOTS).err(), Some(DeviceError::Cap(CapError::MissingPerms)));
    assert_eq!(ops(), vec![QUEUE_NICQ_ATTACH as u64]);
    assert_eq!(closed().len(), 2);
    // The second region is not made: the first goes back, and the queue is not asked.
    kernel(&[rw, 0x1000, -(Status::NoMemory as isize)]);
    assert_eq!(device::nicq_attach(q, SLOTS).err(), Some(DeviceError::NoMemory));
    assert!(ops().is_empty());
    assert_eq!(closed().len(), 1);
}
