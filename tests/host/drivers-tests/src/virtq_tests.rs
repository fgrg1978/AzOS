// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Virtqueue transport: free list, chains, publish, EVENT_IDX.

use super::virtio::*;

/// The device's size bounds the configured one, and a size that is no power of two goes down to one.
///
/// **Mutation.** `virtio-queue-size-fixed`.
#[test]
fn queue_takes_the_smaller() {
    use azos_virtio_proto::queue_entries;
    assert_eq!([1024, 256, 100, 8, 1].map(|offered| queue_entries(256, 256, offered)), [Some(256), Some(256), Some(64), Some(8), Some(1)]);
    assert_eq!((queue_entries(16, 256, 1024), queue_entries(48, 256, 1024)), (Some(16), Some(32)));
    assert_eq!((queue_entries(16, 256, 0), queue_entries(0, 256, 16), queue_entries(512, 256, 1024)), (None, None, None));
}

/// The leaked rings must outlive the raw pointers in the returned queue.
pub(super) fn queue(num: u16) -> Virtq {
    let desc = Box::leak(Box::new(
        core::array::from_fn::<VirtqDesc, VIRTQ_CAPACITY, _>(
            |_| VirtqDesc { addr: 0, len: 0, flags: 0, next: 0 })));
    let avail = Box::leak(Box::new(VirtqAvail {
        flags: 0, idx: 0, ring: [0; VIRTQ_CAPACITY] }));
    let used = Box::leak(Box::new(VirtqUsed {
        flags: 0, idx: 0,
        ring: core::array::from_fn::<VirtqUsedElem, VIRTQ_CAPACITY, _>(
            |_| VirtqUsedElem { id: 0, len: 0 }) }));
    let mut vq = Virtq::zeroed();
    vq.desc = desc.as_mut_ptr();
    vq.avail = avail;
    vq.used = used;
    vq.num = num;
    init_free_list(&mut vq, num);
    vq
}

/// The device supplies the used ID. Retrying an invalid entry would wedge the queue.
#[test]
fn bad_used_id_refused_consumed() {
    unsafe {
        let mut vq = queue(16);
        (*vq.used).ring[0] = VirtqUsedElem { id: 99, len: 4 };  // 99 >= 16
        (*vq.used).idx = 1;
        assert_eq!(virtq_poll_with_len(&mut vq), None, "must not hand back an OOB id");
        assert_eq!(vq.bad_completions, 1, "the fault must leave a trace");
        assert_eq!(vq.last_used_idx, 1, "the bad entry must be consumed");
        (*vq.used).ring[1] = VirtqUsedElem { id: 3, len: 8 };
        (*vq.used).idx = 2;
        assert_eq!(virtq_poll_with_len(&mut vq), Some((3, 8)),
                   "queue wedged after a bad completion");
    }
}

#[test]
fn uninit_queue_reports_empty() {
    unsafe {
        let mut vq = Virtq::zeroed();          // num = 0, used = null
        assert_eq!(virtq_poll_with_len(&mut vq), None);
        let mut vq = queue(16);
        vq.num = 0;                            // used non-null, num zero
        assert_eq!(virtq_poll_with_len(&mut vq), None);
    }
}

/// The free count can be positive even when the head is the end-of-list sentinel.
#[test]
fn corrupt_free_head_fails_alloc() {
    unsafe {
        let mut vq = queue(16);
        vq.free_head = 0xFFFF;                 // terminator, not an index
        assert_eq!(virtq_alloc_desc(&mut vq), None);
        let mut vq = queue(16);
        vq.free_head = 16;                     // one past the end
        assert_eq!(virtq_alloc_desc(&mut vq), None);
    }
}

#[test]
fn every_descriptor_is_allocated_once() {
    unsafe {
        let mut vq = queue(16);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..16 {
            let i = virtq_alloc_desc(&mut vq).expect("16 descriptors are free");
            assert!(seen.insert(i), "descriptor {i} handed out twice");
            assert!(i < 16, "descriptor {i} out of range");
        }
        assert_eq!(vq.free_count, 0);
        assert_eq!(virtq_alloc_desc(&mut vq), None, "exhaustion must fail");
    }
}

/// A stale NEXT flag lets a duplicate completion follow a freed descriptor into the free list.
#[test]
fn free_scrubs_descriptor_chain() {
    unsafe {
        let mut vq = queue(16);
        let i = virtq_alloc_desc(&mut vq).unwrap();
        let d = vq.desc.add(i);
        (*d).addr = 0xDEAD_BEEF;
        (*d).len = 512;
        (*d).flags = 1;                        // VIRTQ_DESC_F_NEXT
        virtq_free_desc(&mut vq, i);
        assert_eq!({ (*d).addr }, 0, "a stale address must not survive");
        assert_eq!({ (*d).len }, 0, "a stale length must not survive");
        assert_eq!({ (*d).flags }, 0, "flags must not still say 'has next'");
        assert!(!vq.desc_used[i]);
    }
}

#[test]
fn double_or_bad_free_refused() {
    unsafe {
        let mut vq = queue(16);
        let before = vq.free_count;
        virtq_free_desc(&mut vq, 99);          // out of range
        assert_eq!(vq.free_count, before, "an out-of-range free changed state");
        let i = virtq_alloc_desc(&mut vq).unwrap();
        virtq_free_desc(&mut vq, i);
        let after_first = vq.free_count;
        virtq_free_desc(&mut vq, i);           // again
        assert_eq!(vq.free_count, after_first, "double free must be a no-op");
    }
}

/// The free list is the driver's own: the device writing a free descriptor's `next` cannot steer the next allocation onto
/// a descriptor in flight.
#[test]
fn allocation_ignores_shared_links() {
    unsafe {
        let mut vq = queue(16);
        let a = virtq_alloc_desc(&mut vq).unwrap();
        assert_eq!(a, 0);
        (*vq.desc.add(1)).next = 0;
        (*vq.desc.add(0)).next = 0;
        assert_eq!(virtq_alloc_desc(&mut vq), Some(1));
        assert_eq!(virtq_alloc_desc(&mut vq), Some(2), "the free list is not read from the shared table");
    }
}

/// Two chains of two in flight, the device points the first one's `next` at the second chain's head and completes the
/// first: the second chain stays with the device.
///
/// **Canary.** `virtio-chain-table-walk-canary`: the walk follows the table again.
#[test]
fn reclaim_follows_private_links() {
    unsafe {
        let mut vq = queue(16);
        let (a, a2, b, b2) = (0, 1, 2, 3);
        for _ in 0..4 { virtq_alloc_desc(&mut vq).unwrap(); }
        virtq_link(&mut vq, a, a2);
        virtq_link(&mut vq, b, b2);
        virtq_publish(&mut vq, a);
        virtq_publish(&mut vq, b);
        (*vq.desc.add(a)).next = b as u16;
        assert!(virtq_reclaim_chain(&mut vq, a));
        assert!(!vq.desc_used[a] && !vq.desc_used[a2], "chain A is back");
        assert!(vq.desc_used[b] && vq.desc_used[b2], "chain B is still the device's");
        assert_eq!(vq.free_count, 14);
    }
}

/// **Canary.** `virtio-chain-table-walk-canary`: the head is no longer checked against what was published.
#[test]
fn reclaim_requires_posted_head() {
    unsafe {
        let mut vq = queue(16);
        for _ in 0..2 { virtq_alloc_desc(&mut vq).unwrap(); }
        virtq_link(&mut vq, 0, 1);
        virtq_publish(&mut vq, 0);
        assert!(!virtq_reclaim_chain(&mut vq, 1), "a mid-chain id is no head");
        assert!(!virtq_reclaim_chain(&mut vq, 9), "an id nobody used");
        assert!(!virtq_reclaim_chain(&mut vq, 99), "an id past the table");
        assert_eq!(vq.free_count, 14, "nothing was freed");
        assert!(virtq_reclaim_chain(&mut vq, 0));
        assert!(!virtq_reclaim_chain(&mut vq, 0), "a repeat");
        assert_eq!(vq.free_count, 16);
    }
}

#[test]
fn rng_descriptor_single_writable_buf() {
    unsafe {
        let mut vq = queue(16);
        let buf = [0u8; 48];
        let addr = buf.as_ptr() as u64;
        let i = rng::arm_read(&mut vq, addr, 48).expect("a free descriptor");
        let d = vq.desc.add(i);
        assert_eq!({ (*d).flags } & VIRTQ_DESC_F_WRITE, VIRTQ_DESC_F_WRITE,
                   "the device must be allowed to write the buffer");
        assert_eq!({ (*d).flags } & VIRTQ_DESC_F_NEXT, 0, "a read is one descriptor");
        assert_eq!({ (*d).addr }, addr);
        assert_eq!({ (*d).len }, 48);
        assert!(vq.desc_used[i], "the descriptor must be marked in use");
        assert_eq!(vq.free_count, 15);
    }
}

#[test]
fn rng_read_refused_full_queue() {
    unsafe {
        let mut vq = queue(16);
        for _ in 0..16 { virtq_alloc_desc(&mut vq).unwrap(); }
        assert_eq!(rng::arm_read(&mut vq, 0x1000, 8), None);
    }
}

/// Host builds select the RISC-V window. The expected values come from QEMU's `hw/riscv/virt.c`.
/// **Canary.** Change any literal here (e.g. `0x1000_1000` ->
#[test]
fn riscv_virt_window_matches_qemu() {
    assert_eq!(super::virtio::VIRTIO_MMIO_BASE, 0x1000_1000);
    assert_eq!(super::virtio::VIRTIO_MMIO_STRIDE, 0x1000);
    assert_eq!(super::virtio::VIRTIO_MMIO_COUNT, 8);
}

/// the device sets `used.flags` NO_NOTIFY. Canary: make
#[test]
fn doorbell_skipped_on_no_notify() {
    unsafe {
        let vq = queue(16);
        assert!(virtq_device_wants_kick(&vq), "flags 0: the device needs a doorbell");
        (*vq.used).flags = VIRTQ_USED_F_NO_NOTIFY;
        assert!(!virtq_device_wants_kick(&vq), "NO_NOTIFY: the device is draining");
        (*vq.used).flags = 0;
        assert!(virtq_device_wants_kick(&vq));
    }
}

/// the index moved past `event`, wrap-around included. Canary: `<=` for
#[test]
fn need_event_matches_spec_wrap() {
    use super::virtio::vring_need_event as need;
    assert!(need(5, 6, 5), "6 passes event 5");
    assert!(!need(6, 6, 5), "6 reaches event 6 but does not pass it");
    assert!(need(7, 10, 5), "a batch 5..10 passes 7");
    assert!(!need(12, 10, 5), "event ahead of the batch");
    assert!(need(0xFFFF, 1, 0xFFFE), "across the u16 wrap");
    assert!(!need(2, 1, 0xFFFE), "ahead, across the wrap");
    assert!(!need(5, 5, 5), "nothing published");
    assert!(!need(4, 5, 5), "nothing published, event behind: still no doorbell");
}

/// With EVENT_IDX, the device stores its notification threshold after the used ring.
#[test]
fn event_idx_kick_follows_avail() {
    unsafe {
        let mut vq = queue(16);
        vq.event_idx = true;
        let avail_event = (vq.used as *mut u8).add(4 + 8 * 16) as *mut u16;
        (*vq.used).flags = VIRTQ_USED_F_NO_NOTIFY;
        *avail_event = 0;
        virtq_publish(&mut vq, 0);
        assert!(virtq_kick_decision(&mut vq), "idx 0 -> 1 passes avail_event 0");
        virtq_publish(&mut vq, 1);
        assert!(!virtq_kick_decision(&mut vq), "1 -> 2: device still at 0, told already");
        (*vq.used).flags = 0;
        *avail_event = 9;
        virtq_publish(&mut vq, 2);
        assert!(!virtq_kick_decision(&mut vq), "flags clear, but event 9 is ahead");
        vq.event_idx = false;
        virtq_publish(&mut vq, 3);
        assert!(virtq_kick_decision(&mut vq), "without EVENT_IDX the flags rule");
    }
}

/// With EVENT_IDX, the driver controls interrupts through used_event after the available ring.
/// ignores it). Without, the flag. Canary (`net-event-idx-flags` at
#[test]
fn event_idx_irq_follows_used() {
    unsafe {
        let mut vq = queue(16);
        vq.event_idx = true;
        vq.last_used_idx = 7;
        let used_event = (vq.avail as *mut u8).add(4 + 2 * 16) as *mut u16;
        virtq_set_interrupts(&mut vq, true);
        assert_eq!(*used_event, 7);
        assert!(super::virtio::vring_need_event(*used_event, 8, 7), "next entry interrupts");
        virtq_set_interrupts(&mut vq, false);
        assert!(!super::virtio::vring_need_event(*used_event, 7 + 16, 7), "a full ring does not");
        assert_eq!({ (*vq.avail).flags }, 0);
        vq.event_idx = false;
        virtq_set_interrupts(&mut vq, false);
        assert_eq!({ (*vq.avail).flags }, VIRTQ_AVAIL_F_NO_INTERRUPT);
    }
}

/// The driver area is the driver's alone, but a device may write there all the same.
#[test]
fn published_index_is_private() {
    unsafe {
        let mut vq = queue(16);
        vq.event_idx = true;
        assert!(virtq_publish(&mut vq, 3));
        (*vq.avail).idx = 0x1234;
        assert!(virtq_publish(&mut vq, 5));
        assert_eq!({ (*vq.avail).idx }, 2);
        assert_eq!(({ (*vq.avail).ring[0] }, { (*vq.avail).ring[1] }), (3, 5));
        (*vq.avail).idx = 0x1234;
        virtq_kick_decision(&mut vq);
        assert_eq!(vq.kick_idx, 2);
    }
}

/// What each map of a domain was asked to let the device do.
struct Asked(std::sync::Mutex<Vec<azos_dma::Direction>>);

impl azos_dma::DmaDomain for Asked {
    fn map(&self, pa: u64, _len: usize, dir: azos_dma::Direction) -> Result<azos_dma::DmaAddr, azos_dma::DmaError> {
        self.0.lock().unwrap().push(dir);
        Ok(azos_dma::DmaAddr(pa))
    }
    fn unmap(&self, _bus: azos_dma::DmaAddr, _len: usize) -> Result<(), azos_dma::DmaError> {
        Ok(())
    }
    fn settle(&self) -> Result<(), azos_dma::DmaError> {
        Ok(())
    }
    fn coherent(&self) -> bool {
        true
    }
    fn kind(&self) -> azos_dma::DomainKind {
        azos_dma::DomainKind::Identity
    }
    fn enable(&self) -> Result<(), azos_dma::DmaError> {
        Ok(())
    }
    fn allow_msi(&self, _doorbell: u64) -> Result<(), azos_dma::DmaError> {
        Ok(())
    }
}

/// Behind an IOMMU the device can write the used ring and nothing else of the queue, after a remap too.
#[test]
fn device_writes_used_ring_only() {
    use azos_dma::Direction::{Bidirectional, ToDevice};
    static ASKED: Asked = Asked(std::sync::Mutex::new(Vec::new()));
    let asked = || std::mem::take(&mut *ASKED.0.lock().unwrap());
    let dma = Dma::over(&ASKED);
    let mut vq = Virtq::zeroed();
    unsafe {
        virtq_alloc_rings(&mut vq, 16, &dma).unwrap();
        assert_eq!(asked(), [ToDevice, ToDevice, Bidirectional]);
        assert_eq!(virtq_unmap(&mut vq, &dma, false), Release::Clean);
        virtq_remap(&mut vq, &dma, false).unwrap();
        assert_eq!(asked(), [ToDevice, ToDevice, Bidirectional]);
        // A legacy queue is one block with the used ring in it.
        virtq_remap(&mut vq, &dma, true).unwrap();
        assert_eq!(asked(), [Bidirectional]);
    }
}

/// A moderated queue is raised by the `n`th completion from the arming, not before, and never waits for more than half the ring. Without
/// EVENT_IDX the device counts nothing: the next completion is armed, and the answer says so.
///
/// Mutation: write `last_used_idx + events` (one frame too many), or drop the clamp.
#[test]
fn moderated_queue_waits_for_n() {
    unsafe {
        let mut vq = queue(16);
        vq.event_idx = true;
        vq.last_used_idx = 0xFFFE;
        let used_event = (vq.avail as *mut u8).add(4 + 2 * 16) as *mut u16;
        assert!(super::virtio::virtq_interrupt_after(&mut vq, 4));
        let raised = |done: u16| super::virtio::vring_need_event(*used_event, 0xFFFEu16.wrapping_add(done), 0xFFFE);
        assert!(!raised(3) && raised(4), "across the wrap of the index");
        assert!(super::virtio::virtq_interrupt_after(&mut vq, 100));
        assert_eq!(*used_event, 0xFFFEu16.wrapping_add(7), "half of 16");
        vq.event_idx = false;
        assert!(!super::virtio::virtq_interrupt_after(&mut vq, 4));
        assert_eq!({ (*vq.avail).flags }, 0);
    }
}

/// arrays `VIRTQ_CAPACITY` sizes. Canary: size the ring arrays by
#[test]
fn net_queue_publishes_and_wraps() {
    let num = super::virtio::VIRTQ_CAPACITY as u16;
    assert!(num as usize >= azos_limits::NET_VIRTIO_RXQ_SIZE as usize);
    assert!(num as usize >= azos_limits::NET_VIRTIO_TXQ_SIZE as usize);
    unsafe {
        let mut vq = queue(num);
        assert!(!virtq_publish(&mut vq, num as usize));
        for i in 0..(num as usize + 3) {
            assert!(virtq_publish(&mut vq, i % num as usize));
        }
        assert_eq!({ (*vq.avail).idx }, num + 3);
        assert_eq!({ (*vq.avail).ring[2] }, 2, "entry num+2 wrapped onto slot 2");
    }
}
