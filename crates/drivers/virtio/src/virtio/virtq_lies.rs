// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A queue against rings placed wrong and a device that lies in the used ring: ids past the ring, from the middle of a
//! chain, returned twice.

use super::*;

fn over(d: RingSpan, a: RingSpan, u: RingSpan, num: u16) -> Option<RingFault> {
    Virtq::over(Rings::Split([d, a, u]), num, None).err()
}

fn page() -> RingSpan {
    RingSpan::leaked(1)
}

/// A head the device holds.
fn posted(vq: &mut Virtq) -> usize {
    let i = vq.alloc_desc().unwrap();
    assert!(vq.publish(i));
    i
}

/// **Mutants.** `virtq-rings-any-size`, `virtq-rings-short-kept`, `virtq-rings-overlap-kept`, `virtq-rings-misaligned-kept`.
#[test]
fn rings_are_checked_once() {
    assert_eq!(over(page(), page(), page(), 16), None);
    for num in [0, 3, 2 * VIRTQ_CAPACITY as u16] {
        assert_eq!(over(page(), page(), page(), num), Some(RingFault::Size), "{num} entries");
    }
    assert_eq!(over(page().part(0, 16 * 16 - 1), page(), page(), 16), Some(RingFault::Short), "a table one entry short");
    assert_eq!(over(page(), page().part(0, 4 + 2 * 16 + 1), page(), 16), Some(RingFault::Short), "no room for used_event");
    assert_eq!(over(page(), page(), page().part(0, 4 + 8 * 16 + 1), 16), Some(RingFault::Short), "no room for avail_event");
    let p = page();
    assert_eq!(over(p.part(0, 256), p.part(128, 64), page(), 16), Some(RingFault::Overlap), "the driver area inside the table");
    let p = page();
    assert_eq!(over(page(), p.part(0, 64), p.part(62, 256), 16), Some(RingFault::Overlap), "the device area over the driver's");
    assert_eq!(over(page().part(8, 256), page(), page(), 16), Some(RingFault::Align), "a table off 16 bytes");
    assert_eq!(over(page(), page().part(1, 64), page(), 16), Some(RingFault::Align), "a driver area off 2 bytes");
    assert_eq!(over(page(), page(), page().part(2, 256), 16), Some(RingFault::Align), "a device area off 4 bytes");
    let legacy = |block: RingSpan| Virtq::over(Rings::Legacy(block), 16, None).err();
    assert_eq!(legacy(RingSpan::leaked(1)), Some(RingFault::Short), "the used ring is on the second page");
    assert_eq!(legacy(RingSpan::leaked(3).part(16, 2 * azos_arch_api::PAGE_SIZE)), Some(RingFault::Align));
    assert_eq!(legacy(RingSpan::leaked(2)), None);
}

/// The device returns a head twice: the second is consumed, counted and no completion, and the buffer stays the
/// caller's until it publishes it again.
///
/// **Canary.** `virtio-chain-table-walk-canary`: the poll no longer checks the id against the heads the device holds.
#[test]
fn used_entry_twice_is_refused() {
    let mut vq = Virtq::leaked(16);
    let a = posted(&mut vq);
    vq.device_completes(a as u32, 8);
    vq.device_completes(a as u32, 8);
    assert_eq!(vq.poll_with_len(), Some((a, 8)));
    assert_eq!(vq.poll_with_len(), None, "the repeat is no completion");
    assert_eq!((vq.bad_completions, vq.last_used()), (1, 2), "counted and consumed");
    assert!(vq.in_use(a), "the caller still holds the buffer");
    assert!(vq.publish(a));
    vq.device_completes(a as u32, 4);
    assert_eq!(vq.poll_with_len(), Some((a, 4)), "published again, it completes again");
}

/// Ids from the middle of a chain and past the ring, ahead of a good one: each is consumed and refused, and the good one
/// behind them still completes.
///
/// **Canary.** `virtio-chain-table-walk-canary`: the mid-chain id is handed on.
#[test]
fn foreign_used_ids_are_refused() {
    let mut vq = Virtq::leaked(16);
    let (h, t) = (vq.alloc_desc().unwrap(), vq.alloc_desc().unwrap());
    vq.link(h, t);
    assert!(vq.publish(h));
    for id in [t as u32, 16, u32::MAX, h as u32] {
        vq.device_completes(id, 0);
    }
    for _ in 0..3 {
        assert_eq!(vq.poll_with_len(), None);
    }
    assert_eq!(vq.bad_completions, 3);
    assert_eq!(vq.poll_with_len(), Some((h, 0)), "the head behind them still completes");
    assert!(vq.reclaim_chain(h));
    assert_eq!(vq.free_count(), 16);
}

/// A free descriptor is never written and never chained to; a size the rings were not checked for is refused.
#[test]
fn free_descriptors_are_not_written() {
    let mut vq = Virtq::leaked(16);
    vq.set_desc(3, 0xBAD, 64, VIRTQ_DESC_F_WRITE);
    let a = vq.alloc_desc().unwrap();
    vq.link(a, 5);
    assert_eq!(vq.desc(3), Some(Desc { addr: 0, len: 0, flags: 0, next: 0 }));
    assert_eq!(vq.desc(a).map(|d| d.flags), Some(0), "no successor that is not allocated");
    assert_eq!(vq.desc(16), None);
    assert!(!vq.resize(32) && !vq.resize(12) && vq.num() == 16);
    assert!(vq.resize(8) && vq.num() == 8 && vq.free_count() == 8);
}
