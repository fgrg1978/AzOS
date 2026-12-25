// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bus addresses of a domain's own: what the device is told says nothing of where the memory is, and it reaches that memory and no more.

use azos_dma::{Direction, DmaAddr, DmaError, DomainOps};
use azos_iommu::domain::{IoDomain, Region};
use azos_iommu::iova::Window;
use azos_iommu::pgtable::{Perm, PtKind};
use azos_iommu::{Flavour, PAGE};

use crate::common::TestMem;
use crate::domain::{walk, FakeUnit};

const GIB: u64 = 1 << 30;
/// A buffer far above what a 32-bit bus master reaches.
const HIGH: u64 = 5 * GIB;

fn window(pages: u64) -> Window {
    Window::of([(2 * GIB, pages * PAGE)].into_iter()).unwrap()
}

fn domain<const N: usize>(pages: u64) -> (IoDomain<N>, &'static TestMem, &'static FakeUnit) {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let d = IoDomain::new(0x18, Flavour::Riscv, unit.fmt, unit, mem, true).unwrap();
    (d.with_window(Some(window(pages))), mem, unit)
}

/// **Mutation.** `iova-is-pa`: the device learns where the buffer is, and a 32-bit one cannot reach it.
#[test]
fn address_is_the_domains_own() {
    let (mut d, mem, unit) = domain::<4>(16);
    let bus = d.map(HIGH + 0x234, 0x1000, Direction::ToDevice).unwrap().0;
    assert!((2 * GIB..2 * GIB + 16 * PAGE).contains(&bus), "{bus:#x}");
    assert_eq!(bus % PAGE, 0x234, "a buffer keeps its place in the page");
    let page = bus & !(PAGE - 1);
    let read = Perm { read: true, write: false };
    assert_eq!([0, 1, 2].map(|i| walk(mem, unit.fmt, page + i * PAGE)), [Some((HIGH, read)), Some((HIGH + PAGE, read)), None]);
    assert_eq!((d.cpu_limit(u64::from(u32::MAX)), d.cpu_limit(GIB)), (u64::MAX, GIB), "any memory does for a 32-bit device");
    d.unmap(DmaAddr(bus), 0x1000).unwrap();
    assert_eq!(walk(mem, unit.fmt, page), None);
    assert!(d.is_empty());
}

/// Two buffers of one page have a bus page each, so the end of one does not take the other's away; and each address is free again only
/// after the others were handed out.
#[test]
fn mappings_share_no_page() {
    let (mut d, mem, unit) = domain::<4>(16);
    let [a, b] = [0x100, 0x800].map(|at| d.map(HIGH + at, 0x80, Direction::ToDevice).unwrap().0);
    assert!(a / PAGE + 1 < b / PAGE, "a page is left free between them");
    d.unmap(DmaAddr(a), 0x80).unwrap();
    assert_eq!((walk(mem, unit.fmt, a & !(PAGE - 1)), walk(mem, unit.fmt, b & !(PAGE - 1)).map(|w| w.0)), (None, Some(HIGH)));
    let c = d.map(HIGH, 0x80, Direction::ToDevice).unwrap().0;
    assert!(c > b);
}

/// The doorbell's address is in the message the function sends, and the firmware's memory is used at the address the firmware chose.
///
/// **Mutation.** `iova-doorbell-moved`.
#[test]
fn fixed_addresses_stay() {
    let (d, mem, unit) = domain::<4>(16);
    let kept = Region { pa: 2 * GIB, len: 2 * PAGE as usize, perm: Perm { read: true, write: true } };
    let mut d = d.with_kept([kept].into_iter()).unwrap();
    d.allow_msi(0x2800_0010).unwrap();
    d.allow_msi(0x2800_0010).unwrap();
    assert_eq!(walk(mem, unit.fmt, 0x2800_0000).unwrap().0, 0x2800_0000);
    let bus = d.map(HIGH, PAGE as usize, Direction::ToDevice).unwrap().0;
    assert_eq!(bus, 2 * GIB + 3 * PAGE, "past what the firmware keeps, and a free page");
    assert_eq!(walk(mem, unit.fmt, 2 * GIB).unwrap().0, 2 * GIB);
}

#[test]
fn full_window_is_said() {
    let (mut d, ..) = domain::<8>(4);
    let one = d.map(HIGH, PAGE as usize, Direction::ToDevice).unwrap();
    d.map(HIGH, PAGE as usize, Direction::ToDevice).unwrap();
    assert_eq!(d.map(HIGH, 2 * PAGE as usize, Direction::ToDevice), Err(DmaError::TableFull));
    d.unmap(one, PAGE as usize).unwrap();
    assert_eq!(d.map(HIGH, PAGE as usize, Direction::ToDevice), Ok(one), "from the start again");
}

/// 10^5 maps and unmaps in no order: never two on one page, never outside the window.
///
/// **Mutation.** `iova-overlap`: what is in the way is not looked at.
#[test]
fn random_order_never_overlaps() {
    let w = window(256);
    let (mut live, mut next, mut dice): (Vec<(u64, u64)>, u64, u64) = (Vec::new(), 0, 0x9E37_79B9_7F4A_7C15);
    let mut roll = |n: u64| {
        dice ^= dice << 13;
        dice ^= dice >> 7;
        dice ^= dice << 17;
        dice % n
    };
    let mut placed = 0;
    for _ in 0..100_000 {
        if !live.is_empty() && roll(2) == 0 {
            live.swap_remove(roll(live.len() as u64) as usize);
            continue;
        }
        let bytes = (1 + roll(8)) * PAGE;
        let Some(at) = w.place(next, bytes, live.iter().copied()) else { continue };
        let last = at + bytes - PAGE;
        assert!(at >= 2 * GIB && last <= w.top(), "{at:#x}+{bytes:#x}");
        assert!(live.iter().all(|&(f, l)| last < f || l < at), "{at:#x}+{bytes:#x} in {live:x?}");
        live.push((at, last));
        next = last + 2 * PAGE;
        placed += 1;
    }
    assert!(placed > 10_000);
}

/// Below 4 GiB, clear of the first MiB, and the largest run of it; nothing where all the memory is above.
#[test]
fn window_is_low_memory() {
    let of = |m: &[(u64, u64)]| Window::of(m.iter().copied());
    let pc = of(&[(0, 0xA_0000), (0x10_0000, 0x7ff0_0000), (4 * GIB, 60 * GIB)]).unwrap();
    assert_eq!(pc.top(), 0x7fff_ffff);
    assert_eq!(pc.place(0, PAGE, core::iter::empty()), Some(0x10_0000));
    assert_eq!(of(&[(3 * GIB, 8 * GIB)]).unwrap().top(), u64::from(u32::MAX));
    assert_eq!((of(&[(4 * GIB, GIB)]), of(&[])), (None, None));
}
