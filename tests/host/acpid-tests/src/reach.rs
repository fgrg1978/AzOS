// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! AML reaches what the row grants, by the access and not by what the region declares.

use crate::firmware::Firmware;
use crate::machine::{Board, PORTS};
use azos_aml::{space, Id, Machine, Refused, Region};

fn region(space: u8, base: u64, len: u64) -> Region {
    Region { space, base, len, device: Id::ROOT }
}

fn firmware() -> Firmware<Board> {
    Firmware::new(Board::new(), crate::machine::WINDOWS.to_vec(), crate::machine::CONFIGS.to_vec())
}

/// A rootkit's table declares all of memory, or the registers that turn DMA protection off (Heasman, 2006): the declaration gives nothing.
#[test]
fn only_granted_memory_is_reached() {
    let mut f = firmware();
    let all = region(space::SYSTEM_MEMORY, 0, u64::MAX);
    assert_eq!(f.write(&all, 0x7F00_0010, 4, 0xAABB_CCDD), Ok(()));
    assert_eq!(f.read(&all, 0x7F00_0011, 1), Ok(0xCC));
    for at in [0x10_0000, 0xFED9_0018, 0xFEE0_0300, 0x7EFF_FFFF, 0x7F00_0200, u64::MAX - 2] {
        assert_eq!((f.write(&all, at, 4, 1), f.read(&all, at, 4)), (Err(Refused), Err(Refused)), "{at:#x}");
    }
    assert_eq!(f.refused, 12);
}

/// Neighbouring windows are two mappings: an access is inside one of them or refused.
#[test]
fn access_stays_in_one_window() {
    let mut f = firmware();
    let r = region(space::SYSTEM_MEMORY, 0x7F00_0000, 0x200);
    assert_eq!(f.read(&r, 0xFE, 4), Err(Refused));
    assert_eq!(f.write(&r, 0x100, 8, 0x0102_0304_0506_0708), Ok(()));
    assert_eq!(f.hw.memory[1][0], 8);
    assert_eq!(f.read(&r, 0x1FC, 8), Err(Refused));
}

/// Port 0xCF8 configures every PCI function, and with it who masters the bus.
// covers: CONFIG_X86_ACPI_SERVICE test
#[test]
fn ports_need_their_own_grant() {
    let mut f = firmware();
    let (first, count) = PORTS[0];
    let ours = region(space::SYSTEM_IO, first.into(), count.into());
    assert_eq!((f.write(&ours, 1, 2, 7), f.read(&ours, 3, 1)), (Ok(()), Ok(0x103)));
    assert_eq!(f.hw.written, [(0x101, 2, 7)]);
    for (base, len) in [(0xCF8, 8), (0x100, 8), (0, 0x1_0000), (0xFFFF, 2)] {
        let r = region(space::SYSTEM_IO, base, len);
        assert_eq!(f.write(&r, 0, 1, 1), Err(Refused), "{base:#x}+{len:#x}");
    }
    assert_eq!(f.read(&region(space::SYSTEM_IO, first.into(), count.into()), 0, 8), Err(Refused), "no port access is that wide");
    assert_eq!(f.hw.written.len(), 1);
}

#[test]
fn a_port_region_is_asked_once() {
    let mut f = firmware();
    for r in [region(space::SYSTEM_IO, 0xCF8, 8), region(space::SYSTEM_IO, 0x200, 8)] {
        let first = f.read(&r, 0, 1);
        assert_eq!(f.read(&r, 0, 1), first);
    }
    assert_eq!(f.hw.asked, [(0xCF8, 8), (0x200, 8)]);
}

/// The function is the one the region's device is, not one the region can say, and a page is read whole accesses at a time.
#[test]
fn config_read_by_function() {
    let mut f = firmware();
    f.functions = vec![(Id::ROOT, 2 << 3 | 1)];
    let r = region(space::PCI_CONFIG, 0x60, 0x20);
    assert_eq!((f.read(&r, 4, 1), f.read(&r, 4, 4)), (Ok(0x0100_6401), Ok(0x0100_6404)));
    assert_eq!((f.read(&r, 2, 4), f.read(&r, 0, 8)), (Err(Refused), Err(Refused)), "one access of the bus");
    assert_eq!(f.read(&region(space::PCI_CONFIG, 0xFFC, 8), 4, 4), Err(Refused), "past the function's page");
    assert_eq!(f.write(&r, 4, 1, 1), Err(Refused), "never written");
    f.functions = vec![(Id::ROOT, 3 << 3)];
    assert_eq!(f.read(&r, 4, 1), Err(Refused), "a function the row does not grant");
}

#[test]
fn other_spaces_are_refused() {
    let mut f = firmware();
    for s in [space::PCI_CONFIG, space::EMBEDDED_CONTROL, 4, 0x80] {
        let r = region(s, 0x7F00_0000, 0x10);
        assert_eq!((f.read(&r, 0, 1), f.write(&r, 0, 1, 1)), (Err(Refused), Err(Refused)), "space {s}");
    }
}
