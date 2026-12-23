// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The topology and `CONFIG.SIG` counter floors rise together, only after a confirmed boot-good
//! (`azos_topology::floors`). Canaries: `topo-floor-early-canary` (a floor rises at admission),
//! `floor-refused-commit-canary` (a refused mark raises them).

use azos_topology::device_record::{topo_floor_decode, FloorStep, TOPO_FLOOR_LEN};
use azos_topology::floors::{topology_sector, FloorKind, FloorStore, Floors};

#[derive(Default)]
struct Disk {
    topology: u64,
    config: u64,
    writes: Vec<(FloorKind, u64, u64)>,
}

impl FloorStore for Disk {
    fn stored(&mut self, kind: FloorKind) -> u64 {
        match kind {
            FloorKind::Topology => self.topology,
            FloorKind::Config => self.config,
        }
    }

    fn raise(&mut self, kind: FloorKind, old: u64, new: u64) {
        self.writes.push((kind, old, new));
        match kind {
            FloorKind::Topology => self.topology = new,
            FloorKind::Config => self.config = new,
        }
    }
}

fn admitted(floors: &Floors, disk: &mut Disk, topology: u64, config: u64) {
    assert_eq!(floors.admit(disk, FloorKind::Topology, topology, true), FloorStep::Hold(topology));
    assert_eq!(floors.admit(disk, FloorKind::Config, config, true), FloorStep::Hold(config));
}

/// **Both floors rise at one boot-good and not before.** A topology that never reaches boot-good
/// leaves the pair where it was.
///
/// **Canary.** `topo-floor-early-canary`: a floor rises at admission.
#[test]
fn stored_floor_holds_while_pending() {
    let (floors, mut disk) = (Floors::new(), Disk { topology: 2, config: 3, ..Disk::default() });
    admitted(&floors, &mut disk, 4, 5);
    assert_eq!((disk.topology, disk.config), (2, 3), "a floor rose before boot-good");
    assert!(disk.writes.is_empty());
}

#[test]
fn both_floors_rise_together() {
    let (floors, mut disk) = (Floors::new(), Disk { topology: 2, config: 3, ..Disk::default() });
    admitted(&floors, &mut disk, 4, 5);
    assert_eq!(floors.on_boot_mark(&mut disk, true), 2);
    assert_eq!((disk.topology, disk.config), (4, 5));
    assert_eq!(floors.on_boot_mark(&mut disk, true), 0, "a second mark raised them again");
    assert_eq!(disk.writes.len(), 2);
}

/// **A refused mark raises nothing**, and the counters stay held for a later, granted one.
///
/// **Canary.** `floor-refused-commit-canary`: a refused mark raises them.
#[test]
fn refused_boot_good_raises_nothing() {
    let (floors, mut disk) = (Floors::new(), Disk { topology: 2, config: 3, ..Disk::default() });
    admitted(&floors, &mut disk, 4, 5);
    assert_eq!(floors.on_boot_mark(&mut disk, false), 0);
    assert_eq!((disk.topology, disk.config), (2, 3));
    assert_eq!(floors.on_boot_mark(&mut disk, true), 2, "a refused mark dropped the held counters");
    assert_eq!((disk.topology, disk.config), (4, 5));
}

/// **The counter raised is the one admitted**, not one read from the volume at boot-good: a set
/// swapped during the window does not move the floor to its counter.
#[test]
fn commit_raises_to_admitted_counter() {
    let (floors, mut disk) = (Floors::new(), Disk { topology: 2, config: 3, ..Disk::default() });
    admitted(&floors, &mut disk, 4, 5);
    floors.admit(&mut disk, FloorKind::Topology, 9, true);
    assert_eq!(floors.on_boot_mark(&mut disk, true), 2);
    assert_eq!((disk.topology, disk.config), (9, 5), "the later admission replaces the held counter, the rest stays");
    let (floors, mut disk) = (Floors::new(), Disk { topology: 2, config: 3, ..Disk::default() });
    admitted(&floors, &mut disk, 4, 5);
    disk.topology = 1;
    floors.on_boot_mark(&mut disk, true);
    assert_eq!(disk.topology, 4, "the held counter, not the stored one plus a step");
}

/// **A floor never goes down**: one the volume moved past the held counter stays, and a counter
/// not above the stored floor is neither held nor written.
#[test]
fn floor_never_goes_down() {
    let (floors, mut disk) = (Floors::new(), Disk { topology: 2, config: 3, ..Disk::default() });
    assert_eq!(floors.admit(&mut disk, FloorKind::Topology, 2, true), FloorStep::Keep);
    assert_eq!(floors.admit(&mut disk, FloorKind::Config, 1, true), FloorStep::Keep);
    assert_eq!(floors.on_boot_mark(&mut disk, true), 0);
    admitted(&floors, &mut disk, 4, 5);
    disk.topology = 8;
    assert_eq!(floors.on_boot_mark(&mut disk, true), 1);
    assert_eq!((disk.topology, disk.config), (8, 5), "the topology floor was lowered to the held counter");
}

/// **Without a boot-good path each floor rises at admission.**
#[test]
fn no_boot_good_raises_early() {
    let (floors, mut disk) = (Floors::new(), Disk { topology: 2, config: 3, ..Disk::default() });
    assert_eq!(floors.admit(&mut disk, FloorKind::Topology, 4, false), FloorStep::Raise(4));
    assert_eq!(floors.admit(&mut disk, FloorKind::Config, 5, false), FloorStep::Raise(5));
    assert_eq!((disk.topology, disk.config), (4, 5));
    assert_eq!(floors.on_boot_mark(&mut disk, true), 0, "nothing was held");
}

/// **One floor does not release the other**: a boot that admitted only the topology counter raises
/// only that floor, and the `CONFIG.SIG` floor stays.
#[test]
fn floors_are_held_by_kind() {
    let (floors, mut disk) = (Floors::new(), Disk { topology: 2, config: 3, ..Disk::default() });
    floors.admit(&mut disk, FloorKind::Topology, 4, true);
    assert_eq!(floors.on_boot_mark(&mut disk, true), 1);
    assert_eq!((disk.topology, disk.config), (4, 3));
    assert_eq!(disk.writes, vec![(FloorKind::Topology, 2, 4)]);
}

/// The topology floor's sector as the device holds it: the account record shares it.
struct Shared {
    sector: [u8; 512],
}

impl FloorStore for Shared {
    fn stored(&mut self, kind: FloorKind) -> u64 {
        match kind {
            FloorKind::Topology => topo_floor_decode(&self.sector).unwrap_or(0),
            FloorKind::Config => 0,
        }
    }

    fn raise(&mut self, kind: FloorKind, _old: u64, new: u64) {
        if kind == FloorKind::Topology {
            self.sector = topology_sector(&self.sector, new);
        }
    }
}

/// **A floor write leaves every byte past the floor record as it was**: the account secrets share the
/// sector, and a write that rebuilt it from the floor alone would erase them.
///
/// **Canary.** `account-floor-wipe-canary` (azos_topology): raising the floor clears the accounts.
#[test]
fn floor_write_keeps_the_accounts() {
    let before = [0xA5u8; 512];
    let mut disk = Shared { sector: before };
    let floors = Floors::new();
    for counter in [4, 7] {
        floors.admit(&mut disk, FloorKind::Topology, counter, true);
        assert_eq!(floors.on_boot_mark(&mut disk, true), 1);
        assert_eq!(topo_floor_decode(&disk.sector), Some(counter), "the floor was not written");
        assert_eq!(disk.sector[TOPO_FLOOR_LEN..], before[TOPO_FLOOR_LEN..], "a floor write changed the accounts' part");
    }
}
