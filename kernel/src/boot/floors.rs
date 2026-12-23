// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The one writer of the counter floors in the reserved tail: the signed topology's and
//! `CONFIG.SIG`'s, and the native modules' floors beside them in BOOTMETA. The topology floor shares its sector with the account record, so it is
//! written through `accounts::rewrite_sector`, which keeps every other byte. A counter admitted at boot is held and both floors rise together when
//! the trusted boot-good path confirms the boot (`azos_topology::floors`); a build with no
//! boot-good path raises each at admission and says so.

use azos_decision::numbers::{record_floor, FloorRecord, FloorWhy};
use azos_drv_api::block::Durability;
use azos_records::kprintln;
use azos_topology::device_record::{floor_sector, DeviceRecord, FloorStep};
use azos_topology::floors::{mark_effect, topology_sector, FloorKind, FloorStore, Floors, Mark, HONOURS_MARK};

static FLOORS: Floors = Floors::new();

struct Tail;

impl FloorStore for Tail {
    fn stored(&mut self, kind: FloorKind) -> u64 {
        match kind {
            FloorKind::Topology => super::topology::read_topo_floor(),
            FloorKind::Config => super::config_auth::read_device_record().map_or(0, |r| r.floor),
        }
    }

    fn raise(&mut self, kind: FloorKind, old: u64, new: u64) {
        write(kind, old, new);
    }
}

/// An `Unsupported` flush is a `Rule::Durability` refusal; the boot continues with the old floor.
fn floor_unconfirmed(record: FloorRecord, what: &str, from: u64, to: u64) {
    azos_records::kwarn!("{} counter floor written ({} -> {}) but NOT claimed raised: the device has no \
               cache control, durability unconfirmed; the floor stays {} for this boot (recorded)",
        what, from, to, from);
    record_floor(record, from, to, FloorWhy::FlushUnsupported);
}

/// The counter `counter` was admitted for `kind`: held for boot-good, or raised now where no boot-good exists.
pub(crate) fn admit(kind: FloorKind, counter: u64) {
    admit_marked(kind, counter, false);
}

/// The topology counter of a verified file whose binding says whether it carries the early-floor mark.
pub(crate) fn admit_topology(counter: u64, marked: bool) {
    admit_marked(FloorKind::Topology, counter, marked);
}

fn admit_marked(kind: FloorKind, counter: u64, marked: bool) {
    let confirms_boot = cfg!(feature = "boot-slots");
    let mark = mark_effect(marked, HONOURS_MARK);
    let stored = Tail.stored(kind);
    match FLOORS.admit_marked(&mut Tail, kind, counter, confirms_boot, mark) {
        FloorStep::Hold(c) => {
            kprintln!("{} counter floor {} -> {} waits for boot-good", label(kind), stored, c);
            if mark == Mark::Ignored {
                azos_records::kwarn!("{} early-floor mark ignored: this build does not honour it (recorded)", label(kind));
                record_floor(FloorRecord::Topology, stored, c, FloorWhy::MarkIgnored);
            }
        }
        FloorStep::Raise(c) if mark == Mark::Honoured => {
            kprintln!("{} counter floor {} -> {} raised at admission by the signed early-floor mark", label(kind), stored, c);
            record_floor(FloorRecord::Topology, stored, c, FloorWhy::EarlyMark);
        }
        FloorStep::Raise(c) if !confirms_boot => kprintln!(
            "{} counter floor {} -> {} raised at admission: this build has no boot-good", label(kind), stored, c),
        FloorStep::Raise(_) | FloorStep::Keep => {}
    }
}

/// The boot-good mark was asked and `confirmed` says whether it was granted; only a granted mark raises the held floors.
#[cfg(feature = "boot-slots")]
pub(crate) fn on_boot_mark(confirmed: bool) {
    FLOORS.on_boot_mark(&mut Tail, confirmed);
    let modules = azos_ota::ota_commit_mod_floors(confirmed);
    if modules.raised != 0 {
        kprintln!("[AZ] {} module floor(s) raised at boot-good", modules.raised);
    }
    if modules.failed {
        azos_records::kwarn!("[AZ] WARNING: a module floor was NOT raised at boot-good (no entry for its name, or BOOTMETA \
                   could not be written); an older signed module stays acceptable");
    }
}

fn label(kind: FloorKind) -> &'static str {
    match kind {
        FloorKind::Topology => "[TOPO] topology",
        FloorKind::Config => "[CFG] config",
    }
}

/// The write of `new` over the stored floor `old`, flushed. A failed or unconfirmed write leaves the old floor:
/// an older signed set stays acceptable until a later boot raises it.
fn write(kind: FloorKind, old: u64, new: u64) {
    let (updated, verdict) = match kind {
        FloorKind::Topology => (None, super::accounts::rewrite_sector(|s| *s = topology_sector(s, new))),
        FloorKind::Config => match super::config_auth::read_device_record() {
            Some(rec) => {
                let rec = DeviceRecord { floor: new, ..rec };
                let sector = super::config_auth::read_device_sector();
                let wrote = floor_sector(sector.as_ref(), &rec)
                    .is_some_and(|s| crate::reserved_tail::write(crate::reserved_tail::Whole::Device, &s).is_ok());
                (Some(rec), if wrote { Durability::of(true, azos_drv_block::blkdev::flush()) } else { Durability::Failed })
            }
            None => (None, Durability::Failed),
        },
    };
    match (kind, verdict) {
        (FloorKind::Topology, Durability::Durable) => kprintln!("[TOPO] topology counter floor raised {} -> {}", old, new),
        (FloorKind::Config, Durability::Durable) => {
            if let Some(rec) = updated {
                super::config_auth::note_floor_raised(rec);
            }
            kprintln!("[CFG] config counter floor raised {} -> {}", old, new);
        }
        (FloorKind::Topology, Durability::Unconfirmed) => floor_unconfirmed(FloorRecord::Topology, label(kind), old, new),
        (FloorKind::Config, Durability::Unconfirmed) => floor_unconfirmed(FloorRecord::Config, label(kind), old, new),
        (FloorKind::Topology, Durability::Failed) => azos_records::kwarn!(
            "[TOPO] WARNING: topology counter floor NOT raised ({} -> {}): the reserved tail write failed; an older signed \
             topology stays acceptable", old, new),
        (FloorKind::Config, Durability::Failed) => azos_records::kerr!(
            "[CFG] WARNING: config counter floor NOT raised ({} -> {}): the device sector could not be read or written; \
             an older signed CONFIG.INI stays acceptable", old, new),
    }
}
