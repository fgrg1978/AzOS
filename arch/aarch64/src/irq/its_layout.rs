// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ITS table and command transactions, shared with the host model.

use super::fmt::*;

extern crate alloc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceGeometry {
    pub ids: u64,
    pub pages: usize,
    pub entries_per_page: usize,
    pub indirect: bool,
}

impl DeviceGeometry {
    pub fn new(bits: u8, entry: usize, page: usize) -> Option<Self> {
        if !(1..=32).contains(&bits) || !matches!(page, 4096 | 16384 | 65536) || entry == 0 || entry > page {
            return None;
        }
        let ids = 1u64 << bits;
        let entries_per_page = page / entry;
        let flat = (ids * entry as u64).div_ceil(page as u64);
        let indirect = flat > 2;
        if indirect && !entry.is_power_of_two() { return None; }
        let pages = if indirect { flat.div_ceil((page / 8) as u64) } else { flat };
        if pages > 256 {
            return None;
        }
        Some(Self { ids, pages: pages as usize, entries_per_page, indirect })
    }

    pub fn admits(self, id: u32) -> bool {
        cfg!(feature = "its-devid-skip-canary") || u64::from(id) < self.ids
    }
}

/// MAPD Size is the number of EventID bits minus one, with a minimum of two entries.
pub fn itt_layout(events: usize, event_bits: u8, entry_bytes: usize) -> Option<(usize, u8)> {
    if events == 0 || entry_bytes == 0 { return None; }
    let entries = events.checked_next_power_of_two()?.max(2);
    let bits = entries.trailing_zeros() as u8;
    if bits > event_bits { return None; }
    Some((entries.checked_mul(entry_bytes)?, bits - 1))
}

/// The same write/read transaction is used for BASER and CBASER.
pub fn table_write_accepted(value: u64, mut write: impl FnMut(u64), read: impl FnOnce() -> u64,
    matches: impl FnOnce(u64, u64) -> bool) -> bool {
    write(value);
    if cfg!(feature = "its-baser-no-readback-canary") || matches(value, read()) {
        true
    } else {
        write(0);
        false
    }
}

pub const fn queue_progress(read: u64, write: usize) -> Result<bool, ()> {
    if read & 1 != 0 && !cfg!(feature = "its-stalled-skip-canary") { Err(()) } else { Ok(read == write as u64) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TeardownStep {
    Disable(u32),
    Command(ItsCommand),
    Sync,
    Release,
}

pub fn teardown_device<E>(id: u32, events: &[Option<u32>], mut step: impl FnMut(TeardownStep) -> Result<(), E>) -> Result<(), E> {
    if !cfg!(feature = "its-lpi-disable-skip-canary") {
        for (event, lpi) in events.iter().enumerate() {
            if let Some(lpi) = *lpi {
                step(TeardownStep::Disable(lpi))?;
                step(TeardownStep::Command(cmd_inv(id, event as u32)))?;
            }
        }
        step(TeardownStep::Sync)?;
    }
    for (event, lpi) in events.iter().enumerate() {
        if lpi.is_some() {
            step(TeardownStep::Command(cmd_discard(id, event as u32)))?;
        }
    }
    step(TeardownStep::Sync)?;
    step(TeardownStep::Command(cmd_mapd(id, 0, 0, false)))?;
    if cfg!(feature = "its-free-before-sync-canary") {
        step(TeardownStep::Release)?;
        step(TeardownStep::Sync)
    } else {
        step(TeardownStep::Sync)?;
        step(TeardownStep::Release)
    }
}

pub fn pending_lpis_clear(events: &[Option<u32>], mut pending: impl FnMut(u32) -> bool) -> bool {
    cfg!(feature = "its-lpi-pending-skip-canary") || !events.iter().flatten().any(|&lpi| pending(lpi))
}

/// Reserve metadata before allocating and publishing a new ITT.
pub fn reserve_slot<T>(slots: &mut alloc::vec::Vec<Option<T>>) -> Option<usize> {
    if let Some(slot) = slots.iter().position(Option::is_none) {
        return Some(slot);
    }
    slots.try_reserve(1).ok()?;
    slots.push(None);
    Some(slots.len() - 1)
}

/// One row of the firmware PCI MSI map. Only the selected ITS is admitted.
pub fn msi_map_device(map: &[u8], mask: u32, its_phandle: u32, rid: u32) -> Option<u32> {
    if map.is_empty() || map.len() % 16 != 0 { return None; }
    let rid = rid & mask;
    let mut found = None;
    for row in map.chunks_exact(16) {
        let cell = |i: usize| u32::from_be_bytes(row[i..i+4].try_into().unwrap());
        let (rid_base, phandle, device_base, length) = (cell(0), cell(4), cell(8), cell(12));
        if let Some(delta) = rid.checked_sub(rid_base).filter(|&n| n < length) {
            if found.is_some() || phandle != its_phandle { return None; }
            found = Some(device_base.checked_add(delta)?);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn readonly_page_refused() {
        let written = Cell::new(0);
        let value = baser_layout(0, 0x40000000, 1, 4096, false).unwrap();
        assert!(!table_write_accepted(value, |v| written.set(v),
            || written.get() | (2 << 8), baser_took));
        assert_eq!(written.get(), 0);
        let value = baser_layout(0, 0x40000000, 1, 65536, false).unwrap();
        assert!(table_write_accepted(value, |v| written.set(v),
            || written.get() | (2 << 8), baser_took));
    }

    #[test]
    fn cbaser_readback_refused() {
        let written = Cell::new(0);
        let value = cbaser_value(0x40000000, 0, true);
        assert!(!table_write_accepted(value, |v| written.set(v),
            || written.get() | 1, cbaser_took));
        assert_eq!(written.get(), 0);
    }

    #[test]
    fn geometry_checks_device_id() {
        let geometry = DeviceGeometry::new(typer_devbits(15 << 13), 8, 4096).unwrap();
        assert!(geometry.indirect);
        assert_eq!(geometry.pages, 1);
        assert_eq!(geometry.entries_per_page, 512);
        assert!(geometry.admits(0x300));
        assert!(geometry.admits(65535));
        assert!(!geometry.admits(65536));
        let flat = DeviceGeometry::new(10, 8, 4096).unwrap();
        assert!(!flat.indirect);
        assert_eq!(flat.pages, 2);
        assert_eq!(DeviceGeometry::new(9, 12, 4096).unwrap().pages, 2);
    }

    #[test]
    fn itt_matches_event_width() {
        assert_eq!(itt_layout(1, 16, 12), Some((24, 0)));
        assert_eq!(itt_layout(5, 16, 12), Some((96, 2)));
        assert_eq!(itt_layout(5, 2, 12), None);
        assert_eq!(itt_layout(0, 16, 12), None);
    }

    #[test]
    fn baser_64k_packs_high_address() {
        let v = baser_layout(1 << 62, 0x000a_1234_5678_0000, 2, 65536, false).unwrap();
        assert_eq!(v & genmask(47, 16), 0x1234_5678_0000);
        assert_eq!(v & genmask(15, 12), 0xa000);
        assert_eq!(v & (1 << 62), 0);
        assert!(baser_layout(0, 0x40001000, 1, 65536, false).is_none());
        assert!(baser_layout(0, 1 << 48, 1, 4096, false).is_none());
        assert!(baser_layout(0, (1 << 48) - 4096, 2, 4096, false).is_none());
    }

    #[test]
    fn stalled_queue_refused() {
        assert_eq!(queue_progress(32, 32), Ok(true));
        assert_eq!(queue_progress(0, 32), Ok(false));
        assert_eq!(queue_progress(33, 32), Err(()));
    }

    #[test]
    fn teardown_waits_before_release() {
        use TeardownStep::*;
        let mut steps = alloc::vec::Vec::new();
        teardown_device(3, &[Some(8192), None, Some(8193)], |step| {
            steps.push(step);
            Ok::<_, ()>(())
        }).unwrap();
        assert_eq!(steps, [Disable(8192), Command(cmd_inv(3, 0)), Disable(8193), Command(cmd_inv(3, 2)), Sync,
            Command(cmd_discard(3, 0)), Command(cmd_discard(3, 2)), Sync,
            Command(cmd_mapd(3, 0, 0, false)), Sync, Release]);
    }

    #[test]
    fn lpi_disabled_before_discard() {
        use TeardownStep::*;
        let mut steps = alloc::vec::Vec::new();
        teardown_device(3, &[Some(8192)], |step| {
            steps.push(step);
            Ok::<_, ()>(())
        }).unwrap();
        let at = |wanted: TeardownStep| steps.iter().position(|s| *s == wanted).unwrap();
        assert!(at(Disable(8192)) < at(Command(cmd_inv(3, 0))));
        assert!(at(Command(cmd_inv(3, 0))) < at(Sync));
        assert!(at(Sync) < at(Command(cmd_discard(3, 0))));
    }

    #[test]
    fn failed_sync_keeps_itt() {
        use TeardownStep::*;
        let mut syncs = 0;
        let mut released = false;
        assert_eq!(teardown_device(3, &[Some(8192)], |step| {
            if step == Release { released = true; }
            if step == Sync { syncs += 1; }
            if syncs == 3 { Err(()) } else { Ok(()) }
        }), Err(()));
        assert!(!released);
    }

    #[test]
    fn six_devices_get_slots() {
        let mut slots = alloc::vec::Vec::new();
        for id in 0..6 {
            let slot = reserve_slot(&mut slots).unwrap();
            assert_eq!(slot, id);
            slots[slot] = Some(id);
        }
        slots[2] = None;
        assert_eq!(reserve_slot(&mut slots), Some(2));
    }

    #[test]
    fn pending_lpi_blocks_release() {
        let events = [Some(8192), None, Some(8193)];
        assert!(!pending_lpis_clear(&events, |lpi| lpi == 8193));
        assert!(pending_lpis_clear(&events, |_| false));
    }

    #[test]
    fn firmware_translates_requester_id() {
        let row: [u8; 16] = [0,0,3,0, 0,0,0,7, 0,0,0,32, 0,0,0,16];
        assert_eq!(msi_map_device(&row, 0xffff, 7, 0x303), Some(35));
        assert_eq!(msi_map_device(&row, 0xfff8, 7, 0x303), Some(32));
        assert_eq!(msi_map_device(&row, 0xffff, 7, 0x310), None);
        assert_eq!(msi_map_device(&row, 0xffff, 8, 0x303), None);
        assert_eq!(msi_map_device(&row[..12], 0xffff, 7, 0x303), None);
        let overlap = [row.as_slice(), row.as_slice()].concat();
        assert_eq!(msi_map_device(&overlap, 0xffff, 7, 0x303), None);
    }
}
