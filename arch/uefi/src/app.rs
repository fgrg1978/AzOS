// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The steps of an application that carries a Linux-style Image and hands on the firmware's device tree, or one made
//! from its ACPI tables.

use core::slice;

use crate::acpi::{PhysMem, GUID_ACPI20};
use crate::describe::{Gaps, Machine};
use crate::map::{self, ExitError};
use crate::pci::{Bridge, MAX_BRIDGES};
use crate::screen::gop_range;
use crate::{disk, fdt, tables::*};

/// Below the kernel's own limit, which also counts the reservations the tree already has.
pub const MAX_KEPT: usize = 48;

/// The tree made from ACPI tables: as many CPUs as a build may have (Kconfig `NR_CPUS`) fit.
pub const TREE_BYTES: usize = 320 << 10;

/// The firmware's memory map, well formed, and the physical memory it calls readable. UEFI maps it 1:1.
pub struct Firmware<'a> {
    map: &'a [u8],
    stride: usize,
}

impl<'a> Firmware<'a> {
    fn new(bs: &BootServices, buf: &'a mut [u8]) -> Result<Self, &'static str> {
        let (len, stride, _) = bs.memory_map(buf)?;
        let map = &buf[..len];
        map::ascending(map, stride, |_, _, _| {}).map_err(|_| "invalid memory map")?;
        Ok(Self { map, stride })
    }

    /// The firmware's memory outlives the map, up to ExitBootServices and, for what the kernel is handed, past it.
    fn bytes<'m>(&self, pa: u64, len: usize) -> Option<&'m [u8]> {
        if !map::firmware_range(self.map, self.stride, pa, len, u64::MAX) {
            return None;
        }
        // SAFETY: `map` is the firmware's own, and the range is inside one readable descriptor of it.
        Some(unsafe { slice::from_raw_parts(pa as *const u8, len) })
    }
}

impl PhysMem for Firmware<'_> {
    fn read(&self, pa: u64, len: usize) -> Option<&[u8]> {
        self.bytes(pa, len)
    }
}

/// Before ExitBootServices only: the console is a boot service.
pub fn say(system: &SystemTable, parts: &[&str]) {
    // SAFETY: the firmware's console, null when there is none, and each time a NUL-terminated string that outlives the call.
    unsafe {
        let Some(out) = system.console_out.as_ref() else { return };
        for unit in parts.iter().flat_map(|p| p.encode_utf16()) {
            (out.output_string)(out, [unit, 0].as_ptr());
        }
    }
}

/// A well-formed memory map in `buf`, as `(bytes, stride)`, and the firmware's device tree, whole and in memory it
/// calls readable. Firmware that publishes none gets the one `translate` makes in `made` from its ACPI tables.
pub fn map_and_tree<'a>(
    system: &SystemTable, bs: &BootServices, buf: &mut [u8], made: &'a mut [u8],
    translate: impl FnOnce(&Machine<'_, Firmware<'_>>, &mut [u8]) -> Result<(usize, Gaps), &'static str>,
) -> Result<((usize, usize), &'a [u8]), &'static str> {
    let tables = system.config_tables()?;
    let mem = Firmware::new(bs, buf)?;
    let at = (mem.map.len(), mem.stride);
    let Some(tree) = map::config_table(tables, &fdt::GUID) else {
        let rsdp = map::config_table(tables, &GUID_ACPI20).ok_or("neither a device tree nor ACPI tables from the firmware")?;
        let (mut found, mut n) = ([Bridge::default(); MAX_BRIDGES], 0);
        bs.root_bridges(|segment, resources| {
            if resources == 0 { return Ok(()) }
            *found.get_mut(n).ok_or("more PCI root bridges than this application holds")? = Bridge::read(&mem, resources, segment)?;
            n += 1;
            Ok(())
        })?;
        let (size, gaps) = translate(&Machine { mem: &mem, rsdp, map: mem.map, stride: mem.stride, bridges: &found[..n] }, made)?;
        say(system, &["[EFI] no device tree: the kernel gets one made from the ACPI tables\r\n"]);
        for gap in gaps.found() {
            say(system, &["[EFI] not described: ", core::str::from_utf8(gap).unwrap_or("?"), "\r\n"]);
        }
        return Ok((at, &made[..size]));
    };
    if tree % 8 != 0 {
        return Err("device tree alignment");
    }
    let bytes = fdt::total_size(mem.bytes(tree, fdt::HEADER).ok_or("device tree range")?).ok_or("device tree header")?;
    Ok((at, mem.bytes(tree, bytes).ok_or("device tree range")?))
}

/// `(load offset, bytes the kernel occupies)` of a Linux-style Image whose word at 0x38 is `magic`.
pub fn image_header(payload: &[u8], magic: &[u8; 4], window: u64) -> Result<(u64, u64), &'static str> {
    if payload.len() < 64 || payload[0x38..0x3c] != *magic {
        return Err("the payload is no kernel Image");
    }
    let (offset, span) = (map::u64_at(payload, 0x08), map::u64_at(payload, 0x10));
    if offset % PAGE as u64 != 0 || offset >= window || span < payload.len() as u64 || span > window {
        return Err("Image header");
    }
    Ok((offset, span))
}

/// `tree` with what the application, `image`, itself knows, in pages of its own, and room for the `seed` that [`exit`] puts in the copy the kernel
/// gets. `map` is the firmware's, as [`map_and_tree`] left it.
pub fn hand_over(
    system: &SystemTable, bs: &BootServices, image: Handle, (map, stride): (&[u8], usize), tree: &[u8], digest: &[u8; 32], seed: &fdt::Seed,
) -> Result<&'static [u8], &'static str> {
    let seeded = seed.iter().any(|&b| b != 0);
    if !seeded {
        say(system, &["[EFI] the firmware gives no random seed\r\n"]);
    }
    let screen = bs.screen().filter(|&s| gop_range(map, stride, s));
    let out = bs.pages(None, (tree.len() + fdt::HANDOFF_ROOM).div_ceil(PAGE)).ok_or("device tree allocation")?;
    let n = fdt::with_handoff(tree, digest, disk::for_tree(bs, image).as_ref(), seeded, screen.as_ref(), out).ok_or("device tree")?;
    Ok(&out[..n])
}

pub enum Stay {
    /// The console still works.
    Refused(&'static str),
    /// ExitBootServices was called and failed: the firmware may have shut its console down.
    Lost,
}

/// Leave boot services with `tree_out` holding `tree`, what the last memory map keeps and `seed`, which is wiped. `check` sees that map
/// `(bytes, stride)` and may refuse it. No service call, allocation or line happens between GetMemoryMap and
/// ExitBootServices; a stale key gets a fresh map.
///
/// # Safety
/// `image` and `bs` are the application's own, before ExitBootServices.
pub unsafe fn exit(
    image: Handle, bs: &BootServices, buf: &mut [u8], tree: &[u8], tree_out: &mut [u8], seed: &mut fdt::Seed,
    check: impl Fn(&[u8], usize) -> Result<(), &'static str>,
) -> Result<(), Stay> {
    let mut tried = false;
    let mut why = "ExitBootServices";
    let left = map::exit_with_retry(|| {
        let mut fail = |w| {
            why = w;
            ExitError::Firmware
        };
        // GetMemoryMap stays callable after a failed ExitBootServices.
        let (len, stride, key) = bs.memory_map(buf).map_err(&mut fail)?;
        let mut kept = [(0u64, 0u64); MAX_KEPT];
        let n = map::kept_ranges(&buf[..len], stride, &mut kept).map_err(|_| fail("memory map: malformed, or more ranges kept than the tree can carry"))?;
        check(&buf[..len], stride).map_err(&mut fail)?;
        fdt::with_reservations(tree, &kept[..n], tree_out).ok_or_else(|| fail("device tree"))?;
        fdt::fill_seeds(tree_out, seed).ok_or_else(|| fail("device tree"))?;
        tried = true;
        // SAFETY: the key of the map read just above.
        match unsafe { (bs.exit_boot_services)(image, key) } {
            SUCCESS => Ok(()),
            INVALID_PARAMETER => Err(ExitError::StaleKey),
            _ => Err(ExitError::Firmware),
        }
    });
    seed.fill(0);
    core::hint::black_box(&*seed);
    left.map_err(|_| if tried { Stay::Lost } else { Stay::Refused(why) })
}
