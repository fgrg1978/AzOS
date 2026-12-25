// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! BOOTAA64.EFI: the kernel Image, started with the entry state its loaders owe it (MMU and D-cache off, image clean to memory).
//! The device tree is the firmware's, or made from its ACPI tables when it publishes none; load options are not read.
#![cfg_attr(target_os = "uefi", no_std)]
#![cfg_attr(target_os = "uefi", no_main)]

#[cfg(not(target_os = "uefi"))]
fn main() {
    panic!("build the EFI application for aarch64-unknown-uefi");
}

#[cfg(all(target_os = "uefi", target_arch = "aarch64"))]
mod app {
    use azos_uefi::app::{self, say, Stay};
    use azos_uefi::{arm, fdt, map, seed, tables::*};
    use core::ptr;

    static PAYLOAD: &[u8] = include_bytes!(env!("AZOS_EFI_PAYLOAD"));
    /// SHA-256 of [`PAYLOAD`], taken when it was packed. The kernel finds the slot that holds this image by it.
    static PAYLOAD_SHA256: &[u8; 32] = include_bytes!(concat!(env!("AZOS_EFI_PAYLOAD"), ".sha256"));
    /// `BOOT_WINDOW` of the kernel: its first tables map this much around the image, and the tree must be inside.
    const WINDOW: u64 = 1 << 30;
    /// An Image goes `text_offset` past a multiple of this.
    const ALIGN: u64 = 2 << 20;

    #[repr(align(8))]
    struct MapBuffer([u8; map::MAP_BYTES]);
    static mut MAP: MapBuffer = MapBuffer([0; map::MAP_BYTES]);
    static mut TREE: [u8; app::TREE_BYTES] = [0; app::TREE_BYTES];

    unsafe extern "C" {
        fn azos_efi_leave(tree: usize, entry: usize, start: usize, end: usize) -> !;
    }

    // Cleans the image and the tree, and this code, to memory: with the MMU off every access bypasses the caches.
    // Invalidates too: a dirty line of the old contents written back later would land on the kernel's .bss.
    core::arch::global_asm!(
        ".text",
        ".globl azos_efi_leave",
        ".p2align 7",
        "azos_efi_leave:",
        "    msr  daifset, #0xf",
        "    mrs  x9, ctr_el0",
        "    ubfx x9, x9, #16, #4",
        "    mov  x10, #4",
        "    lsl  x9, x10, x9",
        "    sub  x10, x9, #1",
        "    bic  x2, x2, x10",
        "1:  dc   civac, x2",
        "    add  x2, x2, x9",
        "    cmp  x2, x3",
        "    b.lo 1b",
        "    adr  x4, azos_efi_leave",
        "    adr  x5, 5f",
        "    bic  x4, x4, x10",
        "2:  dc   civac, x4",
        "    add  x4, x4, x9",
        "    cmp  x4, x5",
        "    b.lo 2b",
        "    dsb  sy",
        "    mov  x16, x1",
        "    movz x8, #0x1005",                 // SCTLR_ELx.I, C and M
        "    mrs  x6, CurrentEL",
        "    cmp  x6, #8",
        "    b.eq 3f",
        "    mrs  x7, sctlr_el1",
        "    bic  x7, x7, x8",
        "    msr  sctlr_el1, x7",
        "    isb",
        "    tlbi vmalle1",
        "    b    4f",
        "3:  mrs  x7, sctlr_el2",
        "    bic  x7, x7, x8",
        "    msr  sctlr_el2, x7",
        "    isb",
        "    tlbi alle2",
        "4:  ic   iallu",
        "    dsb  nsh",
        "    isb",
        "    mov  x1, xzr",
        "    mov  x2, xzr",
        "    mov  x3, xzr",
        "    br   x16",
        "5:",
    );

    #[panic_handler]
    fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
        halt()
    }

    fn halt() -> ! {
        loop {
            // SAFETY: stops this CPU.
            unsafe { core::arch::asm!("wfi", options(nomem, nostack)) };
        }
    }

    // The PE/COFF linker emits a base relocation for this address: firmware may refuse an image with none.
    #[used]
    static RELOCATION: unsafe extern "efiapi" fn(Handle, *const SystemTable) -> Status = efi_main;

    // SAFETY: the image handle and system table are supplied by UEFI StartImage.
    #[unsafe(no_mangle)]
    unsafe extern "efiapi" fn efi_main(image: Handle, system: *const SystemTable) -> Status {
        // SAFETY: the firmware's entry contract; boot services are live until `boot` leaves them.
        let Ok((system, stay)) = (unsafe { SystemTable::get(system).map(|s| (s, boot(image, s))) }) else { return LOAD_ERROR };
        match stay {
            Err(Stay::Refused(why)) => say(system, &["\r\n[EFI] refusing to boot: ", why, "\r\n"]),
            Err(Stay::Lost) => halt(),
        }
        LOAD_ERROR
    }

    /// # Safety
    /// The arguments of [`efi_main`].
    unsafe fn boot(image: Handle, system: &SystemTable) -> Result<core::convert::Infallible, Stay> {
        // SAFETY: single-threaded; the only references to the buffers.
        let (buf, made) = unsafe { (&mut (*ptr::addr_of_mut!(MAP)).0, &mut *ptr::addr_of_mut!(TREE)) };
        // SAFETY: `app::exit` below ends its use.
        let bs = unsafe { system.boot_services() }.map_err(Stay::Refused)?;
        let (at, tree) = app::map_and_tree(system, bs, buf, made, |m, out| arm::tree(m, out)).map_err(Stay::Refused)?;
        let (offset, span) = app::image_header(PAYLOAD, b"ARM\x64", WINDOW).map_err(Stay::Refused)?;
        let image_pages = (span as usize).div_ceil(PAGE);
        let mut seed: fdt::Seed = [0; fdt::KASLR_SEED + fdt::RNG_SEED];
        let pick = seed::draw(bs, tree, &mut seed).filter(|_| cfg!(feature = "place-random"));
        if cfg!(feature = "place-random") && pick.is_none() {
            if cfg!(feature = "seed-required") {
                return Err(Stay::Refused("no random number for the kernel's place (KASLR_REQUIRE)"));
            }
            say(system, &["[EFI] no random number: the kernel goes to the lowest place\r\n"]);
        }
        let tree = app::hand_over(system, bs, (&buf[..at.0], at.1), tree, PAYLOAD_SHA256, &seed).map_err(Stay::Refused)?;
        let pages = image_pages + (tree.len() + fdt::room(app::MAX_KEPT)).div_ceil(PAGE);
        // A protocol call may allocate: the place comes from a map read after the last one.
        let (len, stride, _) = bs.memory_map(buf).map_err(Stay::Refused)?;
        let place = map::place(&buf[..len], stride, WINDOW, ALIGN, offset, (pages * PAGE) as u64, pick).map_err(|_| Stay::Refused("invalid memory map"))?;
        let start = place.ok_or(Stay::Refused("no room for the kernel in the first gigabyte of RAM"))?;
        let (kernel, tree_out) = bs.pages(Some(start), pages).ok_or(Stay::Refused("kernel allocation"))?.split_at_mut(image_pages * PAGE);
        let (start, tree_at) = (start as usize, start as usize + image_pages * PAGE);
        kernel[..PAYLOAD.len()].copy_from_slice(PAYLOAD);
        say(system, &["[EFI] AzOS: leaving the firmware\r\n"]);
        // SAFETY: this application's handle and services. Then boot services are gone, `start` holds the whole Image, and UEFI maps
        // memory 1:1, so turning the MMU off keeps the addresses.
        unsafe {
            app::exit(image, bs, buf, tree, tree_out, &mut seed, |_, _| Ok(()))?;
            azos_efi_leave(tree_at, start, start, start + pages * PAGE)
        }
    }
}
