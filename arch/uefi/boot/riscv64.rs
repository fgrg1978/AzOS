// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! BOOTRISCV64.EFI: the kernel Image, started as OpenSBI would (`satp` = 0, the boot hart in a0, the device tree in a1).
//! The device tree is the firmware's, or made from its ACPI tables when it publishes none; load options are not read.
//!
//! The Image relocates itself from the address it is linked at, so it runs nowhere else. That memory may hold boot
//! services until ExitBootServices: the kernel is copied there after it, from this application's own data.
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(not(target_os = "none"))]
fn main() {
    panic!("build the EFI application for riscv64imac-unknown-none-elf");
}

#[cfg(all(target_os = "none", target_arch = "riscv64"))]
mod app {
    use azos_uefi::app::{self, say, Stay};
    use azos_uefi::{fdt, map, riscv, seed, tables::*};
    use core::ptr;

    /// Copied eight bytes at a time; the padding makes the last word whole.
    #[repr(C, align(4096))]
    struct Aligned<T: ?Sized>(T);
    static PAYLOAD: &Aligned<[u8]> = &Aligned(*include_bytes!(env!("AZOS_EFI_PAYLOAD")));
    /// SHA-256 of [`PAYLOAD`], taken when it was packed. The kernel finds the slot that holds this image by it.
    static PAYLOAD_SHA256: &[u8; 32] = include_bytes!(concat!(env!("AZOS_EFI_PAYLOAD"), ".sha256"));
    /// Where RAM starts for the kernel's link (Kconfig `RISCV_DRAM_BASE`).
    const DRAM_BASE: u64 = map::hex(env!("AZOS_EFI_DRAM_BASE"));
    /// No kernel is this large, and no `text_offset`.
    const WINDOW: u64 = 1 << 30;

    #[repr(align(8))]
    struct MapBuffer([u8; map::MAP_BYTES]);
    static mut MAP: MapBuffer = MapBuffer([0; map::MAP_BYTES]);
    static mut TREE: [u8; app::TREE_BYTES] = [0; app::TREE_BYTES];

    unsafe extern "C" {
        static __image_start: u8;
        static __image_end: u8;
        fn azos_efi_leave(hart: usize, tree: usize, from: *const u8, from_end: usize, entry: usize) -> !;
    }

    // UEFI maps memory 1:1, so the PC and every address stay good when translation goes off. That comes before the
    // copy: the firmware's page tables may be under it.
    core::arch::global_asm!(
        ".option push",
        ".option arch, +zicsr, +zifencei",
        ".text",
        ".globl azos_efi_leave",
        ".p2align 2",
        "azos_efi_leave:",
        "    csrw sie, zero",
        "    csrci sstatus, 2",
        "    csrw satp, zero",
        "    sfence.vma",
        "    mv   t1, a4",
        "1:  ld   t0, 0(a2)",
        "    sd   t0, 0(t1)",
        "    addi a2, a2, 8",
        "    addi t1, t1, 8",
        "    bltu a2, a3, 1b",
        "    fence rw, rw",
        "    fence.i",
        "    jr   a4",
        ".option pop",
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
        let (map_at, tree) = app::map_and_tree(system, bs, buf, made, |m, out| riscv::tree(m, out)).map_err(Stay::Refused)?;
        let hart = bs.boot_hart().map_err(Stay::Refused)?;
        let payload = &PAYLOAD.0;
        let (offset, span) = app::image_header(payload, b"RSC\x05", WINDOW).map_err(Stay::Refused)?;
        let kernel = DRAM_BASE.checked_add(offset).and_then(|s| Some((s, s.checked_add(span)?))).ok_or(Stay::Refused("Image header"))?;

        let mut seed: fdt::Seed = [0; fdt::KASLR_SEED + fdt::RNG_SEED];
        let _ = seed::draw(bs, tree, &mut seed);
        let tree = app::hand_over(system, bs, (&buf[..map_at.0], map_at.1), tree, PAYLOAD_SHA256, &seed).map_err(Stay::Refused)?;
        let pages = (tree.len() + fdt::room(app::MAX_KEPT)).div_ceil(PAGE);
        let tree_out = bs.pages(None, pages).ok_or(Stay::Refused("device tree allocation"))?;
        let at = tree_out.as_ptr() as u64;
        let tree_at = (at, at + (pages * PAGE) as u64);
        let this = (&raw const __image_start as u64, &raw const __image_end as u64);
        for (r, why) in [
            (this, "the firmware loaded this application where the kernel must run"),
            (tree_at, "the firmware placed the device tree copy where the kernel must run"),
        ] {
            if r.0 < kernel.1 && kernel.0 < r.1 {
                return Err(Stay::Refused(why));
            }
        }
        say(system, &["[EFI] AzOS: leaving the firmware\r\n"]);
        // The firmware's stack this runs on may be under the kernel too: nothing below `azos_efi_leave` uses it.
        // SAFETY: this application's handle and services.
        unsafe {
            app::exit(image, bs, buf, tree, tree_out, &mut seed, |map, stride| match map::freed(map, stride, kernel.0, kernel.1) {
                Ok(true) => Ok(()),
                _ => Err("the firmware keeps memory where the kernel must run"),
            })?
        };
        let from = payload.as_ptr();
        // SAFETY: boot services are gone; `kernel` is memory they left, clear of this application and of the tree.
        unsafe { azos_efi_leave(hart, at as usize, from, from as usize + payload.len(), kernel.0 as usize) }
    }
}
