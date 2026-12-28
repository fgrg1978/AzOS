// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Shared entry and halt code for the aarch64 and riscv64 applications.

/// Stops this CPU.
fn halt() -> ! {
    loop {
        // SAFETY: waits for an interrupt and touches nothing.
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)) };
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    halt()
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
