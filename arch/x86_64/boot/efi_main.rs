// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![cfg_attr(target_os = "uefi", no_std)]
#![cfg_attr(target_os = "uefi", no_main)]

#[cfg(not(target_os = "uefi"))]
fn main() {
    panic!("build the EFI application for x86_64-unknown-uefi");
}

#[cfg(target_os = "uefi")]
#[path = "../src/firmware/bootinfo.rs"]
#[allow(dead_code, reason = "Only the handoff records are used by EFI")]
mod bootinfo;
#[cfg(target_os = "uefi")]
#[path = "../src/firmware/efi.rs"]
#[allow(
    dead_code,
    reason = "The converter is shared with the kernel and host tests"
)]
mod efi;

#[cfg(target_os = "uefi")]
mod app {
    use super::{bootinfo, efi};
    use core::{arch::asm, mem, ptr, slice};
    use efi::{EfiBootInfo, Extras, GopInfo};

    type Status = usize;
    type Handle = *mut core::ffi::c_void;
    const SUCCESS: Status = 0;
    const INVALID_PARAMETER: Status = (1 << 63) | 2;
    const PAGE: usize = 4096;
    const SYSTEM_SIGNATURE: u64 = 0x5453595320494249;
    const RUNTIME_SIGNATURE: u64 = 0x56524553544e5552;
    const BOOT_SIGNATURE: u64 = 0x56524553544f4f42;
    #[repr(align(4))]
    struct Guid([u8; 16]);
    static GLOBAL_VARIABLE_GUID: Guid = Guid([
        0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b,
        0x8c,
    ]);
    static GOP_GUID: Guid = Guid([
        0xde, 0xa9, 0x42, 0x90, 0xdc, 0x23, 0x38, 0x4a, 0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51,
        0x6a,
    ]);
    static RNG_GUID: Guid = Guid([
        0xa5, 0xbc, 0x52, 0x31, 0xde, 0xea, 0x3d, 0x43, 0x86, 0x2e, 0xc0, 0x1c, 0xdc, 0x29, 0x1f,
        0x44,
    ]);
    static PAYLOAD: &[u8] = include_bytes!(env!("AZOS_EFI_PAYLOAD"));
    /// SHA-256 of [`PAYLOAD`], taken when it was packed. The kernel finds the slot that holds this image by it.
    static PAYLOAD_SHA256: &[u8; 32] = include_bytes!(concat!(env!("AZOS_EFI_PAYLOAD"), ".sha256"));

    #[repr(C)]
    struct Header {
        signature: u64,
        revision: u32,
        size: u32,
        crc32: u32,
        reserved: u32,
    }

    #[repr(C)]
    struct SystemTable {
        header: Header,
        firmware_vendor: usize,
        firmware_revision: u32,
        console: [usize; 6],
        runtime_services: *const RuntimeServices,
        boot: *const BootServices,
        table_count: usize,
        tables: *const u8,
    }

    #[repr(C)]
    struct RuntimeServices {
        header: Header,
        before_get_variable: [usize; 6],
        get_variable: unsafe extern "efiapi" fn(
            *const u16,
            *const u8,
            *mut u32,
            *mut usize,
            *mut u8,
        ) -> Status,
    }

    #[repr(C)]
    struct BootServices {
        header: Header,
        tpl: [usize; 2],
        allocate_pages: unsafe extern "efiapi" fn(u32, u32, usize, *mut u64) -> Status,
        free_pages: usize,
        get_memory_map: unsafe extern "efiapi" fn(
            *mut usize,
            *mut u8,
            *mut usize,
            *mut usize,
            *mut u32,
        ) -> Status,
        before_exit: [usize; 21],
        exit_boot_services: unsafe extern "efiapi" fn(Handle, usize) -> Status,
        before_locate: [usize; 10],
        locate_protocol: unsafe extern "efiapi" fn(*const u8, Handle, *mut Handle) -> Status,
    }

    #[repr(C)]
    struct GopProtocol {
        methods: [usize; 3],
        mode: *const GopMode,
    }
    #[repr(C)]
    struct GopMode {
        max_mode: u32,
        mode: u32,
        info: *const GopModeInfo,
        info_size: usize,
        base: u64,
        size: usize,
    }
    #[repr(C)]
    struct GopModeInfo {
        version: u32,
        width: u32,
        height: u32,
        format: u32,
        masks: [u32; 4],
        pixels: u32,
    }
    #[repr(C)]
    struct RngProtocol {
        get_info: usize,
        get_rng: unsafe extern "efiapi" fn(Handle, Handle, usize, *mut u8) -> Status,
    }

    const _: () = assert!(mem::offset_of!(SystemTable, runtime_services) == 88);
    const _: () = assert!(mem::offset_of!(RuntimeServices, get_variable) == 72);
    const _: () = assert!(mem::offset_of!(SystemTable, boot) == 96);
    const _: () = assert!(mem::offset_of!(BootServices, get_memory_map) == 56);
    const _: () = assert!(mem::offset_of!(BootServices, exit_boot_services) == 232);
    const _: () = assert!(mem::offset_of!(BootServices, locate_protocol) == 320);

    #[repr(align(8))]
    struct MapBuffer([u8; efi::MAP_BYTES]);
    static mut MAP: MapBuffer = MapBuffer([0; efi::MAP_BYTES]);

    fn refuse(reason: &str) -> ! {
        refuse_with_count(reason, None)
    }

    fn refuse_with_count(reason: &str, count: Option<usize>) -> ! {
        let mut digits = [0u8; 20];
        let mut start = digits.len();
        if let Some(mut count) = count {
            loop {
                start -= 1;
                digits[start] = b'0' + (count % 10) as u8;
                count /= 10;
                if count == 0 {
                    break;
                }
            }
        }
        // SAFETY: EFI x64 runs at CPL0. COM1 is the early PC console; bounded
        // polling also lets systems without a UART reach the halt loop.
        unsafe {
            let out = |port: u16, value: u8| asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
            out(0x3fb, 0x80);
            out(0x3f8, 1);
            out(0x3f9, 0);
            out(0x3fb, 3);
            for b in b"\r\n[EFI] refusing to boot: "
                .iter()
                .chain(reason.as_bytes())
                .chain(&digits[start..])
                .chain(b"\r\n")
            {
                for _ in 0..100_000 {
                    let ready: u8;
                    asm!("in al, dx", in("dx") 0x3fdu16, out("al") ready, options(nomem, nostack, preserves_flags));
                    if ready & 0x20 != 0 {
                        out(0x3f8, *b);
                        break;
                    }
                }
            }
            loop {
                asm!("cli; hlt", options(nomem, nostack));
            }
        }
    }

    #[panic_handler]
    fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
        refuse("stub panic")
    }

    // SAFETY: called before ExitBootServices with the firmware's live protocol table.
    unsafe fn gop(boot: &BootServices) -> Option<GopInfo> {
        let mut handle = ptr::null_mut();
        // SAFETY: the GUID and out pointer are valid; returned protocol belongs to firmware.
        unsafe {
            if (boot.locate_protocol)(GOP_GUID.0.as_ptr(), ptr::null_mut(), &mut handle) != SUCCESS
            {
                return None;
            }
            let mode = (handle.cast::<GopProtocol>().as_ref()?.mode).as_ref()?;
            if mode.mode >= mode.max_mode || mode.info_size < mem::size_of::<GopModeInfo>() {
                return None;
            }
            let info = mode.info.as_ref()?;
            if info.version != 0 {
                return None;
            }
            efi::gop(
                mode.base,
                mode.size as u64,
                info.width,
                info.height,
                info.pixels,
                info.format,
                [info.masks[0], info.masks[1], info.masks[2]],
            )
        }
    }

    // SAFETY: called before ExitBootServices with the live boot services table.
    unsafe fn entropy(boot: &BootServices, seed: &mut [u8; 32]) -> u32 {
        let mut handle = ptr::null_mut();
        // SAFETY: the output buffer is owned by the loader, and the protocol's default algorithm is selected by NULL.
        unsafe {
            if (boot.locate_protocol)(RNG_GUID.0.as_ptr(), ptr::null_mut(), &mut handle) == SUCCESS
                && !handle.is_null()
            {
                let rng = &*handle.cast::<RngProtocol>();
                if (rng.get_rng)(handle, ptr::null_mut(), seed.len(), seed.as_mut_ptr()) == SUCCESS
                {
                    return seed.len() as u32;
                }
            }
        }
        seed.fill(0);
        0
    }

    // SAFETY: called before ExitBootServices with the runtime table supplied by firmware.
    unsafe fn secure_boot(runtime: *const RuntimeServices) -> efi::SecureBootState {
        if runtime.is_null() || !runtime.is_aligned() {
            return efi::SecureBootState::default();
        }
        // SAFETY: the firmware supplies the table pointer; validate its header before reading GetVariable.
        unsafe {
            let header = &*runtime.cast::<Header>();
            if header.signature != RUNTIME_SIGNATURE
                || (header.size as usize) < mem::size_of::<RuntimeServices>()
            {
                return efi::SecureBootState::default();
            }
            let read = |name: &str| {
                let mut wide = [0u16; 11];
                for (slot, unit) in wide.iter_mut().zip(name.encode_utf16()) {
                    *slot = unit;
                }
                let mut value = 0u8;
                let mut size = 1usize;
                let status = ((*runtime).get_variable)(
                    wide.as_ptr(),
                    GLOBAL_VARIABLE_GUID.0.as_ptr(),
                    ptr::null_mut(),
                    &mut size,
                    &mut value,
                );
                (status == SUCCESS && size == 1).then_some(value)
            };
            efi::SecureBootState::read(read)
        }
    }

    fn payload_word(offset: usize) -> usize {
        u64::from_le_bytes(PAYLOAD[offset..offset + 8].try_into().unwrap()) as usize
    }

    // The PE/COFF linker emits a base relocation for this address, even when
    // the rest of the stub is entirely RIP-relative.
    static RELOCATION: unsafe extern "efiapi" fn(Handle, *const SystemTable) -> Status = efi_main;

    /// Firmware x64 entry, using the Microsoft x64 ABI.
    // SAFETY: the image handle and system table are supplied by UEFI StartImage.
    #[unsafe(no_mangle)]
    unsafe extern "efiapi" fn efi_main(image: Handle, system: *const SystemTable) -> Status {
        // SAFETY: firmware entry contract. All firmware pointers used here have their ABI-prescribed types.
        unsafe {
            // Make the relocation anchor live and check that the loaded image was relocated.
            if ptr::read_volatile(&RELOCATION) as *const () != efi_main as *const () {
                refuse("PE relocation");
            }
            if system.is_null() || !system.is_aligned() {
                refuse("missing system table");
            }
            let header = &*system.cast::<Header>();
            if header.signature != SYSTEM_SIGNATURE
                || (header.size as usize) < mem::size_of::<SystemTable>()
            {
                refuse("bad system table");
            }
            let system = &*system;
            if system.boot.is_null() || !system.boot.is_aligned() {
                refuse("missing boot services");
            }
            let header = &*system.boot.cast::<Header>();
            if header.signature != BOOT_SIGNATURE
                || (header.size as usize) < mem::size_of::<BootServices>()
            {
                refuse("bad boot services");
            }
            let boot = &*system.boot;
            let Some(table_bytes) = system
                .table_count
                .checked_mul(24)
                .filter(|_| system.table_count <= efi::MAX_TABLES)
            else {
                refuse("configuration table count")
            };
            if system.tables.is_null()
                || (system.tables as usize).checked_add(table_bytes).is_none()
            {
                refuse("configuration table bounds");
            }
            let tables = slice::from_raw_parts(system.tables, table_bytes);
            let Some(rsdp) = efi::rsdp(tables) else {
                refuse("missing RSDP")
            };
            let extras = Extras {
                smbios32: efi::config_table(tables, &efi::GUID_SMBIOS).unwrap_or(0),
                smbios64: efi::config_table(tables, &efi::GUID_SMBIOS3).unwrap_or(0),
                gop: gop(boot).unwrap_or_default(),
                secure_boot: secure_boot(system.runtime_services),
                image_sha256: *PAYLOAD_SHA256,
            };

            // Reserve the entire linked extent of the embedded kernel,
            // including BSS and stack, and a separate handoff page.
            let base = payload_word(0);
            let end = payload_word(8);
            let entry = payload_word(16);
            let bytes = &PAYLOAD[24..];
            if base < 0x100000
                || base % PAGE != 0
                || end <= base
                || end % PAGE != 0
                || end >= 0x40000000
                || bytes.len() > end - base
                || entry < base
                || entry - base >= bytes.len()
            {
                refuse("kernel extent");
            }
            let mut addr = base as u64;
            if (boot.allocate_pages)(2, 1, (end - base) / PAGE + 1, &mut addr) != SUCCESS
                || addr != base as u64
            {
                refuse("kernel allocation");
            }
            ptr::write_bytes(base as *mut u8, 0, end - base + PAGE);
            ptr::copy_nonoverlapping(bytes.as_ptr(), base as *mut u8, bytes.len());
            let info = &mut *(end as *mut EfiBootInfo);
            info.extras = extras;
            info.seed_len = entropy(boot, &mut info.seed);
            info.start = bootinfo::HvmStartInfo {
                magic: bootinfo::PVH_MAGIC,
                version: 1,
                flags: bootinfo::START_INFO_EFI,
                nr_modules: 0,
                modlist_paddr: 0,
                cmdline_paddr: 0,
                rsdp_paddr: rsdp,
                memmap_paddr: ptr::addr_of!(info.map) as u64,
                memmap_entries: 0,
                reserved: 0,
            };

            // No protocol call, allocation or log occurs between GetMemoryMap
            // and ExitBootServices. A stale key gets only a fresh map and retry.
            let map = &mut *ptr::addr_of_mut!(MAP.0);
            let exited = efi::exit_with_retry(|| {
                let (mut length, mut key, mut stride, mut version) = (map.len(), 0, 0, 0);
                if (boot.get_memory_map)(
                    &mut length,
                    map.as_mut_ptr(),
                    &mut key,
                    &mut stride,
                    &mut version,
                ) != SUCCESS
                    || length > map.len()
                    || version != 1
                {
                    refuse("GetMemoryMap");
                }
                if cfg!(feature = "x86-efi-corrupt-map-canary") {
                    length = length.saturating_sub(1);
                }
                let count = match efi::to_e820(&map[..length], stride, &mut info.map) {
                    Ok(count) => count,
                    Err(efi::Error::OutputFull { count }) => refuse_with_count(
                        "memory map capacity exceeded, merged entries: ",
                        Some(count),
                    ),
                    Err(_) => refuse("invalid memory map"),
                };
                info.start.memmap_entries = count as u32;
                // SMBIOS 3 can name a physical address above the early identity map.
                for (value, initial, min, limit) in [
                    (&mut info.extras.smbios32, extras.smbios32, 31, 1 << 32),
                    (&mut info.extras.smbios64, extras.smbios64, 24, u64::MAX),
                ] {
                    *value = if efi::firmware_range(&map[..length], stride, initial, min, limit) {
                        initial
                    } else {
                        0
                    };
                }
                let fb = extras.gop;
                info.extras.gop = if efi::gop_range(&map[..length], stride, fb) {
                    fb
                } else {
                    GopInfo::default()
                };
                if !efi::firmware_range(&map[..length], stride, rsdp, 20, 1 << 32) {
                    refuse("RSDP range");
                }
                let rsdp_ptr = rsdp as *const u8;
                let mut len = 20;
                if rsdp_ptr.add(15).read() >= 2 {
                    if !efi::firmware_range(&map[..length], stride, rsdp, 36, 1 << 32) {
                        refuse("RSDP range");
                    }
                    len = rsdp_ptr.add(20).cast::<u32>().read_unaligned() as usize;
                    if len < 36
                        || len > PAGE
                        || !efi::firmware_range(&map[..length], stride, rsdp, len, 1 << 32)
                    {
                        refuse("RSDP length");
                    }
                }
                if !efi::valid_rsdp(slice::from_raw_parts(rsdp_ptr, len)) {
                    refuse("invalid RSDP");
                }
                match (boot.exit_boot_services)(image, key) {
                    SUCCESS => Ok(()),
                    INVALID_PARAMETER => Err(efi::ExitError::StaleKey),
                    _ => Err(efi::ExitError::Firmware),
                }
            });
            match exited {
                Ok(()) => {
                    // The handoff is an identity-mapped, 64-bit entry in the copied image.
                    asm!("cli", "jmp {entry}", entry = in(reg) entry, in("rdi") end, options(noreturn));
                }
                Err(efi::ExitError::StaleKey) => refuse("stale memory map key"),
                Err(efi::ExitError::Firmware) => refuse("ExitBootServices"),
            }
        }
    }
}
