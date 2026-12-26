// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The parts of the UEFI tables and protocols the applications call.

use core::mem;

use crate::disk::{boot_disk, BootPath};
use crate::screen::{gop, GopInfo};

pub type Status = usize;
pub type Handle = *mut core::ffi::c_void;
const ERROR: Status = 1 << (usize::BITS - 1);
pub const SUCCESS: Status = 0;
pub const LOAD_ERROR: Status = ERROR | 1;
pub const INVALID_PARAMETER: Status = ERROR | 2;
pub const NOT_FOUND: Status = ERROR | 14;
pub const PAGE: usize = 4096;

/// `AllocateAnyPages`, `AllocateAddress` and `EfiLoaderData`.
pub const ALLOCATE_ANY: u32 = 0;
pub const ALLOCATE_ADDRESS: u32 = 2;
pub const LOADER_DATA: u32 = 2;
/// `ByProtocol` of LocateHandle.
const BY_PROTOCOL: u32 = 2;
const MAX_HANDLES: usize = crate::pci::MAX_BRIDGES;

const SYSTEM_SIGNATURE: u64 = 0x5453595320494249;
pub const RUNTIME_SIGNATURE: u64 = 0x56524553544e5552;
const BOOT_SIGNATURE: u64 = 0x56524553544f4f42;

#[repr(C)]
pub struct Header {
    pub signature: u64,
    pub revision: u32,
    pub size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

#[repr(C)]
pub struct SystemTable {
    _header: Header,
    pub firmware_vendor: usize,
    pub firmware_revision: u32,
    pub console_in: [usize; 3],
    pub console_out: *const TextOutput,
    pub console_err: [usize; 2],
    pub runtime_services: *const RuntimeServices,
    pub boot: *const BootServices,
    pub table_count: usize,
    pub tables: *const u8,
}

#[repr(C)]
pub struct TextOutput {
    pub reset: usize,
    pub output_string: unsafe extern "efiapi" fn(*const TextOutput, *const u16) -> Status,
}

#[repr(C)]
pub struct RuntimeServices {
    pub header: Header,
    pub before_get_variable: [usize; 6],
    pub get_variable: unsafe extern "efiapi" fn(*const u16, *const u8, *mut u32, *mut usize, *mut u8) -> Status,
}

/// `EFI_RNG_PROTOCOL`.
#[repr(C)]
struct RngProtocol {
    get_info: usize,
    get_rng: unsafe extern "efiapi" fn(*const RngProtocol, Handle, usize, *mut u8) -> Status,
}

#[repr(C)]
pub struct BootServices {
    _header: Header,
    pub tpl: [usize; 2],
    pub allocate_pages: unsafe extern "efiapi" fn(u32, u32, usize, *mut u64) -> Status,
    pub free_pages: usize,
    pub get_memory_map: unsafe extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> Status,
    pub before_handle: [usize; 11],
    pub handle_protocol: unsafe extern "efiapi" fn(Handle, *const u8, *mut Handle) -> Status,
    pub before_locate_handle: [usize; 2],
    pub locate_handle: unsafe extern "efiapi" fn(u32, *const u8, Handle, *mut usize, *mut Handle) -> Status,
    pub before_exit: [usize; 6],
    pub exit_boot_services: unsafe extern "efiapi" fn(Handle, usize) -> Status,
    pub before_locate: [usize; 10],
    pub locate_protocol: unsafe extern "efiapi" fn(*const u8, Handle, *mut Handle) -> Status,
}

/// `RISCV_EFI_BOOT_PROTOCOL` (RISC-V UEFI Protocol Specification 1.0): the one way to learn the boot hart.
#[repr(C)]
pub struct RiscvBoot {
    pub revision: u64,
    pub get_boot_hart_id: unsafe extern "efiapi" fn(*const RiscvBoot, *mut usize) -> Status,
}

/// A GUID the firmware reads by words.
#[repr(C, align(8))]
pub struct Guid(pub [u8; 16]);
pub static RISCV_BOOT_GUID: Guid = Guid([
    0xec, 0x5f, 0xd1, 0xcc, 0x73, 0x6f, 0xec, 0x4e, 0x83, 0x95, 0x3e, 0x69, 0xe4, 0xb9, 0x40, 0xbf,
]);

/// `EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL`. `configuration` gives the bridge's resources as ACPI descriptors, evaluated.
#[repr(C)]
pub struct PciRootBridge {
    pub before_configuration: [usize; 17],
    pub configuration: unsafe extern "efiapi" fn(*const PciRootBridge, *mut *const u8) -> Status,
    pub segment: u32,
}
pub static PCI_ROOT_BRIDGE_GUID: Guid = Guid([
    0xbb, 0x7e, 0x70, 0x2f, 0x1a, 0x4a, 0xd4, 0x11, 0x9a, 0x38, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d,
]);

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL`.
#[repr(C)]
struct GraphicsOutput {
    _methods: [usize; 3],
    mode: *const GraphicsMode,
}
#[repr(C)]
struct GraphicsMode {
    count: u32,
    current: u32,
    info: *const GraphicsInfo,
    info_size: usize,
    base: u64,
    size: usize,
}
#[repr(C)]
struct GraphicsInfo {
    version: u32,
    width: u32,
    height: u32,
    format: u32,
    masks: [u32; 3],
    _reserved_mask: u32,
    pixels: u32,
}
static GRAPHICS_GUID: Guid = Guid([
    0xde, 0xa9, 0x42, 0x90, 0xdc, 0x23, 0x38, 0x4a, 0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a,
]);

static RNG_GUID: Guid = Guid([
    0xa5, 0xbc, 0x52, 0x31, 0xde, 0xea, 0x3d, 0x43, 0x86, 0x2e, 0xc0, 0x1c, 0xdc, 0x29, 0x1f, 0x44,
]);

/// `EFI_LOADED_IMAGE_PROTOCOL`, up to the device the image came from.
#[repr(C)]
struct LoadedImage {
    revision: u32,
    parent: Handle,
    system: *const SystemTable,
    device: Handle,
}

/// `EFI_DEVICE_PATH_PROTOCOL`: the first of a run of nodes that each give their length, up to an end node.
#[repr(C)]
struct DevicePath([u8; 4]);

/// `EFI_BLOCK_IO_PROTOCOL`. Only asked for: a device that has it is read in blocks.
#[repr(C)]
struct BlockIo(u64);

/// The layout the firmware gives for a GUID. Private: what [`BootServices::each`] reads through it rests on the ones here.
trait Protocol {
    const GUID: &'static Guid;
}
impl Protocol for RiscvBoot {
    const GUID: &'static Guid = &RISCV_BOOT_GUID;
}
impl Protocol for PciRootBridge {
    const GUID: &'static Guid = &PCI_ROOT_BRIDGE_GUID;
}
impl Protocol for RngProtocol {
    const GUID: &'static Guid = &RNG_GUID;
}
impl Protocol for LoadedImage {
    const GUID: &'static Guid = &Guid([
        0xa1, 0x31, 0x1b, 0x5b, 0x62, 0x95, 0xd2, 0x11, 0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b,
    ]);
}
impl Protocol for DevicePath {
    const GUID: &'static Guid = &Guid([
        0x91, 0x6e, 0x57, 0x09, 0x3f, 0x6d, 0xd2, 0x11, 0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b,
    ]);
}
impl Protocol for BlockIo {
    const GUID: &'static Guid = &Guid([
        0x21, 0x5b, 0x4e, 0x96, 0x59, 0x64, 0xd2, 0x11, 0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b,
    ]);
}
impl Protocol for GraphicsOutput {
    const GUID: &'static Guid = &GRAPHICS_GUID;
}

/// One call, one checked method. They are safe by the contract of [`SystemTable::boot_services`].
impl BootServices {
    /// `(length, stride, key)` of the map now in `buf`.
    pub fn memory_map(&self, buf: &mut [u8]) -> Result<(usize, usize, usize), &'static str> {
        let (mut len, mut key, mut stride, mut version) = (buf.len(), 0, 0, 0);
        // SAFETY: every pointer is to a live local or to `buf`, whose size `len` gives.
        let status = unsafe { (self.get_memory_map)(&mut len, buf.as_mut_ptr(), &mut key, &mut stride, &mut version) };
        if status != SUCCESS || len > buf.len() || version != 1 {
            return Err("GetMemoryMap");
        }
        Ok((len, stride, key))
    }

    /// `n` pages of loader memory, at `at` or anywhere.
    pub fn pages(&self, at: Option<u64>, n: usize) -> Option<&'static mut [u8]> {
        let (kind, mut addr) = at.map_or((ALLOCATE_ANY, 0), |a| (ALLOCATE_ADDRESS, a));
        let bytes = n.checked_mul(PAGE)?;
        // SAFETY: a live out-pointer. The pages are new and never freed, so nothing else refers to them.
        unsafe {
            let status = (self.allocate_pages)(kind, LOADER_DATA, n, &mut addr);
            if status != SUCCESS || addr == 0 || at.is_some_and(|a| a != addr) {
                return None;
            }
            Some(core::slice::from_raw_parts_mut(addr as *mut u8, bytes))
        }
    }

    /// The interface of a protocol on `handle`, which the firmware looks up among its own, and its address, for what follows `P` in memory.
    fn on<P: Protocol>(&self, handle: Handle) -> Option<(&P, Handle)> {
        let mut found: Handle = core::ptr::null_mut();
        // SAFETY: an aligned GUID and a live out-pointer; `Protocol` ties the layout to the GUID.
        unsafe {
            let status = (self.handle_protocol)(handle, P::GUID.0.as_ptr(), &mut found);
            let p = found.cast::<P>();
            if status == SUCCESS && p.is_aligned() { Some((p.as_ref()?, found)) } else { None }
        }
    }

    /// The disk the firmware loaded `image`, this application, from. `None`: it came from no disk, or the firmware does not say.
    pub fn boot_disk(&self, image: Handle) -> Option<BootPath> {
        let device = self.on::<LoadedImage>(image)?.0.device;
        if device.is_null() {
            return None;
        }
        // No path reads as a node with no length, which cannot be followed.
        let path = self.on::<DevicePath>(device).map_or(core::ptr::null_mut(), |(_, p)| p.cast::<u8>());
        // SAFETY: the firmware's nodes, of which `boot_disk` reads none past the end node.
        let at = |i| if path.is_null() { 0 } else { unsafe { path.add(i).read() } };
        boot_disk(self.on::<BlockIo>(device).is_some(), at)
    }

    /// `f` on every instance of a protocol, up to the first error; more than [`MAX_HANDLES`] of them is one.
    fn each<P: Protocol>(&self, mut f: impl FnMut(&P) -> Result<(), &'static str>) -> Result<(), &'static str> {
        let guid = P::GUID.0.as_ptr();
        let mut handles: [Handle; MAX_HANDLES] = [core::ptr::null_mut(); MAX_HANDLES];
        let mut size = mem::size_of_val(&handles);
        // SAFETY: an aligned GUID, and live locals `size` bytes long.
        match unsafe { (self.locate_handle)(BY_PROTOCOL, guid, core::ptr::null_mut(), &mut size, handles.as_mut_ptr()) } {
            SUCCESS => {}
            NOT_FOUND => return Ok(()),
            _ => return Err("LocateHandle: an error, or more instances than this application holds"),
        }
        for &handle in handles.iter().take(size / mem::size_of::<Handle>()) {
            f(self.on(handle).ok_or("HandleProtocol")?.0)?;
        }
        Ok(())
    }

    /// The hart this runs on.
    pub fn boot_hart(&self) -> Result<usize, &'static str> {
        let mut hart = None;
        self.each(|p: &RiscvBoot| {
            let mut id = 0;
            // SAFETY: the firmware's protocol, and a live out-pointer.
            if unsafe { (p.get_boot_hart_id)(p, &mut id) } != SUCCESS {
                return Err("GetBootHartId");
            }
            hart = Some(id);
            Ok(())
        })?;
        hart.ok_or("the firmware does not name the boot hart (RISCV_EFI_BOOT_PROTOCOL)")
    }

    /// The first graphics output whose current mode is a linear framebuffer.
    pub fn screen(&self) -> Option<GopInfo> {
        let mut out = None;
        self.each(|p: &GraphicsOutput| {
            // SAFETY: the firmware's protocol, whose mode and information live as long as it does.
            let mode = unsafe { p.mode.as_ref().and_then(|m| Some((m, m.info.as_ref()?))) };
            let sound = |m: &GraphicsMode, i: &GraphicsInfo| m.current < m.count && m.info_size >= mem::size_of::<GraphicsInfo>() && i.version == 0;
            if let (None, Some((m, i))) = (out, mode.filter(|(m, i)| sound(m, i))) {
                out = gop(m.base, m.size as u64, i.width, i.height, i.pixels, i.format, i.masks);
            }
            Ok(())
        }).ok()?;
        out
    }

    /// Fill `out` from the first of the firmware's random number generators that answers, by its default algorithm. `false`,
    /// and `out` zero, when it has none.
    pub fn random(&self, out: &mut [u8]) -> bool {
        let mut filled = false;
        let asked = self.each(|p: &RngProtocol| {
            // SAFETY: the firmware's protocol, and `out` is `out.len()` bytes.
            filled = filled || unsafe { (p.get_rng)(p, core::ptr::null_mut(), out.len(), out.as_mut_ptr()) } == SUCCESS;
            Ok(())
        });
        if asked.is_err() || !filled || out.iter().all(|&b| b == 0) {
            out.fill(0);
            return false;
        }
        true
    }

    /// The segment of each PCI root bridge and the address of its resource list, 0 for one that gives none.
    pub fn root_bridges(&self, mut f: impl FnMut(u32, u64) -> Result<(), &'static str>) -> Result<(), &'static str> {
        self.each(|p: &PciRootBridge| {
            let mut resources = core::ptr::null();
            // SAFETY: the firmware's protocol, and a live out-pointer.
            let answered = unsafe { (p.configuration)(p, &mut resources) } == SUCCESS;
            f(p.segment, if answered { resources as u64 } else { 0 })
        })
    }
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(mem::offset_of!(SystemTable, console_out) == 64);
    assert!(mem::offset_of!(SystemTable, runtime_services) == 88);
    assert!(mem::offset_of!(SystemTable, boot) == 96);
    assert!(mem::offset_of!(RuntimeServices, get_variable) == 72);
    assert!(mem::offset_of!(BootServices, get_memory_map) == 56);
    assert!(mem::offset_of!(BootServices, handle_protocol) == 152);
    assert!(mem::offset_of!(BootServices, locate_handle) == 176);
    assert!(mem::offset_of!(BootServices, exit_boot_services) == 232);
    assert!(mem::offset_of!(BootServices, locate_protocol) == 320);
    assert!(mem::offset_of!(PciRootBridge, configuration) == 136);
    assert!(mem::offset_of!(PciRootBridge, segment) == 144);
    assert!(mem::offset_of!(LoadedImage, device) == 24);
};

/// `Err` names what is wrong.
///
/// # Safety
/// `p` is null or a table the firmware gave, readable at least for its header.
unsafe fn table<'a, T>(p: *const T, signature: u64, missing: &'static str, bad: &'static str) -> Result<&'a T, &'static str> {
    if p.is_null() || !p.is_aligned() {
        return Err(missing);
    }
    // SAFETY: the caller's contract; the rest is read only once the header gives the size.
    unsafe {
        let header = &*p.cast::<Header>();
        if header.signature != signature || (header.size as usize) < mem::size_of::<T>() {
            return Err(bad);
        }
        Ok(&*p)
    }
}

impl SystemTable {
    /// # Safety
    /// `p` is what the firmware passed to the application's entry.
    pub unsafe fn get<'a>(p: *const SystemTable) -> Result<&'a SystemTable, &'static str> {
        // SAFETY: the caller's contract.
        unsafe { table(p, SYSTEM_SIGNATURE, "missing system table", "bad system table") }
    }

    /// # Safety
    /// The result, and what is reached through it, is used only before ExitBootServices succeeds: its methods rely on that.
    pub unsafe fn boot_services<'a>(&self) -> Result<&'a BootServices, &'static str> {
        // SAFETY: the pointer is the firmware's; the caller vouches it is still live.
        unsafe { table(self.boot, BOOT_SIGNATURE, "missing boot services", "bad boot services") }
    }

    /// The `EFI_CONFIGURATION_TABLE` array.
    pub fn config_tables<'a>(&self) -> Result<&'a [u8], &'static str> {
        let bytes = self.table_count.checked_mul(24).filter(|_| self.table_count <= crate::map::MAX_TABLES)
            .ok_or("configuration table count")?;
        if self.tables.is_null() || (self.tables as usize).checked_add(bytes).is_none() {
            return Err("configuration table bounds");
        }
        // SAFETY: `self` came from `get`, so this is the firmware's array of `table_count` entries of 24 bytes.
        Ok(unsafe { core::slice::from_raw_parts(self.tables, bytes) })
    }
}
