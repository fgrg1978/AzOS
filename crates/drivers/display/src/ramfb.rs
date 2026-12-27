// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! QEMU `ramfb`, programmed through `fw_cfg`. QEMU cannot model the DC8200
//! or the HDMI transmitter, so this path stays separate.
//!
//! The `virt` machine leaves ramfb off unless the command line passes
//! `-device ramfb`, plus a graphical frontend (`-display cocoa` or
//! `-display gtk`). `-nographic` has nowhere to show the picture.
//!
//! Layout checked against QEMU `hw/display/ramfb.c`, `hw/riscv/virt.c`,
//! `include/hw/nvram/fw_cfg.h`, and `qemu_fw_cfg.h`. QEMU is GPL. The
//! interface is recorded here.

use azos_drv_base::platform::hw::FW_CFG_BASE;
use azos_drvkit::Mmio;

// Classic PIO window. Byte reads walk the file directory.
// A guest store to DATA has been ignored since QEMU 2.4. A writable file
// such as `etc/ramfb` has to go through the DMA register below.
const REG_DATA: usize = 0x00;
const REG_SELECTOR: usize = 0x08;
// DMA doorbell. `fw_cfg_init_mem_dma` in `hw/riscv/virt.c` puts ctrl at
// base+8, data at base+0, and this register at base+16.
const REG_DMA: usize = 0x10;

/// Selector 0x01, the interface word, little-endian. Bit 0 is the classic
/// registers. Bit 1 is DMA (`FW_CFG_VERSION_DMA`).
const FW_CFG_ID: u16 = 0x01;
const FW_CFG_VERSION_DMA: u32 = 0x02;
const FW_CFG_FILE_DIR: u16 = 0x19;

// DMA control bits from `include/standard-headers/linux/qemu_fw_cfg.h`.
const FW_CFG_DMA_CTL_ERROR: u32 = 0x01;
const FW_CFG_DMA_CTL_SELECT: u32 = 0x08;
const FW_CFG_DMA_CTL_WRITE: u32 = 0x10;

const FW_CFG_MAX_FILE_PATH: usize = 56;
/// One directory entry: size, select, reserved, then the name.
const FW_CFG_FILE_ENTRY_SIZE: usize = 4 + 2 + 2 + FW_CFG_MAX_FILE_PATH;

const RAMFB_FILE_NAME: &[u8] = b"etc/ramfb";

const FOURCC_XRGB8888: u32 = (b'X' as u32)
    | ((b'R' as u32) << 8)
    | ((b'2' as u32) << 16)
    | ((b'4' as u32) << 24);

#[inline(always)]
fn fw_cfg() -> azos_drvkit::Window {
    // SAFETY: the board maps the fw_cfg window at `FW_CFG_BASE`; the offsets
    // used are its data, selector and DMA registers.
    unsafe { azos_drvkit::Window::new(FW_CFG_BASE) }
}

#[inline(always)]
fn read_u8(off: usize) -> u8 {
    fw_cfg().read8(off)
}

// No byte-write helper. The only store is the selector, and a sub-16-bit
// access faults on this model (see `select`).

fn select(key: u16) {
    // Real 16-bit store. Two byte writes fault (Store/AMO, scause 0x7).
    // DATA still accepts bytes. The register is big-endian.
    fw_cfg().write16(REG_SELECTOR, key.to_be());
}

fn read_data(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = read_u8(REG_DATA);
    }
}

/// Guest image of QEMU's `FWCfgDmaAccess`. QEMU DMA-reads this struct, so
/// field order matches `hw/nvram/fw_cfg.c` and every field is big-endian.
/// Sixteen bytes, no padding. The `u64` is already aligned after two `u32`s.
#[repr(C, align(16))]
struct DmaAccess {
    control: u32,
    length: u32,
    address: u64,
}

/// `RAMFBCfg`: addr, fourcc, flags, width, height, stride.
const RAMFB_CFG_BYTES: usize = 28;

/// Descriptor and payload live in `.bss`, not on the stack. `virt_to_phys`
/// names the image and the RAM map, so a stack address can fall outside
/// that. The first transfer keeps them: what fw_cfg was given stays its own.
struct Pages {
    dma: Alone<DmaAccess>,
    cfg: Alone<[u8; RAMFB_CFG_BYTES]>,
}
static PAGES: azos_common::cell::TryCell<Pages> = azos_common::cell::TryCell::new(Pages {
    dma: Alone(DmaAccess { control: 0, length: 0, address: 0 }),
    cfg: Alone([0; RAMFB_CFG_BYTES]),
});

/// A page of its own, its value at the start: what a failed unmap leaves the device reaching is this alone.
#[repr(C, align(4096))]
struct Alone<T>(T);

/// The pages are the image's for good, so a failed unmap is said and counted, never given back.
fn keep(domain: &dyn azos_dma::DmaDomain, bus: azos_dma::DmaAddr, len: usize) {
    if let Err(e) = azos_dma::unmap_kept(domain, bus, len) {
        azos_records::kerr!("[RAMFB] fw_cfg may still reach {} bytes at bus {:#x}: {:?}", len, bus.0, e);
    }
}

/// QEMU finishes the DMA inside the doorbell store. The budget only covers
/// a device that never writes the descriptor back.
const DMA_BUDGET_US: u64 = 100_000;

#[derive(Debug)]
enum DmaFail {
    /// Error bit set. The file rejected the payload.
    Refused,
    /// Descriptor never came back: the address is not guest RAM, or the
    /// device is not running.
    NoAnswer,
    /// Descriptor or payload could not be placed in fw_cfg's DMA domain.
    NotMapped,
    /// An earlier transfer kept the descriptor pages.
    Taken,
}

/// Classic DATA stores are ignored. QEMU reads the descriptor and the
/// payload from guest memory, so both are bus addresses in fw_cfg's DMA
/// domain, and only for this transfer.
fn dma_write_file(sel: u16, payload: [u8; RAMFB_CFG_BYTES]) -> Result<(), DmaFail> {
    use azos_dma::Direction;
    const DESC: usize = core::mem::size_of::<DmaAccess>();
    let mut pages = PAGES.try_lock().ok_or(DmaFail::Taken)?;
    pages.cfg.0 = payload;
    let pages = pages.keep().as_ptr();
    let domain = azos_dma::registry::domain_for_mmio(FW_CFG_BASE as u64);
    // SAFETY: `pages` is kept: nothing else reaches it, and it stays where it is.
    let (dma, cfg) = unsafe { (&raw mut (*pages).dma.0, &raw const (*pages).cfg.0) };
    let payload_pa = azos_mm::addr::virt_to_phys(cfg as usize) as u64;
    let dma_pa = azos_mm::addr::virt_to_phys(dma as usize) as u64;
    let payload_bus = domain.map(payload_pa, RAMFB_CFG_BYTES, Direction::ToDevice).map_err(|_| DmaFail::NotMapped)?;
    // The device stores `control` back, so this mapping is bidirectional.
    let Ok(dma_bus) = domain.map(dma_pa, DESC, Direction::Bidirectional) else {
        keep(domain, payload_bus, RAMFB_CFG_BYTES);
        return Err(DmaFail::NotMapped);
    };
    let r = dma_transfer(sel, dma, payload_bus.0, dma_bus.0);
    keep(domain, dma_bus, DESC);
    keep(domain, payload_bus, RAMFB_CFG_BYTES);
    r
}

fn dma_transfer(sel: u16, dma: *mut DmaAccess, payload_bus: u64, dma_bus: u64) -> Result<(), DmaFail> {
    // SAFETY: `dma` is in the kept pages of `dma_write_file`.
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*dma).control),
            (((sel as u32) << 16) | FW_CFG_DMA_CTL_SELECT | FW_CFG_DMA_CTL_WRITE).to_be(),
        );
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*dma).length), (RAMFB_CFG_BYTES as u32).to_be());
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*dma).address), payload_bus.to_be());
    }

    // Store the descriptor and payload before the doorbell. One 8-byte
    // store to REG_DMA starts `fw_cfg_dma_transfer()`.
    azos_dma::order::io_wmb();
    fw_cfg().write64(REG_DMA, dma_bus.to_be());

    // Finished when `control` is clear, or only the error bit remains
    // (Linux `fw_cfg_wait_for_control`). Volatile: the device writes the field.
    let f = azos_time::TIMER_FREQ;
    let end = azos_time::now().saturating_add(DMA_BUDGET_US.saturating_mul(f) / 1_000_000);
    loop {
        // SAFETY: as above.
        let control = u32::from_be(unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*dma).control)) });
        if control & !FW_CFG_DMA_CTL_ERROR == 0 {
            return if control & FW_CFG_DMA_CTL_ERROR == 0 { Ok(()) } else { Err(DmaFail::Refused) };
        }
        if azos_time::now() >= end {
            return Err(DmaFail::NoAnswer);
        }
        core::hint::spin_loop();
    }
}

fn has_dma() -> bool {
    select(FW_CFG_ID);
    let mut id = [0u8; 4];
    read_data(&mut id);
    u32::from_le_bytes(id) & FW_CFG_VERSION_DMA != 0
}

/// Selector for `etc/ramfb`, or `None` if that file is absent
/// (`-device ramfb` was not passed).
fn find_ramfb_selector() -> Option<u16> {
    select(FW_CFG_FILE_DIR);
    let mut count_buf = [0u8; 4];
    read_data(&mut count_buf);
    let count = u32::from_be_bytes(count_buf);

    let mut entry = [0u8; FW_CFG_FILE_ENTRY_SIZE];
    for _ in 0..count {
        read_data(&mut entry);
        // size(4), select(2), reserved(2), name(56). Select is big-endian
        // at bytes 4..6.
        let sel = u16::from_be_bytes([entry[4], entry[5]]);
        let name = &entry[8..8 + FW_CFG_MAX_FILE_PATH];
        let name_len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        if &name[..name_len] == RAMFB_FILE_NAME {
            return Some(sel);
        }
    }
    None
}

/// Point ramfb at `fb_addr` (guest physical; the device gets the bus
/// address) as XRGB8888, `width` by `height`, `stride` bytes per row.
///
/// False when `etc/ramfb` is missing, usually because `-device ramfb`
/// was left off the command line.
pub fn init(fb_addr: usize, width: u32, height: u32, stride: u32) -> bool {
    let Some(sel) = find_ramfb_selector() else {
        azos_records::kprintln!(
            "[RAMFB] 'etc/ramfb' not found in fw_cfg directory — is \
             -device ramfb on the QEMU command line?"
        );
        return false;
    };

    if !has_dma() {
        azos_records::kerr!("[RAMFB] fw_cfg has no DMA interface: 'etc/ramfb' cannot be written");
        return false;
    }

    // Scanout starts here, so the buffer stays mapped in fw_cfg's DMA
    // domain for the life of the kernel.
    let fb_bytes = stride as usize * height as usize;
    let domain = azos_dma::registry::domain_for_mmio(FW_CFG_BASE as u64);
    let Ok(fb_bus) = domain.map(fb_addr as u64, fb_bytes, azos_dma::Direction::ToDevice) else {
        azos_records::kerr!("[RAMFB] the framebuffer at {:#x} is not in fw_cfg's DMA domain", fb_addr);
        return false;
    };

    // `RAMFBCfg` field order from `hw/display/ramfb.c`. Every field is
    // big-endian.
    let mut payload = [0u8; RAMFB_CFG_BYTES];
    payload[0..8].copy_from_slice(&fb_bus.0.to_be_bytes());
    payload[8..12].copy_from_slice(&FOURCC_XRGB8888.to_be_bytes());
    payload[12..16].copy_from_slice(&0u32.to_be_bytes()); // flags
    payload[16..20].copy_from_slice(&width.to_be_bytes());
    payload[20..24].copy_from_slice(&height.to_be_bytes());
    payload[24..28].copy_from_slice(&stride.to_be_bytes());

    if let Err(why) = dma_write_file(sel, payload) {
        azos_records::kerr!("[RAMFB] DMA write of 'etc/ramfb' failed: {:?}", why);
        keep(domain, fb_bus, fb_bytes);
        return false;
    }

    azos_records::kprintln!(
        "[RAMFB] configured: {}x{} @ {:#x}, stride={}", width, height, fb_addr, stride
    );
    true
}
