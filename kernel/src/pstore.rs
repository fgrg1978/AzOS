// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Panic record in reserved RAM that survives a warm reboot (`PSTORE_SIZE_KB`, 0 compiles the region out).
//! The top of the RAM the boot found, taken out of the page allocator by [`reserve`] before anything else allocates.
//! Not a linker section: a guest reset recopies every loaded ELF segment (and the riscv64 DTB), so a slot in the image is overwritten.
//! A contained panic and what ends the boot each have a half ([`Slot`]) that the other never writes: the next boot tells both, and neither waits for the other.
//! Needs a reset that keeps DRAM and firmware that leaves the top of RAM alone. Default off outside `BOARD_QEMU`.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use azos_records::kprintln;
use azos_console::uart;
use azos_fs::pstore::{self as fmt, Record, Slot};

/// Region size in bytes. 0 means off.
pub const SIZE: usize = azos_limits::PSTORE_SIZE_KB * 1024;
const PAGE: usize = 4096;
/// Longest line [`recover`] appends. A panic entry is at most 512 bytes (`CRASH_ENTRY_MAX` in panic.rs).
const LINE_MAX: usize = 640;

/// Physical base, set by [`reserve`].
static REGION_PA: AtomicUsize = AtomicUsize::new(0);
/// Kernel virtual base, set by [`arm`]. The panic path uses only this. 0 means not armed.
static REGION_VA: AtomicUsize = AtomicUsize::new(0);
/// A contained panic's record waits for the file. The next contained one is not stored.
static CONTAINED_HELD: AtomicBool = AtomicBool::new(false);
/// This boot's end is recorded. A later one is not stored.
static ENDED_HELD: AtomicBool = AtomicBool::new(false);
/// What [`recover`] found: 0 nothing, 1 a valid record, 2 a rejected one.
static FOUND: AtomicU8 = AtomicU8::new(0);

/// Take the region out of the page allocator, right after `pmm::init` and any DTB reservation, before the heap.
/// Top of RAM, or the RAM just below the image when the image occupies the top.
pub fn reserve(mem_start: usize, mem_size: usize, image: (usize, usize), dtb: Option<(usize, usize)>) {
    if SIZE == 0 {
        kprintln!("[PSTORE] off (PSTORE_SIZE_KB = 0)");
        return;
    }
    let mut end = crate::mem_range_end(mem_start, mem_size) & !(PAGE - 1);
    if image.0 < end && end.saturating_sub(SIZE) < image.1 {
        end = image.0 & !(PAGE - 1);
    }
    let base = end.saturating_sub(SIZE) & !(PAGE - 1);
    if base < mem_start || (base < image.1 && image.0 < end) {
        azos_records::kwarn!("[PSTORE] off: region {:#x} would overlap the kernel image ({:#x} - {:#x})",
            base, image.0, image.1);
        return;
    }
    if let Some((ds, de)) = dtb {
        if ds < end && base < de {
            azos_records::kwarn!("[PSTORE] off: region {:#x}-{:#x} overlaps the DTB {:#x}-{:#x}",
                base, end, ds, de);
            return;
        }
    }
    let managed_end = mem_start + azos_mm::pmm::total_pages() * PAGE;
    if base >= managed_end {
        // Past the end of the managed RAM: nobody else can be handed these pages.
    } else if azos_mm::pmm::range_is_free(base, SIZE) {
        azos_mm::pmm::reserve_range(base, SIZE);
    } else {
        azos_records::kwarn!("[PSTORE] off: region {:#x}-{:#x} is not free in the page allocator",
            base, end);
        return;
    }
    azos_mm::vmm::note_kernel_span(base, base + SIZE);
    REGION_PA.store(base, Ordering::Release);
    kprintln!("[PSTORE] region reserved: {:#x} - {:#x} ({} KiB)", base, base + SIZE, SIZE / 1024);
}

/// The region's physical base, 0 when there is none.
#[cfg(feature = "ktest")]
pub(crate) fn region_pa() -> usize {
    REGION_PA.load(Ordering::Acquire)
}

/// Publish the region's kernel virtual address once the kernel page table maps all RAM.
pub fn arm() {
    let pa = REGION_PA.load(Ordering::Acquire);
    if pa != 0 {
        REGION_VA.store(azos_mm::addr::phys_to_virt(pa), Ordering::Release);
    }
}

/// One half of the region, if armed.
///
/// # Safety
/// Two users per half: the panic path that won its flag, and [`recover`],
/// once, at boot. A hart panicking while `recover` runs can overwrite the
/// record `recover` is reading; the magic is stored last, so the outcome is
/// a lost or duplicated old record, never a torn new one.
unsafe fn half(which: Slot) -> Option<&'static mut [u8]> {
    let va = REGION_VA.load(Ordering::Acquire);
    if va == 0 || SIZE == 0 {
        return None;
    }
    let part = which.range(SIZE);
    Some(unsafe { core::slice::from_raw_parts_mut((va + part.start) as *mut u8, part.len()) })
}

/// Push a record out to memory. A reset that skips dirty writeback must still find the record.
fn make_durable(r: &[u8]) {
    core::sync::atomic::fence(Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        azos_arch::cache::dcache_clean(r.as_ptr() as usize, r.len());
    }
    // riscv64: QEMU has no cache to clean; on a board with a write-back
    // cache this would be Zicbom `cbo.clean` or the SoC's own flush.
    #[cfg(not(target_arch = "aarch64"))]
    let _ = r;
}

fn put_hex(v: usize) {
    let mut b = [0u8; 18];
    b[0] = b'0';
    b[1] = b'x';
    for i in 0..16 {
        let nib = ((v >> (60 - 4 * i)) & 0xF) as u8;
        b[2 + i] = if nib < 10 { b'0' + nib } else { b'a' + nib - 10 };
    }
    uart::puts(unsafe { core::str::from_utf8_unchecked(&b) });
}

/// Store `entry` as what ended this boot. Lock-free, no allocation. True only if this call wrote it.
pub fn panic_record(entry: &[u8]) -> bool {
    if SIZE == 0 {
        return false;
    }
    let Some(r) = (unsafe { half(Slot::Ended) }) else {
        uart::puts("[PANIC] pstore not armed yet — no RAM record\n");
        return false;
    };
    if ENDED_HELD.swap(true, Ordering::SeqCst) {
        uart::puts("[PANIC] pstore already holds this boot's first panic — kept\n");
        return false;
    }
    let n = fmt::encode(r, entry);
    // Canary for the gate row: damage the payload after the CRC was taken.
    #[cfg(feature = "pstore-corrupt-smoke")]
    {
        r[fmt::PSTORE_HEADER_LEN] ^= 0x01;
    }
    make_durable(r);
    uart::puts("[PANIC] pstore record written: ");
    let mut nb = [0u8; 20];
    uart::puts(fmt_usize(n, &mut nb));
    uart::puts(" bytes at PA ");
    put_hex(REGION_PA.load(Ordering::Relaxed) + Slot::Ended.range(SIZE).start);
    uart::puts("\n");
    true
}

/// Run `f` with this hart's interrupts masked, so the panic flag cannot park it half-way through a record.
fn unparked<R>(f: impl FnOnce() -> R) -> R {
    use azos_arch::Interrupts;
    let irq = azos_arch::ARCH.disable_all();
    let out = f();
    azos_arch::ARCH.restore(irq);
    out
}

/// Store a contained panic's `entry` unless an earlier one still waits. True only if this call wrote it.
pub fn contained_record(entry: &[u8]) -> bool {
    if SIZE == 0 {
        return false;
    }
    let Some(r) = (unsafe { half(Slot::Contained) }) else {
        azos_records::kconsoleln!("[PANIC] pstore not armed yet — no RAM record");
        return false;
    };
    if CONTAINED_HELD.swap(true, Ordering::SeqCst) {
        azos_records::kconsoleln!("[PANIC] pstore holds an earlier record — contained record not stored in RAM");
        return false;
    }
    let n = unparked(|| {
        let n = fmt::encode(r, entry);
        make_durable(r);
        n
    });
    azos_records::kconsoleln!("[PANIC] pstore record written (contained): {} bytes", n);
    true
}

/// After `/fat/CRASH.LOG` has the entry, clear the RAM copy. Only for the caller whose [`contained_record`] was true.
pub fn contained_record_persisted() {
    let Some(r) = (unsafe { half(Slot::Contained) }) else { return };
    unparked(|| {
        fmt::clear(r);
        make_durable(r);
        CONTAINED_HELD.store(false, Ordering::SeqCst);
    });
    azos_records::kwarn!("[PANIC] pstore record cleared (CRASH.LOG has the entry); region free");
}

/// After `/fat/CRASH.LOG` has the same entry, drop the RAM copy so the next boot does not append it again. A contained panic's stays.
pub fn panic_record_persisted() {
    if let Some(r) = unsafe { half(Slot::Ended) } {
        fmt::clear(r);
        make_durable(r);
        uart::puts("[PANIC] pstore record cleared (CRASH.LOG has the entry)\n");
    }
}

fn fmt_usize(mut v: usize, buf: &mut [u8; 20]) -> &str {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    unsafe { core::str::from_utf8_unchecked(&buf[i..]) }
}

/// Copy the records left by the previous boot into `/fat/CRASH.LOG`, the first fault first, and clear them.
pub fn recover() {
    let mut any = false;
    for which in Slot::ALL {
        let Some(r) = (unsafe { half(which) }) else { return };
        any |= recover_half(r);
    }
    if !any {
        kprintln!("[PSTORE] no record from the previous boot");
    }
}

/// False when `r` holds nothing.
fn recover_half(r: &mut [u8]) -> bool {
    let rec = fmt::decode(r);
    let mut line = [0u8; LINE_MAX];
    let n = fmt::recovery_line(&rec, &mut line);
    let text = core::str::from_utf8(&line[..n]).unwrap_or("<non-utf8>").trim_end();
    match rec {
        Record::Empty => return false,
        Record::Valid(p) => {
            FOUND.store(1, Ordering::Release);
            if p.len() + fmt::PSTORE_LOG_PREFIX.len() > LINE_MAX {
                kprintln!("[PSTORE] record is {} bytes; CRASH.LOG gets the first {}",
                    p.len(), LINE_MAX);
            }
        }
        Record::Rejected(_) => {
            FOUND.store(2, Ordering::Release);
            azos_records::kwarn!("[PSTORE] record REJECTED: {}", text);
        }
    }
    let mut fds = azos_fs::ScratchFds::new();
    let out = azos_fs::record_entry(&mut fds, &line[..n]);
    let written = out.write == azos_fs::WriteResult::Written;
    match (rec, written) {
        (Record::Valid(_), true) => {
            azos_records::kwarn!("[PSTORE] recovered previous panic into /fat/CRASH.LOG: {}", text);
        }
        (Record::Valid(_), false) => {
            // Kept for the next boot: the RAM copy is the only one.
            azos_records::kerr!("[PSTORE] /fat/CRASH.LOG write failed ({:?}); record kept in RAM", out.write);
            return true;
        }
        (_, true) => azos_records::kwarn!("[PSTORE] discarded; noted in /fat/CRASH.LOG"),
        (_, false) => azos_records::kerr!("[PSTORE] discarded; /fat/CRASH.LOG note failed ({:?})", out.write),
    }
    fmt::clear(r);
    make_durable(r);
    true
}

#[cfg(feature = "pstore-smoke")]
fn found_this_boot() -> u8 {
    FOUND.load(Ordering::Acquire)
}

/// Gate rows `pstore: ...`: panic once with the VFS lock held. A boot that already found a record carries on.
/// The reboot delay is set here. `CONFIG.INI` is read after this.
#[cfg(feature = "pstore-smoke")]
pub fn smoke() {
    if found_this_boot() != 0 {
        kprintln!("[PSTORE-SMOKE] record found this boot ({}); no second panic",
            if found_this_boot() == 1 { "valid" } else { "rejected" });
        return;
    }
    azos_config::CFG_PANIC_REBOOT_DELAY_MS.store(200, Ordering::Release);
    kprintln!("[PSTORE-SMOKE] panicking with the VFS FS lock held");
    azos_fs::pstore_smoke_panic_holding_fs_lock();
}
