// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Limine enters in 64-bit on its own tables. This fills boot.S's tables and a PVH `hvm_start_info`, then returns CR3.
//! Responses live only in the loader's map, so they are copied before the switch. The image's map entry is not RAM.

use core::cell::UnsafeCell;
use core::ptr::{addr_of, read_volatile, write_volatile};

use azos_arch_api::{BootTable, BootToken};
use azos_arch::firmware::bootinfo::{HvmStartInfo, MemEntry, ModEntry, MAX_MEM_ENTRIES, MAX_MODULES, PVH_MAGIC, START_INFO_LIMINE};
use azos_arch::firmware::limine::{self as lm, FbInfo, Responses, Snapshot, VirtMem};
use azos_arch::mmu::{image_phys, set_image_slide, slide_for, DIRECT_MAP_BASE, KERNEL_VA_OFFSET};

// `.limine_requests` is kept by the linker script. The loader fills these before the kernel runs.

/// A request: the id, the revision we ask for, and the response pointer the
/// loader fills (read volatile: no one in Rust writes it).
#[repr(C)]
struct Request {
    id: [u64; 4],
    revision: u64,
    response: UnsafeCell<u64>,
}
// SAFETY: written only by the loader, before the kernel runs; read volatile.
unsafe impl Sync for Request {}

impl Request {
    const fn new(id: [u64; 4]) -> Self {
        Request { id, revision: 0, response: UnsafeCell::new(0) }
    }
    fn response(&self) -> u64 {
        // SAFETY: a plain aligned u64 inside this static.
        unsafe { read_volatile(self.response.get()) }
    }
}

/// The SMP request: a request plus its `flags` word (bit 0 = x2APIC mode).
#[repr(C)]
struct SmpRequest {
    req: Request,
    flags: u64,
}
// SAFETY: as `Request`.
unsafe impl Sync for SmpRequest {}

/// Loader-visible words (markers, the base-revision tag); the loader writes
/// the tag, so it is interior-mutable.
#[repr(C)]
struct Words<const N: usize>(UnsafeCell<[u64; N]>);
// SAFETY: as `Request`.
unsafe impl<const N: usize> Sync for Words<N> {}

#[used]
#[unsafe(link_section = ".limine_requests_start")]
static REQUESTS_START: Words<4> = Words(UnsafeCell::new(lm::REQUESTS_START_MARKER));
#[used]
#[unsafe(link_section = ".limine_requests")]
static BASE_REVISION: Words<3> =
    Words(UnsafeCell::new([lm::BASE_REVISION_MAGIC[0], lm::BASE_REVISION_MAGIC[1], lm::BASE_REVISION]));
#[used]
#[unsafe(link_section = ".limine_requests")]
static REQ_MEMMAP: Request = Request::new(lm::ID_MEMMAP);
#[used]
#[unsafe(link_section = ".limine_requests")]
static REQ_HHDM: Request = Request::new(lm::ID_HHDM);
#[used]
#[unsafe(link_section = ".limine_requests")]
static REQ_KERNEL_ADDRESS: Request = Request::new(lm::ID_KERNEL_ADDRESS);
#[used]
#[unsafe(link_section = ".limine_requests")]
static REQ_FRAMEBUFFER: Request = Request::new(lm::ID_FRAMEBUFFER);
#[used]
#[unsafe(link_section = ".limine_requests")]
static REQ_RSDP: Request = Request::new(lm::ID_RSDP);
#[used]
#[unsafe(link_section = ".limine_requests")]
static REQ_EFI_SYSTEM_TABLE: Request = Request::new(lm::ID_EFI_SYSTEM_TABLE);
#[used]
#[unsafe(link_section = ".limine_requests")]
static REQ_SMBIOS: Request = Request::new(lm::ID_SMBIOS);
#[used]
#[unsafe(link_section = ".limine_requests")]
static REQ_SMP: SmpRequest = SmpRequest { req: Request::new(lm::ID_SMP), flags: 0 };
/// The files limine.conf's `module_path:` lines load (the signed microcode
/// image, `make x86-pc-esp X86_PC_UCODE=...`).
#[used]
#[unsafe(link_section = ".limine_requests")]
static REQ_MODULE: Request = Request::new(lm::ID_MODULE);
/// The kernel file itself: the partition Limine read it from.
#[used]
#[unsafe(link_section = ".limine_requests")]
static REQ_EXECUTABLE_FILE: Request = Request::new(lm::ID_EXECUTABLE_FILE);
#[used]
#[unsafe(link_section = ".limine_requests_end")]
static REQUESTS_END: Words<2> = Words(UnsafeCell::new(lm::REQUESTS_END_MARKER));



/// Written by the boot CPU in `limine_prepare` (before anything else runs),
/// read-only after.
struct BootCell<T>(UnsafeCell<T>);
// SAFETY: one writer, before any reader. The readers share one `&T`.
unsafe impl<T: Send + Sync> Sync for BootCell<T> {}

/// The PVH-shaped record `kernel_main`'s `fw_table` names.
#[repr(C)]
struct Record {
    si: HvmStartInfo,
    memmap: [MemEntry; MAX_MEM_ENTRIES],
    modules: [ModEntry; MAX_MODULES],
}

/// Everything later boot code can ask about.
struct Handoff {
    snap: Snapshot,
    e820_dropped: usize,
}

static RECORD: BootCell<Record> = BootCell(UnsafeCell::new(Record {
    si: HvmStartInfo {
        magic: 0,
        version: 0,
        flags: 0,
        nr_modules: 0,
        modlist_paddr: 0,
        cmdline_paddr: 0,
        rsdp_paddr: 0,
        memmap_paddr: 0,
        memmap_entries: 0,
        reserved: 0,
    },
    memmap: [MemEntry { addr: 0, size: 0, kind: 0, reserved: 0 }; MAX_MEM_ENTRIES],
    modules: [ModEntry { paddr: 0, size: 0, cmdline_paddr: 0, reserved: 0 }; MAX_MODULES],
}));
static HANDOFF: BootCell<Handoff> =
    BootCell(UnsafeCell::new(Handoff { snap: Snapshot::EMPTY, e820_dropped: 0 }));

// Symbols boot.S and the linker script define.
unsafe extern "C" {
    safe static boot_pml4: BootTable<[u64; 512]>;
    safe static boot_pdpt: BootTable<[u64; 512]>;
    safe static boot_pdpt_hi: BootTable<[u64; 512]>;
    safe static boot_pd: BootTable<[[u64; 512]; azos_arch::mmu::BOOT_MAP_GIB]>;
    safe static pvh_start_info: BootTable<u32>;
    static _text_start: u8;
    static _kernel_end: u8;
}

/// Reads loader memory (the responses) through the loader's own tables.
struct LiveMem;

impl VirtMem for LiveMem {
    fn read(&self, va: u64, len: usize) -> Option<&[u8]> {
        // Everything the loader hands out is in the kernel half (HHDM or the
        // image); anything else is not a pointer it gave us.
        if va < 0xFFFF_8000_0000_0000 || va.checked_add(len as u64).is_none() {
            return None;
        }
        // SAFETY: a kernel-half address from the loader's responses, mapped
        // by the loader's tables, which are live until `_limine_start`
        // installs ours; read-only bytes.
        Some(unsafe { core::slice::from_raw_parts(va as *const u8, len) })
    }
}



use azos_arch::cpu::COM1;

fn com1_puts(s: &str) {
    use azos_arch::cpu::{inb, outb};
    for b in s.bytes() {
        while inb(COM1 + 5) & 0x20 == 0 {}
        outb(COM1, b);
    }
}

fn com1_hex(v: u64) {
    com1_puts("0x");
    for i in (0..16).rev() {
        let d = ((v >> (i * 4)) & 0xF) as u8;
        let c = if d < 10 { b'0' + d } else { b'a' + d - 10 };
        let buf = [c];
        com1_puts(core::str::from_utf8(&buf).unwrap_or("?"));
    }
}

/// COM1 to 8N1, 115200 (as boot.S's `refuse_baseline`).
fn com1_init() {
    use azos_arch::cpu::outb;
    outb(COM1 + 3, 0x80);
    outb(COM1, 1);
    outb(COM1 + 1, 0);
    outb(COM1 + 3, 0x03);
}

/// The loader's memory map on COM1, one `base length type` line per entry:
/// a relocation refusal is only diagnosable from it.
fn dump_memmap(map: &[lm::MmapEntry]) {
    com1_init();
    com1_puts("\r\n[LIMINE] memmap (base length type):\r\n");
    for e in map {
        com1_puts("  ");
        com1_hex(e.base);
        com1_puts(" ");
        com1_hex(e.length);
        com1_puts(" ");
        com1_hex(e.kind);
        com1_puts("\r\n");
    }
}

/// Say why on COM1 (8N1, 115200, as boot.S's `refuse_baseline`) and stop,
/// through isa-debug-exit when QEMU has one.
fn refuse(why: &str, detail: Option<(&str, u64)>) -> ! {
    use azos_arch::cpu::{outb, outl};
    outb(COM1 + 3, 0x80);
    outb(COM1, 1);
    outb(COM1 + 1, 0);
    outb(COM1 + 3, 0x03);
    com1_puts("\r\n[LIMINE] refusing to boot: ");
    com1_puts(why);
    if let Some((label, v)) = detail {
        com1_puts(" (");
        com1_puts(label);
        com1_puts(" ");
        com1_hex(v);
        com1_puts(")");
    }
    com1_puts("\r\n");
    outl(0xF4, 1);
    azos_arch::cpu::halt_forever()
}

fn error_text(e: lm::Error) -> &'static str {
    match e {
        lm::Error::NotLimine => "the base-revision tag is not Limine's",
        lm::Error::UnsupportedRevision => "the loader does not support the base revision requested",
        lm::Error::NoMemmap => "no memory-map response",
        lm::Error::NoHhdm => "no HHDM response",
        lm::Error::NoKernelAddress => "no kernel-address response",
        lm::Error::KernelMoved => "the kernel was loaded at a slid virtual address (this image is not relocatable)",
        lm::Error::Bad(why) => why,
    }
}

fn map_error_text(e: azos_arch::smp::InstallError) -> &'static str {
    use azos_arch::mmu::ImageMapError as M;
    use azos_arch::smp::InstallError as E;
    match e {
        E::TablesAbove4GiB => "the kernel image is above 4 GiB: the AP start loads its tables with a 32-bit move",
        E::Image(M::TooManyTables) => "the kernel image is larger than Kconfig X86_IMAGE_MAX_MIB",
        E::Image(M::OutsideWindow) => "the kernel image leaves the first GiB of the top 2 GiB",
        E::Image(M::NotAligned) => "the kernel image or its slide is not page-aligned",
        E::Image(M::Empty) | E::NoTrampolinePage => "the kernel image is empty",
        E::TablesHeld => "the boot tables are already held",
    }
}



/// Called by `_limine_start` on a static stack, in the loader's address
/// space. Returns the CR3 value for boot.S's tables; the image is where the
/// loader put it, and the slide that says so is recorded.
#[unsafe(no_mangle)]
pub extern "C" fn limine_prepare() -> u64 {
    // 1. The responses.
    // SAFETY: the loader's tag words in a static of ours; volatile reads.
    let base_revision = unsafe {
        let p = BASE_REVISION.0.get() as *const u64;
        [read_volatile(p), read_volatile(p.add(1)), read_volatile(p.add(2))]
    };
    let responses = Responses {
        base_revision,
        memmap: REQ_MEMMAP.response(),
        hhdm: REQ_HHDM.response(),
        framebuffer: REQ_FRAMEBUFFER.response(),
        rsdp: REQ_RSDP.response(),
        smbios: REQ_SMBIOS.response(),
        smp: REQ_SMP.req.response(),
        kernel_address: REQ_KERNEL_ADDRESS.response(),
        module: REQ_MODULE.response(),
        efi_system_table: REQ_EFI_SYSTEM_TABLE.response(),
        executable_file: REQ_EXECUTABLE_FILE.response(),
    };
    let text_start = addr_of!(_text_start) as u64;
    let image_end = addr_of!(_kernel_end) as u64;
    // SAFETY: boot CPU, sole execution; nothing reads HANDOFF before `log_boot_info`.
    let h = unsafe { &mut *HANDOFF.0.get() };
    if let Err(e) = lm::parse_into(&LiveMem, &responses, text_start, &mut h.snap) {
        refuse(error_text(e), None);
    }
    hand_over_efi_seed(&mut h.snap);
    let snap = &h.snap;

    // 2. Where the image is: record it, then map it.
    set_image_slide(slide_for(text_start, snap.image_phys));
    let Some(mut held) = BootToken::take() else { refuse("the boot tables are already held", None) };
    let image_pd = match azos_arch::smp::build_image_map(&mut held, text_start as usize, image_end as usize) {
        Ok(pa) => pa,
        Err(e) => {
            dump_memmap(snap.memmap());
            refuse(map_error_text(e), Some(("image at", snap.image_phys)));
        }
    };

    // 3. boot.S's page tables, in Rust (the same maps, `boot.S` section 3):
    //    PML4[0] and PML4[DMB slot] -> the 1:1 PDPT (PA 0..BOOT_MAP_GIB GiB), PML4[KVA
    //    slot] -> PDPT_HI -> the image directory.
    let cr3 = build_tables(&mut held, image_pd);

    // The PVH-shaped record. It lives in the image; the platform code reads
    // it by physical address through the 1:1 map, and `pvh_start_info` is a
    // 32-bit word.
    // SAFETY: as above; RECORD is ours.
    unsafe {
        let rec = &mut *RECORD.0.get();
        let record_pa = image_phys(RECORD.0.get() as u64);
        if record_pa >= 1 << 32 {
            refuse("the kernel image is above 4 GiB: its boot record cannot be read by the 32-bit word", Some(("at", record_pa)));
        }
        let (n, dropped) = lm::to_e820(snap.memmap(), &mut rec.memmap);
        for (e, &(paddr, size)) in rec.modules.iter_mut().zip(snap.modules()) {
            *e = ModEntry { paddr, size, cmdline_paddr: 0, reserved: 0 };
        }
        rec.si = HvmStartInfo {
            magic: PVH_MAGIC,
            version: 1,
            flags: START_INFO_LIMINE,
            nr_modules: snap.n_modules as u32,
            modlist_paddr: image_phys(addr_of!(rec.modules) as u64),
            cmdline_paddr: 0,
            rsdp_paddr: snap.rsdp,
            memmap_paddr: image_phys(addr_of!(rec.memmap) as u64),
            memmap_entries: n as u32,
            reserved: 0,
        };
        h.e820_dropped = dropped;
        write_volatile(pvh_start_info.as_ptr(), record_pa as u32);
    }
    cr3
}

/// The loader's seed goes to `azos_arch::ext::bootseed`; the table and every copy kept here are zeroed.
/// `snap.efi_seed` keeps its length for the boot log, with zero bytes.
fn hand_over_efi_seed(snap: &mut Snapshot) {
    let hhdm = snap.hhdm;
    let Some(seed) = snap.efi_seed.as_mut() else { return };
    azos_arch::ext::bootseed::store(&seed.bytes[..seed.len]);
    azos_crypto::ct::secure_zero(&mut seed.bytes);
    let table = (hhdm + seed.bits_phys) as *mut u8;
    // SAFETY: `parse_into` read `wipe_len` bytes from here after `hhdm_covers` found them in regions the loader maps into its HHDM, which it maps writable, and nothing else in Rust refers to it.
    azos_crypto::ct::secure_zero(unsafe { core::slice::from_raw_parts_mut(table, seed.wipe_len as usize) });
}

/// Fill boot.S's tables; the CR3 value (physical address of the PML4).
/// `image_pd` is the physical address of the image directory
/// (`smp::build_image_map`), which the KVA slot's PDPT names.
fn build_tables(held: &mut BootToken, image_pd: u64) -> u64 {
    const KVA_ROOT_SLOT: usize = ((KERNEL_VA_OFFSET >> 39) & 511) as usize;
    const DMB_ROOT_SLOT: usize = ((DIRECT_MAP_BASE >> 39) & 511) as usize;
    const KVA_PDPT_SLOT: usize = ((KERNEL_VA_OFFSET >> 30) & 511) as usize;
    const PRESENT_RW: u64 = 0x3;
    const LEAF_2M: u64 = 0x83; // P | RW | PS

    let pml4 = image_phys(boot_pml4.as_ptr() as u64);
    let pdpt = image_phys(boot_pdpt.as_ptr() as u64);
    let pdpt_hi = image_phys(boot_pdpt_hi.as_ptr() as u64);
    let pd = image_phys(boot_pd.as_ptr() as u64);
    let root = boot_pml4.get_mut(held);
    root[0] = pdpt | PRESENT_RW;
    root[KVA_ROOT_SLOT] = pdpt_hi | PRESENT_RW;
    root[DMB_ROOT_SLOT] = pdpt | PRESENT_RW;
    for (i, e) in boot_pdpt.get_mut(held).iter_mut().take(azos_arch::mmu::BOOT_MAP_GIB).enumerate() {
        *e = (pd + 4096 * i as u64) | PRESENT_RW;
    }
    boot_pdpt_hi.get_mut(held)[KVA_PDPT_SLOT] = image_pd | PRESENT_RW;
    for (j, e) in boot_pd.get_mut(held).as_flattened_mut().iter_mut().enumerate() {
        *e = ((j as u64) << 21) | LEAF_2M;
    }
    pml4
}



fn handoff() -> &'static Handoff {
    // SAFETY: written once in `limine_prepare`, before anything else ran.
    unsafe { &*HANDOFF.0.get() }
}

/// The framebuffer the loader set up (physical address), if any: for the
/// framebuffer console.
pub fn framebuffer() -> Option<FbInfo> {
    handoff().snap.fb
}

/// GPT GUIDs of the disk and the partition Limine read the kernel from, zero on a disk without them. `None`: from no disk.
pub fn boot_partition() -> Option<([u8; 16], [u8; 16])> {
    handoff().snap.boot_part
}

/// The `[LIMINE]` boot-log lines: what was loaded where, and the answers the
/// platform code does not read itself (framebuffer, SMBIOS, the loader's
/// view of the CPUs).
pub fn log_boot_info() {
    use azos_records::{kprintln, kwarn};
    let h = handoff();
    let s = &h.snap;
    if azos_limits::KASLR_PRINT_SLIDE {
        kprintln!("[LIMINE] base revision {} (asked {}), HHDM {:#x}", s.loaded_revision, lm::BASE_REVISION, s.hhdm);
        kprintln!("[LIMINE] image linked at {:#x}, loaded at {:#x} (slide {:#x}), running in place: no copy",
                  addr_of!(_text_start) as u64, s.image_phys, azos_arch::mmu::image_slide());
    } else {
        kprintln!("[LIMINE] base revision {} (asked {})", s.loaded_revision, lm::BASE_REVISION);
        kprintln!("[LIMINE] image linked at a slid address, running in place: no copy");
    }
    if h.e820_dropped != 0 {
        kwarn!("[LIMINE] {} memory-map entries did not fit the platform's {}", h.e820_dropped, MAX_MEM_ENTRIES);
    }
    match s.fb {
        Some(f) => kprintln!(
            "[LIMINE] framebuffer {}x{}x{} pitch {} at {:#x} (r{}<<{} g{}<<{} b{}<<{}), {} reported",
            f.width, f.height, f.bpp, f.pitch, f.phys, f.red_size, f.red_shift, f.green_size,
            f.green_shift, f.blue_size, f.blue_shift, s.fb_count),
        None => match s.fb_error {
            Some(why) => kwarn!("[LIMINE] framebuffer dropped: {}", why),
            None => kprintln!("[LIMINE] no framebuffer"),
        },
    }
    if s.smbios32 != 0 || s.smbios64 != 0 {
        kprintln!("[LIMINE] SMBIOS entry points 32-bit {:#x}, 64-bit {:#x}", s.smbios32, s.smbios64);
    }
    match (&s.smp, s.smp_error) {
        (Some(m), _) => {
            kprintln!("[LIMINE] SMP: {} CPU(s), BSP APIC id {}, x2APIC {}", m.count, m.bsp_lapic_id, m.x2apic);
            for (i, id) in m.listed().iter().enumerate() {
                kprintln!("[LIMINE]   cpu {} APIC id {}", i, id);
            }
            if m.over_limit() != 0 {
                kwarn!("[LIMINE] {} CPU(s) past NR_CPUS={} not listed", m.over_limit(), lm::MAX_CPUS);
            }
        }
        (None, Some(why)) => kwarn!("[LIMINE] SMP response dropped: {}", why),
        (None, None) => kprintln!("[LIMINE] no SMP response"),
    }
    match (&s.efi_seed, s.efi_seed_error) {
        (Some(e), _) => kprintln!("[LIMINE] EFI random-seed table: {} bytes taken, {} wiped", e.len, e.wipe_len),
        (None, Some(why)) => kwarn!("[LIMINE] EFI system table dropped: {}", why),
        (None, None) => {}
    }
    match s.module_error {
        Some(why) => kwarn!("[LIMINE] module response dropped: {}", why),
        None => {
            for &(pa, size) in s.modules() {
                kprintln!("[LIMINE] module at {:#x}, {} bytes", pa, size);
            }
            if s.modules_dropped != 0 {
                kwarn!("[LIMINE] {} module(s) past the {} kept were ignored", s.modules_dropped, MAX_MODULES);
            }
        }
    }
}
