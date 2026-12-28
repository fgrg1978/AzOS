// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the kernel gives the ring-3 ACPI service (Kconfig `X86_ACPI_SERVICE`): a copy of the AML tables, the firmware's own memory and the general-purpose
//! event registers, each under a name a row has to ask for. The kernel runs no AML and keeps what every AML must be kept from (`boot_hooks::FIRMWARE_WINDOWS`).

use core::sync::atomic::{AtomicU32, Ordering};

use azos_arch::firmware::acpi::SDT_HEADER_LEN;
use azos_arch::firmware::platform::platform;
use azos_arch::firmware::power::{self, Gpe};
use azos_arch::firmware::bootinfo;
use azos_devif::acpi_answers;
use azos_devif::acpi_tables::{self, Config, Events, Offer, CONFIGS_MAX, TABLES_MAX, WINDOWS_MAX};
use azos_drv_bus::hwbus::{self, Device};
use azos_records::{kprintln, kwarn};

const PAGE: usize = azos_arch::PAGE_SIZE;
/// Longer than this is no table.
const TABLE_MAX: usize = azos_mm::memobj::MAX_MEMOBJ_PAGES * PAGE;

/// The line the service waits on for events. 0 until the SCI is armed for them.
static LINE: AtomicU32 = AtomicU32::new(0);

/// A line of an IOAPIC, or a vector: a message's is its descriptor's number (`boot::line_handlers`).
fn taken(line: u32) -> bool {
    let vectors = azos_limits::X86_IRQ_VECTOR_BASE as u32..u32::from(azos_arch::irq::encode::SYSTEM_VECTOR_FLOOR);
    vectors.contains(&line) || azos_arch::irq::ioapic::has_gsi(line)
}

/// The event block the service may drive and the line it is told on. `None`: no service, no block, or the ports are past what ring 3 can be given.
pub(super) fn events() -> Option<(Gpe, u32)> {
    if !azos_limits::X86_ACPI_SERVICE {
        return None;
    }
    let gpe = Gpe::of(platform().acpi.fadt.as_ref()?)?;
    if u32::from(gpe.last()) >= azos_arch_api::ioport::PORTS {
        kwarn!("[ACPI] events at port {:#x} are past X86_IOPORT_BITMAP_PORTS: the service gets none", gpe.first);
        return None;
    }
    Some((gpe, azos_irq::user_irq::derive_line(taken)?))
}

/// [`events`] once the SCI is the kernel's.
pub(super) fn armed() -> Option<(Gpe, u32)> {
    match LINE.load(Ordering::Acquire) {
        0 => None,
        line => Some((Gpe::of(platform().acpi.fadt.as_ref()?)?, line)),
    }
}

/// The SCI is the kernel's and `line` is what the service hears of it.
pub(super) fn events_armed(line: u32) {
    LINE.store(line, Ordering::Release);
}

/// Name on the bus what the service's row may ask for, and publish the tables. After the SCI is armed and the PCI functions are found,
/// before any task is seeded.
pub(crate) fn install() {
    let armed = armed().filter(|(g, _)| {
        let taken = azos_arch::ioport::reserved(g.first, g.last());
        if let Some(port) = taken {
            kwarn!("[ACPI] the firmware puts its events over port {:#x}, which is the kernel's: the service gets none", port);
        }
        taken.is_none()
    });
    match armed {
        Some((g, line)) => crate::boot::hwbus::add(Device::acpi("gpe0", &[], line).with_io_bar(u64::from(g.first), 2 * u64::from(g.half))),
        // Nobody's by name, so nobody's by number.
        None => {
            LINE.store(0, Ordering::Release);
            if let Some((first, last)) = platform().acpi.fadt.and_then(|f| power::span(f.gpe[0])) {
                azos_arch::ioport::reserve(first, last);
            }
        }
    }
    if !azos_limits::X86_ACPI_SERVICE {
        return;
    }
    let mut windows = [(0u64, 0u64); WINDOWS_MAX];
    let n = nvs(&mut windows);
    if n != 0 {
        crate::boot::hwbus::add(Device::acpi("nvs", &windows[..n], 0));
    }
    let events = armed.map_or(Events::default(), |(g, line)| Events { first: g.first, half: g.half, line });
    let handle = hwbus::resolve("acpi:nvs").unwrap_or(0);
    let mut configs = [Config::default(); CONFIGS_MAX];
    let named = chipset_config(&mut configs);
    publish(Offer { events, nvs: (handle, &windows[..n]), configs: &configs[..named] });
    share_answers();
}

/// Where the service answers. Published even with nothing asked, for the row names it.
static ANSWERS: azos_sync::SpinLock<Option<acpi_answers::Page<'static>>> = azos_sync::SpinLock::new(None);

fn share_answers() {
    use azos_ipc::memobj::{memobj_create_kernel, MemPerms, MemSpec};
    let Some((obj, phys)) = memobj_create_kernel(1, &MemSpec::contig(MemPerms::ReadWrite, false)) else {
        kwarn!("[ACPI] no memory for the service's answers: the firmware is asked nothing");
        return;
    };
    // SAFETY: a fresh, zeroed, page-aligned kernel page that is never freed. Every word is an atomic, so what the service writes is a value read here, never an access made.
    let page = acpi_answers::Page::over(unsafe { &*(azos_mm::addr::phys_to_virt(phys) as *const [AtomicU32; acpi_answers::WORDS]) });
    #[cfg(feature = "pci")]
    if crate::boot::pci_errors::watching() {
        page.ask_errors();
    }
    *ANSWERS.lock() = Some(page);
    azos_ipc::kregion::publish(azos_ipc::kregion::Region::AcpiAnswers, obj);
}

/// Is the service in this build to answer whose the errors of PCI Express are?
#[cfg(feature = "pci")]
pub(crate) fn errors_asked() -> bool {
    azos_limits::X86_ACPI_SERVICE && azos_limits::USERSPACE_ACPID && platform().acpi.fadt.is_some_and(|f| f.dsdt != 0)
}

#[cfg(feature = "pci")]
pub(crate) fn error_answers(out: &mut crate::boot::pci_errors::Answers) -> bool {
    use azos_pci::aer::Answer;
    let Some(page) = (*ANSWERS.lock()).filter(|p| p.finished()) else { return false };
    for (bus, a) in (0..=u8::MAX).zip(out.iter_mut()) {
        *a = page.errors_given(bus).map_or(Answer::None, |given| if given { Answer::Given } else { Answer::Kept });
    }
    true
}

/// The Hardware Error Source Table, whole. Empty when it is there and was not read.
#[cfg(feature = "pci")]
pub(crate) fn error_sources() -> Option<alloc::vec::Vec<u8>> {
    let &(_, pa, len) = platform().acpi.tables().iter().find(|t| &t.0 == b"HEST")?;
    let mut table = alloc::vec::Vec::new();
    let read = len as usize <= TABLE_MAX && table.try_reserve_exact(len as usize).is_ok() && {
        table.resize(len as usize, 0);
        copy(pa, &mut table)
    };
    if !read {
        kwarn!("[ACPI] the table of error sources was not read: PCI Express errors are left to the firmware");
        table.clear();
    }
    Some(table)
}

/// Name on the bus the configuration page of each function of the chipset that AML may read: `acpi:pci1f0` is device 0x1f, function 0.
#[cfg(feature = "pci")]
fn chipset_config(out: &mut [Config; CONFIGS_MAX]) -> usize {
    let ecam = platform().acpi.mcfg().iter().find(|m| m.segment == 0 && m.bus_start == 0 && m.base != 0);
    let Some(ecam) = ecam.filter(|_| azos_limits::X86_ACPI_PCI_CONFIG) else { return 0 };
    let (mut found, mut n, mut more) = ([azos_pci::Bdf::new(0, 0, 0); CONFIGS_MAX], 0, 0u32);
    let mut functions = [None; hwbus::MAX_DEVICES];
    hwbus::with(|b| {
        for (slot, (_, s)) in functions.iter_mut().zip(b.iter().filter(|(_, s)| s.dev.kind == hwbus::BusKind::Pci)) {
            *slot = Some((azos_pci::Bdf::new(s.dev.pci.bus, s.dev.pci.device, s.dev.pci.function), s.dev.pci.class));
        }
    });
    for (bdf, class) in functions.into_iter().flatten() {
        if !azos_pci::live_page_ok(&crate::boot::pci::RunningConfig, bdf, class) {
            continue;
        }
        match found.get_mut(n) {
            Some(f) => {
                *f = bdf;
                n += 1;
            }
            None => more += 1,
        }
    }
    if more != 0 {
        kwarn!("[ACPI] {} more function(s) of the chipset not named for the service", more);
    }
    let mut named = 0;
    for bdf in &found[..n] {
        let digit = |v: u8| b"0123456789abcdef"[usize::from(v & 15)];
        let name = [b'p', b'c', b'i', digit(bdf.device >> 4), digit(bdf.device), digit(bdf.function)];
        let Ok(name) = core::str::from_utf8(&name) else { continue };
        crate::boot::hwbus::add(Device::acpi_config(name, (azos_pci::ecam_address(ecam.base as usize, *bdf, 0) as u64, PAGE as u64)));
        let Some(handle) = hwbus::with(|b| b.find(&hwbus::Pattern::Acpi(name), 0)) else { continue };
        out[named] = Config { handle: handle.0, devfn: bdf.device << 3 | bdf.function };
        named += 1;
    }
    named
}

#[cfg(not(feature = "pci"))]
fn chipset_config(_: &mut [Config; CONFIGS_MAX]) -> usize {
    0
}

/// The firmware's memory AML may write, without a page the kernel reads or a wake from sleep trusts.
fn nvs(out: &mut [(u64, u64); WINDOWS_MAX]) -> usize {
    const KEPT: usize = 128;
    let p = platform();
    let Some(named) = p.acpi.kept() else {
        kwarn!("[ACPI] more tables or records than the kernel lists: the service gets no firmware memory");
        return 0;
    };
    let (mut keep, mut kept, mut n, mut left) = ([(0u64, 0u64); KEPT], 0, 0, 0u32);
    let mut add = |base: u64, size: u64| {
        if let Some(k) = keep.get_mut(kept) {
            *k = (base, size);
        }
        kept += 1;
    };
    p.for_each_boot_span(&mut add);
    p.acpi.for_each_core_block(|_, base, size| add(base, size));
    named.iter().for_each(|&(base, size)| add(base, size));
    if let Some(f) = p.acpi.fadt.as_ref() {
        f.facs.iter().filter(|&&pa| pa != 0).for_each(|&pa| add(pa, PAGE as u64));
    }
    if kept > KEPT {
        kwarn!("[ACPI] {} ranges to keep from AML, {} fit: the service gets no firmware memory", kept, KEPT);
        return 0;
    }
    bootinfo::for_each_nvs(p.memmap(), &keep[..kept], |base, size| match out.get_mut(n) {
        Some(w) => {
            *w = (base, size);
            n += 1;
        }
        None => left += 1,
    });
    if left != 0 {
        kwarn!("[ACPI] {} more ranges of firmware memory not given to the service", left);
    }
    n
}

fn publish(offer: Offer<'_>) {
    let p = platform();
    let dsdt = p.acpi.fadt.map_or(0, |f| f.dsdt);
    let Some(len) = table_len(dsdt, b"DSDT") else {
        // No AML on this machine: the service would only have its grants refused. Canary `canary=acpi-absent-starts`: it starts anyway.
        if !canary!("acpi-absent-starts") {
            crate::boot::leave_unneeded("[ACPI]", azos_topology::builder::TASK_ACPID_IMAGE, format_args!("the firmware gives no DSDT"));
        }
        return;
    };
    let (mut at, mut sizes, mut n, mut missing) = ([0u64; TABLES_MAX], [0usize; TABLES_MAX], 0, 0u32);
    let ssdts = p.acpi.tables().iter().filter(|t| &t.0 == b"SSDT").map(|&(_, pa, len)| (pa, len as usize));
    for (pa, len) in core::iter::once((dsdt, len)).chain(ssdts) {
        let fits = n < TABLES_MAX && acpi_tables::bytes(sizes[..n].iter().copied().chain([len])) <= TABLE_MAX;
        if !fits {
            missing += 1;
            continue;
        }
        (at[n], sizes[n]) = (pa, len);
        n += 1;
    }
    if n == 0 || at[0] != dsdt {
        kwarn!("[ACPI] the DSDT is {} bytes, past the largest memory object: the service has no tables", len);
        return;
    }
    let pages = acpi_tables::bytes(sizes[..n].iter().copied()).div_ceil(PAGE);
    use azos_ipc::memobj::{memobj_create_kernel, MemPerms, MemSpec};
    let Some((obj, phys)) = memobj_create_kernel(pages, &MemSpec::contig(MemPerms::ReadOnly, false)) else {
        kwarn!("[ACPI] no memory for {} pages of tables: the service has none", pages);
        return;
    };
    // SAFETY: a fresh, zeroed, page-aligned kernel object of `pages` pages that is never freed; nothing else refers to it until it is published below.
    let out = unsafe { core::slice::from_raw_parts_mut(azos_mm::addr::phys_to_virt(phys) as *mut u8, pages * PAGE) };
    if acpi_tables::write(out, offer, &sizes[..n], missing, |i, to| copy(at[i], to)).is_none() {
        kwarn!("[ACPI] the tables did not fit their own size: the service has none");
        return;
    }
    // The one minter of every kernel-owned region: a build without the log and the terminal regions has it from here.
    azos_ipc::cap_seed::set_shm_inspect_minter(azos_ipc::kregion::seed_mint_any);
    azos_ipc::kregion::publish(azos_ipc::kregion::Region::AcpiTables, obj);
    kprintln!("[ACPI] {} AML table(s), {} left out, {} KiB, granted as MemObj acpi.tables", n, missing, pages * PAGE / 1024);
}

/// Bytes of the table at `pa`. `None` unless its header names it.
fn table_len(pa: u64, signature: &[u8; 4]) -> Option<usize> {
    let mut head = [0u8; SDT_HEADER_LEN];
    if pa == 0 || !copy(pa, &mut head) || &head[..4] != signature {
        return None;
    }
    let len = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
    (len >= SDT_HEADER_LEN).then_some(len)
}

/// Copy firmware memory. It is a hole of the direct map: each page is mapped there, read-only, for the copy.
fn copy(pa: u64, to: &mut [u8]) -> bool {
    use azos_arch_api::PagePerms;
    let Some(end) = pa.checked_add(to.len() as u64).filter(|&e| e <= azos_arch::mmu::DIRECT_MAP_BYTES) else { return false };
    let kpt = azos_mm::vmm::kernel_pagetable();
    let (mut at, mut done) = (pa as usize, 0);
    while (at as u64) < end {
        let page = at & !(PAGE - 1);
        let n = (page + PAGE - at).min(to.len() - done);
        let va = azos_mm::addr::phys_to_virt(page);
        let hole = azos_mm::vmm::translate(kpt, va).is_none();
        if hole && azos_mm::vmm::map(kpt, va, page, PagePerms::KERNEL_RO).is_err() {
            return false;
        }
        // SAFETY: the page is mapped readable, now or before, and `to` is not in it: it is the kernel's own memory.
        unsafe { core::ptr::copy_nonoverlapping((va + (at - page)) as *const u8, to[done..].as_mut_ptr(), n) };
        if hole {
            azos_mm::vmm::unmap_kernel(kpt, va);
        }
        at += n;
        done += n;
    }
    true
}
