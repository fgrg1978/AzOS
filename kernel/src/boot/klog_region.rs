// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel-owned record rings (Kconfig `KLOG`), read-only for any mapper. The kernel writes them through its direct map.
//! With `DECISD_SEAL_MARK` or `AUDIT`, the security ring's pages are also `MemObj klog.sec` (`READ|MAP`): the same frames, so that reader gets none of the other records.
//! Created once the page allocator can, before any task is seeded. Earlier records sit in the `.bss` region and `attach` copies them over.

use azos_ipc::memobj::{memobj_create_kernel, MemPerms, MemSpec};

const _: () = assert!(
    azos_records::REGION_BYTES <= azos_mm::memobj::MAX_MEMOBJ_PAGES * azos_arch::PAGE_SIZE,
    "the record region (KLOG_ENTRIES x 320 + DECISION_RECORDS_ENTRIES x 64 + TELEMETRY_RING_ENTRIES x 56 bytes) must fit one memory object"
);

pub(crate) fn install() {
    if !azos_records::KLOG {
        return;
    }
    // The one minter of every kernel-owned region, installed here too so a build without the introspection or terminal regions has it.
    azos_ipc::cap_seed::set_shm_inspect_minter(azos_ipc::kregion::seed_mint_any);
    let pages = azos_records::REGION_BYTES.div_ceil(azos_arch::PAGE_SIZE);
    let Some((obj, phys)) = memobj_create_kernel(pages, &MemSpec::contig(MemPerms::ReadOnly, false)) else {
        azos_records::kwarn!("[KLOG] no memory for the record region ({} pages): the records stay in the early region", pages);
        return;
    };
    let base = azos_mm::addr::phys_to_virt(phys) as *mut u8;
    let h = {
        let _masked = HANDOVER.lock_irqsave();
        // SAFETY: a fresh, zeroed, page-aligned, kernel-owned object that is never freed; called once, on the boot hart, with interrupts masked, before the other harts start.
        unsafe { azos_records::attach(base, pages * azos_arch::PAGE_SIZE, azos_time::TIMER_FREQ) }
    };
    let Some(h) = h else {
        azos_records::kwarn!("[KLOG] the record region did not take over from the early one");
        return;
    };
    azos_ipc::kregion::publish(azos_ipc::kregion::Region::KlogRing, obj);
    azos_records::kprintln!(
        "[KLOG] record region {} KiB, granted as MemObj klog.ring: kernel log {} records ({} lost before the handover), decisions {} lost, telemetry {} records",
        pages * azos_arch::PAGE_SIZE / 1024, ring_entries(azos_records::SOURCE_KLOG), h.klog_lost, h.decisions_lost,
        ring_entries(azos_records::SOURCE_TELEMETRY)
    );
    // After the line above, which the read-back row looks for.
    azos_console::klog::arm_stale_canary();
    if azos_records::SECURITY {
        azos_records::kprintln!(
            "[KLOG] security ring {} records ({} lost before the handover)",
            ring_entries(azos_records::SOURCE_SECURITY), h.security_lost
        );
        install_ack();
        install_sec(obj);
    }
    if canary!("record-telemetry-event") {
        azos_actuation::logger::log_mode_change(0, 1);
    }
}

/// `logd`'s page (`MemObj klog.ack`, `READ|WRITE|MAP`, its row only): which security records it lost, for the sealer's chain. A page of its own so the region stays read-only.
fn install_ack() {
    let Some((obj, phys)) = memobj_create_kernel(1, &MemSpec::contig(MemPerms::ReadWrite, false)) else {
        azos_records::kwarn!("[KLOG] no memory for logd's page: the sink's losses go undeclared");
        return;
    };
    // SAFETY: a fresh, zeroed, page-aligned kernel-owned page that is never freed. Every field is an atomic, so the sink's write is a value the sealer reads, never an access it makes.
    let page = unsafe { &*(azos_mm::addr::phys_to_virt(phys) as *const azos_seclog::ack::Page) };
    crate::boot::seclog::install_sink(page);
    azos_ipc::kregion::publish(azos_ipc::kregion::Region::KlogAck, obj);
    azos_records::kprintln!("[KLOG] logd's page, granted as MemObj klog.ack");
}

/// The security ring's segment as its own object (`MemObj klog.sec`), over `region`'s last pages.
fn install_sec(region: u32) {
    if !azos_records::SECURITY_SEGMENT {
        return;
    }
    const _: () = assert!(azos_records::PAGE_BYTES == azos_arch::PAGE_SIZE);
    let first = azos_records::SECURITY_SEGMENT_AT / azos_arch::PAGE_SIZE;
    let Some(obj) =
        azos_ipc::memobj::memobj_create_kernel_view(region, first, azos_records::SECURITY_SEGMENT_PAGES, MemPerms::ReadOnly)
    else {
        azos_records::kwarn!("[KLOG] no object for the security ring alone: klog.sec is not granted");
        return;
    };
    azos_ipc::kregion::publish(azos_ipc::kregion::Region::KlogSec, obj);
    azos_records::kprintln!(
        "[KLOG] security ring alone, granted as MemObj klog.sec: {} KiB from {} KiB in",
        azos_records::SECURITY_SEGMENT_PAGES * azos_arch::PAGE_SIZE / 1024, azos_records::SECURITY_SEGMENT_AT / 1024
    );
}

/// Held, with interrupts masked, across the handover.
static HANDOVER: azos_sync::SpinLock<()> = azos_sync::SpinLock::new(());

fn ring_entries(source: u8) -> u32 {
    azos_records::RINGS.iter().find(|r| r.source == source).map_or(0, |r| r.entries)
}
