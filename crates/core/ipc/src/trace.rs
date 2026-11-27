// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Shared-memory region and legacy entry points for the kernel tracer.

use crate::memobj::{self, MemPerms, MemSpec};
use core::sync::atomic::{AtomicU32, Ordering};

const _: () = assert!(azos_trace::MAX_CPUS == azos_sync::isr_depth::MAX_HARTS);

pub const TRACE_IRQ: u8 = 1;
pub const TRACE_SCHED: u8 = 2;
pub const TRACE_SYSCALL: u8 = 3;
/// Page fault: `[addr, cause, tid, 0]`.
pub const TRACE_FAULT: u8 = 6;
/// Signal delivered to a Linux task: `[tid, signo, sender, action]`.
pub const TRACE_SIGNAL: u8 = 9;

/// `d1` of a [`TRACE_SYSCALL`] event that records a seccomp denial.
pub const TRACE_SYSCALL_DENIED: u32 = 0xDEAD;

/// Packed `Cap<Shm>` reference, `u32::MAX` until the region exists.
static REGION_REF: AtomicU32 = AtomicU32::new(u32::MAX);
static REGION_PAGES: AtomicU32 = AtomicU32::new(0);

/// Create the region for `ncpu` CPUs before any secondary runs.
/// `ts_hz` is the vDSO timebase. Rings shrink until they fit one region.
pub fn init(ncpu: usize, ts_hz: u64, text: (usize, usize)) {
    if !azos_trace::ENABLED {
        return;
    }
    let ncpu = ncpu.clamp(1, azos_trace::MAX_CPUS) as u32;
    let page = azos_arch::PAGE_SIZE;
    let cap_bytes = memobj::MAX_MEMOBJ_PAGES * page;
    let mut entries = azos_trace::RING_ENTRIES;
    while entries > 64 && azos_rings::region::trace::region_bytes(ncpu, entries) > cap_bytes {
        entries /= 2;
    }
    if entries != azos_trace::RING_ENTRIES {
        azos_records::kwarn!(
            "[TRACE] {} CPUs x {} records do not fit one {} KiB region: {} records per CPU",
            ncpu, azos_trace::RING_ENTRIES, cap_bytes / 1024, entries
        );
    }
    let bytes = azos_rings::region::trace::region_bytes(ncpu, entries);
    let pages = bytes.div_ceil(page);
    let Some((region, phys)) = memobj::memobj_create_kernel(pages, &MemSpec::contig(MemPerms::ReadWrite, false)) else {
        azos_records::kerr!("[TRACE] no region ({} pages): the tracer stays off", pages);
        return;
    };
    let base = azos_mm::addr::phys_to_virt(phys);
    azos_trace::install(base, ncpu, entries, ts_hz);
    REGION_PAGES.store(pages as u32, Ordering::Relaxed);
    REGION_REF.store(region, Ordering::Release);
    if azos_trace::STATIC_KEYS {
        keys_init(text);
    }
    azos_records::kprintln!(
        "[TRACE] tracer on: {} CPUs x {} records ({} KiB), classes {:#x}, mask {:#x}, {}, timestamps {}",
        ncpu, entries, pages * page / 1024, azos_trace::CLASSES, azos_trace::mask(),
        if azos_trace::OVERWRITE { "overwrite" } else { "drop newest" },
        if azos_trace::TS_IS_CYCLES { "cycles" } else { "timebase" },
    );
}

/// Packed pool reference and size in bytes, once the region exists.
pub fn region_ref() -> Option<(u32, usize)> {
    let r = REGION_REF.load(Ordering::Acquire);
    (r != u32::MAX).then(|| (r, REGION_PAGES.load(Ordering::Relaxed) as usize * azos_arch::PAGE_SIZE))
}

/// AQ8 event. A category with no trace class is ignored.
#[inline]
pub fn trace_event(category: u8, d0: u32, d1: u32, d2: u32, d3: u32) {
    match category {
        TRACE_SYSCALL if azos_trace::syscall_on() => {
            let tid = azos_sched::current_task_tid();
            if d1 == TRACE_SYSCALL_DENIED {
                azos_trace::raw::sys_deny(d0, tid);
            } else {
                azos_trace::raw::sys_enter(d0, tid, d1 as u64, d2 as u64);
            }
        }
        TRACE_SIGNAL => azos_trace::proc_signal(d0, d1, d2, d3),
        TRACE_IRQ => azos_trace::irq_entry(d0),
        TRACE_SCHED => azos_trace::sched_switch(d0, d1, d2, d3),
        TRACE_FAULT => azos_trace::page_fault(d0 as u64, d1, d2),
        _ => {}
    }
}

/// Last `last_n` records per CPU, from the kernel's view of each ring.
pub fn trace_dump(last_n: usize) {
    let region = if azos_trace::ENABLED { azos_trace::region() } else { None };
    let Some((_, ncpu, entries)) = region else {
        azos_records::kconsoleln!("[TRACE] no trace rings (KTRACE off, or no region)");
        return;
    };
    let n = (last_n as u32).min(entries);
    azos_records::kconsoleln!("[TRACE] last {} records per CPU, mask {:#x}", n, azos_trace::mask());
    for cpu in 0..ncpu as usize {
        let (written, drops) = azos_trace::cpu_stats(cpu);
        azos_records::kconsoleln!("[TRACE] cpu{}: {} written, {} dropped", cpu, written, drops);
        azos_trace::for_each_recent(cpu, n, |r| {
            azos_records::kconsoleln!(
                "  t={} cpu={} {} [{:#x}, {:#x}, {:#x}, {:#x}]",
                r.ts, r.cpu, azos_abi::trace::trace_event_name(r.event),
                r.args[0], r.args[1], r.args[2], r.args[3],
            );
        });
    }
}

pub fn trace_total() -> u32 {
    let ncpu = azos_trace::region().map(|(_, n, _)| n).unwrap_or(0) as usize;
    (0..ncpu).map(|c| azos_trace::cpu_stats(c).0).fold(0u32, u32::wrapping_add)
}

// Mask first, then the site text: a branch re-tests the mask, a nop does not.

/// Serialises mask changes with their text rewrites.
static KEYS: azos_sync::SpinLock<()> = azos_sync::SpinLock::new(());

/// Word at `site`, read through the site's own read-execute mapping.
fn site_word(s: &azos_trace::jump::KeySite) -> u32 {
    // SAFETY: a site address from the linked table, inside the kernel text,
    // which is readable.
    unsafe { core::ptr::read_volatile(s.site as usize as *const u32) }
}

/// Five bytes of an x86_64 site (`KIND_X86_JMP`, any alignment).
fn site_bytes(s: &azos_trace::jump::KeySite) -> [u8; 5] {
    let mut b = [0u8; 5];
    for (i, o) in b.iter_mut().enumerate() {
        // SAFETY: as `site_word`; the five bytes are the site's instruction.
        *o = unsafe { core::ptr::read_volatile((s.site as usize as *const u8).add(i)) };
    }
    b
}

fn site_state(s: &azos_trace::jump::KeySite) -> Result<bool, azos_trace::jump::SiteError> {
    if s.kind == azos_trace::jump::KIND_X86_JMP {
        s.x86_state(&site_bytes(s))
    } else {
        s.state(site_word(s))
    }
}

/// Rewrite sites in `classes` to the mask (branch on, nop off). `(rewritten, refused)`.
/// One batch per [`KEYS`] hold, re-reading the mask. An x86 site is its own `int3` sequence.
fn apply(classes: u32) -> (usize, usize) {
    use azos_trace::jump::{KeySite, KIND_X86_JMP};
    const BATCH: usize = azos_limits::KTRACE_KEY_BATCH as usize;
    let sites = azos_trace::key_sites();
    let (mut i, mut done, mut refused) = (0usize, 0usize, 0usize);
    while i < sites.len() {
        let mut batch: [(usize, u32); BATCH] = [(0, 0); BATCH];
        let mut n = 0usize;
        let mut x86_refused = None;
        let _g = azos_mm::text_poke::lock_text(&KEYS);
        let mask = azos_trace::mask();
        while i < sites.len() && n < BATCH {
            let s: &KeySite = &sites[i];
            i += 1;
            if s.key >= 32 || classes & (1 << s.key) == 0 {
                continue;
            }
            let on = mask & (1 << s.key) != 0;
            if s.kind == KIND_X86_JMP {
                let cur = site_bytes(s);
                let new = match (s.x86_state(&cur), s.x86_bytes(on)) {
                    (Ok(c), Ok(_)) if c == on => continue,
                    (Ok(_), Ok(w)) => w,
                    _ => {
                        refused += 1;
                        continue;
                    }
                };
                match azos_mm::text_poke::write_bp5(s.site as usize, &cur, &new) {
                    Ok(()) => done += 1,
                    Err(e) => {
                        refused += 1;
                        x86_refused = Some(e);
                    }
                }
                break;
            }
            let (cur, want) = match (s.state(site_word(s)), s.word(on)) {
                (Ok(cur), Ok(w)) => (cur, w),
                _ => {
                    refused += 1;
                    continue;
                }
            };
            if cur == on {
                continue;
            }
            batch[n] = (s.site as usize, want);
            n += 1;
        }
        // An x86_64 site is the only kind of its kernel, so no word batch is pending beside it.
        if let Some(e) = x86_refused {
            drop(_g);
            azos_records::kerr!("[TRACE] static keys: text write refused ({:?})", e);
            continue;
        }
        if n == 0 {
            continue;
        }
        #[cfg(feature = "text-poke-wx-canary")]
        {
            // Gate canary: the write through the EXECUTABLE mapping, which
            // W^X must refuse with a store fault.
            azos_records::kprintln!(
                "[TRACE] static-key W^X canary: writing {:#x} through the executable mapping", batch[0].0);
            // SAFETY: none; this is the fault the canary exists to take.
            unsafe { core::ptr::write_volatile(batch[0].0 as *mut u32, batch[0].1) };
        }
        match azos_mm::text_poke::write_words(&batch[..n]) {
            Ok(k) => done += k,
            Err(e) => {
                refused += n;
                drop(_g);
                azos_records::kerr!("[TRACE] static keys: text write refused ({:?})", e);
            }
        }
    }
    (done, refused)
}

fn keys_init(text: (usize, usize)) {
    // Keys >= 32 are other boot-once sites (aarch64 PAN, `azos_trace::jump::KEY_A64_PAN`).
    let sites = || azos_trace::key_sites().iter().filter(|s| s.key < 32);
    let Some(alias) = azos_mm::text_poke::init(text.0, text.1) else {
        azos_records::kwarn!(
            "[TRACE] static keys: no text alias, {} sites stay branches (the mask test)", sites().count());
        return;
    };
    let (done, refused) = apply(azos_trace::CLASSES);
    // Census stays outside KEYS: it only reports, and a walk per site is a long hold.
    let (mut nop, mut branch, mut rx) = (0, 0, 0);
    for s in sites() {
        match site_state(s) {
            Ok(true) => branch += 1,
            Ok(false) => nop += 1,
            Err(_) => {}
        }
        if azos_mm::text_poke::text_is_rx(s.site as usize).is_ok() {
            rx += 1;
        }
    }
    azos_records::kprintln!(
        "[TRACE] static keys: {} sites, {} rewritten, {} refused; now {} nop, {} branch; text RX at {}/{} sites; alias {:#x} mapped={}",
        sites().count(), done, refused, nop, branch, rx, sites().count(), alias,
        azos_mm::text_poke::alias_mapped(),
    );
}

/// Set the class mask and rewrite sites whose class changed. Returns the previous mask.
pub fn set_mask(m: u32) -> u32 {
    if !azos_trace::STATIC_KEYS {
        return azos_trace::set_mask(m);
    }
    // Mask under KEYS first. [`apply`] re-reads it under each batch.
    let (prev, now) = {
        let _g = azos_mm::text_poke::lock_text(&KEYS);
        let prev = azos_trace::set_mask(m);
        (prev, azos_trace::mask())
    };
    if azos_mm::text_poke::alias().is_some() && prev != now {
        apply(prev ^ now);
    }
    prev
}
