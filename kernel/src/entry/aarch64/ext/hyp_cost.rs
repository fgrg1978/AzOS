// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each lane is timed twice, before the image lock and after the last lock. The path is the same, so the difference is what the monitor puts on it. A hosted image locks nothing, so the pair is the control.
//! A lane that does not apply prints no number. Line shape: `[HYP] cost: <lane>: <ops> ops, <before> ticks before, <after> ticks after`, plus `, <n> entries` in a split image: the monitor entries the `after` run caused.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_records::kprintln;

const OPS: u64 = 256;
const WARMUP: u64 = 8;

#[repr(C, align(4096))]
struct Page([u8; 4096]);
static mut SCRATCH: Page = Page([0; 4096]);

const LANES: usize = 5;
const NAMES: [&str; LANES] = ["hvc-null", "psci-version", "pt-map-unmap", "pt-set", "text-patch"];
/// `u64::MAX` when the lane did not run.
static BEFORE: [AtomicU64; LANES] = [const { AtomicU64::new(u64::MAX) }; LANES];
static TTBR0_BEFORE: AtomicU64 = AtomicU64::new(u64::MAX);

/// `split` is the resident monitor (`CALL_PROBE`), `hosted` the stub (`HVC_PROBE`), `none` no EL2.
fn hvc_op() -> (&'static str, Option<fn()>) {
    #[cfg(feature = "hyp-monitor")]
    if super::hyp_monitor::null_call() {
        return ("split", Some(|| { super::hyp_monitor::null_call(); }));
    }
    #[cfg(feature = "hv")]
    if azos_arch::ext::hv::probe().is_some() {
        return ("hosted", Some(|| { azos_arch::ext::hv::probe(); }));
    }
    ("none", None)
}

fn mode() -> &'static str {
    hvc_op().0
}

type Measurement = (u64, Served);

fn timed(count_entries: bool, mut op: impl FnMut()) -> Measurement {
    for _ in 0..WARMUP {
        op();
    }
    served(count_entries, || {
        let t0 = azos_time::now();
        for _ in 0..OPS {
            op();
        }
        azos_time::now() - t0
    })
}

/// `locked`: the pool is the monitor's.
fn lane(i: usize, locked: bool) -> Option<Measurement> {
    match i {
        0 => hvc_op().1.map(|op| timed(locked, op)),
        1 => Some(timed(locked, || {
            core::hint::black_box(azos_arch::firmware::features(azos_arch::firmware::PSCI_VERSION));
        })),
        2 => {
            let kpt = azos_mm::vmm::kernel_pagetable();
            let va = azos_mm::kstack::first_guard() & !(azos_arch::PAGE_SIZE - 1);
            let pa = azos_mm::addr::virt_to_phys(core::ptr::addr_of!(SCRATCH) as usize);
            let mut failed = false;
            let ticks = timed(locked, || {
                failed |= azos_arch::ext::boot_checks::temporary_mapping(
                    azos_mm::vmm::map(kpt, va, pa, azos_arch_api::PagePerms::KERNEL_RW),
                    || (),
                    || azos_mm::vmm::unmap_kernel(kpt, va),
                ).is_err();
            });
            (!failed).then_some(ticks)
        }
        3 => pt_set_lane(locked),
        _ => {
            if !azos_trace::STATIC_KEYS {
                return None;
            }
            let prev = azos_ipc::trace::set_mask(azos_trace::mask());
            let ticks = timed(locked, || { azos_ipc::trace::set_mask(azos_trace::mask() ^ 1); });
            azos_ipc::trace::set_mask(prev);
            Some(ticks)
        }
    }
}

/// Through the monitor once the pool is its. A plain store before that.
fn pt_set_lane(locked: bool) -> Option<Measurement> {
    use azos_arch::mmu::pte_fmt::{AF, PXN, UXN};
    let root = azos_mm::vmm::kernel_pagetable();
    let slot_at = |i: usize| azos_mm::addr::phys_to_virt(root + i * 8) as *mut u64;
    // SAFETY: the root is mapped through the direct map; the read is of a table word.
    let free = (0..512).find(|&i| unsafe { core::ptr::read_volatile(slot_at(i)) } == 0)?;
    // A 1 GiB block of memory the kernel does not use, valid and inner-shareable, never executable.
    let word = 1u64 << 32 | 1 | AF | 0b11 << 8 | 1 << 2 | PXN | UXN;
    let failed = core::cell::Cell::new(false);
    let ticks = timed(locked, || {
        #[cfg(feature = "hyp-monitor")]
        if locked {
            let entry = root + free * 8;
            failed.set(failed.get() | super::hyp_monitor::pt_set(entry, 0, word, 2).is_err());
            failed.set(failed.get() | super::hyp_monitor::pt_set(entry, word, 0, 2).is_err());
            return;
        }
        // SAFETY: a free slot of the root, before the pool is the monitor's (or in an image with no monitor).
        unsafe {
            core::ptr::write_volatile(slot_at(free), word);
            core::ptr::write_volatile(slot_at(free), 0);
        }
    });
    // A walk may have cached the block while it was valid; the slot is free again.
    azos_arch::sysregs::tlbi_vmalle1is();
    (!failed.get()).then_some(ticks)
}

/// Writes of this PE's `TTBR0_EL1` with the value it holds, each with a local TLB flush.
fn ttbr0_ticks(locked: bool) -> Measurement {
    let root = azos_arch::sysregs::read_ttbr0_el1() as usize;
    timed(locked, || azos_arch::sysregs::install_ttbr0_flush_local(root))
}

pub(crate) fn before_lock() {
    for i in 0..LANES {
        if let Some((t, _)) = lane(i, false) {
            BEFORE[i].store(t, Ordering::Relaxed);
        }
    }
    TTBR0_BEFORE.store(ttbr0_ticks(false).0, Ordering::Relaxed);
}

/// Monitor entries a measured `after` lane caused, printed only for a split image. `Unavailable`: the monitor keeps no count, and the line says so for the judge to fail on.
enum Served {
    Hosted,
    Count(u64),
    Unavailable,
}

impl core::fmt::Display for Served {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Served::Hosted => Ok(()),
            Served::Count(n) => write!(f, ", {} entries", n),
            Served::Unavailable => write!(f, ", entries unavailable"),
        }
    }
}

fn entries_now() -> Option<u64> {
    #[cfg(feature = "hyp-monitor")]
    return super::hyp_monitor::entries();
    #[cfg(not(feature = "hyp-monitor"))]
    None
}

/// `run`'s monitor entries, counted outside its timed closure; the closing probe's own entry is not the lane's.
fn served<T>(split: bool, run: impl FnOnce() -> T) -> (T, Served) {
    let first = split.then(entries_now);
    let out = run();
    let entries = match first {
        None => Served::Hosted,
        Some(first) => match (first, entries_now()) {
            (Some(f), Some(l)) => l.checked_sub(f).and_then(|n| n.checked_sub(1))
                .map_or(Served::Unavailable, Served::Count),
            _ => Served::Unavailable,
        },
    };
    (out, entries)
}

fn ttbr0_after_lock(split: bool) {
    let (after, entries) = ttbr0_ticks(split);
    kprintln!("[HYP] cost: ttbr0-write: {} ops, {} ticks before, {} ticks after{}", OPS, TTBR0_BEFORE.load(Ordering::Relaxed), after, entries);
}

#[cfg(feature = "hyp-pin-off-canary")]
pub(super) fn ttbr0_canary() {
    kprintln!("[HYP] cost: mode split");
    kprintln!("[HYP] cost: timebase {} Hz", azos_time::freq());
    ttbr0_after_lock(true);
    kprintln!("[HYP] cost: done");
}

pub(crate) fn after_lock() {
    let mode = mode();
    let split = mode == "split";
    kprintln!("[HYP] cost: mode {}", mode);
    kprintln!("[HYP] cost: timebase {} Hz", azos_time::freq());
    for i in 0..LANES {
        let before = BEFORE[i].load(Ordering::Relaxed);
        match (before != u64::MAX).then(|| lane(i, split)).flatten() {
            Some((after, entries)) => kprintln!("[HYP] cost: {}: {} ops, {} ticks before, {} ticks after{}", NAMES[i], OPS, before, after, entries),
            None => kprintln!("[HYP] cost: {}: no number", NAMES[i]),
        }
    }
    ttbr0_after_lock(split);
    kprintln!("[HYP] cost: done");
}

/// From `CPU_ON` of the secondaries to the first one's publish of online.
pub(crate) fn cpu_on_online(ticks: u64) {
    kprintln!("[HYP] cost: cpu-on-online: 1 ops, {} ticks", ticks);
}
