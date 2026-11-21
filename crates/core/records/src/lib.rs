// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel record rings (log, decisions, telemetry, security), one per source.
//!
//! Until [`attach`] they live in `.bss` (no page allocator yet). `attach`
//! copies them into a kernel-owned object ring 3 maps read-only, keeping each
//! sequence number. With `KLOG` off that early region is the sink.
//!
//! With `DECISD_SEAL_MARK` or `AUDIT` the security ring is its own page-aligned
//! segment ([`SECURITY_SEGMENT`]) and can be granted alone.

#![no_std]

pub mod log;

use azos_rings::region::record::{self as rec, Layout, Ring, RingSpec, Writer, ENV_BYTES};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicPtr, Ordering};

pub use azos_rings::region::record::{
    self as record, Head, FLAG_CLOCK_UNCALIBRATED, Payload, CLOCK_TIMEBASE, SOURCE_DECISION, SOURCE_KLOG, SOURCE_SECURITY, SOURCE_TELEMETRY,
};

/// Kernel log records exist (Kconfig `KLOG`); the shared region exists then.
pub const KLOG: bool = azos_limits::KLOG;
/// The decision records keep a ring (Kconfig `DECISION_RECORDS_DEV`).
pub const DECISIONS: bool = azos_limits::DECISION_RECORDS_DEV;
/// The security records keep a ring (Kconfig `SEC_LOG`, which needs `KLOG`).
pub const SECURITY: bool = azos_limits::SEC_LOG && KLOG;

/// Payload bytes of a kernel log record (`azos_console::klog::wire`'s layout).
pub const KLOG_PAYLOAD: usize = 288;
/// Payload bytes of a decision record (`azos_decision`'s layout).
pub const DECISION_PAYLOAD: usize = 32;
/// Payload bytes of a telemetry record (20-byte event, padded to 8).
pub const TELEMETRY_PAYLOAD: usize = 24;
/// The telemetry ring's depth (Kconfig `TELEMETRY_RING_ENTRIES`).
pub const TELEMETRY_ENTRIES: usize = azos_limits::TELEMETRY_RING_ENTRIES as usize;
/// Payload bytes of a security record (`azos_seclog`'s layout).
pub const SECURITY_PAYLOAD: usize = azos_seclog::PAYLOAD;
/// The security ring's depth (Kconfig `SEC_LOG_ENTRIES`).
pub const SECURITY_ENTRIES: usize = azos_limits::SEC_LOG_ENTRIES as usize;

/// Decision-ring depth: `DECISION_RECORDS_ENTRIES` rounded up to a power of two.
pub const DECISION_ENTRIES: usize = (azos_limits::DECISION_RECORDS_ENTRIES as usize).next_power_of_two();

const fn ring(source: u8, payload: usize, entries: usize) -> RingSpec {
    let format = if source == SOURCE_SECURITY { azos_seclog::VERSION } else { 0 };
    RingSpec { source, format, slot_bytes: (ENV_BYTES + payload) as u32, entries: entries as u32 }
}

const MAX: usize = 4;

const fn layout(early: bool) -> ([RingSpec; MAX], usize) {
    let mut r = [ring(0, 8, 1); MAX];
    let mut n = 0;
    if KLOG {
        let e = if early { azos_limits::KLOG_EARLY_ENTRIES } else { azos_limits::KLOG_ENTRIES };
        r[n] = ring(SOURCE_KLOG, KLOG_PAYLOAD, e as usize);
        n += 1;
    }
    if DECISIONS {
        r[n] = ring(SOURCE_DECISION, DECISION_PAYLOAD, DECISION_ENTRIES);
        n += 1;
    }
    if KLOG && !early {
        r[n] = ring(SOURCE_TELEMETRY, TELEMETRY_PAYLOAD, TELEMETRY_ENTRIES);
        n += 1;
    }
    if SECURITY {
        r[n] = ring(SOURCE_SECURITY, SECURITY_PAYLOAD, SECURITY_ENTRIES);
        n += 1;
    }
    (r, n)
}

const EARLY_L: ([RingSpec; MAX], usize) = layout(true);
const FULL_L: ([RingSpec; MAX], usize) = layout(false);
/// The rings of the `.bss` region, in order.
pub const EARLY_RINGS: &[RingSpec] = EARLY_L.0.split_at(EARLY_L.1).0;
/// The rings of the shared region, in order.
pub const RINGS: &[RingSpec] = FULL_L.0.split_at(FULL_L.1).0;

/// Page size: the grain a segment of the region is granted in.
pub const PAGE_BYTES: usize = 1 << azos_limits::PAGE_SHIFT;

/// The security ring is its own segment (`DECISD_SEAL_MARK` or `AUDIT`).
pub const SECURITY_SEGMENT: bool = SECURITY && (azos_limits::DECISD_SEAL_MARK || azos_limits::AUDIT);

pub const LAYOUT: Layout<'static> =
    Layout { rings: RINGS, tail: if SECURITY_SEGMENT { RINGS.len() - 1 } else { RINGS.len() }, align: PAGE_BYTES };

const _: () = assert!(
    !SECURITY_SEGMENT || RINGS[RINGS.len() - 1].source == SOURCE_SECURITY,
    "the security ring is the shared region's last"
);

/// Byte offset of the security segment (a page multiple). 0 without the segment.
pub const SECURITY_SEGMENT_AT: usize = if SECURITY_SEGMENT { LAYOUT.tail_offset() } else { 0 };
pub const SECURITY_SEGMENT_PAGES: usize =
    if SECURITY_SEGMENT { (LAYOUT.bytes() - SECURITY_SEGMENT_AT).div_ceil(PAGE_BYTES) } else { 0 };

const _: () = {
    let mut i = 0;
    while i < RINGS.len() {
        assert!(RINGS[i].entries.is_power_of_two(), "KLOG_ENTRIES, DECISION_RECORDS_ENTRIES, TELEMETRY_RING_ENTRIES and SEC_LOG_ENTRIES must be powers of two");
        i += 1;
    }
    i = 0;
    while i < EARLY_RINGS.len() {
        assert!(EARLY_RINGS[i].entries.is_power_of_two(), "KLOG_EARLY_ENTRIES must be a power of two");
        i += 1;
    }
};

pub const REGION_BYTES: usize = LAYOUT.bytes();
const EARLY_BYTES: usize = if RINGS.is_empty() { 0 } else { rec::region_bytes(EARLY_RINGS) };

const fn index(rings: &[RingSpec], source: u8) -> Option<usize> {
    let mut i = 0;
    while i < rings.len() {
        if rings[i].source == source {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[repr(C, align(64))]
struct Early(UnsafeCell<[u8; EARLY_BYTES]>);

// SAFETY: every access is through the record protocol's atomics.
unsafe impl Sync for Early {}

/// The early region: its header built at compile time, its slots zero.
static EARLY: Early = Early(UnsafeCell::new(early_image()));

const fn early_image() -> [u8; EARLY_BYTES] {
    let mut img = [0u8; EARLY_BYTES];
    if EARLY_BYTES != 0 {
        let h = rec::header(EARLY_RINGS, 0);
        let mut i = 0;
        while i < rec::HDR_BYTES {
            img[i] = h[i];
            i += 1;
        }
    }
    img
}

/// The shared region once [`attach`]ed; null before.
static CURRENT: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());

/// Source ids a ring can have (`SOURCE_*` are 1..).
const SOURCES: usize = 5;

const fn spec_of(rings: &[RingSpec], source: u8) -> Option<RingSpec> {
    match index(rings, source) {
        Some(i) => Some(rings[i]),
        None => None,
    }
}

/// Each source's ring: the early region until [`attach`]. Shared geometry is
/// a compile-time constant (one load, no select).
///
/// Relaxed: written by `attach` on the boot hart before any other hart starts.
/// Hart start (SBI HSM, PSCI CPU_ON, INIT-SIPI) orders those stores.
static BASES: [AtomicPtr<u8>; SOURCES] = {
    let mut b = [const { AtomicPtr::new(core::ptr::null_mut()) }; SOURCES];
    let mut i = 0;
    while i < EARLY_RINGS.len() {
        // SAFETY: the ring's offset inside the early region, by its layout.
        b[EARLY_RINGS[i].source as usize] =
            AtomicPtr::new(unsafe { (EARLY.0.get() as *mut u8).add(rec::ring_offset(EARLY_RINGS, i)) });
        i += 1;
    }
    b
};

const _: () = {
    let mut i = 0;
    while i < RINGS.len() {
        assert!((RINGS[i].source as usize) < SOURCES);
        assert!(RINGS[i].payload() <= rec::REPLAY_PAYLOAD_MAX, "a ring's payload must fit the handover's copy");
        i += 1;
    }
};

/// Where ring `S` is. The geometry is chosen at compile time when the regions agree.
#[inline(always)]
fn place_of<const S: u8>() -> Option<(*mut u8, RingSpec)> {
    let early = const { spec_of(EARLY_RINGS, S) };
    let full = const { spec_of(RINGS, S) };
    let spec = match (early, full) {
        (Some(e), Some(f)) if f.entries == e.entries => f,
        (_, Some(f)) if attached() => f,
        // A source with no early ring writes nothing before the handover.
        (Some(e), _) => e,
        (None, _) => return None,
    };
    let p = BASES[S as usize].load(Ordering::Relaxed);
    (!p.is_null()).then_some((p, spec))
}

#[inline(always)]
fn place(source: u8) -> Option<(*mut u8, RingSpec)> {
    match source {
        SOURCE_KLOG => place_of::<SOURCE_KLOG>(),
        SOURCE_DECISION => place_of::<SOURCE_DECISION>(),
        SOURCE_TELEMETRY => place_of::<SOURCE_TELEMETRY>(),
        SOURCE_SECURITY => place_of::<SOURCE_SECURITY>(),
        _ => None,
    }
}

/// The ring of `source`, to write; `None` when the build keeps none.
#[inline(always)]
pub fn writer(source: u8) -> Option<Writer> {
    // SAFETY: a ring of `spec` at its place; the kernel owns both regions.
    place(source).map(|(p, spec)| unsafe { Writer::at(p, spec) })
}

/// The ring of `source`, to read.
#[inline]
pub fn reader(source: u8) -> Option<Ring> {
    // SAFETY: as `writer`.
    place(source).map(|(p, spec)| unsafe { Ring::at(p, spec) })
}

/// Has the boot handed the records over to the shared region?
pub fn attached() -> bool {
    // Relaxed: see `BASES` for what orders it.
    !CURRENT.load(Ordering::Relaxed).is_null()
}

/// Records [`attach`] could not keep: the early ring had overwritten them, or the shared ring is smaller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Handover {
    pub klog_lost: u64,
    pub decisions_lost: u64,
    pub security_lost: u64,
}

/// Copy early records into `base` (zeroed, page-aligned, kernel-owned, never
/// freed) under their sequence numbers, then switch producers. `None` without
/// the kernel log, if `bytes` is short, or on the second call.
///
/// # Safety
/// Boot, once, interrupts masked, no other hart started, so no producer is
/// mid-store. `base` is unused.
pub unsafe fn attach(base: *mut u8, bytes: usize, ts_hz: u64) -> Option<Handover> {
    if !KLOG || bytes < REGION_BYTES || !CURRENT.load(Ordering::Relaxed).is_null() {
        return None;
    }
    let early = EARLY.0.get() as *mut u8;
    let mut h = Handover::default();
    // SAFETY: the caller's region, zeroed and ours; the early one is idle.
    unsafe { LAYOUT.format(base, ts_hz) };
    for (i, spec) in RINGS.iter().enumerate() {
        let Some(e) = index(EARLY_RINGS, spec.source) else { continue };
        // SAFETY: both rings lie inside their regions, by their layouts.
        let (from, to) = unsafe {
            (
                Ring::at(early.add(rec::ring_offset(EARLY_RINGS, e)), EARLY_RINGS[e]),
                Writer::at(base.add(LAYOUT.offset(i)), *spec),
            )
        };
        // SAFETY: the new ring is empty; nothing writes either meanwhile.
        unsafe { to.replay(&from) };
        // SAFETY: the ring just written.
        let kept = unsafe { Ring::at(base.add(LAYOUT.offset(i)), *spec) }.oldest();
        match spec.source {
            SOURCE_KLOG => h.klog_lost = kept,
            SOURCE_DECISION => h.decisions_lost = kept,
            SOURCE_SECURITY => h.security_lost = kept,
            _ => {}
        }
    }
    for (i, spec) in RINGS.iter().enumerate() {
        // SAFETY: the ring's offset inside the region just formatted.
        BASES[spec.source as usize].store(unsafe { base.add(LAYOUT.offset(i)) }, Ordering::Relaxed);
    }
    CURRENT.store(base, Ordering::Relaxed);
    Some(h)
}
