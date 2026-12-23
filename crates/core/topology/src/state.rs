// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One slot, set once at boot, immutable after [`init`] returns. The boot CPU writes it before the APs read.
//!
//! A boot step that acts on the topology takes an [`Installed`], which only an install makes: it cannot be called earlier.
//! Code that may be reached from anywhere asks [`get`]; a call before the install answers `None` and is kept
//! ([`early_read`]), because a step that took that `None` for "the topology says nothing" lost what the topology said.
//! [`peek`] is for a caller that runs on both sides of the install and has an answer for each.

use core::cell::UnsafeCell;
use core::panic::Location;
use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

use crate::types::Topology;

/// State of the topology slot.
const STATE_EMPTY: u8 = 0;
const STATE_INITIALISING: u8 = 1;
const STATE_READY: u8 = 2;

/// Errors that can occur during [`init`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InitError {
    /// `init` was called more than once.
    AlreadyInit,
    /// The provided topology failed admission_check.
    Admission(crate::AdmissionError),
}

impl From<crate::AdmissionError> for InitError {
    fn from(e: crate::AdmissionError) -> Self {
        InitError::Admission(e)
    }
}

// SAFETY: see `Sync` impl below. The slot uses an atomic state byte to
// publish writes; readers are gated through `get()` which observes the
// state with `Acquire` ordering.
struct TopologySlot {
    state: AtomicU8,
    /// Holds an empty topology until [`init`] or [`init_with`] fills it.
    /// Readers only see it at `STATE_READY`.
    cell: UnsafeCell<Topology<'static>>,
}

// SAFETY: All access is synchronised through `state` (acquire/release).
// The `UnsafeCell` is written exactly once, by the BootCpu, before any
// AP CPU is allowed to read; readers see `STATE_READY` only with an
// `Acquire` load, which establishes the happens-before edge.
unsafe impl Sync for TopologySlot {}

static SLOT: TopologySlot = TopologySlot {
    state: AtomicU8::new(STATE_EMPTY),
    cell: UnsafeCell::new(Topology::empty()),
};

/// Claim the slot for writing: EMPTY → INITIALISING.
fn claim() -> Result<(), InitError> {
    SLOT.state
        .compare_exchange(
            STATE_EMPTY,
            STATE_INITIALISING,
            Ordering::Acquire,
            Ordering::Acquire,
        )
        .map(|_| ())
        .map_err(|_| InitError::AlreadyInit)
}

/// Install the topology. Must be called exactly once, before any
/// task is spawned. Returns `Err` on a second call.
///
/// The value exists once on the caller's stack before it is copied in. A
/// `Topology` is sized by the limits (`MAX_TASKS`, `MAX_CAPS_TOTAL`) and is
/// megabytes on the fleet profile, so the kernel installs through
/// [`init_with`] instead.
pub fn init(topology: Topology<'static>) -> Result<(), InitError> {
    claim()?;
    // Validate before publishing.
    if let Err(e) = topology.admission_check() {
        // Roll the state back so the caller can panic / halt cleanly.
        SLOT.state.store(STATE_EMPTY, Ordering::Release);
        return Err(InitError::Admission(e));
    }
    // SAFETY: we hold the INITIALISING state exclusively (CAS above).
    unsafe {
        *SLOT.cell.get() = topology;
    }
    SLOT.state.store(STATE_READY, Ordering::Release);
    Ok(())
}

/// Install a topology that `fill` writes directly into the slot, so no
/// `Topology`-sized value is ever on a stack. Same rules as [`init`]: once,
/// before any task is spawned, and published only if it passes admission.
pub fn init_with(fill: impl FnOnce(&mut Topology<'static>)) -> Result<(), InitError> {
    claim()?;
    // SAFETY: we hold the INITIALISING state exclusively (CAS above), and
    // `get` hands out no reference before READY.
    let topology = unsafe { &mut *SLOT.cell.get() };
    topology.clear();
    fill(topology);
    if let Err(e) = topology.admission_check() {
        topology.clear();
        SLOT.state.store(STATE_EMPTY, Ordering::Release);
        return Err(InitError::Admission(e));
    }
    SLOT.state.store(STATE_READY, Ordering::Release);
    Ok(())
}

/// Why [`try_init_with`] did not publish a topology.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TryInitError<E> {
    /// The slot was already claimed.
    AlreadyInit,
    /// `fill` refused (for the signed topology: a file that does not verify
    /// or does not parse).
    Fill(E),
    /// The filled topology failed `admission_check`.
    Admission(crate::AdmissionError),
    /// `check` refused the admitted topology (the kernel's boot admission:
    /// deadlines, the real-time band, memory).
    Check(E),
}

// REQ-015
/// [`init_with`] for a topology that may be refused: `fill` writes it into
/// the slot, `admission_check` runs, then `check`; it is published only if
/// all three succeed. On any refusal the slot is emptied and left
/// claimable, so the caller can install another topology instead (the
/// kernel falls back to the built-in one, Kconfig `TOPOLOGY_SOURCE`).
/// Nothing reads the slot before READY, so a refused topology is never seen.
pub fn try_init_with<E>(
    fill: impl FnOnce(&mut Topology<'static>) -> Result<(), E>,
    check: impl FnOnce(&Topology<'static>) -> Result<(), E>,
) -> Result<(), TryInitError<E>> {
    claim().map_err(|_| TryInitError::AlreadyInit)?;
    // SAFETY: we hold the INITIALISING state exclusively (CAS above), and
    // `get` hands out no reference before READY.
    let topology = unsafe { &mut *SLOT.cell.get() };
    topology.clear();
    let outcome = match fill(topology) {
        Err(e) => Err(TryInitError::Fill(e)),
        Ok(()) => match topology.admission_check() {
            Err(e) => Err(TryInitError::Admission(e)),
            Ok(()) => check(topology).map_err(TryInitError::Check),
        },
    };
    if outcome.is_err() {
        topology.clear();
        SLOT.state.store(STATE_EMPTY, Ordering::Release);
        return outcome;
    }
    SLOT.state.store(STATE_READY, Ordering::Release);
    Ok(())
}

/// The installed topology. Only an install makes one.
#[derive(Clone, Copy)]
pub struct Installed(&'static Topology<'static>);

impl core::ops::Deref for Installed {
    type Target = Topology<'static>;

    fn deref(&self) -> &Topology<'static> {
        self.0
    }
}

/// The installed topology, for the boot steps that take it. `None` until [`init`] or [`init_with`] succeeds.
pub fn installed() -> Option<Installed> {
    peek().map(Installed)
}

/// Longest tail of a source path [`EarlyRead`] keeps.
const EARLY_FILE_MAX: usize = 48;
static EARLY_FILE: [AtomicU8; EARLY_FILE_MAX] = [const { AtomicU8::new(0) }; EARLY_FILE_MAX];
/// The line of the first early read; 0 is none.
static EARLY_LINE: AtomicU32 = AtomicU32::new(0);

/// The first [`get`] that ran before the install.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EarlyRead {
    file: [u8; EARLY_FILE_MAX],
    len: usize,
    /// Its line.
    pub line: u32,
}

impl EarlyRead {
    /// The end of its source path.
    pub fn file(&self) -> &str {
        core::str::from_utf8(&self.file[..self.len]).unwrap_or("?")
    }
}

#[cold]
fn note_early(at: &Location<'_>) {
    // **Canary** `topology-early-read-canary`: a read before the install says nothing.
    if cfg!(feature = "topology-early-read-canary") {
        return;
    }
    if EARLY_LINE.compare_exchange(0, at.line(), Ordering::AcqRel, Ordering::Relaxed).is_err() {
        return;
    }
    let path = at.file().as_bytes();
    let tail = &path[path.len().saturating_sub(EARLY_FILE_MAX)..];
    for (slot, b) in EARLY_FILE.iter().zip(tail) {
        slot.store(*b, Ordering::Release);
    }
}

/// Who asked [`get`] for the topology before there was one, the first of them. The boot says it once the topology is in.
pub fn early_read() -> Option<EarlyRead> {
    let line = EARLY_LINE.load(Ordering::Acquire);
    if line == 0 {
        return None;
    }
    let mut file = [0u8; EARLY_FILE_MAX];
    for (b, slot) in file.iter_mut().zip(&EARLY_FILE) {
        *b = slot.load(Ordering::Acquire);
    }
    let len = file.iter().position(|&b| b == 0).unwrap_or(EARLY_FILE_MAX);
    Some(EarlyRead { file, len, line })
}

/// Borrow the loaded topology. Returns `None` until [`init`] or
/// [`init_with`] succeeds, and keeps who asked ([`early_read`]).
#[track_caller]
pub fn get() -> Option<&'static Topology<'static>> {
    let topology = peek();
    if topology.is_none() {
        note_early(Location::caller());
    }
    topology
}

/// [`get`] for a caller that also runs before the install and has its own answer for that.
pub fn peek() -> Option<&'static Topology<'static>> {
    if SLOT.state.load(Ordering::Acquire) != STATE_READY {
        return None;
    }
    // SAFETY: state == READY ⇒ the cell was written before the Release in
    // `init` / `init_with`. We hand out a shared reference; the cell is
    // never written again.
    unsafe { Some(&*SLOT.cell.get()) }
}

/// Returns `true` once the topology has been initialised.
pub fn is_ready() -> bool {
    SLOT.state.load(Ordering::Acquire) == STATE_READY
}

// ──────────────────────────────────────────────────────────────────────────
// Tests
// ──────────────────────────────────────────────────────────────────────────
//
// Unit tests for the slot behaviour live in the host-side
// `topology-tests` crate because the `static SLOT` is global and we
// cannot exercise its CAS path twice in a single test binary without
// process restart. The host-side suite includes a single
// `init_then_get_then_double_init_fails` test.
