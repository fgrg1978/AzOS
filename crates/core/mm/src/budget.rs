// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A charge is all-or-nothing and saturating: a wrapping add aborts the board, and a partial charge would count memory the caller did not get. `limit == 0` is unlimited.
//! Resident frames only. A compressed page is discharged and [`PageBudget::charge_restore`] charges it again, never refused. [`Pressure`] is reported once, and the way down has hysteresis. [`KmemBudget`] is the same rules, in bytes.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

/// How hard a Domain's frame budget is pressed. The value is what a pressure
/// event carries in its `source_id` (`PORT_EVENT_PRESSURE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Pressure {
    /// Below the high watermark (or no marks: no limit, reclaim off).
    Normal = 0,
    /// At or above the high watermark: reclaim is due, with room to give memory back before the limit refuses it.
    Warning = 1,
    /// At the limit: the next charge is refused.
    Critical = 2,
}

impl Pressure {
    /// The level with this wire value.
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Pressure> {
        match v {
            0 => Some(Pressure::Normal),
            1 => Some(Pressure::Warning),
            2 => Some(Pressure::Critical),
            _ => None,
        }
    }
}

/// The level a Domain at `cur` moves to. Up is immediate (`Critical` at the
/// limit, `Warning` at `high`). Down waits: `Critical` until below `high`,
/// `Warning` until at or below `low`, so a storm's boundary does not flap.
/// No limit or no marks: `Normal`.
#[must_use]
pub const fn pressure_after(cur: Pressure, used: u32, low: u32, high: u32, limit: u32) -> Pressure {
    // Canary `pressure-flap-canary`: the level forgets where it was, so it
    // follows the charge both ways and flaps at a watermark.
    let cur = if cfg!(feature = "pressure-flap-canary") { Pressure::Normal } else { cur };
    if limit == 0 || high == 0 {
        Pressure::Normal
    } else if used >= limit {
        Pressure::Critical
    } else if used >= high {
        if matches!(cur, Pressure::Critical) { Pressure::Critical } else { Pressure::Warning }
    } else if !matches!(cur, Pressure::Normal) && used > low {
        Pressure::Warning
    } else {
        Pressure::Normal
    }
}

/// One Domain's frame accounting. `0` limit means unlimited. `charge` is a
/// compare-and-swap on `used`; `discharge` saturates. Every method takes `&self`.
#[derive(Debug, Default)]
#[repr(C)]
pub struct PageBudget {
    used: AtomicU32,
    peak: AtomicU32,
    limit: AtomicU32,
    /// Reclaim starts at this charge (`0`: never). Declared with the limit.
    high: AtomicU32,
    /// A reclaim storm stops at this charge.
    low: AtomicU32,
    /// `STORM_IDLE`, `STORM_OPEN` ([`PageBudget::storm_begin`]) or
    /// `STORM_CLOSING` ([`PageBudget::storm_end`] is draining the counters, or a [`StormHold`] lives).
    storm: AtomicU8,
    storm_pages: AtomicU32,
    storm_out: AtomicU64,
    /// The level last reported by [`PageBudget::pressure_change`] (a
    /// [`Pressure`]).
    level: AtomicU8,
    /// When the Domain's pages were last aged (`aging.rs`), in the caller's
    /// ticks; `0`: never ([`PageBudget::aging_due`]).
    aged: AtomicU64,
    /// The last storm stopped for want of room, having freed pages
    /// ([`PageBudget::storm_cut_short`]).
    cut_short: AtomicBool,
    /// How far a request may grow the limit ([`PageBudget::charge_request`]);
    /// at or below the limit: no growth.
    ceiling: AtomicU32,
    /// Pages the limit grew by past its declared base, taken from the growth
    /// pool ([`set_growth_pool`]) and given back when the limit is declared
    /// again.
    grown: AtomicU32,
    /// The limit as declared, before any growth.
    base: AtomicU32,
    /// Charge and high mark (`charge << 32 | high`) and aging stamp when a pass last took nothing ([`PageBudget::note_dry`]).
    dry_use: AtomicU64,
    dry_aged: AtomicU64,
    /// Pages of the Domain in the pool or on swap while the machine has no room to store another; 0 otherwise ([`PageBudget::note_short`]).
    short_out: AtomicU32,
    /// Time the Domain's tasks wait for memory.
    pub stall: crate::stall::Stall,
}

/// Pages every Domain's growth past its base may take, together. Growth takes
/// from it and gives back, so no growth can take a frame an admitted base was
/// promised. 0 until admission sets it.
static GROWTH_POOL: AtomicU64 = AtomicU64::new(0);

/// Set the growth pool to `pages` (admission's free pages less what it
/// counted, once it passed).
pub fn set_growth_pool(pages: u64) {
    GROWTH_POOL.store(pages, Ordering::Release);
}

/// Pages the growth pool holds now.
#[must_use]
pub fn growth_pool() -> u64 {
    GROWTH_POOL.load(Ordering::Acquire)
}

/// Take `n` pages from the growth pool, all or none.
/// Canary `budget-pool-ignored-canary`: the pool never refuses or runs down.
fn pool_take(n: u32) -> bool {
    if cfg!(feature = "budget-pool-ignored-canary") {
        return true;
    }
    GROWTH_POOL
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |p| p.checked_sub(n as u64))
        .is_ok()
}

fn pool_give(n: u32) {
    if n != 0 && !cfg!(feature = "budget-pool-ignored-canary") {
        GROWTH_POOL.fetch_add(n as u64, Ordering::AcqRel);
    }
}

/// What a request charge ([`PageBudget::charge_request`]) granted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Granted {
    /// Within the limit.
    Within,
    /// Past the limit, which grew by this many pages to hold the request.
    Grew(u32),
}

/// Why a request charge was refused. Nothing is charged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestRefused {
    /// Past the limit, and this Domain does not grow (no ceiling above the
    /// limit, or a real-time or locked Domain).
    Limit,
    /// Past the ceiling.
    Ceiling,
    /// The growth pool cannot hold the growth: it would take frames an
    /// admitted base was promised.
    Pool,
    /// Memory is short, and with its pages in the pool and on swap the Domain would hold more than its limit.
    Short,
}

/// Fewer pages than this past the base are nobody's fault ([`PageBudget::over_base`]).
pub const OVER_MARGIN: u32 = 16;

const STORM_IDLE: u8 = 0;
const STORM_OPEN: u8 = 1;
const STORM_CLOSING: u8 = 2;

/// Why a reclaim storm did not start ([`PageBudget::storm_begin`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoStorm {
    /// The Domain is on a `mem = "locked"` row: its pages are never reclaimed.
    Locked,
    /// The caller runs on a real-time hart: reclaim never does.
    RtHart,
    /// The charge is below the high watermark, or there is none (no frame
    /// limit, or reclaim is off).
    BelowHigh,
    /// A storm of this Domain is already running.
    Busy,
}

/// [`PageBudget::hold_storms`].
#[must_use = "storms open again once it is dropped"]
pub struct StormHold<'a>(&'a PageBudget);

impl Drop for StormHold<'_> {
    fn drop(&mut self) {
        self.0.storm.store(STORM_IDLE, Ordering::Release);
    }
}

/// What one reclaim storm did: the fields of its single `Rule::Compress`
/// decision record (`pages`, `bytes_in`, `bytes_out`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StormRecord {
    /// Pages taken out of the Domain's frames and stored.
    pub pages: u32,
    /// What they were, uncompressed.
    pub bytes_in: u64,
    /// What the pool holds for them (zero for a same-filled page).
    pub bytes_out: u64,
    /// The pool had no room: the next stage, writing a segment to swap, is due.
    pub full: bool,
    /// The pool refused a page (incompressible, or no room).
    pub refused: bool,
}

/// How a storm ended, for its `Rule::Compress` verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StormOutcome {
    /// A page was stored: `Admit`.
    Paid,
    /// Candidates, and the pool stored none of them: the rule's `Refuse`.
    Refused,
    /// Nothing reached the pool: not a refusal, and nothing the medium needs.
    NoCandidate,
}

impl StormRecord {
    /// A storm that stored a page was compression that paid.
    #[must_use]
    pub const fn paid(&self) -> bool { self.pages != 0 }

    #[must_use]
    pub const fn outcome(&self) -> StormOutcome {
        if self.paid() {
            StormOutcome::Paid
        } else if self.refused {
            StormOutcome::Refused
        } else {
            StormOutcome::NoCandidate
        }
    }

    /// The record's three numbers, in the rule's field order.
    #[must_use]
    pub const fn fields(&self) -> [u64; 3] { [self.pages as u64, self.bytes_in, self.bytes_out] }
}

/// Is `pct` percent or more of `total` frames in use? Never true with no frames.
#[must_use]
pub const fn used_at_least(free: usize, total: usize, pct: u32) -> bool {
    total != 0 && total.saturating_sub(free).saturating_mul(100) >= total.saturating_mul(pct as usize)
}

impl PageBudget {
    pub const fn new() -> Self {
        Self {
            used: AtomicU32::new(0),
            peak: AtomicU32::new(0),
            limit: AtomicU32::new(0),
            high: AtomicU32::new(0),
            low: AtomicU32::new(0),
            storm: AtomicU8::new(0),
            storm_pages: AtomicU32::new(0),
            storm_out: AtomicU64::new(0),
            level: AtomicU8::new(Pressure::Normal as u8),
            aged: AtomicU64::new(0),
            cut_short: AtomicBool::new(false),
            ceiling: AtomicU32::new(0),
            grown: AtomicU32::new(0),
            base: AtomicU32::new(0),
            dry_use: AtomicU64::new(0),
            dry_aged: AtomicU64::new(0),
            short_out: AtomicU32::new(0),
            stall: crate::stall::Stall::new(),
        }
    }

    #[must_use]
    pub fn used(&self) -> u32 { self.used.load(Ordering::Acquire) }

    #[must_use]
    pub fn peak(&self) -> u32 { self.peak.load(Ordering::Relaxed) }

    #[must_use]
    pub fn limit(&self) -> u32 { self.limit.load(Ordering::Relaxed) }

    /// Declare the budget, in 4 KiB pages. `0` = no limit, and no watermarks:
    /// [`set_limit_marked`](Self::set_limit_marked) is the declaration that reclaims.
    pub fn set_limit(&self, limit: u32) {
        self.declare(limit);
        self.set_watermarks(0, 0);
        // A new occupant of the slot has told nobody anything yet, and its
        // pages have not been aged.
        self.level.store(Pressure::Normal as u8, Ordering::Relaxed);
        self.aged.store(0, Ordering::Relaxed);
    }

    /// Declare the budget and its watermarks (`high_pct` / `low_pct` percent;
    /// `high_pct == 0` turns reclaim off).
    pub fn set_limit_marked(&self, limit: u32, high_pct: u32, low_pct: u32) {
        self.declare(limit);
        let (low, high) = watermarks_for(limit, high_pct, low_pct);
        self.set_watermarks(low, high);
        self.aged.store(0, Ordering::Relaxed);
    }

    /// The limit `limit` and its base, no ceiling, and the growth of the one
    /// before given back to the pool.
    fn declare(&self, limit: u32) {
        self.forget_dry();
        self.short_out.store(0, Ordering::Relaxed);
        self.limit.store(limit, Ordering::Relaxed);
        self.base.store(limit, Ordering::Relaxed);
        self.ceiling.store(0, Ordering::Relaxed);
        pool_give(self.grown.swap(0, Ordering::AcqRel));
    }

    /// Declare where reclaim starts and stops, in pages (`high == 0`: never;
    /// otherwise `low < high`). [`watermarks_for`] derives them from a limit.
    pub fn set_watermarks(&self, low: u32, high: u32) {
        debug_assert!(high == 0 || low < high);
        self.low.store(low, Ordering::Relaxed);
        self.high.store(high, Ordering::Relaxed);
    }

    #[must_use]
    pub fn high(&self) -> u32 { self.high.load(Ordering::Relaxed) }

    #[must_use]
    pub fn low(&self) -> u32 { self.low.load(Ordering::Relaxed) }

    /// Is a storm due: charge at or above `high`, or the last storm stopped
    /// for want of room with the charge still above `low`? The second holds
    /// the pass to its word: pressure stays `Warning` until `low`.
    #[must_use]
    pub fn over_high(&self) -> bool {
        let high = self.high.load(Ordering::Relaxed);
        let used = self.used.load(Ordering::Relaxed);
        high != 0
            && (used >= high
                || (!cfg!(feature = "storm-no-resume-canary")
                    && self.cut_short.load(Ordering::Relaxed)
                    && used > self.low.load(Ordering::Relaxed)))
    }

    /// Over `high` with something a pass may still take: not found dry at this same charge, high mark and aging stamp. The
    /// reclaim task's poll asks this, so a Domain that sits at its mark with nothing to give costs no pass until one moves.
    /// Canary `reclaim-dry-ignored-canary`: a dry Domain asks for a pass every poll.
    #[must_use]
    pub fn wants_pass(&self) -> bool {
        self.over_high()
            && (cfg!(feature = "reclaim-dry-ignored-canary")
                || self.dry_use.load(Ordering::Relaxed) != self.use_mark()
                || self.dry_aged.load(Ordering::Relaxed) != self.aged.load(Ordering::Relaxed))
    }

    /// A pass of the Domain's own took nothing with room to store it, or the Domain is locked: none again until its charge,
    /// its high mark (a new limit) or its pages' aging moves, or it marks memory droppable ([`PageBudget::forget_dry`]).
    pub fn note_dry(&self) {
        self.dry_aged.store(self.aged.load(Ordering::Relaxed), Ordering::Relaxed);
        self.dry_use.store(self.use_mark(), Ordering::Relaxed);
    }

    /// The Domain marked memory of its own droppable: the next poll runs a pass, whatever the last one found. A mark set while a
    /// pass runs may be missed, and then waits for the aging.
    pub fn forget_dry(&self) {
        self.dry_use.store(0, Ordering::Relaxed);
    }

    /// Pages the Domain holds past its declared base: by its charge alone, and with its `stored` pages (in the pool or on swap: each
    /// may come back, and a restore is never refused). `tables` of the charge are page tables, which a promised page brings with it. A
    /// Domain with no limit was promised nothing. 0 within a margin of [`OVER_MARGIN`] pages or 1/64 of the base, the larger:
    /// a few pages are on their way at any time. The charge is read before `stored` is asked for, so a page that comes back in
    /// between does not count twice.
    #[must_use]
    pub fn over_base(&self, stored: impl FnOnce() -> u32, tables: u32) -> [u32; 2] {
        let used = self.used();
        let base = self.base();
        let promised = if base == 0 { 0 } else { base.saturating_add(tables) };
        let least = OVER_MARGIN.max(base / 64);
        [used, used.saturating_add(stored())].map(|held| match held.saturating_sub(promised) {
            over if over < least => 0,
            over => over,
        })
    }

    /// Did a grant of `pages` that left the charge at `used` take the Domain past its base, its `stored` pages counted?
    #[must_use]
    pub fn crossed_base(&self, used: u32, pages: u32, stored: u32) -> bool {
        let (base, held) = (self.base(), used.saturating_add(stored));
        base != 0 && stored != 0 && held > base && held.saturating_sub(pages) <= base
    }

    /// The machine is short of frames and the last pass could store nothing: until this is told 0, a request that would take the
    /// Domain past its limit with its `stored` pages counted is refused, while there is still a call to refuse.
    pub fn note_short(&self, stored: u32) {
        self.short_out.store(stored, Ordering::Relaxed);
    }

    fn refused_while_short(&self, pages: u32) -> bool {
        let (out, limit) = (self.short_out.load(Ordering::Relaxed), self.limit());
        out != 0 && limit != 0 && self.used().saturating_add(out).saturating_add(pages) > limit
    }

    fn use_mark(&self) -> u64 {
        u64::from(self.used.load(Ordering::Relaxed)) << 32 | u64::from(self.high.load(Ordering::Relaxed))
    }

    /// The storm stopped for want of room after freeing pages, so the next one
    /// continues. One that freed nothing waits until the charge is back at `high`.
    pub fn storm_cut_short(&self, cut_short: bool) {
        self.cut_short.store(cut_short, Ordering::Relaxed);
    }

    /// The level the charge puts the Domain at, given the level last reported. What it has stored counts while memory is short,
    /// as it does for a request ([`note_short`](Self::note_short)): a Domain refused at its limit is told `Critical`.
    #[must_use]
    pub fn pressure(&self) -> Pressure {
        let stored = self.short_out.load(Ordering::Relaxed);
        pressure_after(
            self.reported(),
            self.used.load(Ordering::Relaxed).saturating_add(stored),
            self.low.load(Ordering::Relaxed),
            self.high.load(Ordering::Relaxed),
            self.limit.load(Ordering::Relaxed),
        )
    }

    /// The level last reported by [`pressure_change`](Self::pressure_change).
    #[must_use]
    pub fn reported(&self) -> Pressure {
        Pressure::from_u8(self.level.load(Ordering::Acquire)).unwrap_or(Pressure::Normal)
    }

    /// `Some((from, to))` once per level change, whichever hart asks; `None`
    /// when nothing changed. Asked before a storm opens.
    pub fn pressure_change(&self) -> Option<(Pressure, Pressure)> {
        let from = self.reported();
        let to = self.pressure();
        if to == from {
            return None;
        }
        self.level.compare_exchange(from as u8, to as u8, Ordering::AcqRel, Ordering::Relaxed).ok().map(|_| (from, to))
    }

    /// Do the Domain's pages need aging at `now` (`interval` ticks of the
    /// caller's clock)? Only above `low`: below it the pass is a walk, and
    /// without a hardware Accessed bit a fault per page, for nothing soon.
    #[must_use]
    pub fn aging_due(&self, now: u64, interval: u64) -> bool {
        if !self.wants_aging() {
            return false;
        }
        let last = self.aged.load(Ordering::Relaxed);
        last == 0 || now.saturating_sub(last) >= interval
    }

    /// [`aging_due`](Self::aging_due) while the whole system is short of frames: a Domain with no limit or below its `low` is aged too.
    #[must_use]
    pub fn aging_due_global(&self, now: u64, interval: u64) -> bool {
        let last = self.aged.load(Ordering::Relaxed);
        self.used.load(Ordering::Relaxed) != 0 && (last == 0 || now.saturating_sub(last) >= interval)
    }

    /// Watermarks, and the charge above `low`. What stops being true drops
    /// the Domain's chunks from the age table.
    #[must_use]
    pub fn wants_aging(&self) -> bool {
        self.high.load(Ordering::Relaxed) != 0 && self.used.load(Ordering::Relaxed) > self.low.load(Ordering::Relaxed)
    }

    /// The Domain's pages were aged at `now` (never recorded as `0`, which
    /// means "never").
    pub fn note_aged(&self, now: u64) {
        self.aged.store(now.max(1), Ordering::Relaxed);
    }

    /// Open this Domain's one reclaim storm. `Ok` only when the row is not
    /// locked, the hart is not real-time, the charge is at or above `high`,
    /// and no storm is open. `locked` and `rt_hart` are arguments so that
    /// rule is one decision, not two call sites.
    pub fn storm_begin(&self, locked: bool, rt_hart: bool) -> Result<(), NoStorm> {
        self.storm_open(locked, rt_hart, true)
    }

    /// [`storm_begin`](Self::storm_begin) for system-wide pressure: the charge need not be at `high`, and a Domain with no frame
    /// limit may be asked. The locked and real-time refusals are the same decision.
    pub fn storm_begin_global(&self, locked: bool, rt_hart: bool) -> Result<(), NoStorm> {
        self.storm_open(locked, rt_hart, false)
    }

    fn storm_open(&self, locked: bool, rt_hart: bool, own_limit: bool) -> Result<(), NoStorm> {
        if locked && !cfg!(feature = "storm-ignore-locked-canary") {
            return Err(NoStorm::Locked);
        }
        if rt_hart {
            return Err(NoStorm::RtHart);
        }
        if own_limit && !self.over_high() {
            return Err(NoStorm::BelowHigh);
        }
        self.storm
            .compare_exchange(STORM_IDLE, STORM_OPEN, Ordering::AcqRel, Ordering::Relaxed)
            .map(|_| ())
            .map_err(|_| NoStorm::Busy)
    }

    /// No storm of this Domain opens while the answer lives. `None` while one is open: ask again.
    pub fn hold_storms(&self) -> Option<StormHold<'_>> {
        self.storm.compare_exchange(STORM_IDLE, STORM_CLOSING, Ordering::AcqRel, Ordering::Relaxed).ok().map(|_| StormHold(self))
    }

    /// Pages the open storm still has to free: the charge above `low`. `0`
    /// with no storm open, and once the charge is at or below `low`; the
    /// storm's loop runs while this is nonzero and a victim exists.
    #[must_use]
    pub fn reclaim_target(&self) -> u32 {
        if self.storm.load(Ordering::Acquire) != STORM_OPEN {
            return 0;
        }
        self.used.load(Ordering::Relaxed).saturating_sub(self.low.load(Ordering::Relaxed))
    }

    /// Pages the open storm has stored so far.
    #[must_use]
    pub fn storm_stored(&self) -> u32 {
        self.storm_pages.load(Ordering::Relaxed)
    }

    /// A page left the Domain's frames for the pool, `bytes_out` bytes there
    /// (`0`: same-filled). Gives the frame's charge back and counts it in the
    /// open storm. Called by the storm's driver only, after the frame is freed.
    pub fn storm_note_stored(&self, bytes_out: u32) {
        self.discharge(1);
        self.storm_count_stored(bytes_out);
    }

    /// [`storm_note_stored`](Self::storm_note_stored) for a page whose charge went already.
    pub fn storm_count_stored(&self, bytes_out: u32) {
        self.storm_pages.fetch_add(1, Ordering::Relaxed);
        self.storm_out.fetch_add(u64::from(bytes_out), Ordering::Relaxed);
    }

    /// Close the storm and answer its record, exactly once per
    /// [`storm_begin`](Self::storm_begin); `None` when none is open.
    /// `page_bytes` is the page size (the ISA's, not this file's to know).
    pub fn storm_end(&self, page_bytes: u32) -> Option<StormRecord> {
        // The flag is released LAST: while it reads CLOSING no `storm_begin`
        // can win, so the next storm never notes a page into counters this
        // call is about to take. The Release store publishes the zeroed
        // counters to whoever then wins the CAS in `storm_begin`.
        self.storm.compare_exchange(STORM_OPEN, STORM_CLOSING, Ordering::AcqRel, Ordering::Relaxed).ok()?;
        let pages = self.storm_pages.swap(0, Ordering::Relaxed);
        let bytes_out = self.storm_out.swap(0, Ordering::Relaxed);
        self.storm.store(STORM_IDLE, Ordering::Release);
        Some(StormRecord { pages, bytes_in: u64::from(pages) * u64::from(page_bytes), bytes_out, full: false, refused: false })
    }

    /// Charge `pages` for a restore or a reserved page's first table: saturating,
    /// never refused (a fault has nowhere to report a quota failure).
    pub fn charge_restore(&self, pages: u32) {
        if pages == 0 { return; }
        // Canary `budget-restore-refused-canary`: a restore past the limit is
        // dropped, as a refused charge would be, and the page is not counted.
        if cfg!(feature = "budget-restore-refused-canary") {
            let limit = self.limit.load(Ordering::Relaxed);
            if limit != 0 && self.used.load(Ordering::Relaxed).saturating_add(pages) > limit {
                return;
            }
        }
        let prev = self.used.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |u| Some(u.saturating_add(pages)));
        let next = prev.unwrap_or(u32::MAX).saturating_add(pages);
        self.peak.fetch_max(next, Ordering::Relaxed);
        // What came back is in the charge now. A table charged this way only makes the count lenient until the next pass.
        if self.short_out.load(Ordering::Relaxed) != 0 {
            let _ = self.short_out.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |out| Some(out.saturating_sub(pages)));
        }
    }

    /// Charge `pages`, all or nothing. `false` and nothing charged past a nonzero limit.
    pub fn charge(&self, pages: u32) -> bool {
        if pages == 0 { return true; }
        let mut cur = self.used.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(pages);
            let limit = self.limit.load(Ordering::Relaxed);
            // Canary `budget-racy-charge-canary`: the test and the store are
            // two steps again, so two harts can both pass the same headroom.
            if cfg!(feature = "budget-racy-charge-canary") {
                if limit != 0 && next > limit {
                    return false;
                }
                self.used.store(self.used.load(Ordering::Relaxed).saturating_add(pages), Ordering::Release);
                self.peak.fetch_max(next, Ordering::Relaxed);
                return true;
            }
            if limit != 0 && next > limit {
                return false;
            }
            match self.used.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => {
                    self.peak.fetch_max(next, Ordering::Relaxed);
                    return true;
                }
                Err(now) => cur = now,
            }
        }
    }

    /// Charge one request (`mmap`, `brk`), all or nothing. Past the limit the
    /// limit grows to hold it, up to the ceiling, when `may_grow` (a real-time
    /// or locked Domain never grows). While memory is short, what the Domain has stored counts too
    /// ([`note_short`](Self::note_short)). The growth is taken from the growth pool
    /// and is never a page more than the request. Other charges stay within
    /// the limit as it stands.
    pub fn charge_request(&self, pages: u32, may_grow: bool) -> Result<Granted, RequestRefused> {
        if self.refused_while_short(pages) {
            return Err(RequestRefused::Short);
        }
        if self.charge(pages) {
            return Ok(Granted::Within);
        }
        let ceiling = self.ceiling.load(Ordering::Relaxed);
        let mut cur = self.used.load(Ordering::Relaxed);
        loop {
            let limit = self.limit.load(Ordering::Relaxed);
            if !may_grow || limit == 0 || ceiling <= limit {
                return Err(RequestRefused::Limit);
            }
            let next = cur.saturating_add(pages);
            // Canary `budget-ceiling-ignored-canary`: the ceiling holds nothing.
            if next > ceiling && !cfg!(feature = "budget-ceiling-ignored-canary") {
                return Err(RequestRefused::Ceiling);
            }
            // What this growth needs past the limit read now; a racing growth
            // that raised it meanwhile leaves the difference to give back.
            let need = next.saturating_sub(limit);
            if !pool_take(need) {
                return Err(RequestRefused::Pool);
            }
            match self.used.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => {
                    self.peak.fetch_max(next, Ordering::Relaxed);
                    let before = self.limit.fetch_max(next, Ordering::AcqRel);
                    let by = next.saturating_sub(before);
                    pool_give(need.saturating_sub(by));
                    self.grown.fetch_add(by, Ordering::Relaxed);
                    return Ok(if by == 0 { Granted::Within } else { Granted::Grew(by) });
                }
                Err(now) => {
                    pool_give(need);
                    cur = now;
                }
            }
        }
    }

    /// The limit as declared, before any growth: what an exec that keeps the
    /// budget and a fork child start from.
    /// Canary `budget-keep-grown-canary`: the grown limit, so growth becomes
    /// base with no record and a fork child starts past the row's base.
    #[must_use]
    pub fn base(&self) -> u32 {
        if cfg!(feature = "budget-keep-grown-canary") {
            return self.limit();
        }
        self.base.load(Ordering::Relaxed)
    }

    /// Let request charges grow the limit up to `ceiling` pages (at or below the
    /// limit: never). A new declaration of the limit
    /// ([`set_limit_marked`](Self::set_limit_marked)) drops it.
    pub fn set_ceiling(&self, ceiling: u32) {
        self.ceiling.store(ceiling, Ordering::Relaxed);
    }

    /// Pages the limit grew by past its declared base.
    #[must_use]
    pub fn grown(&self) -> u32 { self.grown.load(Ordering::Relaxed) }

    /// How far requests may grow the limit (at or below it: never).
    #[must_use]
    pub fn ceiling(&self) -> u32 { self.ceiling.load(Ordering::Relaxed) }

    /// Give `pages` frames back. Saturating, so concurrent updates are not lost.
    pub fn discharge(&self, pages: u32) {
        if pages == 0 { return; }
        let _ = self.used.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |u| Some(u.saturating_sub(pages)));
    }

    /// Drop the address space's charge and keep `keep` pages that outlive it
    /// (MemObjs, io_ring pages an exec still holds). Peak restarts from `keep`.
    /// The caller stores this under the object table's lock, so a restore or
    /// a MOVE cannot land between the count and the store.
    /// Canary `budget-exec-zeroes-canary`: nothing is kept, so a later release
    /// discharges from the new image's count.
    pub fn reset_keeping(&self, keep: u32) {
        let keep = if cfg!(feature = "budget-exec-zeroes-canary") { 0 } else { keep };
        self.used.store(keep, Ordering::Release);
        self.peak.store(keep, Ordering::Relaxed);
        self.cut_short.store(false, Ordering::Relaxed);
    }

    /// Give growth past the base back to the pool: a dead Domain keeps nothing
    /// promised to others. The limit stays (a late discharge needs no room).
    /// Canary `budget-death-keeps-growth-canary`: nothing is given back until
    /// the slot is declared again.
    pub fn release_growth(&self) {
        if !cfg!(feature = "budget-death-keeps-growth-canary") {
            pool_give(self.grown.swap(0, Ordering::AcqRel));
        }
    }

    /// Clear `used` and `peak`. Not while the Domain is being charged: creation,
    /// exec and exit. The reported level stays until the next [`pressure_change`](Self::pressure_change).
    pub fn reset(&self) {
        self.used.store(0, Ordering::Release);
        self.peak.store(0, Ordering::Relaxed);
        self.cut_short.store(false, Ordering::Relaxed);
        self.stall.reset();
    }
}

/// Pages of other Domains' memory one Domain uses, in an account of its own. Only what the Domain maps goes in, and a full
/// account refuses the map: its own frames and kernel memory are never touched. `limit == 0` is unlimited.
#[derive(Debug, Default)]
pub struct Borrowed {
    used: AtomicU32,
    limit: AtomicU32,
}

impl Borrowed {
    pub const fn new() -> Self {
        Self { used: AtomicU32::new(0), limit: AtomicU32::new(0) }
    }

    #[must_use]
    pub fn used(&self) -> u32 { self.used.load(Ordering::Acquire) }

    #[must_use]
    pub fn limit(&self) -> u32 { self.limit.load(Ordering::Relaxed) }

    /// [`borrow_limit_for`] derives it from the Domain's frame limit.
    pub fn set_limit(&self, pages: u32) {
        self.limit.store(pages, Ordering::Relaxed);
    }

    /// Count `pages`, all or none. `false` past the ceiling.
    pub fn charge(&self, pages: u32) -> bool {
        let limit = self.limit();
        let fits = |used: u32| used.checked_add(pages).filter(|&next| limit == 0 || next <= limit);
        self.used.fetch_update(Ordering::AcqRel, Ordering::Relaxed, fits).is_ok()
    }

    pub fn discharge(&self, pages: u32) {
        let _ = self.used.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |used| Some(used.saturating_sub(pages)));
    }

    /// The slot is another Domain's.
    pub fn reset(&self) {
        self.used.store(0, Ordering::Release);
        self.limit.store(0, Ordering::Relaxed);
    }
}

/// How many pages of others' memory a Domain with a frame limit of `pages` may use: `pct` percent of it, and at least
/// `min_kib`. No frame limit, no ceiling.
#[must_use]
pub const fn borrow_limit_for(pages: u32, pct: u32, min_kib: u32) -> u32 {
    let (share, least) = (pages as u64 * pct as u64 / 100, min_kib as u64 / 4);
    let most = if share > least { share } else { least };
    match (pages, most) {
        (0, _) => 0,
        (_, 0) => 1,
        (_, n) if n > u32::MAX as u64 => u32::MAX,
        (_, n) => n as u32,
    }
}

/// Kernel objects charged to the Domain they are made for. Fixed pools, so
/// each object has a constant size, charged when claimed and returned when released.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum KmemClass {
    /// The Domain's capability table, charged once on first claim.
    CapTable = 0,
    /// One endpoint's call queue and slot.
    EpQueue = 1,
    /// One MemObj region's metadata.
    MemObjMeta = 2,
    /// A page-table frame grown after the address space was installed. Also in
    /// the frame budget: two ledgers, two limits (mapped memory, and what the
    /// kernel keeps).
    PageTable = 3,
    /// One io_ring table entry. The ring's page is a frame-budget frame.
    IoRing = 4,
    /// One event port.
    Port = 5,
    /// Transient kernel buffers for block I/O and spawn.
    Bounce = 6,
    /// One 4 KiB spill unit of a Domain's path reserve ([`crate::path_reserve`]).
    PathSpill = 7,
    /// One ring-3 interrupt binding of the Domain.
    IrqBinding = 8,
}

/// Number of [`KmemClass`] values.
pub const KMEM_CLASSES: usize = 9;

impl KmemClass {
    /// Every class, by index.
    pub const ALL: [KmemClass; KMEM_CLASSES] =
        [
        KmemClass::CapTable,
        KmemClass::EpQueue,
        KmemClass::MemObjMeta,
        KmemClass::PageTable,
        KmemClass::IoRing,
        KmemClass::Port,
        KmemClass::Bounce,
        KmemClass::PathSpill,
        KmemClass::IrqBinding,
    ];

    /// The class with index `i`.
    #[must_use]
    pub const fn from_index(i: u8) -> Option<KmemClass> {
        match i {
            0 => Some(KmemClass::CapTable),
            1 => Some(KmemClass::EpQueue),
            2 => Some(KmemClass::MemObjMeta),
            3 => Some(KmemClass::PageTable),
            4 => Some(KmemClass::IoRing),
            5 => Some(KmemClass::Port),
            6 => Some(KmemClass::Bounce),
            7 => Some(KmemClass::PathSpill),
            8 => Some(KmemClass::IrqBinding),
            _ => None,
        }
    }
}

/// What a refused kernel-memory charge reports: exactly the three numbers of
/// the `kmem-charge` decision record (`bytes`, `used`, `limit`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KmemRefusal {
    pub class: KmemClass,
    /// The charge that was refused.
    pub bytes: u64,
    /// Bytes the Domain held when it was refused.
    pub used: u64,
    /// The ceiling it would have gone past.
    pub limit: u64,
}

/// One Domain's kernel-memory ledger: bytes per [`KmemClass`], the sum, and
/// the ceiling (`kmem_kib` in bytes; `0` = none). `u64` because a `u32` of
/// KiB does not fit in 32 bits as bytes.
///
/// No lock: `charge` is a compare-and-swap on `used`, `discharge` a saturating
/// subtract, so a caller may charge from under another lock. `used` and `lent`
/// are the sum of the classes: a discharge removes at most what its class holds.
#[derive(Debug, Default)]
pub struct KmemBudget {
    /// What the limit is compared with.
    used: AtomicU64,
    /// What the kernel lent out of a pool of its own ([`Self::lend`]). Apart from `used`, so one compare-and-swap still decides a charge.
    lent: AtomicU64,
    limit: AtomicU64,
    by_class: [AtomicU64; KMEM_CLASSES],
}

impl KmemBudget {
    pub const fn new() -> Self {
        Self {
            used: AtomicU64::new(0),
            lent: AtomicU64::new(0),
            limit: AtomicU64::new(0),
            by_class: [const { AtomicU64::new(0) }; KMEM_CLASSES],
        }
    }

    /// Bytes held, all classes, loans included.
    #[must_use]
    pub fn used(&self) -> u64 { self.used.load(Ordering::Acquire).saturating_add(self.lent.load(Ordering::Acquire)) }

    /// Bytes held by `class`.
    #[must_use]
    pub fn used_of(&self, class: KmemClass) -> u64 { self.by_class[class as usize].load(Ordering::Acquire) }

    /// The ceiling in bytes; `0` = none.
    #[must_use]
    pub fn limit(&self) -> u64 { self.limit.load(Ordering::Relaxed) }

    /// Declare the ceiling, in KiB (the unit of the topology row's
    /// `kmem_kib`). `0` = none.
    pub fn set_limit_kib(&self, kib: u32) {
        self.limit.store(u64::from(kib) * 1024, Ordering::Relaxed);
    }

    /// Charge `bytes` to `class`, all or nothing. Past a nonzero limit: nothing
    /// changes, and the refusal is what the caller records. Saturating.
    pub fn charge(&self, class: KmemClass, bytes: u64) -> Result<(), KmemRefusal> {
        if bytes == 0 { return Ok(()); }
        let mut cur = self.used.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(bytes);
            let limit = self.limit.load(Ordering::Relaxed);
            // Canary `kmem-racy-charge-canary`: the limit is tested and the sum
            // stored in two steps, so two harts can both pass the same headroom.
            if cfg!(feature = "kmem-racy-charge-canary") {
                if azos_decision::rederive::kmem_refuses(cur, bytes, limit) {
                    return Err(KmemRefusal { class, bytes, used: cur, limit });
                }
                self.used.store(self.used.load(Ordering::Relaxed).saturating_add(bytes), Ordering::Release);
                self.by_class[class as usize].fetch_add(bytes, Ordering::AcqRel);
                return Ok(());
            }
            if azos_decision::rederive::kmem_refuses(cur, bytes, limit) {
                return Err(KmemRefusal { class, bytes, used: cur, limit });
            }
            match self.used.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => {
                    // Saturating, like `used`: a class word that wrapped would
                    // break `used == sum of the classes`. Canary
                    // `kmem-class-wrap-canary`: the plain atomic add, which wraps.
                    if cfg!(feature = "kmem-class-wrap-canary") {
                        self.by_class[class as usize].fetch_add(bytes, Ordering::AcqRel);
                    } else {
                        let _ = self.by_class[class as usize]
                            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |u| Some(u.saturating_add(bytes)));
                    }
                    return Ok(());
                }
                Err(now) => cur = now,
            }
        }
    }

    /// Charge `bytes` whatever the limit says: memory the Domain was promised
    /// (what a reserved page's first touch needs) or must pay for. The ledger may pass its limit.
    /// Canary `kmem-promised-refused-canary`: past the limit it is dropped.
    pub fn charge_unrefused(&self, class: KmemClass, bytes: u64) {
        if bytes == 0 { return; }
        if cfg!(feature = "kmem-promised-refused-canary") {
            let limit = self.limit.load(Ordering::Relaxed);
            if limit != 0 && self.used.load(Ordering::Relaxed).saturating_add(bytes) > limit {
                return;
            }
        }
        let _ = self.used.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |u| Some(u.saturating_add(bytes)));
        let _ = self.by_class[class as usize]
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |u| Some(u.saturating_add(bytes)));
    }

    /// Put `bytes` of a buffer the kernel owns either way on the ledger while the Domain holds it. The limit bounds what
    /// the Domain makes the kernel allocate, so it neither refuses a loan nor counts it. End it with [`Self::lend_end`].
    pub fn lend(&self, class: KmemClass, bytes: u64) {
        self.lent.fetch_add(bytes, Ordering::AcqRel);
        self.by_class[class as usize].fetch_add(bytes, Ordering::AcqRel);
    }

    /// `bytes` lent by [`Self::lend`] are back.
    pub fn lend_end(&self, class: KmemClass, bytes: u64) {
        for word in [&self.by_class[class as usize], &self.lent] {
            let _ = word.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |l| Some(l.saturating_sub(bytes)));
        }
    }

    /// Give `bytes` of `class` back; at most what the class holds. Returns the
    /// bytes actually given back.
    pub fn discharge(&self, class: KmemClass, bytes: u64) -> u64 {
        if bytes == 0 { return 0; }
        let took = match self.by_class[class as usize]
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |u| Some(u.saturating_sub(bytes)))
        {
            Ok(before) | Err(before) => before.min(bytes),
        };
        let _ = self.used.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |u| Some(u.saturating_sub(took)));
        took
    }

    /// Give back everything `class` holds (a class whose objects all went
    /// at once). Returns the bytes given back.
    pub fn discharge_all(&self, class: KmemClass) -> u64 {
        let held = self.by_class[class as usize].swap(0, Ordering::AcqRel);
        let _ = self.used.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |u| Some(u.saturating_sub(held)));
        held
    }

    /// Forget every charge and the limit: the Domain that held them is gone
    /// and its slot is being reused. Not for a Domain that is being charged.
    pub fn reset(&self) {
        for c in &self.by_class { c.store(0, Ordering::Relaxed); }
        self.lent.store(0, Ordering::Relaxed);
        self.used.store(0, Ordering::Release);
        self.limit.store(0, Ordering::Relaxed);
    }
}

/// `(low, high)` watermarks, in pages. `(0, 0)` for no limit or `high_pct == 0`.
/// Always `low < high`, and `high` at least one page.
#[must_use]
pub const fn watermarks_for(limit: u32, high_pct: u32, low_pct: u32) -> (u32, u32) {
    if limit == 0 || high_pct == 0 {
        return (0, 0);
    }
    let mut high = (limit as u64 * high_pct as u64 / 100) as u32;
    if high == 0 {
        high = 1;
    }
    let mut low = (limit as u64 * low_pct as u64 / 100) as u32;
    if low >= high {
        low = high - 1;
    }
    (low, high)
}
