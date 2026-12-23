// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// Syscall handlers — port of kernel/core/syscall.c
///
/// Each function corresponds to one syscall.  Handlers for subsystems that
/// are not yet fully implemented return -1.
///
/// Security (AQ6): Hardware-access syscalls check the caller's capability table
/// when the caller is a user-space process (user_pt != 0). Kernel tasks bypass
/// the check (they have full access); user tasks hold what the topology seeds.

use azos_abi::{cap::{ty, CapType}, fs::{OpenFlags, Place, RenameMode, DIR_BUF_MIN}, mem::{MapFlags, Prot}};
use azos_caps::cap_store::net_scope::Under;
use azos_mm::pager;
use crate::denial_record::{record_denial_decision, running_tid};
use crate::file_ops::{file_ops, IO_BOUNCE, IO_CALL_MAX};
use crate::rt_socket::{noting_wait, rt_socket_open};
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub(crate) use crate::fork_regions::fork_regions_to_child;
use azos_net::{
    socket_close,
    net_get_ip,
};

// ── Records of refused capability uses ───────────────────────────────────────

azos_common::ro_hook! {
    /// Where a capability denial goes, installed by the kernel at boot.
    ///
    /// # Why a hook and not a call
    ///
    /// The flight recorder lives in `crates/domains/robot/behavior` and this crate does not
    /// depend on it — `behavior` is above `syscall` in the graph, and the edge
    /// would close a cycle. Same seam, same reason, as `MotorGate` in
    /// `crates/domains/robot/robot` and `FileOps` for the TCB split: the kernel is the one place
    /// that can see both sides, so it is the place that wires them.
    ///
    /// `None` until `set_cap_deny_recorder` runs, which makes the pre-boot window
    /// silent rather than a null call.
    static CAP_DENY_RECORDER: fn(u8, u32, bool);
}
/// Install the capability-denial recorder. Called once at boot.
pub fn set_cap_deny_recorder(f: fn(kind_code: u8, target: u32, need_write: bool)) {
    CAP_DENY_RECORDER.set(f);
}

/// The emergency-stop handler is the `Motor` interface's (`azos_devhost::motor_host`).
pub use azos_devhost::motor_host::{set_estop_handler, StopTaken};
#[cfg(test)]
pub use azos_devhost::motor_host::__estop_handler_clear_for_tests;

/// Report one denial.
///
/// # Why this exists at all
///
/// `SAFETY_CAP_DENIED` has been a defined event code in the flight recorder
/// since the recorder was written and had **no production call site** — only a
/// host test referenced it. So the owner's rule for the black box ("security
/// events, all of them") was missing the event that says an untrusted program
/// asked for an actuator and was refused. The refusal worked; nothing recorded
/// that it had happened, which is exactly the evidence an incident review
/// needs and the one thing a denied caller cannot be trusted to report.
///
/// The lock is released before the call, so nothing is held while the recorder
/// runs — same rule as `gate_speed`.
///
/// # Cost
///
/// On the granted path this is not reached at all. A denial is by
/// definition the exceptional path, and the recorder's `log_safety_violation`
/// only touches the in-memory ring — no block device, no flush.
///
/// # Bounded per task
///
/// That ring is also why a denial cannot be recorded unconditionally: see
/// [`admit_denial_record`]. Past its bound a task's denials are counted, not
/// pushed, and the count is written as one summary record.
#[inline]
pub fn record_cap_denial(kind: azos_abi::cap::CapType, resource: u32, need_write: bool) {
    let r = CAP_DENY_RECORDER.get();
    if let Some(f) = r {
        let code = kind.denial_code();
        // Only spent when there is a recorder to spend it on.
        if admit_denial_record(code) {
            f(code, resource, need_write);
            note_denial_recorded(azos_sched::current_task_tid());
        }
    }
}

/// The TID of the last task whose capability denial reached the flight
/// recorder (0: none since it was last taken). The Linux personality takes it
/// after a native call it translated was refused, to report whether the
/// refusal was recorded ("a Linux call outside the image's caps is
/// refused and recorded"). A hint for that report only, never a decision.
static LAST_DENIAL_RECORDED_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn note_denial_recorded(tid: u32) {
    LAST_DENIAL_RECORDED_TID.store(tid, core::sync::atomic::Ordering::Relaxed);
}

/// Was the last recorded capability denial task `tid`'s? Clears the mark.
#[cfg(feature = "personality-linux")]
pub(crate) fn take_denial_recorded_for(tid: u32) -> bool {
    LAST_DENIAL_RECORDED_TID
        .compare_exchange(tid, 0, core::sync::atomic::Ordering::Relaxed, core::sync::atomic::Ordering::Relaxed)
        .is_ok()
}

azos_common::ro_hook! {
    /// Where a TYPED capability denial goes, installed by the kernel at boot.
    ///
    /// A second hook rather than a second argument on the first: the two records
    /// carry different things (`SAFETY_CAP_DENIED` a measured object and write
    /// bit, `SAFETY_CAP_DENIED_TYPED` a reason) and giving them one signature
    /// would mean every call site passing a placeholder for the half it does not
    /// have. See `crates/core/actuation/src/logger.rs`.
    static CAP_DENY_TYPED_RECORDER: fn(u8, u32);
}
/// Install the typed-capability-denial recorder. Called once at boot.
pub fn set_cap_deny_typed_recorder(f: fn(kind_code: u8, reason_code: u32)) {
    CAP_DENY_TYPED_RECORDER.set(f);
}

/// Record one typed capability refusal, and return `e` so this can be dropped
/// into an `errno_for_*` arm without restructuring it.
///
/// # Why this exists at all
///
/// `record_cap_denial` names an object by number; a refusal of a `Cap<T>` names
/// a reason instead, and without this it would be recorded nowhere. Left alone, the endpoint of migrating
/// each family to `Cap<T>` was a kernel where capability denials had quietly
/// stopped reaching the flight recorder, one family at a time, with the green
/// gate saying nothing.
///
/// # Why here and not at the 25 dereference sites
///
/// Every typed refusal in this file funnels through one of the twelve
/// `errno_for_*_err` functions — verified by grepping for `CapStale`,
/// `CapKind` and `CapPerms` and finding no return outside them. Each of
/// those knows its family's `CapKind` statically, so the kind code is exact
/// with no argument threaded through the call sites.
///
/// # `Contained` is not a denial
///
/// It is degraded mode refusing a write from a task that HOLDS the capability
/// — the safety system working, not a program reaching past its authority.
/// `is_denial()` is what keeps a containment episode from burying the real
/// records under thousands of its own. It is filtered before the per-task
/// bound as well, so a task retrying a contained write does not spend the
/// budget its real denials are counted against.
///
/// # One thing this cannot attribute
///
/// The typed handlers have no `current_user_pt() == 0` bypass: they gate the
/// kernel too. So a kernel-context caller
/// presenting a stale handle would log a safety violation attributable to no
/// ring-3 program. Nothing does that today (every typed handler is reached
/// from the syscall dispatch), but it is cheaper written down than
/// rediscovered from a recording.
#[inline]
pub(crate) fn note_typed_denial(kind: azos_abi::cap::CapType, e: azos_caps::cap::CapError) {
    note_typed_denial_for(azos_sched::current_task_tid(), kind, e);
}

/// [`note_typed_denial`] on behalf of task `tid`, whose per-task bound the
/// record is charged to.
///
/// For the io_ring op table (`crate::ioring_ops`): an entry is authorized by
/// the ring's OWNER, so its refusal is the owner's, whichever context runs the
/// pass. The record itself is the same record; only the bound it counts
/// against is named explicitly instead of read from the running task.
pub(crate) fn note_typed_denial_for(tid: u32, kind: azos_abi::cap::CapType, e: azos_caps::cap::CapError) {
    let _ = note_typed_denial_recorded(tid, kind, e);
}

pub(crate) use azos_devhost::denial::{durable_bucket, receipt};

/// [`note_typed_denial_for`], answering whether a record was handed to the
/// recorder: `false` for a non-denial, no recorder installed, or a record
/// the per-task bound suppressed (it is counted in the window's summary
/// instead). A caller that prints "recorded" prints it only on `true`. With no
/// flight-record hook installed the denial is still a decision under the same
/// bound, and the answer is `true` when that decision was written.
pub fn note_typed_denial_recorded(tid: u32, kind: azos_abi::cap::CapType, e: azos_caps::cap::CapError) -> bool {
    if !e.is_denial() {
        return false;
    }
    let r = CAP_DENY_TYPED_RECORDER.get();
    // Without the flight-record hook (a build that did not install it) the
    // denial is still a decision under the per-task bound: `cap-denial-needs-
    // recorder-canary` restores the old nesting, where no hook meant no record.
    if r.is_none() && cfg!(feature = "cap-denial-needs-recorder-canary") {
        return false;
    }
    if admit_denial_record_for(tid, kind.denial_code()) {
        if let Some(f) = r {
            f(kind.denial_code(), e.code());
        }
        // Kconfig DECISION_RECORDS_DEV: the same denial, under the same
        // per-task bound, as an explained decision. Off: nothing.
        record_denial_decision(tid, kind.denial_code(), e.code() as u64);
        note_denial_recorded(tid);
        return true;
    }
    false
}

// ── The per-task bound on denial records ──────────────────────────────────
//
// Both recorders above end in `log_safety_violation`, which reaches only the
// in-memory ring: 128 records, the oldest overwritten, and `LOG_DROPPED` counts
// none of what is overwritten. A ring-3 loop presenting forged handles pushed
// one record per syscall, and between two watchdog flushes (~0.5 s) that is
// enough to evict the ring-only records next to it — degrade-level changes,
// sys-wdt events, `SAFETY_UNKNOWN_PKT`. Only the e-stop, which flushes as it
//
// So a task may put at most `DENIAL_RECORDS_PER_WINDOW` records of each class
// into the ring per window (capability denials, seccomp audit records, ring-3
// exec refusals: `denial_class`). What it asks for beyond that is counted, and
// each class's count is written as ONE `SAFETY_CAP_DENIED_SUPPRESSED` record
// once the window is over: the flood stays in the black box as its size rather
// than its length, and a flood of one class leaves the other classes their
// budget.
//
// **Per task, never global.** A shared budget would hand the flooding task a
// way to silence every other task's denials, which is a better attack than
// the flood it replaces.
//
// **Keyed by TID, not by task-pool slot.** `NEXT_TID` is monotone and skips 0
// (`crates/core/sched/src/scheduler.rs`), so a TID names one task until the counter
// wraps and equality alone is reuse-safe; a pool slot is handed to the next
// task and would need `cap_store`'s owner check on top. The table is fixed at
// `DENIAL_BUCKETS` entries whatever the TIDs are: a TID with no entry takes a
// free one, else one whose window is over, else the oldest — and a count the
// evicted entry was holding is written out first, so no path drops one.
//
// **Where a count comes out.** On the task's next denial after its window;
// from `cap_denial_flush_pending`, which the kernel calls on its periodic
// flush, for a flood that simply stopped; and from `cap_denial_task_exit` for
// a task that dies holding one.
//
// **Installed, not built in.** The clock and the summary recorder arrive
// together through `set_cap_deny_limiter`: a bound whose counts had nowhere to
// go would be a silencer, so one is never installed without the other. The
// clock is a hook rather than a direct `timebase::now` for the host tests,
// which drive the window by hand. Until the kernel installs it every denial is
// recorded as before — a missing hook costs the old flood, never silence.

/// How many records of one class one task may put into the ring per window.
///
/// **Per class**, not per task alone: capability denials, seccomp audit records
/// and ring-3 exec refusals each get this many ([`denial_class`]). One budget
/// shared by the three let one class silence another: `captest` spends 13
/// capability denial admits before it issues its one audited call (116), and
/// with a shared budget of four that audit record was never written (gate 40).
/// A loop is cut off after the fourth record of its class, and the classes it
/// does not flood keep their own four.
const DENIAL_RECORDS_PER_WINDOW: u32 = azos_limits::CAP_DENIAL_RECORDS_PER_WINDOW as u32;

/// The record classes a task's entry keeps a separate budget for.
const DENIAL_CLASSES: usize = 3;

/// The budget a record of `kind_code` spends: 0 for a capability denial (every
/// code of the frozen kind numbering, typed and untyped alike), 1 for a seccomp
/// audit record, 2 for a ring-3 exec refusal.
#[inline]
fn denial_class(kind_code: u8) -> usize {
    match kind_code {
        DENIAL_KIND_SECCOMP_AUDIT | DENIAL_KIND_RAW_SYSCALL => 1,
        DENIAL_KIND_EXEC_REFUSED => 2,
        _ => 0,
    }
}

/// Entries in the per-task table: `MAX_TASKS` on default builds. Written out
/// rather than taken from `azos_sched::task::MAX_TASKS` because the host
/// harness's `azos_sched` shim (`tests/host/syscall-tests/shims/sched`) does
/// not export it. The eviction rule keeps the table correct at any size — a
/// smaller one only evicts sooner.
const DENIAL_BUCKETS: usize = 64;

/// The action code of a `SAFETY_CAP_DENIED_SUPPRESSED` record whose suppressed
/// denials were of more than one kind. No kind code reaches it: the frozen
/// `CapKind::denial_code` numbering ends in the twenties.
pub const DENIAL_KIND_MIXED: u8 = 0xFF;

/// One class's budget inside a task's entry.
#[derive(Clone, Copy)]
struct ClassBudget {
    /// Records of this class admitted in the current window.
    recorded: u32,
    /// Records of this class refused in the current window.
    suppressed: u32,
    /// The kind those were of, or `DENIAL_KIND_MIXED`. Meaningless while
    /// `suppressed == 0`.
    kind: u8,
}

impl ClassBudget {
    const FRESH: Self = Self { recorded: 0, suppressed: 0, kind: 0 };
}

#[derive(Clone, Copy)]
struct DenialBucket {
    used: bool,
    tid: u32,
    /// Clock value at which the current window opened. One window for every
    /// class: the classes differ in budget, not in time.
    start: u64,
    /// Indexed by [`denial_class`].
    class: [ClassBudget; DENIAL_CLASSES],
}

/// The summaries one entry owes: at most one per class.
#[derive(Clone, Copy)]
struct Owed {
    items: [(u8, u32); DENIAL_CLASSES],
    n: usize,
}

impl Owed {
    const NONE: Self = Self { items: [(0, 0); DENIAL_CLASSES], n: 0 };

    fn push(&mut self, owed: (u8, u32)) {
        // At most one summary per class reaches one `Owed`: an entry is either
        // claimed (its evicted owner's counts) or expired (its own), never both
        // in one admit, so `n` stays within `DENIAL_CLASSES`.
        if self.n < DENIAL_CLASSES {
            self.items[self.n] = owed;
            self.n += 1;
        }
    }

    fn as_slice(&self) -> &[(u8, u32)] {
        &self.items[..self.n]
    }
}

impl DenialBucket {
    const FREE: Self = Self { used: false, tid: 0, start: 0, class: [ClassBudget::FRESH; DENIAL_CLASSES] };

    #[inline]
    fn expired(&self, now: u64, window: u64) -> bool {
        now.wrapping_sub(self.start) >= window
    }

    /// The summaries this entry owes, one per class that suppressed anything,
    /// in class order, and forget them.
    fn take_pending(&mut self) -> Owed {
        let mut owed = Owed::NONE;
        if !self.used {
            return owed;
        }
        for c in self.class.iter_mut() {
            if c.suppressed != 0 {
                owed.push((c.kind, c.suppressed));
                c.suppressed = 0;
            }
        }
        owed
    }
}

#[derive(Clone, Copy)]
struct DenialLimiter {
    now: fn() -> u64,
    window: u64,
    summary: fn(u8, u32),
}

static CAP_DENY_LIMITER: azos_sync::SpinLock<Option<DenialLimiter>> =
    azos_sync::SpinLock::new(None);

static DENIAL_TABLE: azos_sync::SpinLock<[DenialBucket; DENIAL_BUCKETS]> =
    azos_sync::SpinLock::new([DenialBucket::FREE; DENIAL_BUCKETS]);

/// Install the per-task bound on denial records. Called once at boot.
///
/// `now` is the clock a window is measured on and `window_ticks` its length in
/// that clock's units — the kernel passes `timebase::now` and
/// `timebase::TIMER_FREQ`, one second. `summary` writes one
/// `SAFETY_CAP_DENIED_SUPPRESSED` record, `kind_code` as its action code and
/// `count` as its detail.
pub fn set_cap_deny_limiter(
    now: fn() -> u64,
    window_ticks: u64,
    summary: fn(kind_code: u8, count: u32),
) {
    *CAP_DENY_LIMITER.lock() = Some(DenialLimiter { now, window: window_ticks, summary });
}

/// Uninstall the bound and forget every window. Host tests only: both are
/// process statics the next test would inherit.
#[cfg(test)]
pub fn __cap_deny_limiter_clear_for_tests() {
    *CAP_DENY_LIMITER.lock() = None;
    *DENIAL_TABLE.lock() = [DenialBucket::FREE; DENIAL_BUCKETS];
}

/// The entry whose window opened longest ago.
fn oldest_bucket(table: &[DenialBucket; DENIAL_BUCKETS], now: u64) -> usize {
    let mut best = 0;
    for (i, b) in table.iter().enumerate() {
        if now.wrapping_sub(b.start) > now.wrapping_sub(table[best].start) {
            best = i;
        }
    }
    best
}

/// May the calling task put one more denial record of `kind_code` into the
/// ring? The denial is counted either way.
///
/// The table lock is released before a summary is written, the rule every hook
/// in this file follows. A summary owed by the window this call closes is
/// written BEFORE the caller writes its own record, so the ring reads in the
/// order things happened.
fn admit_denial_record(kind_code: u8) -> bool {
    admit_denial_record_for(azos_sched::current_task_tid(), kind_code)
}

/// [`admit_denial_record`] for task `tid` rather than the running task.
pub(crate) fn admit_denial_record_for(tid: u32, kind_code: u8) -> bool {
    let lim = match *CAP_DENY_LIMITER.lock() {
        Some(l) => l,
        None => return true,
    };
    let now = (lim.now)();
    let class = denial_class(kind_code);
    let (admit, owed) = {
        let mut table = DENIAL_TABLE.lock();
        let (idx, mut owed) = match table.iter().position(|b| b.used && b.tid == tid) {
            Some(i) => (i, Owed::NONE),
            None => {
                let i = table
                    .iter()
                    .position(|b| !b.used)
                    .or_else(|| table.iter().position(|b| b.expired(now, lim.window)))
                    .unwrap_or_else(|| oldest_bucket(&table, now));
                let owed = table[i].take_pending();
                table[i] = DenialBucket { used: true, tid, start: now, ..DenialBucket::FREE };
                (i, owed)
            }
        };
        let b = &mut table[idx];
        if b.expired(now, lim.window) {
            // Merged, not assigned: an entry claimed just above holds its
            // evicted owner's counts in `owed` and has none of its own.
            let mine = b.take_pending();
            for &o in mine.as_slice() {
                owed.push(o);
            }
            b.start = now;
            for c in b.class.iter_mut() {
                c.recorded = 0;
            }
        }
        let c = &mut b.class[class];
        let admit = if c.recorded < DENIAL_RECORDS_PER_WINDOW {
            c.recorded += 1;
            true
        } else {
            c.kind = if c.suppressed == 0 || c.kind == kind_code { kind_code } else { DENIAL_KIND_MIXED };
            c.suppressed = c.suppressed.saturating_add(1);
            false
        };
        (admit, owed)
    };
    for &(kind, count) in owed.as_slice() {
        write_out(&lim, kind, count);
    }
    admit
}

/// One count a closed window held back, to the flight record and, as the same
/// count, to the decision log and the security chain.
fn write_out(lim: &DenialLimiter, kind: u8, count: u32) {
    (lim.summary)(kind, count);
    if !cfg!(feature = "cap-window-summary-unrecorded-canary") {
        azos_decision::report_window_suppressed(kind, count);
    }
}

/// Write out every count a closed window is still holding, and free the entries
/// whose windows are over.
///
/// For the flood that stops: its task makes no further denial to close the
/// window, so without this the count would wait for that task's next mistake,
/// possibly forever. The kernel calls it from `system_wdt_task` just before
/// `logger_flush`, so the summary reaches the disk on the same pass. A window
/// still open is left alone — its count is not final.
pub fn cap_denial_flush_pending() {
    let lim = match *CAP_DENY_LIMITER.lock() {
        Some(l) => l,
        None => return,
    };
    let now = (lim.now)();
    // One summary per class per entry at most: 64 entries x 3 classes x 8 bytes,
    // 1.5 KiB on the watchdog's stack.
    let mut owed = [(0u8, 0u32); DENIAL_BUCKETS * DENIAL_CLASSES];
    let mut n = 0;
    {
        let mut table = DENIAL_TABLE.lock();
        for b in table.iter_mut() {
            if b.used && b.expired(now, lim.window) {
                let mine = b.take_pending();
                for &o in mine.as_slice() {
                    owed[n] = o;
                    n += 1;
                }
                *b = DenialBucket::FREE;
            }
        }
    }
    for &(kind, count) in &owed[..n] {
        write_out(&lim, kind, count);
    }
}

/// Write out the counts `tid` is holding, whatever its window, and free its
/// entry. The kernel calls it from the task-exit hook: a task killed mid-flood
/// must not take its counts with it.
pub fn cap_denial_task_exit(tid: u32) {
    let lim = match *CAP_DENY_LIMITER.lock() {
        Some(l) => l,
        None => return,
    };
    let owed = {
        let mut table = DENIAL_TABLE.lock();
        let Some(bucket) = table.iter_mut().find(|b| b.used && b.tid == tid) else { return };
        let pending = bucket.take_pending();
        *bucket = DenialBucket::FREE;
        pending
    };
    for &(kind, count) in owed.as_slice() {
        write_out(&lim, kind, count);
    }
}

/// The task-exit hook of the syscall layer: denial counts and the login exchange end with the task.
pub fn task_exit(tid: u32) {
    cap_denial_task_exit(tid);
    crate::keys::login_task_exit(tid);
}

// ── Seccomp audit records ─────────────────────────────────────────────────
//
// An image profile in audit mode (`ImageProfile::audit`,
// `crates/core/caps/src/seccomp.rs`) lets a syscall outside its row through instead
// of refusing it, and the dispatcher reports each one here. The record takes
// the per-task bound above with a budget of its own (`denial_class`): a ring-3
// loop of unlisted calls cannot evict the records beside it in the ring, a
// task's capability denials cannot use up its audit records or the reverse,
// and what it asks for past the bound comes out as one
// `SAFETY_CAP_DENIED_SUPPRESSED` with action `DENIAL_KIND_SECCOMP_AUDIT`.

/// The action code of a `SAFETY_CAP_DENIED_SUPPRESSED` record for suppressed
/// seccomp audit records. Outside the frozen kind numbering, like
/// `DENIAL_KIND_MIXED`. Audit records are summarised apart from capability
/// denials, never folded into `DENIAL_KIND_MIXED`.
pub const DENIAL_KIND_SECCOMP_AUDIT: u8 = 0xFE;

azos_common::ro_hook! {
    /// Where an audited syscall is recorded, installed by the kernel at boot. A hook
    /// for the reason `CAP_DENY_RECORDER` is one.
    static SECCOMP_AUDIT_RECORDER: fn(u16);
}
/// Install the seccomp audit recorder. Called once at boot.
pub fn set_seccomp_audit_recorder(f: fn(syscall_nr: u16)) {
    SECCOMP_AUDIT_RECORDER.set(f);
}

/// Uninstall the seccomp audit recorder. Host tests only: it is a process static
/// the next test would inherit.
#[cfg(test)]
pub fn __seccomp_audit_recorder_clear_for_tests() {
    SECCOMP_AUDIT_RECORDER.clear_for_tests();
}

/// Record one syscall an audit-mode filter let through.
///
/// `syscall_dispatch_out` calls it on `FilterVerdict::Audit` only: a listed
/// syscall, or one from a task with no filter, never reaches it. Cold and out of
/// line, so the filter check on the dispatch path stays a few instructions. The
/// lock is released before the recorder runs, as in every hook in this file.
/// With no recorder installed nothing is recorded and nothing is counted.
#[cold]
#[inline(never)]
pub fn record_seccomp_audit(syscall_nr: u16) {
    record_seccomp_audit_for(azos_sched::current_task_tid(), syscall_nr);
}

/// [`record_seccomp_audit`] charged to task `tid`'s bound: an io_ring entry
/// audited on its owner's profile, whichever context runs the pass.
pub fn record_seccomp_audit_for(tid: u32, syscall_nr: u16) {
    let r = SECCOMP_AUDIT_RECORDER.get();
    if let Some(f) = r {
        if admit_denial_record_for(tid, DENIAL_KIND_SECCOMP_AUDIT) {
            f(syscall_nr);
        }
    }
}

/// The action code of a `SAFETY_CAP_DENIED_SUPPRESSED` record for suppressed
/// [`refuse_raw_syscall`] records; outside the frozen kind numbering, like
/// [`DENIAL_KIND_SECCOMP_AUDIT`], whose per-task budget it shares.
pub const DENIAL_KIND_RAW_SYSCALL: u8 = 0xFC;

/// Kconfig SYSCALL_VDSO_ONLY: may a native trap at `pc` carrying `num` run?
/// Always with the option off; on, only from `num`'s own entry in the caller's
/// vDSO. Gate canary `vdso-entry-check-canary`: every trap may.
#[inline(always)]
pub fn native_call_site_ok(num: u64, pc: u64) -> bool {
    !azos_limits::SYSCALL_VDSO_ONLY
        || cfg!(feature = "vdso-entry-check-canary")
        || azos_abi::vdso::is_syscall_entry_trap(azos_sched::current_vdso_base() as u64, pc, num, {
            use azos_arch::ArchPlatform as _;
            azos_arch::ARCH.vdso_syscall_entry().trap_pc
        })
}

/// A native trap [`native_call_site_ok`] refused: nothing runs, the caller
/// gets `Denied` and the task goes on. Recorded on the audit records'
/// per-task bound, so a loop of raw traps cannot flood the log. Out of line
/// and not `#[cold]`, for the reason [`seccomp_deny_kill`] gives.
#[inline(never)]
pub fn refuse_raw_syscall(num: u64, pc: u64) -> i64 {
    azos_ipc::trace_event(azos_ipc::TRACE_SYSCALL, num as u32, 0xDEAD, 0, 0);
    let tid = azos_sched::current_task_tid();
    if admit_denial_record_for(tid, DENIAL_KIND_RAW_SYSCALL) {
        azos_records::kwarn!("[VDSO] tid={} syscall {} refused: trap at {:#x} is not its vDSO entry", tid, num, pc);
    }
    azos_abi::error::Status::Denied.to_syscall_ret()
}

/// what `dispatch.rs`'s `FilterVerdict::
/// Deny` arm does — Linux strict-mode `SECCOMP_RET_KILL_PROCESS` semantics
/// for an unlisted syscall from a confined task, in place of the old `-1`
/// return. U07-6 named that `-1` as indistinguishable from a
/// generic failure (libsys reads a denied 581 as "posted", a denied 580 as
/// `Ok(None)`) and numerically identical to `Status::Refused.to_syscall_ret()`;
/// killing removes the ambiguity instead of adding a third code to
/// disambiguate it.
///
/// **Lives here, not in `dispatch.rs`,** so a host test can call it directly:
/// `dispatch.rs` is `include_str!`'d as text by this crate's test suite
///, never compiled, so nothing there can be driven or observed by a
/// real test — only string-matched. `dispatch.rs`'s `Deny` arm calls this
/// and nothing else (`both_the_deny_arm_and_this_function_agree` below pins
/// that by source text).
///
/// The record is written BEFORE the kill: an unauditable kill defeats the
/// point of recording the denial at all, and this function never returns,
/// so there is no later point at which the record could still land.
///
/// The exit note of a breach: the image's profile did not list `what`, a
/// number of `kind`. A Linux parent reads it as `SIGSYS`
/// (`azos_linux_abi::exit_status`).
pub const fn breach_exit(kind: azos_abi::exit_note::BreachKind, what: u64) -> i32 {
    azos_abi::exit_note::ExitNote::Breach { kind, what: what as u16 }.code()
}

// NOT `#[cold]`: measured +18/+8 instr on every syscall's floor when it was —
// the attribute reshapes the caller (`dispatch`), not just this function.
#[inline(never)]
pub(crate) fn seccomp_deny_kill(num: u64) -> ! {
    // A forced stop (`SYS_STOP`) empties the target's filter so
    // that its next syscall lands here. That is a stop, not a profile breach:
    // it ends with the stop's note and says so, instead of a breach and a
    // `[SECCOMP]` line.
    if let Some(code) = azos_sched::scheduler::take_current_forced_exit() {
        forced_stop_exit(num, code)
    }
    azos_ipc::trace_event(
        azos_ipc::TRACE_SYSCALL,
        num as u32, 0xDEAD, 0, 0, // 0xDEAD = denied marker, same as before V1.8
    );
    // Operator-visible and gate-greppable: before V1.8, `uhello`'s own
    // userspace probe (`userspace/tests/uhello/src/main.rs`) observed the `-1`
    // `getpid` returned and printed the refusal itself. It cannot do that
    // anymore — the syscall that would have told it never returns — so the
    // console line moves here, the one place on this path that still runs.
    // `tools/gate/ci_check.sh`'s three seccomp rows key on `uhello`'s old line
    // and need a new one to grep; this is the replacement (see the report
    // for the exact rows and why this line's shape was chosen to be
    // greppable per-row: tid identifies WHICH task, `num` WHICH syscall).
    azos_records::kwarn!(
        "[SECCOMP] tid={} killed: syscall {} not in its profile",
        azos_sched::current_task_tid(), num,
    );
    azos_sched::task_exit_with_code(breach_exit(azos_abi::exit_note::BreachKind::Syscall, num))
}

/// [`seccomp_deny_kill`] for a call to a kernel-hosted endpoint whose interface
/// (host key `key`, `azos_devif::key`) is not in the image's profile
/// (`ImageProfile::ifaces`): the same breach, the same exit code, a line that
/// names the interface because the call number (`SYS_IPC_CALL`) is listed.
#[inline(never)]
pub(crate) fn seccomp_deny_iface_kill(key: u16) -> ! {
    let num = azos_abi::syscall_nr::SYS_IPC_CALL;
    if let Some(code) = azos_sched::scheduler::take_current_forced_exit() {
        forced_stop_exit(num, code)
    }
    azos_ipc::trace_event(azos_ipc::TRACE_SYSCALL, num as u32, 0xDEAD, 0, 0);
    azos_records::kwarn!(
        "[SECCOMP] tid={} killed: endpoint interface {} not in its profile",
        azos_sched::current_task_tid(), key,
    );
    azos_sched::task_exit_with_code(breach_exit(azos_abi::exit_note::BreachKind::Iface, u64::from(key)))
}

/// What `SYS_INVOKE` does with an op whose class the image's profile does not
/// list (`ImageProfile::ops`): the same breach as an unlisted syscall number,
/// the same exit code, a line that names the op because the number
/// (`SYS_INVOKE`) is listed.
#[inline(never)]
pub(crate) fn seccomp_deny_op_kill(op: u16) -> ! {
    let num = azos_abi::syscall_nr::SYS_INVOKE;
    if let Some(code) = azos_sched::scheduler::take_current_forced_exit() {
        forced_stop_exit(num, code)
    }
    azos_ipc::trace_event(azos_ipc::TRACE_SYSCALL, num as u32, 0xDEAD, 0, 0);
    azos_records::kwarn!(
        "[SECCOMP] tid={} killed: invoke op {:#06x} (kind {}, class {}) not in its profile",
        azos_sched::current_task_tid(), op, azos_abi::invoke::op_kind(op), azos_abi::invoke::op_class(op),
    );
    azos_sched::task_exit_with_code(breach_exit(azos_abi::exit_note::BreachKind::Op, u64::from(op)))
}

/// The forced-stop half of [`seccomp_deny_kill`]: end the task
/// with the code the stop asked for, and say who did it.
#[inline(never)]
fn forced_stop_exit(num: u64, code: i32) -> ! {
    // A member of an ending thread group is stopped by its own
    // process, not by an ancestor; nothing to say.
    if azos_sched::group::current_group_ending() {
        azos_sched::task_exit_with_code(code)
    }
    azos_records::kprintln!(
        "[KILL] tid={} stopped by an ancestor at syscall {}: exit {:#x}",
        azos_sched::current_task_tid(), num, code,
    );
    azos_sched::task_exit_with_code(code)
}

// ── Degraded-mode containment on the untyped path ─────────────────────────

/// What an untyped write returns while degraded-mode containment refuses it.
///
/// The errno every typed twin returns for `CapError::Contained`, so a program
/// learns the same thing whichever door it used: the authority is suspended,
/// not gone, and no retry brings it back before the containment ends. Never
/// `Again`, which says that nothing is ready yet.
pub(crate) const E_CONTAINED: i64 = azos_abi::error::Status::Contained.to_syscall_ret();

/// Is this untyped write refused by degraded-mode containment?
///
/// # Why the untyped calls need it
///
/// Containment lives in `CapTable::get` and `holds_kind_resource_with`, so it
/// only ever reached the typed path. The untyped twins answer from
/// a socket's owner stamp or a
/// descriptor table, and none of those consults degraded mode — so while
/// contained, a task whose `send_typed` was refused sent the same bytes with
/// `send` on the same socket. Containment refuses
/// every WRITE through a capability, files and sockets included.
/// Receiving and closing stay live, and so does releasing — destroying a port
/// or an io_ring, unregistering a driver, all on the typed side — which still
/// needs its capability. Motor direction changes are refused in the motor
/// layer instead (`MOTOR_REFUSED_HALTED`). The twins are listed in
/// `tests/host/syscall-tests/src/unit6_contain.rs`.
///
/// # Ring 3 only
///
/// A kernel task holds no capabilities, so "a write through a capability" does not describe it. The kernel's own companion link, which carries the order that ends
/// containment, does not traverse these handlers (it calls `azos_net` directly);
/// this keeps a refusal off that link if it ever starts to.
///
/// # What containment still lets through
///
/// The holder of the companion-link grant (`holds_companion_link_grant`) may
/// dial and write the socket connected to the configured companion
/// (`companion_peer`): the operator's signed clear arrives on that link, and
/// nothing else ends containment. Its other sockets, every other task, and
/// every other destination stay refused. Typed and untyped calls decide it in
/// the same handler.
///
/// # Where each caller puts it
///
/// After the arguments and the caller's authority are checked, so a task that
/// does not hold the object still gets its usual refusal and learns nothing
/// from containment; before anything is copied or written. A containment
/// refusal is not recorded: the caller holds the capability, the reason
/// `note_typed_denial` drops `Contained`.
#[inline]
pub(crate) fn untyped_write_contained() -> bool {
    azos_sched::current_user_pt() != 0 && azos_caps::cap::degraded_active()
}

/// An IPv4 address and port.
type V4Peer = ([u8; 4], u16);

/// The companion the behaviour engine dials: CONFIG.INI
/// `behavior_server_ip` / `behavior_server_port`. `None` while no port is
/// configured, so nothing is exempt.
fn companion_peer() -> Option<V4Peer> {
    let port = azos_config::BEHAVIOR_SERVER_PORT.load(core::sync::atomic::Ordering::Relaxed);
    let port = u16::try_from(port).ok().filter(|p| *p != 0)?;
    Some((azos_config::behavior_server_ip_bytes(), port))
}

/// Does the caller hold the companion-link grant: the `authority` endpoint,
/// `WRITE`, which only the behaviour engine's row is seeded with? Asked
/// without the containment step, as the endpoint's own server does.
fn holds_companion_link_grant() -> bool {
    azos_caps::cap_store::with_table(azos_sched::current_task_tid(), |t| link_grant_in(t)).unwrap_or(false)
}

pub(crate) fn link_grant_in(t: &azos_caps::cap::CapTable) -> bool {
    azos_ipc::endpoint::table_holds_host_badge_right_uncontained(
        t, azos_devif::key::AUTHORITY, 0, azos_abi::cap::CapPerms::WRITE)
}

/// The one write containment lets through the untyped socket calls: the
/// holder of the companion-link grant talking to the configured companion, so
/// the operator's signed clear can still arrive over the link that carries it.
/// Every other socket of that task, and every other task, stays refused.
fn companion_link_exempt(holds_grant: bool, dest: Option<V4Peer>, peer: Option<V4Peer>) -> bool {
    !cfg!(feature = "link-exempt-canary") && holds_grant && dest.is_some() && dest == peer
}

/// May the caller write socket `fd` (a stream socket it owns) although
/// containment is armed? Only to the companion it is connected to.
pub fn contained_send_exempt(fd: u64) -> bool {
    holds_companion_link_grant()
        && companion_link_exempt(true, azos_net::socket::socket_peer_v4(fd as i32), companion_peer())
}

/// What a failed `accept` answers: `EACCES` for a connection the egress gate
/// refused (a retry would only take the next queued one), `EAGAIN` otherwise.
pub(crate) fn accept_failure(conn: i32) -> i64 {
    if conn == azos_net::socket::EGRESS_REFUSED && !cfg!(feature = "accept-refusal-canary") {
        azos_abi::error::Status::Denied.to_syscall_ret()
    } else if conn == azos_net::socket::ACCEPT_NO_SOCKET {
        azos_abi::error::Status::TableFull.to_syscall_ret()
    } else {
        azos_abi::error::Status::Again.to_syscall_ret()
    }
}

// ── User virtual-address ceiling ─────────────────────────────────────────────
//
// Was a hardcoded `0x8000_0000` copy of `USER_STACK_TOP` in
// `crates/core/sched/src/process.rs`, kept in sync by hand because that constant
// used to be private and could not be imported. It is `pub` now (and derived
// from the platform's `RAM_BASE` rather than a literal — VF2's `RAM_BASE =
// 0x4000_0000` sits inside the old `0x8000_0000` ceiling, which put the user
// stack and MMIO window inside kernel-owned RAM there and made
// `vmm::kernel_entry_collision` refuse every `exec`; see the derivation's own
// doc comment in `process.rs`), so this is now the same value by
// construction instead of two literals someone has to remember to move
// together.
//
// WHY a syscall-side copy exists at all: user and kernel page tables **share
// their L1/L0 tables** (`vmm::copy_kernel_entries_to_user` splices the kernel
// and MMIO entries into every user PT).  A VA-taking syscall that walks the
// "user" page table above this line is therefore editing the *kernel's* page
// table.  `sys_munmap(0x1000_0000, 4096)` used to zero the UART PTE for every
// hart; the next `kprintln!` faulted in S-mode and, with `panic = "abort"`,
// reset the board.  On a robot that is a physical-safety event, so any syscall
// that takes a raw VA range must reject addresses at or above this bound
// before touching a PTE.
pub(crate) const USER_VA_TOP: usize = azos_sched::process::USER_STACK_TOP;

// ── ELF bounce buffers for SYS_SPAWN_EX and the Linux execve ───────────────────────────
pub use crate::exec_bounce::exec_bounce_addr;
pub(crate) const EXEC_MAX_BYTES: usize = azos_limits::EXEC_BOUNCE_KB * 1024;
pub(crate) const STREAM_MAX_BYTES: usize = azos_limits::EXEC_STREAM_MAX_MB * 1024 * 1024;

/// The bytes of one exec bounce buffer, 8-aligned: the image is hashed in place, and SHA-256 takes word loads only from an aligned start.
#[repr(C, align(8))]
pub(crate) struct ExecBounce(pub [u8; EXEC_MAX_BYTES]);

impl core::ops::Deref for ExecBounce {
    type Target = [u8; EXEC_MAX_BYTES];
    fn deref(&self) -> &Self::Target { &self.0 }
}

impl core::ops::DerefMut for ExecBounce {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 }
}

/// A slot's payload: its buffer, taken from [`BOUNCE_CACHE`] the first time the slot is used.
pub(crate) struct BounceBuf(*mut ExecBounce);

// SAFETY: the pointer is reached only through the claim's guard.
unsafe impl Send for BounceBuf {}

impl BounceBuf {
    pub(crate) const fn empty() -> Self { Self(core::ptr::null_mut()) }

    /// False when the slot has no buffer and the cache has none to give.
    pub(crate) fn ensure(&mut self) -> bool {
        if self.0.is_null() {
            self.0 = BOUNCE_CACHE.alloc_zeroed();
        }
        !self.0.is_null()
    }
}

impl core::ops::Deref for BounceBuf {
    type Target = [u8; EXEC_MAX_BYTES];
    fn deref(&self) -> &Self::Target {
        assert!(!self.0.is_null());
        // SAFETY: non-null, and owned for the life of the kernel.
        unsafe { &(*self.0).0 }
    }
}

impl core::ops::DerefMut for BounceBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        assert!(!self.0.is_null());
        // SAFETY: as above, and the guard is exclusive.
        unsafe { &mut (*self.0).0 }
    }
}

static BOUNCE_CACHE: azos_mm::cache::Cache<ExecBounce> = azos_mm::cache::Cache::new();

/// Fill and seal the buffers' cache (Kconfig `MM_PRELOAD_CACHES`).
pub fn preload_exec_bounce() -> bool { BOUNCE_CACHE.preload(azos_limits::EXEC_BOUNCE_SLOTS) }

pub fn exec_bounce_sealed() -> bool { BOUNCE_CACHE.is_sealed() }

// ── Where the FD table went ───────────────────────────────────────────────────
//
// It used to live here, as `static KERNEL_FD_TABLE: Mutex<FdTable>`. It now
// lives in `kernel/src/boot/seams.rs` inside `KernelFileOps`, together with the doc
// comment explaining why it is a `Mutex` and not a `SpinLock` — that
// reasoning is about holding a lock across a real FAT32 read, which is the
// implementation's problem and not this crate's.
//
// This crate no longer knows that descriptors are indices into a table, or
// that a table exists. That is the point: a `FileOps` in a signature here
// would have kept the filesystem's descriptor model inside the TCB behind an
// interface, which satisfies `tcb_check.sh` without making the partition true.

// ── Console I/O ───────────────────────────────────────────────────────────────

// ── Process ───────────────────────────────────────────────────────────────────

/// `SYS_EXIT`: the task ends with the note `Exited(code & 0xffff)`.
pub fn sys_exit(code: u64) -> i64 {
    azos_sched::task_exit_with_code(azos_abi::exit_note::ExitNote::exited(code).code())
}

/// Does the caller host a foreign program: a thread that registered a foreign entry? Canary `native-getpid-served-canary`: every caller does.
#[inline]
pub(crate) fn hosts_foreign_program() -> bool {
    #[cfg(feature = "personality-foreign")]
    if azos_sched::foreign::current_entry() != 0 {
        return true;
    }
    cfg!(feature = "native-getpid-served-canary")
}

/// A foreign program's process id, for the runtime that hosts it: its leader's task id. A native process is `DOMAIN_SELF`
/// and has no number of its own; one that asks is told the call is not served.
#[inline]
pub fn sys_getpid() -> i64 {
    if !hosts_foreign_program() {
        return azos_abi::error::Status::Unsupported.to_syscall_ret();
    }
    azos_sched::current_proc_tid() as i64
}

pub fn sys_yield() -> i64 {
    azos_sched::task_yield();
    0
}

/// `SYS_FOREIGN_FORK`'s process copy (`crate::foreign`).
#[cfg(feature = "personality-foreign")]
pub fn sys_fork(sepc: u64, user_sp: u64, regs: &azos_sched::UserRegs) -> i64 {
    // **The child inherits descriptors and is seeded from its own row**
    //. Its files
    // and pipe ends are duplicates sharing the parent's open descriptions, at
    // the parent's exact handles; its other capabilities are minted from the
    // topology row its parent was seeded from, never copied from the
    // parent's table. See `crate::foreign_fork`.
    //
    // A verbatim copy of the parent's table was built here and
    // reverted: `userspace/tests/ipctest` phase C caught a child
    // resolving its parent's runtime port and destroying it. Runtime objects
    // (ports, shared memory, rings, channels, sockets) are still not
    // inherited; a parent's handle on one is stale in the child. The
    // parent-owned endpoint bootstrap (`endpoint_inherit_at_fork`) is
    // unchanged and runs after this.
    // A fork from a thread group copies its shared address space
    // with no other member changing its layout meanwhile, and the
    // descriptors it duplicates are owned by the process, not the thread.
    // Paused first, so the copy's own reclaim hold never waits under the lock.
    let _reclaim_off = azos_sched::current_aspace().and_then(pager::reclaim_pause);
    let _mm = azos_sched::group::mm_lock();
    let parent = azos_sched::current_proc_tid();
    azos_sched::process::sys_fork_impl_hooked(sepc, user_sp, regs, &mut |child| {
        if !fork_regions_to_child(child) {
            return Err(azos_abi::error::Status::NoMemory.to_syscall_ret());
        }
        crate::foreign_fork::child_setup(parent, child).map_err(|e| e.to_syscall_ret())
    })
}
/// `DOMAIN_WAIT`, both forms: wait up to `timeout_ns` (0: look once;
/// `WAIT_FOREVER`: no limit) for `take` to find the notice, and answer
/// `(child, code)`. `take` is asked with the caller's process. Its `NotYet`
/// waits; `NotOurs` is `NotChild` at once, since asking again will never help.
/// `any`: waiting for whichever child ends, which is `NotChild` when the
/// process has none left that could. The task is marked as waiting for a
/// child before each look, so an exit between the look and the sleep wakes
/// it; the sleep is also bounded to 10 ms against a wake that misses it. A
/// child that has not ended in that time is `TimedOut`. Canary
/// `domain-wait-timeout-refused-canary`: it is `-1`.
pub(crate) fn domain_wait(
    timeout_ns: u64,
    any: bool,
    mut take: impl FnMut(u32) -> Result<(u32, i32), azos_sched::WaitpidMiss>,
) -> Result<(u32, i32), i64> {
    use azos_abi::error::Status;
    use azos_sched::WaitpidMiss;
    let deadline = azos_time::now().saturating_add(azos_abi::time::ns_to_ticks_ceil(
        timeout_ns,
        azos_time::TIMER_FREQ,
    ));
    let me = azos_sched::current_proc_tid();
    loop {
        if timeout_ns != 0 {
            azos_sched::scheduler::set_current_waits_child(true);
        }
        let r = take(me);
        let now = azos_time::now();
        let r = match r {
            Ok(v) => Ok(v),
            Err(WaitpidMiss::NotOurs) => Err(Status::NotChild.to_syscall_ret()),
            Err(WaitpidMiss::NotYet) if timeout_ns == 0 || now >= deadline => {
                Err(if cfg!(feature = "domain-wait-timeout-refused-canary") { -1 } else { Status::TimedOut.to_syscall_ret() })
            }
            Err(WaitpidMiss::NotYet) if any && !azos_sched::scheduler::has_reapable_child(me) => {
                Err(Status::NotChild.to_syscall_ret())
            }
            Err(WaitpidMiss::NotYet) if crate::ushell::stop_requested() => Err(Status::Interrupted.to_syscall_ret()),
            Err(WaitpidMiss::NotYet) => {
                crate::ushell::park_until(deadline.min(now.saturating_add(crate::ushell::ms_ticks(10))));
                continue;
            }
        };
        azos_sched::scheduler::set_current_waits_child(false);
        return r;
    }
}

/// `DOMAIN_WAIT` on `DOMAIN_SELF`: `w0` how long to wait; the other words 0.
/// Reaps whichever child of the process ended first: its task id (a name, as
/// `SYS_GETPID` gives one) and its exit note in `note`. Being the parent is the
/// authority; no word names the child. A wait for one child takes its
/// `Cap<Domain>` ([`crate::domain_cap::wait`]).
pub fn sys_domain_wait(w: &[u64], note: &mut u64) -> i64 {
    if w[1..4].iter().any(|&x| x != 0) {
        return azos_abi::error::Status::Invalid.to_syscall_ret();
    }
    let taken = domain_wait(w[0], true, |me| azos_sched::take_exit_note(me).ok_or(azos_sched::WaitpidMiss::NotYet));
    match taken {
        Ok((child, code)) => {
            *note = u64::from(code as u32);
            i64::from(child)
        }
        Err(e) => e,
    }
}

// ── Exec: only images a seccomp profile is bound to ───────────────────────
//
// The seccomp image table (`crates/core/caps/src/seccomp.rs`, `IMAGE_SHA256`) is a
// whitelist of user images: an image whose SHA-256
// no profile is bound to is not started on any path. The autorun loader and the
// shell refuse it in the kernel; `SYS_SPAWN_EX` and the Linux `execve` refuse it
// for ring 3, with `Denied`.

/// `SAFETY_EXEC_REFUSED` action code for an image no profile is bound to that
/// ring 3 asked to start (`SYS_SPAWN_EX`, the Linux `execve`). The autorun
/// loader writes 0, the shell 1.
pub const EXEC_REFUSED_ACTION_RING3: u8 = 2;

/// `SAFETY_EXEC_REFUSED` action code for a bound native image that asks for a dynamic linker (`PT_INTERP`).
pub const EXEC_REFUSED_ACTION_INTERP: u8 = 9;

/// Bounded by the same per-task window as every exec refusal: a loop of such images writes a few records and one summary.
pub(crate) fn record_interp_refused(digest: &[u8; 32]) -> bool {
    let head = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    record_exec_refused_recorded(EXEC_REFUSED_ACTION_INTERP, head)
}

/// The action code of a `SAFETY_CAP_DENIED_SUPPRESSED` record whose suppressed
/// records were all ring-3 exec refusals. Outside the frozen kind numbering,
/// like `DENIAL_KIND_MIXED`.
pub const DENIAL_KIND_EXEC_REFUSED: u8 = 0xFD;

azos_common::ro_hook! {
    /// Where a refused ring-3 exec is recorded, installed by the kernel at boot. A
    /// hook for the reason `CAP_DENY_RECORDER` is one.
    static EXEC_REFUSED_RECORDER: fn(u8, u32);
}
/// Install the exec-refusal recorder. Called once at boot.
pub fn set_exec_refused_recorder(f: fn(action_code: u8, digest_head: u32)) {
    EXEC_REFUSED_RECORDER.set(f);
}

/// Uninstall the exec-refusal recorder. Host tests only.
#[cfg(test)]
pub fn __exec_refused_recorder_clear_for_tests() {
    EXEC_REFUSED_RECORDER.clear_for_tests();
}

/// Is `elf` an image a seccomp image profile is bound to? When it is not, the
/// refusal is recorded and the answer is no.
///
/// The record takes the per-task bound the capability denials use, under
/// `DENIAL_KIND_EXEC_REFUSED`, and reaches the ring only: a ring-3 loop of
/// refused execs is cut at the bound and gets no synchronous write per call.
/// `detail` is the first four bytes of the digest, big-endian, as the autorun
/// loader and the shell write it.
#[cfg_attr(target_os = "none", allow(dead_code, reason = "used by the host suite; the spawn path checks by digest"))]
pub(crate) fn exec_image_is_bound(elf: &[u8]) -> bool {
    exec_image_is_bound_by_digest(&azos_caps::seccomp::image_digest(elf))
}

/// Same check as [`exec_image_is_bound`], for a digest the caller already
/// computed: the image is read and hashed in one pass
/// (`image_cache::read_verified`), so hashing it again here would be a second
/// SHA-256 pass over up to `EXEC_BOUNCE_KB` of image with a bounce slot owned.
pub(crate) fn exec_image_is_bound_by_digest(digest: &[u8; 32]) -> bool {
    if azos_caps::seccomp::image_for_digest(digest).is_some() {
        return true;
    }
    let head = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    record_exec_refused(EXEC_REFUSED_ACTION_RING3, head);
    false
}

/// Record one ring-3 image refusal under `action_code`: through the
/// installed recorder, under the per-task bound the capability denials use
/// (`DENIAL_KIND_EXEC_REFUSED`), ring only.
pub(crate) fn record_exec_refused(action_code: u8, digest_head: u32) {
    let _ = record_exec_refused_recorded(action_code, digest_head);
}

/// [`record_exec_refused`], answering whether the record reached the
/// recorder (for a console line that says so).
pub(crate) fn record_exec_refused_recorded(action_code: u8, digest_head: u32) -> bool {
    let r = EXEC_REFUSED_RECORDER.get();
    if let Some(f) = r {
        if admit_denial_record(DENIAL_KIND_EXEC_REFUSED) {
            f(action_code, digest_head);
            return true;
        }
    }
    false
}

/// After an `execve`'s commit: the current task slot's endpoint resolve cache
/// (Kconfig `IPC_RESOLVE_CACHE`) is the old image's, and goes.
#[cfg(feature = "personality-linux")]
pub(crate) fn exec_forget_resolves() {
    azos_ipc::endpoint::resolve_cache::clear_task(azos_sched::current_task_tid());
}

// `SYS_SLEEP_UNTIL` and `SYS_SLEEP_UNTIL`: `crate::sleep`.

// ── File I/O ──────────────────────────────────────────────────────────────────

/// The flags of an open and the rights of the handle it mints, or `-EINVAL`
/// for a bit `OpenFlags` does not name or an open that asks for neither
/// `READ` nor `WRITE`. An open that changes the tree ([`OpenFlags::changes_tree`])
/// needs write authority over the result: `open` creates and truncates
/// inside the open itself, and a handle opened for writing rewrites the
/// file's bytes (security survey; Storage L12). Linux closed the same gap in
/// Landlock ABI v3 (`LANDLOCK_ACCESS_FS_TRUNCATE`, 6.2): an open-time
/// truncate had bypassed a sandbox that forbade `truncate`.
fn open_flags_of(w: u64) -> Result<(OpenFlags, azos_abi::cap::CapPerms), i64> {
    match OpenFlags::from_bits(w).and_then(|f| f.perms().map(|p| (f, p))) {
        Some(fp) => Ok(fp),
        None => Err(azos_abi::error::Status::Invalid.to_syscall_ret()),
    }
}

/// Resolve a `SYS_IPC_CALL` destination, recording a capability
/// denial the way every other typed family records one.
///
/// The resolution itself lives in `azos_ipc::endpoint::endpoint_dest_for`,
/// next to the object and its tests. What this adds is the half that can only
/// live here: `note_typed_denial` is `pub(crate)` to this crate, so a forged
/// or stale endpoint handle would otherwise be refused correctly and recorded
/// **nowhere** — which is exactly the hole that function's own doc describes,
/// one family at a time, with the gate saying nothing.
///
/// `Unserved` is deliberately not recorded: the caller holds a real
/// capability and the service simply has not started, which is not a program
/// reaching past its authority. Recording it would bury the real denials under
/// every call made during a boot race.
pub fn endpoint_dest_recording(caller_tid: u32, cap_raw: azos_abi::cap::HandleWord) -> Option<azos_ipc::endpoint::Dest> {
    use azos_ipc::endpoint::EndpointCapError;
    match azos_ipc::endpoint::endpoint_resolve(caller_tid, cap_raw) {
        Ok(d) => Some(d),
        Err(EndpointCapError::Cap(e)) => {
            note_typed_denial(azos_abi::cap::ty::ENDPOINT, e);
            None
        }
        Err(_) => None,
    }
}

/// [`endpoint_dest_recording`] for the task `caller_tid` in task slot
/// `caller_idx` (the current one), through its resolve cache
/// (`azos_ipc::endpoint::resolve_cache`, Kconfig `IPC_RESOLVE_CACHE`): a
/// hit answers from the cache; a miss is the full resolution, recording a
/// refusal as before, and keeps what it accepted.
#[inline(always)]
pub fn endpoint_dest_at(caller_idx: usize, caller_tid: u32, cap_raw: azos_abi::cap::HandleWord) -> Option<azos_ipc::endpoint::Dest> {
    match azos_ipc::endpoint::resolve_cache::hit(caller_idx, caller_tid, cap_raw) {
        Some(d) => Some(d),
        None => endpoint_dest_miss(caller_idx, caller_tid, cap_raw),
    }
}

/// [`endpoint_dest_at`], with the serving task's slot as a hint (the IPC
/// fast path's): the resolve cache's on a hit (`resolve_cache::hit_at`,
/// unchecked), `usize::MAX` on a miss.
#[inline(always)]
pub fn endpoint_dest_slot_at(caller_idx: usize, caller_tid: u32, cap_raw: azos_abi::cap::HandleWord) -> Option<(azos_ipc::endpoint::Dest, usize)> {
    match azos_ipc::endpoint::resolve_cache::hit_at(caller_idx, caller_tid, cap_raw) {
        Some((d, s)) => Some((d, s as usize)),
        None => endpoint_dest_miss(caller_idx, caller_tid, cap_raw).map(|d| (d, usize::MAX)),
    }
}

/// [`endpoint_dest_at`]'s miss, out of line: the hit path keeps a small
/// frame.
#[inline(never)]
fn endpoint_dest_miss(caller_idx: usize, caller_tid: u32, cap_raw: azos_abi::cap::HandleWord) -> Option<azos_ipc::endpoint::Dest> {
    let d = endpoint_dest_recording(caller_tid, cap_raw)?;
    azos_ipc::endpoint::resolve_cache::fill(caller_idx, caller_tid, cap_raw, d);
    Some(d)
}

/// `SYS_CAP_DERIVE`'s capability step for an endpoint: mint, in
/// `tid`'s table, a copy of the unbadged endpoint capability `cap_raw`
/// carrying `badge` with `rights` and `caveats` (`CapTable::mint_badged`'s rules, and only
/// of an endpoint a task serves: `azos_ipc::endpoint::mint_badged`). A
/// refusal is recorded under `ty::ENDPOINT`, here, where the
/// capability is resolved (the arm in `crate::ipc_v2` only maps codes).
pub fn mint_badged_recording(
    tid: u32,
    cap_raw: azos_abi::cap::HandleWord,
    badge: u32,
    rights: azos_abi::cap::CapPerms,
    expiry_ns: u64,
    caveats: &azos_caps::cap::Caveats,
) -> Result<azos_abi::cap::CapHandle, azos_caps::cap::CapError> {
    let r = azos_ipc::endpoint::mint_badged_caveated(tid, azos_abi::cap::CapHandle::from_word(cap_raw).unwrap_or(azos_abi::cap::CAP_NULL), badge, rights, expiry_ns, caveats);
    if let Err(e) = r {
        note_typed_denial(azos_abi::cap::ty::ENDPOINT, e);
    }
    r
}

/// `SYS_SCHEDCTL`'s capability step: `cap_raw` names, in `tid`'s own
/// table, a live capability to the kernel-hosted `time` endpoint with `WRITE`.
/// A refusal is recorded under `ty::ENDPOINT`, here, where the capability
/// is resolved (the arm in `crate::schedctl` only maps codes). Each grant is a
/// use: the warrant's caveats are discharged as by `get` (a `QUOTA` is charged).
pub fn time_warrant_recording(tid: u32, cap_raw: azos_abi::cap::HandleWord) -> Result<(), azos_caps::cap::CapError> {
    use azos_abi::cap::{CapHandle, CapPerms};
    use azos_caps::cap::{targets, Cap, CapError};
    let h = CapHandle::from_word(cap_raw).unwrap_or(azos_abi::cap::CAP_NULL);
    let r = azos_caps::cap_store::read_table(tid, |t| {
        let Some((kind, _, res)) = t.peek_raw(h) else { return Err(CapError::Stale) };
        if kind != ty::ENDPOINT
            || azos_ipc::endpoint::host_key_of_ref(res) != Some(azos_devif::key::TIME)
        {
            return Err(CapError::WrongKind);
        }
        t.get(Cap::<targets::Endpoint>::from_raw(h), CapPerms::WRITE).map(|_| ())
    })
    .unwrap_or(Err(CapError::Stale));
    if let Err(e) = r {
        if note_typed_denial_recorded(tid, ty::ENDPOINT, e) {
            azos_records::kwarn!(
                "[SCHED] schedctl REFUSED: tid {} lacks the time endpoint WRITE (recorded)", tid);
        }
    }
    r
}

fn errno_for_file_err(e: azos_caps::cap::CapError) -> i64 {
    use azos_abi::error::Status;
    use azos_caps::cap::CapError;
    // Every typed refusal in this file reaches the recorder here — the one
    // choke point all twelve of these functions share. `Contained` is filtered
    // inside `note_typed_denial`, not here.
    note_typed_denial(azos_abi::cap::ty::FILE, e);
    match e {
        CapError::Stale | CapError::Revoked => Status::CapStale.to_syscall_ret(),
        CapError::WrongKind => Status::CapKind.to_syscall_ret(),
        CapError::MissingPerms => Status::CapPerms.to_syscall_ret(),
        CapError::Contained => Status::Contained.to_syscall_ret(),
        CapError::Spent | CapError::OverQuota => Status::Quota.to_syscall_ret(),
        CapError::NoSpace => Status::TableFull.to_syscall_ret(),
    }
}

/// `NODE_OPENAT`: a0 = the directory (a `Cap<Dir>`, a tree `Cap<File>`),
/// a1 = a NUL-terminated name relative to it, a2 = the flags. Opens the name
/// beneath the directory's root ([`name_in_root`]) and mints a `Cap<File>`
/// naming the descriptor into the caller's own table. Returns the raw handle,
/// `-1` if the open fails, `Invalid` for flags [`open_flags_of`] refuses or a
/// name that leaves the directory, `TableFull` if the cap table is full, the
/// directory's capability error (`CapKind` for a handle that is not a
/// directory), `CapPerms` when the flags change the tree and nothing the
/// directory may be judged by covers the result with `WRITE` ([`sole_judge`]).
pub fn sys_file_openat_typed(dir_raw: u64, rel_ptr: u64, flags: u64) -> i64 {
    let (flags, perms) = match open_flags_of(flags) {
        Ok(fp) => fp,
        Err(e) => return e,
    };
    let mut paths = NameAndPath::empty();
    let mut root = [0u8; azos_caps::file_cap::TREE_PATH_MAX];
    let root_len = match name_in_root(dir_raw, azos_abi::invoke::NODE_OPENAT, rel_ptr, false, &mut paths, JOINED, &mut root) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if flags.changes_tree() {
        if let Err(e) = covering_tree(dir_raw, paths.get(JOINED), true, azos_abi::cap::CapPerms::WRITE, azos_abi::invoke::NODE_OPENAT) {
            return e;
        }
    }
    paths.give_back(JOINED);
    open_beneath(&root[..root_len], paths.get(JOINED), flags, perms)
}

/// `NODE_SUBDIR`: a0 = the directory (a `Cap<Dir>`), a1 = a NUL-terminated
/// name beneath it, a2 = the rights (`READ` and/or `WRITE`, a subset of the
/// directory's). Mints, into the caller's own table, a `Cap<Dir>` for that
/// subdirectory: a child of the directory's capability in the warrant tree
/// (its caveats, deadline and revocation), a tree of its own in the region
/// reserved for minted ones. Returns the raw handle; `Unsupported` without
/// Kconfig `FS_SUBDIR_CAPS`, `Invalid` for rights outside `READ | WRITE`, none,
/// or a name that is not strictly beneath the directory (`.`, `a/..`, an
/// escape), `NameTooLong`, the filesystem's answer for a missing name
/// (`NotFound`) and `NotDir` for one that is not a directory, `CapPerms` for
/// rights the directory lacks (one a row granted may take them from another tree
/// of the caller that covers the name, and the handle is then that tree's child) or a `WRITE` tree in the installer's subtree
/// ([`azos_caps::file_cap::mint_may_write`]), `TableFull` when no handle or no
/// minted tree is left. Needs `READ` on the directory.
///
/// The name is asked of the filesystem beneath the DIRECTORY's root, as a
/// stat is: a backend that follows links keeps the lookup beneath it.
pub fn sys_subdir_typed(dir_raw: u64, name_ptr: u64, rights: u64) -> i64 {
    use azos_abi::cap::CapPerms;
    use azos_abi::error::Status;
    let want = match u8::try_from(rights).ok().map(CapPerms::from_bits_truncate) {
        Some(p) if p.bits() as u64 == rights && p.bits() != 0 && CapPerms::RW.contains(p) => p,
        _ => return Status::Invalid.to_syscall_ret(),
    };
    let mut paths = NameAndPath::empty();
    let mut root = [0u8; azos_caps::file_cap::TREE_PATH_MAX];
    let root_len = match name_in_root(dir_raw, azos_abi::invoke::NODE_SUBDIR, name_ptr, false, &mut paths, JOINED, &mut root) {
        Ok(n) => n,
        Err(e) => return e,
    };
    // After the handle is resolved, so a stale one answers as it does for every
    // op of the table whether or not the option is built.
    if !azos_limits::FS_SUBDIR_CAPS && !cfg!(feature = "subdir-option-ignored-canary") {
        return Status::Unsupported.to_syscall_ret();
    }
    // Canary `subdir-naive-join-canary`: the name is appended to the root as
    // written, `..` and an absolute name included.
    #[cfg(feature = "subdir-naive-join-canary")]
    {
        let root = &root[..root_len];
        let sep = usize::from(root_len > 1);
        let room = root_len + sep + paths.name().len();
        let _ = paths.write_with(JOINED, room, |name, out| {
            out[..root_len].copy_from_slice(root);
            out[root_len..root_len + sep].fill(b'/');
            let len = name.len().min(out.len() - root_len - sep);
            out[root_len + sep..root_len + sep + len].copy_from_slice(&name[..len]);
            Ok(root_len + sep + len)
        });
    }
    let path = paths.get(JOINED);
    // The directory itself is no subdirectory of it: lending the root of a
    // tree would be lending the tree.
    if path == &root[..root_len] && !cfg!(feature = "subdir-self-canary") {
        return Status::Invalid.to_syscall_ret();
    }
    if path.len() > azos_caps::file_cap::TREE_PATH_MAX {
        return Status::NameTooLong.to_syscall_ret();
    }
    if want.contains(CapPerms::WRITE) && !azos_caps::file_cap::mint_may_write(path) {
        return errno_for_file_err(azos_caps::cap::CapError::MissingPerms);
    }
    let ops = match fs_for(&mut paths) { Ok(o) => o, Err(e) => return e };
    let path = paths.get(JOINED);
    match ops.stat_beneath(caller_root(&root[..root_len]), path) {
        Ok(st) if st.kind == azos_abi::fs::NodeKind::Dir => {}
        Ok(_) => return Status::NotDir.to_syscall_ret(),
        Err(e) => return e,
    }
    let tid = azos_sched::current_task_tid();
    // Looked at before a tree is interned, so a refused request never uses up
    // an entry of the minted region; `mint_subtree` decides under the lock.
    let dir = crate::caps::handle_or_return!(dir_raw);
    let held = azos_caps::cap_store::with_table(tid, |t| t.peek_raw(dir).map(|(_, p, _)| p))
        .flatten();
    // Canary `subdir-rights-kept-canary`: the handle gets the directory's
    // rights whatever was asked.
    let want = match held {
        Some(p) if cfg!(feature = "subdir-rights-kept-canary") => p,
        _ => want,
    };
    // The handle hangs under the capability that has the rights: the directory's, or the row's own tree that covers the name.
    let dir = match held {
        Some(p) if !p.contains(want) => match covering_tree(dir_raw, path, false, want, azos_abi::invoke::NODE_SUBDIR) { Ok(t) => t, Err(e) => return e },
        _ => dir,
    };
    let Some(resource) = azos_caps::file_cap::mint_tree(path) else {
        return Status::TableFull.to_syscall_ret();
    };
    let r = azos_caps::cap_store::mint_subtree(tid, dir, resource, want);
    // The new handle holds its own reference (or there is none): the mint's goes.
    azos_caps::file_cap::tree_put(resource);
    match r {
        Ok(h) => crate::caps::seal_ret(azos_sched::current_task_tid(), h),
        Err(e) => errno_for_file_err(e),
    }
}

/// The one capability that judges what is done through the directory `dir_raw`. `Some` for a directory that was minted or
/// lent: its rights are what its maker chose, and another tree of the caller never widens them. `None` for a directory the
/// caller's row granted: the trees of one row complete each other, so the read-only root names and a write tree changes.
/// A handle that is gone meanwhile judges alone too, and admits nothing.
fn sole_judge(dir_raw: u64) -> Result<Option<azos_abi::cap::CapHandle>, i64> {
    let tid = azos_sched::current_task_tid();
    let dir = crate::caps::open_handle(tid, dir_raw)?;
    Ok((!azos_caps::cap_store::is_granted_tree(tid, dir)).then_some(dir))
}

/// The capability that gives `need` over the joined `path` for `op`, asked through the directory `dir_raw`: that directory's
/// when it judges alone ([`sole_judge`]), else any held tree's. So the root `Cap<Dir>` of a row, read-only, lets a task
/// write exactly where the row granted a write tree. `CapPerms` when none covers it.
fn covering_tree(dir_raw: u64, path: &[u8], strict: bool, need: azos_abi::cap::CapPerms, op: u16) -> Result<azos_abi::cap::CapHandle, i64> {
    let mut root = [0u8; azos_caps::file_cap::TREE_PATH_MAX];
    match held_tree_for(path, strict, need, op, sole_judge(dir_raw)?, &mut root) {
        Some(Ok((tree, _))) => Ok(tree),
        Some(Err(e)) => Err(errno_for_file_err(e)),
        None => Err(errno_for_file_err(azos_caps::cap::CapError::MissingPerms)),
    }
}

/// A tree `Cap<File>` the caller holds that covers `path` (`strict`: `path`
/// is an entry of the tree, not its root) and resolves for `op` with `need`
/// (`get_op`: every caveat of the warrant, an op mask against `op`'s class,
/// a quota, a receipt), and the resource it names. Every covering tree is
/// tried in turn, so a masked one does not hide an unmasked one; `Some(Err)`
/// is the refusal of the last that was tried. `None`: no held tree covers the
/// path with the right. With `only`, no other handle is asked. The tree's root
/// path is written to `root`; the handle and the length are the answer.
fn held_tree_for(
    path: &[u8],
    strict: bool,
    need: azos_abi::cap::CapPerms,
    op: u16,
    only: Option<azos_abi::cap::CapHandle>,
    root: &mut [u8; azos_caps::file_cap::TREE_PATH_MAX],
) -> Option<Result<(azos_abi::cap::CapHandle, usize), azos_caps::cap::CapError>> {
    use azos_abi::cap::ty;
    use azos_caps::cap::{targets::File, Cap};
    use azos_caps::file_cap::{still_covers, tree_in, tree_path};
    let write = need.contains(azos_abi::cap::CapPerms::WRITE);
    // The covering trees first, by index, under the tree table's lock alone;
    // then the caller's capability table, under its own. Its handles pin the
    // trees they name, so a minted tree's cover is checked again there and
    // its root read there: its index may name another path by now.
    let mask = if write {
        azos_caps::file_cap::trees_covering_for_write(path, strict)
    } else {
        azos_caps::file_cap::trees_covering(path, strict)
    };
    if mask == 0 {
        return None;
    }
    let tid = azos_sched::current_task_tid();
    azos_caps::cap_store::with_table(tid, |t| {
        let mut last = None;
        let covering = |r: u32, p: azos_abi::cap::CapPerms| tree_in(r, mask) && p.contains(need) && still_covers(r, path, strict, write);
        for h in t.handles_where(ty::FILE, |r, _, p| covering(r, p)).filter(|&h| only.is_none_or(|o| o == h)) {
            match t.get_op(Cap::<File>::from_raw(h), need, op) {
                Ok(r) => match tree_path(r, root) {
                    Some(n) => return Some(Ok((h, n))),
                    None => continue,
                },
                Err(e) => last = Some(Err(e)),
            }
        }
        last
    })
    .flatten()
}

/// The root path of the directory capability `cap_raw`, written to `root`:
/// a tree `Cap<File>` holding `need`, checked for `op` (its op mask names
/// the op's class). A `Cap<File>` that names a descriptor is not a directory
/// (`CapKind`), as a tree is not a descriptor ([`file_fd_for`]).
fn dir_root_for(
    cap_raw: u64,
    need: azos_abi::cap::CapPerms,
    op: u16,
    root: &mut [u8; azos_caps::file_cap::TREE_PATH_MAX],
) -> Result<usize, i64> {
    use azos_abi::error::Status;
    use azos_caps::cap::{targets::File, Cap};

    let cap: Cap<File> = Cap::from_raw(crate::caps::open_handle(azos_sched::current_task_tid(), cap_raw)?);
    let tid = azos_sched::current_task_tid();
    // The root is read under the table's lock: the handle pins its tree, so a
    // close racing this call cannot free the entry and give it to another path.
    let found = azos_caps::cap_store::with_table(tid, |t| {
        t.get_op(cap, need, op).map(|res| {
            azos_caps::file_cap::is_tree_resource(res).then(|| azos_caps::file_cap::tree_path(res, root))
        })
    });
    match found {
        Some(Ok(Some(Some(n)))) => Ok(n),
        Some(Ok(Some(None))) => Err(Status::CapStale.to_syscall_ret()),
        Some(Ok(None)) => Err(errno_for_file_err(azos_caps::cap::CapError::WrongKind)),
        Some(Err(e)) => Err(errno_for_file_err(e)),
        None => Err(Status::Invalid.to_syscall_ret()),
    }
}

/// Open `path`, beneath `root`, and mint the `Cap<File>` for it: the one place a
/// ring-3 file open reaches the filesystem.
fn open_beneath(root: &[u8], path: &[u8], flags: OpenFlags, perms: azos_abi::cap::CapPerms) -> i64 {
    let ops = match file_ops() { Some(o) => o, None => return fs_absent() };
    let fd = ops.open_at(root, path, flags);
    if fd < 0 {
        return fd;
    }
    grant_opened_file(fd, perms)
}

/// Mint the `Cap<File>` naming descriptor `fd`, just opened by the caller, or
/// close it again. The second half of an open ([`open_beneath`]).
fn grant_opened_file(fd: i64, perms: azos_abi::cap::CapPerms) -> i64 {
    use azos_abi::error::Status;
    use azos_caps::cap::targets::File;
    let tid = azos_sched::current_task_tid();
    // a file the task opened itself is giftable (DELEGATE), like a socket.
    match azos_caps::cap_store::grant::<File>(tid, perms.union(azos_abi::cap::CapPerms::DELEGATE), fd as u32) {
        Some(cap) => crate::caps::seal_ret(tid, cap.raw()),
        None => {
            // Undo the open. A descriptor no capability names would hold one
            // of the task's `FDS_PER_TASK` slots until it exited. Nothing
            // names it yet, so the plain close is the right one.
            if let Some(o) = file_ops() { let _ = o.close(fd as i32); }
            Status::TableFull.to_syscall_ret()
        }
    }
}

/// The open of a path the Linux personality already holds (it joined
/// the guest's name onto the task's working directory). The directory it is
/// opened beneath is the held tree capability that covers the path with the
/// rights the flags need; a path no held tree covers is refused (recorded),
/// as an open through a handle the task does not hold would be. Ring 3 only.
#[cfg(feature = "personality-linux")]
pub(crate) fn file_open_typed_kpath(path: &[u8], flags: OpenFlags) -> i64 {
    use azos_abi::error::Status;
    let Some(perms) = flags.perms() else { return Status::Invalid.to_syscall_ret() };
    if azos_sched::current_user_pt() == 0 {
        return -1;
    }
    if !azos_caps::file_cap::path_is_plain(path) {
        return Status::Invalid.to_syscall_ret();
    }
    let need = if flags.changes_tree() { azos_abi::cap::CapPerms::RW } else { azos_abi::cap::CapPerms::READ };
    let mut root = [0u8; azos_caps::file_cap::TREE_PATH_MAX];
    let root_len = match held_tree_for(path, true, need, azos_abi::invoke::NODE_OPENAT, None, &mut root) {
        Some(Ok((_, n))) => n,
        // A holder while degraded mode is armed: a WRITE through a
        // capability is contained as the others are.
        Some(Err(e)) => return errno_for_file_err(e),
        None => {
            record_cap_denial(ty::FILE, 0, true);
            return Status::Denied.to_syscall_ret();
        }
    };
    if let Err(e) = scratch_reach(&root[..root_len], path) {
        return e;
    }
    open_beneath(&root[..root_len], path, flags, perms)
}

/// The directory a path the Linux personality holds is stat'ed or listed
/// beneath: the held tree `Cap<File>` with `READ` that covers the path (the
/// tree's root itself counts, so a task holding `/fat` lists it), resolved
/// for `op` as the open's is ([`file_open_typed_kpath`]). A path no held
/// tree covers is refused (recorded) as the open is, so the personality's
/// stat, opendir and getdents reach no path the task could not open, and
/// the filesystem is told where the caller is rooted ([`caller_root`]).
/// Ring 3 only.
///
/// Gate canary `linux-path-unfloored-canary` (never in a real build): no
/// tree is asked and every path is rooted at `/`.
#[cfg(feature = "personality-linux")]
pub(crate) struct KpathRoot {
    buf: [u8; azos_caps::file_cap::TREE_PATH_MAX],
    len: usize,
}

#[cfg(feature = "personality-linux")]
impl KpathRoot {
    pub(crate) fn covering(path: &[u8], op: u16) -> Result<Self, i64> {
        use azos_abi::error::Status;
        let mut root = Self { buf: [0u8; azos_caps::file_cap::TREE_PATH_MAX], len: 0 };
        if cfg!(feature = "linux-path-unfloored-canary") {
            root.buf[..1].copy_from_slice(azos_common::path::ROOT_DIR);
            root.len = 1;
            return Ok(root);
        }
        if azos_sched::current_user_pt() == 0 {
            return Err(-1);
        }
        if !azos_caps::file_cap::path_is_plain(path) {
            return Err(Status::Invalid.to_syscall_ret());
        }
        match held_tree_for(path, false, azos_abi::cap::CapPerms::READ, op, None, &mut root.buf) {
            Some(Ok((_, len))) => {
                root.len = len;
                scratch_reach(&root.buf[..len], path)?;
                Ok(root)
            }
            Some(Err(e)) => Err(errno_for_file_err(e)),
            None => {
                record_cap_denial(ty::FILE, 0, true);
                Err(Status::Denied.to_syscall_ret())
            }
        }
    }

    fn root(&self) -> &[u8] {
        caller_root(&self.buf[..self.len])
    }

    /// The record of `path` beneath the root (`NODE_STATAT`'s seam).
    pub(crate) fn stat(&self, path: &[u8]) -> Result<azos_abi::fs::Stat, i64> {
        fs_or_nosys()?.stat_beneath(self.root(), path).map(|st| azos_abi::fs::Stat { rights: entry_rights(path, st.kind, None), ..st })
    }

    /// The entries of the directory `path` beneath the root from `cookie` on (`NODE_READDIR`'s seam).
    pub(crate) fn list(&self, path: &[u8], cookie: u64, each: &mut dyn FnMut(&azos_abi::fs::DirItem<'_>) -> bool) -> Result<bool, i64> {
        fs_or_nosys()?.list(self.root(), path, cookie, each)
    }
}

/// The open file a `Cap<File>` of the caller names, for what the personality keeps about it. No authority: the
/// transfer that follows is checked and recorded by its own call.
#[cfg(feature = "personality-linux")]
pub(crate) fn file_desc_of(handle: azos_abi::cap::CapHandle) -> Result<u64, i64> {
    azos_caps::cap_store::with_table(azos_sched::current_task_tid(), |t| t.peek_raw(handle)).flatten()
        .filter(|&(kind, _, file)| kind == ty::FILE && !azos_caps::file_cap::is_tree_resource(file))
        .map(|(_, _, file)| u64::from(file))
        .ok_or(azos_abi::error::Status::CapStale.to_syscall_ret())
}

/// Resolve a `Cap<File>` to its descriptor under the caller's table lock, and
/// release the lock before any file I/O — the same shape as
/// `sys_gpio_read_typed`, so a FAT32 read never holds a cap table.
///
/// `op` is the op the use performs (`NODE_READ`, `NODE_WRITE`, ...): it
/// discharges an `OP_MASK` caveat of the capability.
pub(crate) fn file_fd_for(cap_raw: u64, need: azos_abi::cap::CapPerms, op: u16) -> Result<u64, i64> {
    use azos_abi::error::Status;
    use azos_caps::cap::{targets::File, Cap};

    let cap: Cap<File> = Cap::from_raw(crate::caps::open_handle(azos_sched::current_task_tid(), cap_raw)?);
    let tid = azos_sched::current_task_tid();
    match azos_caps::cap_store::get_op_read(tid, cap, need, op) {
        // A `Cap<File>` naming a directory TREE (
        // `azos_caps::file_cap`) names no descriptor: refused as the wrong
        // kind of object, never handed on as a descriptor number.
        Some(Ok(fd)) if azos_caps::file_cap::is_tree_resource(fd) => {
            Err(errno_for_file_err(azos_caps::cap::CapError::WrongKind))
        }
        Some(Ok(fd)) => Ok(fd as u64),
        Some(Err(e)) => Err(errno_for_file_err(e)),
        None => Err(Status::Invalid.to_syscall_ret()),
    }
}

/// The place programs of a Linux layer share in an open file (`FILE_CURSOR`, `NODE_SEEK`), for the runtime that hosts
/// one: a thread that registered a foreign entry. A native program keeps its own place and is told the call is not served.
mod shared_place {
    use super::Place;
    const NOT_SERVED: i64 = azos_abi::error::Status::Unsupported.to_syscall_ret();

    /// Gate canary `shared-place-native-canary`: any caller is served.
    pub fn served() -> bool {
        #[cfg(feature = "personality-foreign")]
        if azos_sched::foreign::current_entry() != 0 {
            return true;
        }
        cfg!(feature = "shared-place-native-canary")
    }

    #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
    pub use crate::linux_place::{read, seek, write};
    #[cfg(not(any(feature = "personality-linux", feature = "personality-foreign")))]
    pub fn read(_: u32, _: impl FnOnce(u64) -> i64) -> i64 { NOT_SERVED }
    #[cfg(not(any(feature = "personality-linux", feature = "personality-foreign")))]
    pub fn write(_: u32, _: impl FnOnce(Place) -> i64) -> i64 { NOT_SERVED }
    #[cfg(not(any(feature = "personality-linux", feature = "personality-foreign")))]
    pub fn seek(_: u32, _: i64, _: u32) -> i64 { NOT_SERVED }

    /// `place` as the caller may name it, or the answer.
    pub fn admit(place: Place) -> Result<Place, i64> {
        if place == Place::Cursor && !served() { Err(NOT_SERVED) } else { Ok(place) }
    }
}

/// `NODE_READ`: a0=cap, a1=buf, a2=count, a3=the place. Requires `READ`.
pub fn sys_file_read_at(cap_raw: u64, buf: u64, count: u64, place: u64) -> i64 {
    let Some(place @ (Place::At(_) | Place::Cursor)) = Place::from_word(place) else {
        return azos_abi::error::Status::Invalid.to_syscall_ret();
    };
    let place = match shared_place::admit(place) { Ok(p) => p, Err(e) => return e };
    let need = azos_abi::cap::CapPerms::READ;
    match file_fd_for(cap_raw, need, azos_abi::invoke::NODE_READ) {
        Ok(fd) => {
            let mut held = || file_cap_held(cap_raw, fd, need, azos_abi::invoke::NODE_READ);
            if place == Place::Cursor {
                return shared_place::read(fd as u32, |at| read_run(fd, Place::At(at), buf, count, &mut held));
            }
            read_run(fd, place, buf, count, &mut held)
        }
        Err(e) => e,
    }
}

/// `NODE_WRITE`: a0=cap, a1=buf, a2=count, a3=the place. Requires `WRITE`.
pub fn sys_file_write_at(cap_raw: u64, buf: u64, count: u64, place: u64) -> i64 {
    let Some(place) = Place::from_word(place) else {
        return azos_abi::error::Status::Invalid.to_syscall_ret();
    };
    let place = match shared_place::admit(place) { Ok(p) => p, Err(e) => return e };
    let need = azos_abi::cap::CapPerms::WRITE;
    match file_fd_for(cap_raw, need, azos_abi::invoke::NODE_WRITE) {
        Ok(fd) => {
            let mut held = || file_cap_held(cap_raw, fd, need, azos_abi::invoke::NODE_WRITE);
            if place == Place::Cursor {
                return shared_place::write(fd as u32, |place| write_run(fd, place, buf, count, &mut held));
            }
            write_run(fd, place, buf, count, &mut held)
        }
        Err(e) => e,
    }
}

/// `cap_raw` still names a live capability for descriptor `fd` with `need`: asked again between the steps of
/// a long transfer, so a revocation or a deadline ends it at the next step. Charges no quota.
fn file_cap_held(cap_raw: u64, fd: u64, need: azos_abi::cap::CapPerms, op: u16) -> bool {
    let tid = azos_sched::current_task_tid();
    let Ok(handle) = crate::caps::open_handle(tid, cap_raw) else { return false };
    let file = azos_caps::cap::Cap::<azos_caps::cap::targets::File>::from_raw(handle);
    azos_caps::cap_store::with_table(tid, |t| t.continues_op(file, fd as u32, need, op)).unwrap_or(false)
}

/// Whether a ring-3 transfer goes on to its next step: the task is not being stopped, a write is not
/// contained, and `held` (the authority the call started with) still stands.
fn io_goes_on(write: bool, held: &mut dyn FnMut() -> bool) -> bool {
    // Gate canary `io-run-no-recheck-canary`: a long transfer is never asked again after its first step.
    if cfg!(feature = "io-run-no-recheck-canary") { return true; }
    if azos_sync::preempt::need_resched() { azos_sched::task_yield(); }
    !crate::sleep::stop_requested() && !(write && untyped_write_contained()) && held()
}

/// The bytes a ring-3 call moves: the count asked for, capped at `IO_CALL_MAX` (Gate canary `io-run-uncapped-canary`: not capped).
fn io_total(count: usize) -> usize {
    if cfg!(feature = "io-run-uncapped-canary") { count } else { count.min(IO_CALL_MAX) }
}

/// A user copy can fault after copying whole VM pages. Account for each page
/// separately, even when a 4 KiB file request straddles a user page boundary.
fn copy_io_step(at: &mut u64, buf: &mut [u8], write: bool) -> usize {
    let mut copied = 0;
    while copied < buf.len() {
        let page_left = azos_arch::PAGE_SIZE - (*at as usize % azos_arch::PAGE_SIZE);
        let len = (buf.len() - copied).min(page_left);
        let part = &mut buf[copied..copied + len];
        let user = azos_sched::UserSlice::<u8>::new(*at, len);
        let result = if write { user.read_into(part) } else { user.write_from(part) };
        if result.is_err() { break; }
        copied += len;
        *at += len as u64;
    }
    copied
}

/// The user range a file transfer moves, from `base`.
struct UserSpan<'a> {
    base: u64,
    /// The file is written: bytes come from the range.
    write: bool,
    /// Where the copy through the kernel's buffer goes on.
    at: &'a core::cell::Cell<u64>,
    /// A page was not the caller's to use.
    fault: &'a core::cell::Cell<bool>,
}

impl azos_common::caller_mem::CallerMem for UserSpan<'_> {
    fn copy(&mut self, at: usize, part: &mut [u8]) -> usize {
        let user = azos_sched::UserSlice::<u8>::new(self.base.wrapping_add(at as u64), part.len());
        if self.write { user.read_resident(part) } else { user.write_resident(part) }
    }

    fn resolve(&mut self, at: usize) -> bool {
        let addr = self.base.wrapping_add(at as u64);
        let there = if self.write {
            azos_sched::UserPtr::<u8>::new(addr).read().is_ok()
        } else {
            azos_sched::user_range_prepare_write(addr as usize, 1)
        };
        self.fault.set(!there);
        there
    }

    fn settle(&mut self, moved: usize) {
        self.at.set(self.base.wrapping_add(moved as u64));
    }
}

fn user_file_transfer(
    ops: &dyn crate::file_ops::FileOps, fd: i32, place: Place, buf: u64, total: usize,
    write: bool, held: &mut dyn FnMut() -> bool,
) -> i64 {
    use azos_abi::error::Status;
    use azos_sched::domain::{self, BounceCharge};
    let owner = azos_sched::scheduler::current_domain().unwrap_or(domain::NONE);
    let Some(_charge) = BounceCharge::new(owner, IO_BOUNCE) else { return Status::NoMemory.to_syscall_ret() };
    let mut tmp = core::mem::MaybeUninit::<[u8; IO_BOUNCE]>::uninit();
    let bounce = bounce_zeroed(&mut tmp, total.min(IO_BOUNCE));
    let (at, fault) = (core::cell::Cell::new(buf), core::cell::Cell::new(false));
    let mut span = UserSpan { base: buf, write, at: &at, fault: &fault };
    let moved = ops.transfer_run(fd, place, write, total, Some(&mut span), bounce, &mut || io_goes_on(write, held), &mut |part| {
        let mut to = at.get();
        let n = copy_io_step(&mut to, part, write);
        at.set(to);
        fault.set(n == 0 && !part.is_empty());
        n
    });
    if moved <= 0 && fault.get() { Status::Fault.to_syscall_ret() } else { moved }
}

/// The typed file write over bytes already in a kernel buffer (the Linux
/// personality's `writev` gather, K2): the same `WRITE` check and the same
/// containment refusal as [`sys_file_write_at`] from ring 3, then ONE
/// `write` of all of it (one hold of the description's position lock).
#[cfg(feature = "personality-linux")]
pub(crate) fn file_write_typed_kbuf(cap_raw: u64, place: Place, src: &[u8]) -> i64 {
    match file_fd_for(cap_raw, azos_abi::cap::CapPerms::WRITE, azos_abi::invoke::NODE_WRITE) {
        Ok(fd) => {
            if untyped_write_contained() { return E_CONTAINED; }
            match file_ops() { Some(o) => o.write(fd as i32, place, src), None => fs_absent() }
        }
        Err(e) => e,
    }
}

/// The typed file read into a kernel buffer (the Linux `readv` scatter
/// source, K2): the `READ` check of [`sys_file_read_at`], ONE `read`.
#[cfg(feature = "personality-linux")]
pub(crate) fn file_read_typed_kbuf(cap_raw: u64, at: u64, dst: &mut [u8]) -> i64 {
    match file_fd_for(cap_raw, azos_abi::cap::CapPerms::READ, azos_abi::invoke::NODE_READ) {
        Ok(fd) => match file_ops() { Some(o) => o.read(fd as i32, Place::At(at), dst), None => fs_absent() },
        Err(e) => e,
    }
}

/// `SYS_CAP_CLOSE`: a0=cap. Revoke the capability and release what it
/// names, chosen by the handle's kind.
///
/// Revocation happens under the table lock and the release after it, so a
/// second close of the same handle is refused as stale rather than closing a
/// descriptor the task has since reopened under the same number.
///
/// A handle whose kind bits name nothing, or name `Null`, goes down the File
/// arm on purpose: `get` calls it stale, which is the answer every other typed
/// call gives a forged handle, and the refusal is recorded. A real kind with no
/// close here is refused with `CapKind` and not recorded — the caller holds
/// that capability; it asked for an operation the kind does not have. An
/// `Endpoint` closes by [`close_endpoint`]: its slot is deleted, and the last
/// serving (`READ`) grant also ends the role.
pub fn sys_close_typed(cap_raw: u64) -> i64 {
    use azos_abi::cap::CapPerms;
    use azos_abi::error::Status;
    use azos_abi::invoke::CLASS_CTL;
    use azos_caps::cap::{targets::{File, NetDatagram, NetListener, NetStream, Socket}, Cap};

    let raw = crate::caps::handle_or_return!(cap_raw);
    match CapType::from_raw(raw.kind()) {
        Some(ty::FILE) | Some(CapType::NULL) | None => {
            let cap: Cap<File> = Cap::from_raw(raw);
            let tid = azos_sched::current_task_tid();
            let fd = match azos_caps::cap_store::with_table(tid, |t| {
                let fd = t.get_op(cap, CapPerms::NONE, crate::invoke::class_op(ty::FILE, CLASS_CTL))?;
                // A directory-tree `Cap<File>` has no descriptor to close
                // Refused, and the grant stays; a tree the task minted is its
                // own handle and goes.
                if azos_caps::file_cap::is_tree_resource(fd) && !azos_caps::file_cap::is_minted_resource(fd) {
                    return Err(azos_caps::cap::CapError::WrongKind);
                }
                t.delete(cap);
                Ok(fd)
            }) {
                Some(Ok(fd)) => fd,
                Some(Err(e)) => return errno_for_file_err(e),
                None => return Status::Invalid.to_syscall_ret(),
            };
            if azos_caps::file_cap::is_tree_resource(fd) {
                return 0;
            }
            match file_ops() { Some(o) => o.close(fd as i32), None => fs_absent() }
        }
        Some(ty::SOCKET) => close_socket::<Socket>(raw),
        Some(ty::NET_LISTENER) => close_socket::<NetListener>(raw),
        Some(ty::NET_STREAM) => close_socket::<NetStream>(raw),
        Some(ty::NET_DATAGRAM) => close_socket::<NetDatagram>(raw),
        Some(ty::IRQ) => {
            let tid = azos_sched::current_task_tid();
            match azos_caps::cap_store::with_table(tid, |t| {
                match t.peek_raw(raw) {
                    Some((ty::IRQ, _, r)) if azos_ipc::irq_bind::split_resource(r).1 != 0 => {
                        t.delete_raw(raw);
                        Ok(())
                    }
                    Some(_) => Err(azos_caps::cap::CapError::WrongKind),
                    None => Err(azos_caps::cap::CapError::Stale),
                }
            }).unwrap_or(Err(azos_caps::cap::CapError::Stale)) {
                Ok(()) => 0,
                Err(e) => {
                    note_typed_denial(ty::IRQ, e);
                    crate::invoke::errno_cap(e)
                }
            }
        }
        Some(ty::ENDPOINT) => close_endpoint(raw),
        Some(ty::DOMAIN) => crate::domain_cap::close(raw),
        Some(ty::THREAD) => crate::thread_cap::close(raw),
        // A port range: revoked, and the ports its threads opened close.
        Some(ty::IOPORT) => crate::ioport::ioport_close(raw),
        Some(kind) => {
            // A kind with no close here is `CapKind` for a handle the caller
            // holds, but a handle that names no live slot is stale whatever
            // kind it claims: the same answer every other typed call gives a
            // forged handle, and the refusal is recorded.
            let tid = azos_sched::current_task_tid();
            let live = azos_caps::cap_store::read_table(tid, |t| t.peek_raw(raw).is_some()).unwrap_or(false);
            if live {
                Status::CapKind.to_syscall_ret()
            } else {
                note_typed_denial(kind, azos_caps::cap::CapError::Stale);
                Status::CapStale.to_syscall_ret()
            }
        }
    }
}

/// `SYS_CAP_CLOSE` of a capability that names a socket. The handle is released either way; the socket is closed only if it is
/// the caller's. A handle that outlived its socket names nothing, and one naming another task's is dropped and the socket stays
/// with its owner.
fn close_socket<T: azos_abi::cap::CapTarget>(raw: azos_abi::cap::CapHandle) -> i64 {
    let cap: azos_caps::cap::Cap<T> = azos_caps::cap::Cap::from_raw(raw);
    let closed = azos_caps::cap_store::with_table(azos_sched::current_task_tid(), |t| {
        let fd = t.get_op(cap, azos_abi::cap::CapPerms::NONE, crate::invoke::class_op(T::TYPE, azos_abi::invoke::CLASS_CTL))?;
        t.delete(cap);
        Ok(fd)
    });
    let fd = match closed {
        Some(Ok(fd)) => fd as i32,
        Some(Err(e)) => return errno_for_socket_err(T::TYPE, e),
        None => return azos_abi::error::Status::Invalid.to_syscall_ret(),
    };
    match socket_owner_for_caller() {
        Some(azos_net::SOCK_OWNER_KERNEL) => socket_close(fd),
        Some(caller) => azos_net::socket::socket_close_by(fd, caller),
        None => {}
    }
    0
}

/// `SYS_CAP_CLOSE` of an `Endpoint` capability: the slot is deleted, which is
/// all a send right (`WRITE`) or a call right has to release. A badged copy
/// the caller derived (`ENDPOINT_DERIVE`) goes the same way; copies made from
/// it stay, hung under its own parent (a delete is not a revoke).
///
/// No op class, expiry or caveat is asked: a close calls nothing, and dropping
/// authority is never an escalation, so a copy whose warrant has run out, or
/// whose op mask lists no control op, can still be let go. The slot must be
/// live: a handle that names none is stale, whatever kind it claims.
///
/// **A serving grant.** The server of an endpoint is the task the endpoint
/// names (`owner_tid`), and the `READ` capability is its proof of the role
/// (`endpoint_named_cap`). Closing the LAST `READ` capability the caller's
/// table holds to an endpoint the caller serves ends the role, by the path a
/// server's death takes (`endpoint_orphan_ref`, the body of
/// `endpoint_orphan_all`): every call queued on it or in service end
/// `PEER_DIED`; a named endpoint stays, unclaimed, for the successor the signed
/// topology grants it to; an anonymous one is freed. Leaving the role in place
/// with nothing able to accept would queue every caller forever. While another
/// `READ` capability to it remains (a derived copy, a second grant) the role
/// stays and only the slot goes. A `READ` grant of an endpoint the caller does
/// not serve (a swap's successor, the kernel's own) releases only the slot.
///
/// Serving is stamped on one thread (the image's main one): a close from
/// another thread of the image releases the slot and leaves the role.
fn close_endpoint(raw: azos_abi::cap::CapHandle) -> i64 {
    close_endpoint_of(azos_sched::current_task_tid(), raw)
}

/// [`close_endpoint`] for a capability of the table of task `tid`, from any
/// task: a kernel component gives back what a task of its own holds without
/// waiting for that task to run (it may be inside a call to a server that does
/// not answer). `CapStale` when `tid` holds no live `Endpoint` capability of
/// that handle.
pub fn close_endpoint_of(tid: u32, raw: azos_abi::cap::CapHandle) -> i64 {
    use azos_abi::error::Status;
    // The slot is read, and removed, under the one table lock; the endpoint
    // pool is touched after it (`endpoint_create_cap`: never under a table
    // lock).
    let closed = azos_caps::cap_store::close(tid, raw, ty::ENDPOINT).map(|c| (c.resource, c.last_read));
    match closed {
        Some((r, last_server)) => {
            if last_server {
                let _ = azos_ipc::endpoint::endpoint_orphan_ref(r, tid);
            }
            0
        }
        None => {
            note_typed_denial(ty::ENDPOINT, azos_caps::cap::CapError::Stale);
            Status::CapStale.to_syscall_ret()
        }
    }
}

/// The first `len` bytes of a bounce buffer, zeroed; the rest is never
/// touched. The syscall bounce buffers used to be `[0u8; 4096]`,
/// and zeroing 4 KiB cost ~1,570 instructions on EVERY read, whatever its
/// length — a 64-byte `NODE_READ` paid more for the memset than for
/// the read (vsbench `tmp-ord`, `-icount`, windowed per-function count).
/// Only the bytes handed out are initialised, so the slice is sound.
#[inline(always)]
pub(crate) fn bounce_zeroed<const N: usize>(b: &mut core::mem::MaybeUninit<[u8; N]>, len: usize) -> &mut [u8] {
    let len = len.min(N);
    let p = b.as_mut_ptr() as *mut u8;
    // SAFETY: `p` is valid for `N >= len` bytes; the `len` bytes the slice
    // covers are written (zeroed) before it is made.
    unsafe {
        core::ptr::write_bytes(p, 0, len);
        core::slice::from_raw_parts_mut(p, len)
    }
}

/// `len` bytes copied from user address `user` into a bounce buffer, as a
/// slice; `None` when the copy faults. Like [`bounce_zeroed`], nothing past
/// `len` is written.
#[inline(always)]
pub(crate) fn bounce_from_user<const N: usize>(
    b: &mut core::mem::MaybeUninit<[u8; N]>,
    user: u64,
    len: usize,
) -> Option<&[u8]> {
    let len = len.min(N);
    // SAFETY: `MaybeUninit<[u8; N]>` and `[MaybeUninit<u8>; N]` have one layout.
    let b = unsafe { &mut *(b as *mut core::mem::MaybeUninit<[u8; N]> as *mut [core::mem::MaybeUninit<u8>; N]) };
    azos_sched::UserSlice::<u8>::new(user, len).read_uninit(&mut b[..len]).ok().map(|s| &*s)
}

pub fn sys_read(fd: u64, buf: u64, count: u64) -> i64 {
    read_run(fd, Place::At(0), buf, count, &mut || true)
}

/// A read of descriptor `fd` at `place` into `buf`. From ring 3 it moves at most `IO_CALL_MAX` bytes, in steps of
/// `IO_BOUNCE`, by the rules of `FileOps::transfer_run`: the whole destination is
/// validated before the first step consumes anything, a step that cannot be copied is not consumed, and the
/// bytes already delivered are the answer when a later step stops.
fn read_run(fd: u64, place: Place, buf: u64, count: u64, held: &mut dyn FnMut() -> bool) -> i64 {
    let count = count as usize;
    let ops = match file_ops() { Some(o) => o, None => return fs_absent() };
    if azos_sched::current_user_pt() != 0 {
        let total = io_total(count);
        if total == 0 { return ops.read(fd as i32, place, &mut []); }
        // The destination is checked BEFORE the destructive `ops.read`: a read consumes from the file or takes
        // the bytes off a socket, and a bad destination found afterwards would lose them.
        // Gate canary `io-run-first-step-canary`: only the first step is checked.
        let checked = if cfg!(feature = "io-run-first-step-canary") { total.min(IO_BOUNCE) } else { total };
        if !azos_sched::user_range_prepare_write(buf as usize, checked) {
            return azos_abi::error::Status::Fault.to_syscall_ret();
        }
        user_file_transfer(ops, fd as i32, place, buf, total, false, held)
    } else {
        // Kernel context: `buf` is a kernel pointer the caller vouches for.
        // The slice is built here rather than passed as a raw pointer so the
        // trait stays safe; the unsafety is identical to the raw write this
        // replaces, and stays at the one call site that has the information to
        // justify it.
        let dst = unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, count) };
        ops.read(fd as i32, place, dst)
    }
}

/// Bytes from the user address `buf` to the console, at most
/// `invoke::LOG_CONSOLE_WRITE_MAX` of them; the count taken. The `WRITE` op of
/// the console handle, and the Linux personality's console descriptors.
pub(crate) fn console_write_user(buf: u64, count: u64) -> i64 {
    const MAX: usize = azos_abi::invoke::LOG_CONSOLE_WRITE_MAX as usize;
    let chunk = (count as usize).min(MAX);
    let mut tmp = core::mem::MaybeUninit::<[u8; MAX]>::uninit();
    let Some(tmp) = bounce_from_user(&mut tmp, buf, chunk) else {
        return -1;
    };
    // Write directly to the UART.
    // This used to hold ONE `uart::acquire()`
    // (SIE off) across the whole polled transmit, up to `MAX` = 4096
    // B — ≈15 ms (QEMU) / ≈360 ms (115200 baud) of masked interrupts
    // per call, from ring 3, on every image row that grants
    // a console write. `console_write_ring3` bounds that:
    //
    // 1. Line atomicity: ring-3 writers are ordered by a preemptible
    //    `Mutex` held for the whole call, and the writer OWNS the
    //    console while its bytes go out: a kernel line from any hart
    //    or interrupt handler is deferred meanwhile and put on the
    //    wire after the ring-3 line (a timer-ISR line had
    //    landed inside `[IPCTEST] ALL PASSED`). See that function.
    //
    // 2. FIFO-batched transmit (measured from ring 3,
    //    `userspace/bench/latbench`: 241 us / 64 B, almost all MMIO
    //    polling), now with interrupts ON: the masked window is the
    //    ownership flip and each ≤128-byte copy of deferred kernel
    //    output, never wire time.
    //
    // 3. `console_write_ring3`, not `write_str_translated`: goes to
    //    whichever device boot registered as the `Console`
    //    (`azos_console::uart::console_register`), so "which
    //    device is the console" is a boot-time choice rather than a
    //    hardcoded call into the platform UART. The kernel's own
    //    diagnostics (`kprintln!`) and the panic path deliberately
    //    stay on the direct `write_str_translated` path — see that
    //    function's doc. Unregistered, this falls back to the direct
    //    path, so this cannot lose early output.
    azos_console::uart::console_write_ring3(tmp);
    chunk as i64
}

/// The write of descriptor `fd` through the filesystem seam. Every descriptor
/// is a file: the console is a handle of its own (`Cap<Console>`,
/// `LOG_CONSOLE_WRITE`), and the Linux personality maps its fds 1 and 2 onto
/// that console itself.
pub fn sys_write(fd: u64, buf: u64, count: u64) -> i64 {
    write_run(fd, Place::At(0), buf, count, &mut || true)
}

/// A write of `buf` to descriptor `fd`, as [`read_run`] reads: at most `IO_CALL_MAX` bytes, in steps of
/// `IO_BOUNCE`, containment and `held` asked again before every step after the first.
fn write_run(fd: u64, place: Place, buf: u64, count: u64, held: &mut dyn FnMut() -> bool) -> i64 {
    let count = count as usize;
    if azos_sched::current_user_pt() != 0 {
        // Canary `fd-skip-removed-canary`: descriptors 1 and 2 are taken for
        // the console, as before descriptors started at 0.
        if cfg!(feature = "fd-skip-removed-canary") && matches!(fd, 1 | 2) {
            return console_write_user(buf, count as u64);
        }
        let total = io_total(count);
        // A write that reaches `file_ops` is the WRITE `NODE_WRITE` refuses
        // while contained — see `untyped_write_contained`.
        if untyped_write_contained() { return E_CONTAINED; }
        let ops = match file_ops() { Some(o) => o, None => return fs_absent() };
        if total == 0 { return ops.write(fd as i32, place, &[]); }
        user_file_transfer(ops, fd as i32, place, buf, total, true, held)
    } else {
        // Kernel context, as in `read_run`.
        let src = unsafe { core::slice::from_raw_parts(buf as *const u8, count) };
        match file_ops() { Some(o) => o.write(fd as i32, place, src), None => fs_absent() }
    }
}

// ── Filesystem ────────────────────────────────────────────────────────────────

use crate::name_lease::{NameAndPath, NameAndTwoPaths, Paths};

/// The buffer of a [`Paths`] that holds the first joined path, and the one that holds a rename's second.
const JOINED: usize = 1;
const JOINED_TO: usize = 2;

/// The authority for the ops that change the tree (`NODE_MKDIRAT`,
/// `NODE_UNLINKAT`, `NODE_RENAMEAT`, `NODE_TRUNCATEAT`), asked of the path
/// the name joins to beneath its directory. A ring-3 caller must hold a `Cap<File>` with `WRITE`
/// naming a directory tree that covers `path` (`azos_caps::file_cap`; the directory `dir_raw` itself when
/// it judges alone, [`sole_judge`]) and resolves for `op`: the tree's own caveats
/// (an op mask, a quota) hold against the op, as an open's do. `strict`:
/// `path` is an ENTRY of the tree (create, remove, rename — the directory it
/// is in is what changes); otherwise the tree's root counts too (truncate —
/// the file itself).
///
/// Asked after the path is copied and before the filesystem sees it, so a
/// refusal says nothing about whether the path exists. `Invalid` for a path
/// that is relative or has a `.`/`..` component (the check does not resolve
/// them, so it does not accept them); `Denied` (recorded) for no covering capability; the capability refusal (recorded) for
/// a covering tree whose caveats refuse `op`; `Contained` for a holder while
/// degraded mode is armed — a WRITE through a capability, contained as the
/// others are. Kernel tasks pass.
fn fs_tree_gate(dir_raw: u64, path: &[u8], strict: bool, op: u16) -> Result<(), i64> {
    use azos_abi::cap::CapPerms;
    use azos_abi::error::Status;
    if azos_sched::current_user_pt() == 0 {
        return Ok(());
    }
    if !azos_caps::file_cap::path_is_plain(path) {
        return Err(Status::Invalid.to_syscall_ret());
    }
    let mut root = [0u8; azos_caps::file_cap::TREE_PATH_MAX];
    match held_tree_for(path, strict, CapPerms::WRITE, op, sole_judge(dir_raw)?, &mut root) {
        Some(Ok(_)) => {}
        // A holder while degraded mode is armed is contained (`Contained`, not
        // recorded); a caveat that refuses `op` is that refusal, recorded.
        Some(Err(e)) => return Err(errno_for_file_err(e)),
        None => {
            record_cap_denial(ty::FILE, 0, true);
            return Err(Status::Denied.to_syscall_ret());
        }
    }
    if untyped_write_contained() {
        return Err(E_CONTAINED);
    }
    Ok(())
}

/// The root a stat, listing, statfs or op that changes the tree tells the
/// filesystem. Gate canary `beneath-root-canary` (never in a real build):
/// the mount's own, so the filesystem is never told where the caller is
/// rooted.
fn caller_root(root: &[u8]) -> &[u8] {
    if cfg!(feature = "beneath-root-canary") { azos_common::path::ROOT_DIR } else { root }
}

/// The name `name_ptr` beneath the directory the `Cap<Dir>` `dir_raw` names,
/// joined into buffer `at` of `paths`: what every `*at` op and an open act on.
/// The directory's root path goes to `root`, and its length is the answer.
/// `READ` on the directory (checked under `op`, so its op mask is the op's
/// class) names beneath it. The name stays beneath (`join_beneath`,
/// `RESOLVE_BENEATH`): an absolute name, or a `..` that climbs above the
/// directory, is `Invalid` before the filesystem sees anything. An `entry`
/// (the name an op creates, removes, renames or truncates) whose last
/// component is `.` or `..` is `Invalid` too: it names a directory by the way
/// to it, not an entry of one. `Fault` for a name the caller cannot read,
/// `NameTooLong` for a name or a join longer than a path may be.
fn name_in_root<const N: usize>(
    dir_raw: u64,
    op: u16,
    name_ptr: u64,
    entry: bool,
    paths: &mut Paths<N>,
    at: usize,
    root: &mut [u8; azos_caps::file_cap::TREE_PATH_MAX],
) -> Result<usize, i64> {
    use azos_abi::error::Status;
    let root_len = dir_root_for(dir_raw, azos_abi::cap::CapPerms::READ, op, root)?;
    if name_ptr == 0 {
        return Err(Status::Fault.to_syscall_ret());
    }
    paths.copy(name_ptr)?;
    if entry && matches!(paths.name().split(|&b| b == b'/').filter(|c| !c.is_empty()).last(), Some(b".") | Some(b"..")) {
        return Err(Status::Invalid.to_syscall_ret());
    }
    paths.join(at, &root[..root_len])?;
    scratch_reach(&root[..root_len], paths.get(at)).map(|()| root_len)
}

/// A row's private scratch is reached only through a tree of the caller's
/// that is at or beneath the scratch root and covers `path`, never through
/// a wider directory such as the read-only root
/// ([`azos_caps::file_cap::scratch_guarded`]); `CapPerms` otherwise, recorded.
fn scratch_reach(root: &[u8], path: &[u8]) -> Result<(), i64> {
    use azos_caps::file_cap::{scratch_guarded, scratch_trees_covering, still_covers, tree_in};
    if !scratch_guarded(root, path) {
        return Ok(());
    }
    let mask = scratch_trees_covering(path);
    let tid = azos_sched::current_task_tid();
    let held = mask != 0
        && azos_caps::cap_store::with_table(tid, |t| {
            t.holds_kind_where(ty::FILE, azos_abi::cap::CapPerms::READ, |r| tree_in(r, mask) && still_covers(r, path, false, false))
        })
        .unwrap_or(false);
    if held { Ok(()) } else { Err(errno_for_file_err(azos_caps::cap::CapError::MissingPerms)) }
}

/// The filesystem behind the seam, or `Unsupported` when none is installed.
fn fs_or_nosys() -> Result<&'static dyn crate::file_ops::FileOps, i64> {
    file_ops().ok_or_else(fs_absent)
}

/// [`fs_or_nosys`] for a call on the joined `paths`, whose units go back first ([`Paths::give_back`]).
fn fs_for<const N: usize>(paths: &mut Paths<N>) -> Result<&'static dyn crate::file_ops::FileOps, i64> {
    paths.give_back(JOINED);
    fs_or_nosys()
}

/// The answer of a file call made with no filesystem installed.
fn fs_absent() -> i64 {
    azos_abi::error::Status::Unsupported.to_syscall_ret()
}

/// A `*at` op that changes the tree: the name beneath the directory, the
/// write authority over the result ([`fs_tree_gate`]: `strict` for an entry
/// of a tree, as an open that changes the tree), then `f` on the directory's
/// root ([`caller_root`]) and the joined path.
fn mutate_at(dir_raw: u64, op: u16, name_ptr: u64, strict: bool, f: impl FnOnce(&dyn crate::file_ops::FileOps, &[u8], &[u8]) -> i64) -> i64 {
    let mut paths = NameAndPath::empty();
    let mut root = [0u8; azos_caps::file_cap::TREE_PATH_MAX];
    let root_len = match name_in_root(dir_raw, op, name_ptr, true, &mut paths, JOINED, &mut root) { Ok(n) => n, Err(e) => return e };
    if let Err(e) = fs_tree_gate(dir_raw, paths.get(JOINED), strict, op) { return e; }
    match fs_for(&mut paths) { Ok(o) => f(o, caller_root(&root[..root_len]), paths.get(JOINED)), Err(e) => e }
}

/// `NODE_MKDIRAT`: make the directory `name` beneath `dir`.
pub fn sys_mkdirat(dir_raw: u64, name_ptr: u64) -> i64 {
    mutate_at(dir_raw, azos_abi::invoke::NODE_MKDIRAT, name_ptr, true, |o, r, p| o.mkdir(r, p))
}

/// `NODE_UNLINKAT`: remove the entry `name` beneath `dir`; with
/// `UNLINK_DIR`, the empty directory (`NotEmpty` otherwise).
pub fn sys_unlinkat(dir_raw: u64, name_ptr: u64, flags: u64) -> i64 {
    use azos_abi::invoke::{NODE_UNLINKAT, UNLINK_DIR};
    if flags & !UNLINK_DIR != 0 {
        return azos_abi::error::Status::Invalid.to_syscall_ret();
    }
    mutate_at(dir_raw, NODE_UNLINKAT, name_ptr, true, |o, r, p| if flags & UNLINK_DIR != 0 { o.rmdir(r, p) } else { o.unlink(r, p) })
}

/// [`sys_renameat_as`], replacing a file.
pub fn sys_renameat(dir_raw: u64, from_ptr: u64, to_ptr: u64) -> i64 {
    sys_renameat_as(dir_raw, from_ptr, to_ptr, RenameMode::Replace as u64)
}

/// `NODE_RENAMEAT`: rename `from` to `to`, both beneath `dir`, within one
/// mounted filesystem, as `mode` says. Each end needs the write authority over its entry.
pub fn sys_renameat_as(dir_raw: u64, from_ptr: u64, to_ptr: u64, mode: u64) -> i64 {
    use azos_abi::invoke::NODE_RENAMEAT;
    let Some(mode) = RenameMode::from_word(mode) else { return azos_abi::error::Status::Invalid.to_syscall_ret() };
    let mut paths = NameAndTwoPaths::empty();
    let mut root = [0u8; azos_caps::file_cap::TREE_PATH_MAX];
    let mut root_len = 0;
    for (ptr, at) in [(from_ptr, JOINED), (to_ptr, JOINED_TO)] {
        root_len = match name_in_root(dir_raw, NODE_RENAMEAT, ptr, true, &mut paths, at, &mut root) { Ok(n) => n, Err(e) => return e };
    }
    for at in [JOINED, JOINED_TO] {
        if let Err(e) = fs_tree_gate(dir_raw, paths.get(at), true, NODE_RENAMEAT) { return e; }
    }
    match fs_for(&mut paths) {
        Ok(o) => o.rename_as(caller_root(&root[..root_len]), paths.get(JOINED), paths.get(JOINED_TO), mode),
        Err(e) => e,
    }
}

/// `NODE_SETTIMESAT`: set the times of the file `name` beneath `dir`, in
/// nanoseconds since the Unix epoch, `TIME_KEEP` to leave one. The write
/// authority covers the file itself.
pub fn sys_settimesat(dir_raw: u64, name_ptr: u64, atime: u64, mtime: u64) -> i64 {
    use azos_abi::invoke::{NODE_SETTIMESAT, TIME_KEEP};
    let given = |t: u64| (t != TIME_KEEP).then_some(t);
    mutate_at(dir_raw, NODE_SETTIMESAT, name_ptr, false, |o, r, p| o.set_times(r, p, given(atime), given(mtime)))
}

/// `NODE_TRUNCATEAT`: set the size of the file `name` beneath `dir` to
/// `len`. The write authority covers the file itself (a tree's root counts).
pub fn sys_truncateat(dir_raw: u64, name_ptr: u64, len: u64) -> i64 {
    mutate_at(dir_raw, azos_abi::invoke::NODE_TRUNCATEAT, name_ptr, false, |o, r, p| o.truncate(r, p, len))
}

/// What a `NODE_READDIR` wrote: how many records, the bytes they take, and whether the directory ended with them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirRead {
    pub count: usize,
    pub used: usize,
    pub end: bool,
}

/// Bytes of records one `NODE_READDIR` gathers, whatever the caller's buffer holds.
const DIR_BOUNCE: usize = 2048;
const _: () = assert!(DIR_BOUNCE >= DIR_BUF_MIN);

/// `NODE_READDIR`: the entries of the directory `name` beneath `dir` from `cookie` on, as whole records into
/// `out` (`len` bytes, at least `DIR_BUF_MIN`: any entry fits, so a listing never stands still).
/// An error after the first record waits for the call that starts there.
pub fn sys_readdirat(dir_raw: u64, name_ptr: u64, cookie: u64, out: u64, len: u64) -> Result<DirRead, i64> {
    use azos_abi::error::Status;
    if len < DIR_BUF_MIN as u64 {
        return Err(Status::Invalid.to_syscall_ret());
    }
    if out == 0 {
        return Err(Status::Fault.to_syscall_ret());
    }
    let mut paths = NameAndPath::empty();
    let mut root = [0u8; azos_caps::file_cap::TREE_PATH_MAX];
    let root_len = name_in_root(dir_raw, azos_abi::invoke::NODE_READDIR, name_ptr, false, &mut paths, JOINED, &mut root)?;
    let ops = fs_for(&mut paths)?;
    let mut tmp = core::mem::MaybeUninit::<[u8; DIR_BOUNCE]>::uninit();
    let room = usize::try_from(len).unwrap_or(DIR_BOUNCE).min(DIR_BOUNCE);
    let recs = bounce_zeroed(&mut tmp, room);
    let (mut count, mut used) = (0usize, 0usize);
    let r = ops.list(caller_root(&root[..root_len]), paths.get(JOINED), cookie, &mut |e| match e.put(&mut recs[used..]) {
        Some(took) => {
            used += took;
            count += 1;
            true
        }
        None => false,
    });
    let end = match r {
        Ok(end) => end,
        Err(_) if count > 0 => false,
        Err(e) => return Err(e),
    };
    if count == 0 && !end {
        return Err(Status::NameTooLong.to_syscall_ret());
    }
    record_to_caller(out, &recs[..used])?;
    Ok(DirRead { count, used, end })
}

/// Write `bytes` to the caller's `ptr` (a user pointer from ring 3, a kernel
/// one from a kernel task).
fn record_to_caller(ptr: u64, bytes: &[u8]) -> Result<(), i64> {
    if azos_sched::current_user_pt() != 0 {
        azos_sched::UserSlice::<u8>::new(ptr, bytes.len())
            .write_from(bytes)
            .map_err(|_| azos_abi::error::Status::Fault.to_syscall_ret())
    } else {
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len()); }
        Ok(())
    }
}

/// What the caller's trees allow on the absolute `path`, a `kind`, reached
/// through a directory held with `READ`: `READ`, and `WRITE` when a tree held
/// with `WRITE` covers it (`only` that one, when the directory judges alone, [`sole_judge`]). For a file the tree must cover it as an entry (the
/// rule an open for writing meets, [`covering_tree`]); for a
/// directory the tree may be the directory itself, whose names it can then
/// make and remove ([`fs_tree_gate`]). A presence test: it charges no quota
/// and leaves no receipt.
///
/// Canary `rights-always-rw-canary`: every name reports `READ | WRITE`.
pub(crate) fn entry_rights(path: &[u8], kind: azos_abi::fs::NodeKind, only: Option<azos_abi::cap::CapHandle>) -> azos_abi::cap::CapPerms {
    use azos_abi::cap::CapPerms;
    if cfg!(feature = "rights-always-rw-canary") {
        return CapPerms::RW;
    }
    let strict = kind != azos_abi::fs::NodeKind::Dir;
    let mask = azos_caps::file_cap::trees_covering(path, strict);
    let tid = azos_sched::current_task_tid();
    let covers = |r| azos_caps::file_cap::tree_in(r, mask) && azos_caps::file_cap::still_covers(r, path, strict, false);
    let write = mask != 0
        && azos_caps::cap_store::with_table(tid, |t| match only {
            Some(h) => t.peek_raw(h).is_some_and(|(_, p, r)| p.contains(CapPerms::WRITE) && covers(r)),
            None => t.holds_kind_where(ty::FILE, CapPerms::WRITE, covers),
        })
        .unwrap_or(false);
    if write { CapPerms::RW } else { CapPerms::READ }
}

/// `NODE_STATAT`: the record of `name` beneath `dir` (`.` the directory
/// itself) into `out`, at least `STAT_BYTES` long ([`azos_abi::fs::Stat`]),
/// its rights the caller's ([`entry_rights`]). `0`, `NotFound` for no such
/// entry, `Fault` for a buffer the caller cannot write. No write
/// authority: it reports what an open would find.
pub fn sys_statat(dir_raw: u64, name_ptr: u64, out: u64) -> i64 {
    use azos_abi::syscall_nr::STAT_BYTES;
    if out == 0 { return azos_abi::error::Status::Fault.to_syscall_ret(); }
    let mut paths = NameAndPath::empty();
    let mut root = [0u8; azos_caps::file_cap::TREE_PATH_MAX];
    let root_len = match name_in_root(dir_raw, azos_abi::invoke::NODE_STATAT, name_ptr, false, &mut paths, JOINED, &mut root) { Ok(n) => n, Err(e) => return e };
    let ops = match fs_for(&mut paths) { Ok(o) => o, Err(e) => return e };
    let path = paths.get(JOINED);
    let st = match ops.stat_beneath(caller_root(&root[..root_len]), path) { Ok(st) => st, Err(e) => return e };
    let only = match sole_judge(dir_raw) { Ok(o) => o, Err(e) => return e };
    let st = azos_abi::fs::Stat { rights: entry_rights(path, st.kind, only), ..st };
    match record_to_caller(out, &st.to_bytes()[..STAT_BYTES]) { Ok(()) => 0, Err(e) => e }
}

/// `NODE_STATFS`: capacity and free space of the filesystem `name` beneath
/// `dir` is on, into `out` of `out_len` bytes (at least `STATFS_BYTES`; a
/// shorter one is `Invalid` and nothing is written). Returns the bytes written.
pub fn sys_statfsat(dir_raw: u64, name_ptr: u64, out: u64, out_len: u64) -> i64 {
    use azos_abi::error::Status;
    use azos_abi::syscall_nr::STATFS_BYTES;
    if out_len < STATFS_BYTES as u64 { return Status::Invalid.to_syscall_ret(); }
    if out == 0 { return Status::Fault.to_syscall_ret(); }
    let mut paths = NameAndPath::empty();
    let mut root = [0u8; azos_caps::file_cap::TREE_PATH_MAX];
    let root_len = match name_in_root(dir_raw, azos_abi::invoke::NODE_STATFS, name_ptr, false, &mut paths, JOINED, &mut root) { Ok(n) => n, Err(e) => return e };
    let ops = match fs_for(&mut paths) { Ok(o) => o, Err(e) => return e };
    let st = match ops.statfs_beneath(caller_root(&root[..root_len]), paths.get(JOINED)) { Ok(st) => st, Err(e) => return e };
    match record_to_caller(out, &st.to_bytes()[..STATFS_BYTES]) { Ok(()) => STATFS_BYTES as i64, Err(e) => e }
}

/// `NODE_FSYNC`: a0 = `Cap<File>`, any permission (Linux's
/// `fsync` works on a read-only descriptor too). The handle is resolved and
/// refused exactly as `NODE_READ`'s is — stale, wrong kind, and the
/// refusal recorded — and the descriptor it names is synced. `0` or a
/// negative errno (owner round 23).
pub fn sys_fsync_typed(cap_raw: u64) -> i64 {
    match file_fd_for(cap_raw, azos_abi::cap::CapPerms::NONE, azos_abi::invoke::NODE_FSYNC) {
        Ok(fd) => {
            // The file's mapped pages first: they are part of what it holds.
            if let Err(e) = crate::file_map::flush_fd(fd as i32) { return e; }
            match file_ops() { Some(o) => o.fsync(fd as i32), None => fs_absent() }
        }
        Err(e) => e,
    }
}

/// `NODE_STAT`: the record of the file a `Cap<File>` names into `out`, its
/// rights the handle's.
pub fn sys_file_stat(cap_raw: u64, out: u64) -> i64 {
    use azos_abi::cap::CapPerms;
    if out == 0 { return azos_abi::error::Status::Fault.to_syscall_ret(); }
    let fd = match file_fd_for(cap_raw, CapPerms::NONE, azos_abi::invoke::NODE_STAT) { Ok(fd) => fd, Err(e) => return e };
    let st = match file_ops().ok_or(fs_absent()).and_then(|o| o.stat_file(fd as i32)) { Ok(st) => st, Err(e) => return e };
    let tid = azos_sched::current_task_tid();
    let held = crate::caps::open_handle(tid, cap_raw).ok()
        .and_then(|h| azos_caps::cap_store::with_table(tid, |t| t.peek_raw(h)).flatten())
        .map_or(CapPerms::NONE, |(_, perms, _)| perms);
    let rights = CapPerms::from_bits_truncate(held.bits() & CapPerms::RW.bits());
    match record_to_caller(out, &azos_abi::fs::Stat { rights, ..st }.to_bytes()) {
        Ok(()) if file_ops().and_then(|o| o.open_mode(fd as i32)).is_some_and(|(_, adds)| adds) => azos_abi::fs::FILE_ADDS as i64,
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// `NODE_TRUNCATE`: set the size of the file a `Cap<File>` names. Requires `WRITE`.
pub fn sys_file_truncate(cap_raw: u64, len: u64) -> i64 {
    match file_fd_for(cap_raw, azos_abi::cap::CapPerms::WRITE, azos_abi::invoke::NODE_TRUNCATE) {
        Ok(fd) => match file_ops() { Some(o) => o.truncate_file(fd as i32, len), None => fs_absent() },
        Err(e) => e,
    }
}

/// `NODE_SEEK`: move the shared place of the open a `Cap<File>` names (any permission).
/// The new offset or a negative errno.
pub fn sys_file_seek_typed(cap_raw: u64, offset: i64, whence: u64) -> i64 {
    if let Err(e) = shared_place::admit(Place::Cursor) {
        return e;
    }
    if whence > 2 {
        return azos_abi::error::Status::Invalid.to_syscall_ret();
    }
    match file_fd_for(cap_raw, azos_abi::cap::CapPerms::NONE, azos_abi::invoke::NODE_SEEK) {
        Ok(fd) => shared_place::seek(fd as u32, offset, whence as u32),
        Err(e) => e,
    }
}

// ── System info ───────────────────────────────────────────────────────────────

/// `DOMAIN_TASKINFO`: a0 = out_ptr, a1 = out_len. See the ABI constant for
/// the layout.
///
/// **Was `-> 0` and wrote nothing.** Another declared-and-empty slot, like
/// `motor.estop` was: the number existed, `libsys` exposed it, and a
/// caller got a silent success and an untouched buffer. It is implemented now
/// because the scheduler finally has something worth reporting — switch
/// counts that can be compared with Linux's, which is what a benchmark needs
/// to know whether a number means what its label says.
pub fn sys_taskinfo(out_ptr: u64, out_len: u64) -> i64 {
    azos_sched::swcensus::dump_window();
    use azos_abi::error::Status;
    use azos_abi::syscall_nr::TASKINFO_BYTES;

    if out_ptr == 0 || (out_len as usize) < TASKINFO_BYTES {
        return Status::Invalid.to_syscall_ret();
    }

    let tid = azos_sched::current_task_tid();
    let (vol, pre) = azos_sched::current_task_switches();
    let fields: [u64; TASKINFO_BYTES / 8] = [
        tid as u64,
        azos_sched::task_priority(tid).unwrap_or(0) as u64,
        vol,
        pre,
        azos_sched::current_task_hart() as u64,
        u64::from(azos_sched::current_task_parent_tid()),
    ];
    const _: () = assert!(azos_abi::syscall_nr::TASKINFO_PARENT == 5);

    let mut blob = [0u8; TASKINFO_BYTES];
    for (i, v) in fields.iter().enumerate() {
        blob[i * 8..(i + 1) * 8].copy_from_slice(&v.to_le_bytes());
    }
    // The user path goes through the checked copy, the kernel path writes
    // directly.
    if azos_sched::current_user_pt() != 0 {
        if azos_sched::UserPtr::<[u8; TASKINFO_BYTES]>::new(out_ptr).write(&blob).is_err() {
            return Status::Fault.to_syscall_ret();
        }
    } else {
        unsafe {
            core::ptr::copy_nonoverlapping(blob.as_ptr(), out_ptr as *mut u8, TASKINFO_BYTES);
        }
    }
    TASKINFO_BYTES as i64
}

/// `DOMAIN_UPTIME`: nanoseconds, converted as the vDSO's readers convert the counter.
pub fn sys_uptime() -> u64 {
    #[cfg(feature = "uptime-raw-ticks-canary")]
    return azos_time::now();
    #[cfg(not(feature = "uptime-raw-ticks-canary"))]
    azos_time::vdso_ns(azos_time::now())
}

// ── System control ────────────────────────────────────────────────────────────

azos_common::ro_hook! {
    /// What runs before an ORDERLY power-off or reboot (`power_off_orderly`,
    /// `reboot_orderly`), installed by the kernel at boot: OTA's void of this boot's
    /// unconfirmed mark, so a deliberate shutdown is not counted as a crash.
    /// `crates/core/syscall` cannot name `crates/core/ota`, hence a
    /// hook, like the recorders above. Never called on a crash path.
    /// First it brings the actuators to rest; `false` refuses (a vehicle armed for flight) and nothing else happened.
    static ORDERLY_POWER_HOOK: fn() -> bool;
}

azos_common::ro_hook! {
    /// The devices the kernel holds that an orderly power-off or reboot shuts
    /// down after the boot disk (`orderly_storage_down`): a USB disk's
    /// SYNCHRONIZE CACHE, then TPM2_Shutdown(STATE), the last command the TPM
    /// gets, then the hardware watchdog, stopped when the power goes (`true`). Installed by the kernel at boot: this crate names no driver.
    static ORDERLY_DEVICES_HOOK: fn(bool);
}

/// Install the orderly power-off hook. Called once at boot.
pub fn set_orderly_power_hook(f: fn() -> bool) {
    ORDERLY_POWER_HOOK.set(f);
}

/// Install the kernel-held devices' shutdown hook. Called once at boot.
pub fn set_orderly_devices_hook(f: fn(bool)) {
    ORDERLY_DEVICES_HOOK.set(f);
}

/// The power stays: the vehicle is armed for flight. An orderly power-off or reboot returns only with this.
#[must_use = "the machine is still on"]
pub struct ArmedForFlight;

/// Run the orderly power-off hook, if installed. `false`: refused.
fn orderly_power_off() -> bool { ORDERLY_POWER_HOOK.get().is_none_or(|f| f()) }

/// Make the data durable before the power goes (
/// Q1), whoever asked for the power-off or reboot: every mounted filesystem
/// written back (`FileOps::sync_all`), then the boot disk flushed and its
/// controller shut down (`blkdev::shutdown`: NVMe CC.SHN), then the kernel-held
/// devices ([`ORDERLY_DEVICES_HOOK`]). The power service syncs first through
/// `Power::sync`; this is the net under it and under the callers that have no
/// service (the thermal critical trip). Each step is bounded (Kconfig
/// `POWER_OFF_STEP_TIMEOUT_MS`, the devices' own command budgets) and the
/// power-off goes on after it, whatever it answered.
///
/// After the hook of this boot's records ([`orderly_power_off`]): OTA's void
/// and the entropy seed are writes, and this makes them durable too.
fn orderly_storage_down(power_off: bool) {
    let ms = |t0: u64| (azos_time::now().saturating_sub(t0)) * 1000 / azos_time::TIMER_FREQ.max(1);
    let t0 = azos_time::now();
    let fs = crate::file_ops::file_ops().map(|o| o.sync_all()).unwrap_or_default();
    azos_records::kprintln!("[ORDERLY] filesystems: {} volume(s) synced, {} failed, {} timed out ({} ms)",
        fs.volumes, fs.failed, fs.timed_out, ms(t0));
    // The boot volume's clean mark, the mount's last write: without it every
    // boot after an orderly power-off would check /fat again, and a check that
    // misreads a settled volume would serve it read-only (FS_CHECK_FAILED).
    let clean = crate::file_ops::file_ops().is_some_and(|o| o.clean_unmount());
    azos_records::kprintln!("[ORDERLY] boot volume: {}",
        if clean { "unmounted, marked clean" } else { "not unmounted (the next mount checks it)" });
    azos_drv_block::blkdev::shutdown();
    if let Some(f) = ORDERLY_DEVICES_HOOK.get() { f(power_off); }
}

/// An orderly power-off: the `power` interface's `shutdown`
/// (`crate::power`), after it checked the caller's `WRITE`, and the kernel's
/// thermal task when a critical trip latched the shutdown request.
pub fn power_off_orderly() -> ArmedForFlight {
    // Authorised: an orderly power-off. Not a crash; say so on the volume.
    if !orderly_power_off() { return ArmedForFlight }
    orderly_storage_down(true);
    // Deferred kernel lines reach the wire before the power-off (see
    // `reboot_orderly`).
    azos_console::uart::console_flush_for_reboot();
    // riscv64: SBI SRST shutdown; aarch64: PSCI `SYSTEM_OFF`. The host shim
    // of `tests/host/syscall-tests` implements `Boot` with `todo!()` bodies
    // (never reached by its tests).
    azos_arch::Boot::shutdown(&azos_arch::ARCH)
}

/// An orderly reboot: the `power` interface's `reboot` (`crate::power`), after
/// it checked the caller's `WRITE`, and the kernel's own smokes.
pub fn reboot_orderly() -> ArmedForFlight {
    if !orderly_power_off() { return ArmedForFlight }
    orderly_storage_down(false);
    // Deferred kernel lines (ring 3 may own the console on another hart)
    // reach the wire before the reset, not never.
    azos_console::uart::console_flush_for_reboot();
    // riscv64: SBI SRST cold reboot; aarch64: PSCI `SYSTEM_RESET`.
    azos_arch::Boot::reboot(&azos_arch::ARCH)
}

// ── Memory management (Phase 7) ───────────────────────────────────────────────

/// The Linux personality's `brk` (`linux.rs`, `nr::BRK`): a0 = new break
/// address (0 = query the current one). Returns the new (or current) break.
/// Native programs have no program break: they map memory through `MemObj`
/// (`SYS_MO_MAP`), and the ring-3 Linux runtime builds its own break on it.
///
/// The heap is an anonymous mapping like a private `mmap`'s: a growth reserves
/// `[page_up(brk), page_up(addr))`, which folds into the mapping below it (one
/// record and one object for the whole heap), and the pages are faulted in on
/// first touch, or committed at once where [`mmap_precommit`] says so. The
/// whole growth is charged before anything is made, and a growth that cannot
/// be had in full (the charge, a range that is not vacant, no memory) leaves
/// the break where it was, as Linux does. A shrink is not supported: the break
/// stays. The break stops below the mmap area (`azos_sched::user_mmap_area`),
/// which is above every image and below every kernel window.
pub fn sys_brk(addr: u64) -> i64 {
    // One layout change at a time per thread group.
    let _mm = azos_sched::group::mm_lock();
    let Some(space) = azos_sched::current_aspace() else { return -1 }; // kernel task
    let cur = azos_sched::update_user_brk(0);
    if addr <= cur {
        return cur as i64;
    }
    let page = azos_arch::PAGE_SIZE as u64;
    let up = |a: u64| a.saturating_add(page - 1) & !(page - 1);
    let (start, end) = (up(cur) as usize, up(addr) as usize);
    if end > azos_sched::user_mmap_area().0 || start < azos_mm::vmm::USER_GUARD_LIMIT {
        return cur as i64;
    }
    let pages = (end - start) / page as usize;
    if pages == 0 {
        return azos_sched::update_user_brk(end as u64) as i64;
    }
    if !azos_sched::mm_charge_request(pages as u32, request_may_grow()) {
        return cur as i64;
    }
    if !mmap_precommit(0) {
        match pager::reserve(space, start, end, true) {
            Ok(()) => return azos_sched::update_user_brk(end as u64) as i64,
            Err(pager::MapError::Full) => {}
            Err(_) => {
                azos_sched::mm_discharge(pages as u32);
                return cur as i64;
            }
        }
    }
    if !commit_now(space.root(), start, pages, true) {
        azos_sched::mm_discharge(pages as u32);
        return cur as i64;
    }
    azos_sched::update_user_brk(end as u64) as i64
}

// ── Network (Phase 9) ─────────────────────────────────────────────────────────

/// Owner stamp to record for a socket created by the *current* caller.
///
/// Kernel tasks get [`azos_net::SOCK_OWNER_KERNEL`]; a user task gets its
/// own TID. Returns `None` when a user task has no resolvable TID, in which
/// case the caller must refuse to create the socket rather than stamp it with
/// 0 — a socket stamped 0 is owned by nobody, so its creator could never use
/// it and the exit hook would never reclaim it: a permanently leaked slot out
/// of only 16.
#[inline]
fn socket_owner_for_caller() -> Option<u32> {
    if azos_sched::current_user_pt() == 0 {
        return Some(azos_net::SOCK_OWNER_KERNEL);
    }
    // The process, so a thread's socket is its process's
    // (every thread may use it, and it outlives the thread).
    match azos_sched::current_proc_tid() {
        0   => None, // 0 means "no current task"; NEXT_TID never issues it.
        tid => Some(tid),
    }
}

/// The socket `fd` as the current caller uses it: its egress envelope holds
/// beside the owner's. A user task with no TID uses nothing.
fn socket_use(fd: u64) -> Option<azos_net::socket::Use> {
    Some(socket_use_by(i32::try_from(fd).ok()?, socket_owner_for_caller()?))
}

/// Socket `fd` as task `caller` uses it. A clearance of its envelope is kept for its
/// Domain, whose key carries a generation, never for a task id that comes round again.
pub(crate) fn socket_use_by(fd: i32, caller: u32) -> azos_net::socket::Use {
    azos_net::socket::Use::by(fd, caller, azos_sched::tid_domain(caller).unwrap_or(0))
}

/// The kernel's `cap_store::MoveClaimHook`: a socket's owner goes with its
/// `Cap<Socket>` in the same step, under both cap tables' locks, so either the
/// receiver owns it and holds the handle or the sender still does. The owner
/// is the receiver's process; a receiver at its socket quota (`TableFull`) or
/// exiting (`CapStale`) refuses the move and the sender keeps both. A handle
/// naming a socket its sender does not own moves alone.
///
/// The receiver is asked again after the owner is written: an exit marks
/// itself exiting before its socket sweep, and the socket table's lock orders
/// the two, so either the sweep finds the new owner or this finds the exit.
///
/// Canaries: `socket-move-no-restamp-canary`, the owner stays the sender's;
/// `socket-move-dead-receiver-canary`, the receiver's exit is not asked;
/// `socket-move-no-recheck-canary`, it is not asked again;
/// `socket-move-quota-lands-canary`, a full receiver takes the handle alone.
pub fn socket_move_claim(
    kind: azos_abi::cap::CapType,
    resource: u32,
    from_tid: u32,
    to_tid: u32,
    claim: azos_caps::cap_store::MoveClaim,
) -> Result<bool, azos_caps::cap::CapError> {
    use azos_caps::cap::CapError;
    use azos_caps::cap_store::MoveClaim;
    use azos_net::OwnerMove;
    if !kind.names_socket() || cfg!(feature = "socket-move-no-restamp-canary") {
        return Ok(false);
    }
    let (from, to) = (azos_sched::group::proc_tid(from_tid), azos_sched::group::proc_tid(to_tid));
    let fd = resource as i32;
    let ask_exit = !cfg!(feature = "socket-move-dead-receiver-canary");
    let live = |tid: u32| !ask_exit || azos_sched::live_idx_for_tid(tid).is_some();
    match claim {
        MoveClaim::Release => Ok(azos_net::socket_give_back(fd, to, from)),
        MoveClaim::Kernel => Ok(azos_net::socket_give_back(fd, from, to)),
        MoveClaim::Reserve | MoveClaim::ReserveKernel => Ok(false),
        MoveClaim::Task if !live(to) => Err(CapError::Stale),
        MoveClaim::Task => match azos_net::socket_move_owner(fd, from, to) {
            OwnerMove::NotOwned => Ok(false),
            OwnerMove::OverQuota if cfg!(feature = "socket-move-quota-lands-canary") => Ok(false),
            OwnerMove::OverQuota => Err(CapError::NoSpace),
            OwnerMove::Moved if !live(to) && !cfg!(feature = "socket-move-no-recheck-canary") => {
                azos_net::socket_give_back(fd, to, from);
                Err(CapError::Stale)
            }
            OwnerMove::Moved => Ok(true),
        },
    }
}

/// The `MoveClaimHook` for a `Cap<File>` descriptor: the label (whose exit closes the file, whose
/// quota it counts in) goes to the receiver's process before the capability does, with no capability
/// table locked, because the descriptor table sits under a lock that sleeps. `Reserve` moves it and
/// answers `Ok(true)`; `Release` gives it back when the transfer does not land. The in-lock claims
/// (`Task`, `Kernel`) have nothing left to do. A receiver at its descriptor quota is `NoSpace`, an
/// exiting one `Stale`, a file that is not the sender's to give `MissingPerms`: the sender keeps both.
///
/// The receiver is asked again after the label is written: an exit marks itself exiting before its
/// descriptor sweep and the descriptor table's lock orders the two, so either the sweep finds the new
/// owner or this finds the exit.
///
/// Canaries: `file-move-no-restamp-canary`, the label stays the sender's;
/// `file-move-claim-no-liveness-canary`, the receiver's exit is not asked;
/// `file-move-claim-no-undo-canary`, a label is not given back;
/// `file-move-quota-ignored-canary` (in `azos_fs`: `file-restamp-quota-canary`), a full receiver takes it.
pub fn file_move_claim(
    kind: azos_abi::cap::CapType,
    resource: u32,
    from_tid: u32,
    to_tid: u32,
    claim: azos_caps::cap_store::MoveClaim,
) -> Result<bool, azos_caps::cap::CapError> {
    use azos_caps::cap::CapError;
    use azos_caps::cap_store::MoveClaim;
    if kind != azos_abi::cap::ty::FILE {
        return Ok(false);
    }
    let (from, to) = (azos_sched::group::proc_tid(from_tid), azos_sched::group::proc_tid(to_tid));
    let file = resource as i32;
    let live = |tid: u32| cfg!(feature = "file-move-claim-no-liveness-canary") || azos_sched::live_idx_for_tid(tid).is_some();
    let give_back = |ops: &dyn crate::file_ops::FileOps| {
        if !cfg!(feature = "file-move-claim-no-undo-canary") {
            let _ = ops.restamp(file, to, from);
        }
    };
    match claim {
        MoveClaim::Task | MoveClaim::Kernel => Ok(false),
        MoveClaim::Release => {
            if let Some(ops) = crate::file_ops::file_ops() {
                give_back(ops);
            }
            Ok(false)
        }
        MoveClaim::Reserve | MoveClaim::ReserveKernel => {
            if cfg!(feature = "file-move-no-restamp-canary") {
                return Ok(false);
            }
            let ops = crate::file_ops::file_ops().ok_or(CapError::Stale)?;
            if !live(to_tid) {
                return Err(CapError::Stale);
            }
            ops.restamp(file, from, to)?;
            if !live(to_tid) {
                give_back(ops);
                return Err(CapError::Stale);
            }
            Ok(true)
        }
    }
}

/// The kernel's `cap_store::MoveClaimHook`: the object half of a MOVE, by the kind it moves.
pub fn move_claim(
    kind: azos_abi::cap::CapType,
    resource: u32,
    from_tid: u32,
    to_tid: u32,
    claim: azos_caps::cap_store::MoveClaim,
) -> Result<bool, azos_caps::cap::CapError> {
    if kind == azos_abi::cap::ty::FILE {
        file_move_claim(kind, resource, from_tid, to_tid, claim)
    } else {
        socket_move_claim(kind, resource, from_tid, to_tid, claim)
    }
}

/// Read the native `SockAddr` (`azos_abi::net`) a socket op names at `ptr`,
/// `len` bytes: `-1` for no address or one that cannot be read (what these
/// ops answered before they read one), `Invalid` for a length that is not
/// the address's or an address that is not well formed.
pub(crate) fn read_native_addr(ptr: u64, len: u64) -> Result<azos_net::socket::WireAddr, i64> {
    use azos_abi::net::{SockAddr as NativeAddr, SOCKADDR_LEN};
    if ptr == 0 {
        return Err(-1);
    }
    if len != SOCKADDR_LEN as u64 {
        return Err(azos_abi::error::Status::Invalid.to_syscall_ret());
    }
    let mut raw = [0u8; SOCKADDR_LEN];
    if !copy_in(&mut raw, ptr) {
        return Err(-1);
    }
    NativeAddr::from_bytes(&raw)
        .map(|a| azos_net::socket::WireAddr::from_native(&a))
        .map_err(|e| e.to_syscall_ret())
}

/// Copy `dst.len()` bytes at `ptr` from the caller (user memory through its
/// page tables; a kernel caller's pointer as is).
fn copy_in(dst: &mut [u8], ptr: u64) -> bool {
    if azos_sched::current_user_pt() != 0 {
        return azos_sched::UserSlice::<u8>::new(ptr, dst.len()).read_into(dst).is_ok();
    }
    // SAFETY: a kernel caller passes a buffer of at least the length it named.
    dst.copy_from_slice(unsafe { core::slice::from_raw_parts(ptr as *const u8, dst.len()) });
    true
}

/// The socket kind word `kind` (`azos_abi::net::SocketKind`) as one ring 3 may
/// make: `Invalid` for a malformed word, `Unsupported` for a shared port or
/// UDP over IPv6 (this stack offers neither), `Denied` for a raw socket (the
/// kernel's own).
fn user_socket_kind(kind: u64) -> Result<azos_abi::net::SocketKind, i64> {
    use azos_abi::error::Status;
    use azos_abi::net::{SocketKind, Transport};
    let k = SocketKind::from_word(kind).map_err(|e| e.to_syscall_ret())?;
    match (k.transport(), k.v6()) {
        _ if k.reuse_port() => Err(Status::Unsupported.to_syscall_ret()),
        (Transport::Raw, _) => Err(Status::Denied.to_syscall_ret()),
        (Transport::Udp, true) => Err(Status::Unsupported.to_syscall_ret()),
        _ => Ok(k),
    }
}

/// A socket of kind word `kind` for the caller, bound to `bind` when it names
/// an address. Returns the socket number, `-1` when none could be made or the
/// address could not be taken, or the kind's refusal ([`user_socket_kind`]).
///
/// Stamps the new socket with the caller's process: whose exit closes it, whose
/// quota it counts against and whose envelope it is held to. Who may use it is
/// whoever holds its capability.
pub fn sys_socket_bound(kind: u64, bind: Option<&azos_net::socket::WireAddr>) -> i64 {
    if let Err(e) = rt_socket_open(running_tid()) {
        return e;
    }
    let kind = match user_socket_kind(kind) {
        Ok(k) => k,
        Err(e) => return e,
    };
    let owner = match socket_owner_for_caller() {
        Some(o) => o,
        None    => return -1,
    };
    azos_net::socket_open(kind, bind, owner) as i64
}

/// [`sys_socket_bound`] with no address.
pub fn sys_socket(kind: u64) -> i64 {
    sys_socket_bound(kind, None)
}

/// NODE_BIND: a0=fd, a1=addr_ptr, a2=addr_len (a native `SockAddr`). Returns
/// 0, -1 for an address the socket cannot take, or `Invalid`.
pub fn sys_bind(fd: u64, addr_ptr: u64, addrlen: u64) -> i64 {
    match read_native_addr(addr_ptr, addrlen) {
        Ok(addr) => azos_net::socket::socket_bind_wire(fd as i32, &addr) as i64,
        Err(e)   => e,
    }
}

/// A connect's deadline word (absolute nanoseconds on the time counter,
/// `u64::MAX` for the stack's own handshake budget) as counter ticks, or
/// `Deadline` for one already past.
fn connect_deadline(deadline_ns: u64) -> Result<u64, i64> {
    use azos_time::{now, TIMER_FREQ};
    if deadline_ns == u64::MAX {
        return Ok(azos_net::socket::NO_DEADLINE);
    }
    let ticks = azos_abi::time::ns_to_ticks_ceil(deadline_ns, TIMER_FREQ);
    if ticks <= now() {
        return Err(azos_abi::error::Status::Deadline.to_syscall_ret());
    }
    Ok(ticks)
}

/// NODE_CONNECT: a0=fd, a1=addr_ptr, a2=addr_len, a3=deadline_ns.
///
/// `Contained` while degraded mode is contained, as `SYS_CONNECT_TYPED` answers —
/// choosing where a socket talks to is a write to it. `TimedOut` for a handshake still running at the
/// deadline, `Deadline` for a deadline already past.
pub fn sys_connect_syscall(fd: u64, addr_ptr: u64, addrlen: u64, deadline_ns: u64) -> i64 {
    connect_to(fd, || read_native_addr(addr_ptr, addrlen), deadline_ns)
}

/// [`sys_connect_syscall`] to the address `to` answers, asked once containment let the caller dial at all.
pub(crate) fn connect_to(fd: u64, to: impl FnOnce() -> Result<azos_net::socket::WireAddr, i64>, deadline_ns: u64) -> i64 {
    let Some(on) = socket_use(fd) else { return -1 };
    // Before the address is read: it is copied from user memory. A holder of
    // the companion-link grant may still dial the companion's address.
    let contained = untyped_write_contained();
    if contained && (!holds_companion_link_grant() || azos_net::socket::socket_is_datagram(fd as i32)) {
        return E_CONTAINED;
    }
    // Local port 0: the TCP layer picks a free one from the ephemeral range
    // (`CONFIG_TCP_EPHEMERAL_PORT_*`) under the lock that takes the slot. It
    // was `0xC000 + fd`: a second connect on the same fd named the previous
    // connection's 4-tuple, which the peer may still hold (TIME-WAIT) and
    // answer with a RST.
    let src_port = 0;
    let wire = to();
    if contained {
        let dest = match &wire {
            Ok(azos_net::socket::WireAddr::V4(a)) => Some((a.addr, a.port)),
            _ => None,
        };
        if wire.is_ok() && !companion_link_exempt(true, dest, companion_peer()) {
            return E_CONTAINED;
        }
    }
    let addr = match wire {
        Ok(a) => a,
        Err(e) => return e,
    };
    let deadline = match connect_deadline(deadline_ns) {
        Ok(d) => d,
        Err(e) => return e,
    };
    // Yield-aware: connect must not report success until the handshake
    // completes, and waiting without yielding would burn the hart.
    azos_net::socket::socket_connect_wire_with_yield(
        on, &addr, src_port, deadline,
        noting_wait(|| crate::sleep::sleep_ms(1)),
    ) as i64
}

/// NODE_SEND / NODE_SENDTO: a0=fd, a1=buf_ptr, a2=len, a3=flags (ignored).
///
/// Gated here rather than in `dispatch.rs` because `NODE_SEND` and
/// `NODE_SENDTO` both land on this one handler: one check covers both arms.
/// `NODE_SENDTO`: like `send`, but with an **explicit destination address**.
///
/// **This completes a reserved number, it does not break an existing one.**
/// `NODE_SENDTO` dispatched to the same `sys_send_syscall` as `NODE_SEND`, and
/// `libsys` documented it as "identical to `send`, kept only because the
/// number is claimed". Nobody used the address form, because it did not exist.
///
/// What it unblocks: **unconnected UDP**. Until now a UDP socket could only
/// send after a `connect`, because there was no way to name a destination per
/// call. The machinery below already supported it — `udp::sendto` has taken
/// `dst_ip` and `dst_port` all along — and this layer threw it away.
///
/// `Contained` while degraded mode is contained, with or without an address —
/// the same refusal `NODE_SEND` gives, checked before either copy.
pub fn sys_sendto_syscall(fd: u64, buf_ptr: u64, len: u64, addr_ptr: u64) -> i64 {
    send_run(fd, buf_ptr, len, addr_ptr, &mut || azos_net::socket::socket_live(fd as i32), &|_| true)
}

/// `NODE_RECVFROM`: like `recv`, but **reporting the sender**.
///
/// Same story as `sendto`: `udp::recvfrom` has filled `src_ip` and `src_port`
/// all along, and this layer discarded it. A UDP server that does not know who
/// spoke to it cannot answer.
pub fn sys_recvfrom_syscall(fd: u64, buf_ptr: u64, len: u64, addr_ptr: u64) -> i64 {
    if buf_ptr == 0 || len == 0 { return -1; }
    if addr_ptr == 0 { return sys_recv_syscall(fd, buf_ptr, len, 0); }
    recvfrom_bounced(fd, buf_ptr, (len as usize).min(4096), addr_ptr)
}

/// [`sys_recvfrom_syscall`]'s copy, in a frame of its own.
///
/// The buffer used to be declared in the caller, and LLVM reserves a frame at
/// function entry, not at the declaration: the `addr_ptr == 0` branch above
/// therefore called `sys_recv_syscall` -- which has a 4 KiB bounce of its own
/// -- from underneath 4 KiB that the call could never use. 8.3 KiB of the
/// deepest chain in the image, for one `recvfrom` (tools/lint/stack_chain.py).
/// Same shape as [`recv_bounced`], same `inline(never)` for the
/// same reason: inlined, the buffer is back in the caller's frame.
#[inline(never)]
fn recvfrom_bounced(fd: u64, buf_ptr: u64, count: usize, addr_ptr: u64) -> i64 {
    {
        // both destinations validated BEFORE the destructive
        // `socket_recvfrom` — it takes the datagram off the socket's queue,
        // so discovering `buf_ptr` or `addr_ptr` is bad only afterwards
        // would drop the datagram for good with the caller told `Fault`.
        if !azos_sched::user_range_prepare_write(buf_ptr as usize, count)
            || !azos_sched::user_range_prepare_write(addr_ptr as usize, azos_abi::net::SOCKADDR_LEN)
        {
            return -1;
        }
        let mut tmp = [0u8; 4096];
        let mut src = azos_net::socket::SockAddr { family: 0, port: 0, addr: [0; 4] };
        let (n, label) = azos_net::socket::socket_recvfrom_labeled(fd as i32, &mut tmp[..count], &mut src);
        if n == -1 && azos_net::socket::socket_stream_ended(fd as i32) {
            return end_of_stream();
        }
        if n < 0 { return n as i64; }
        // A zero is an empty datagram only when the stack named a sender; on a
        // stream it is "nothing yet" and the caller's address stays as it was.
        if n == 0 && src.family == 0 { return 0; }
        if label != 0 {
            azos_ipc::endpoint::label::absorb(azos_sched::current_task_tid(), label);
        }
        if n > 0
            && azos_sched::UserSlice::<u8>::new(buf_ptr, n as usize).write_from(&tmp[..n as usize]).is_err()
        {
            return -1;
        }
        // The address is written AFTER the data: if copying the sender out
        // fails, the caller already holds the datagram and loses only the
        // return address, instead of losing both.
        let raw = azos_abi::net::SockAddr::v4(src.addr, src.port).to_bytes();
        if azos_sched::UserPtr::<[u8; azos_abi::net::SOCKADDR_LEN]>::new(addr_ptr).write(&raw).is_err() {
            return -1;
        }
        n as i64
    }
}

/// NODE_SEND: a0=fd, a1=buf_ptr, a2=len, a3=flags (ignored).
///
/// `-1` for an empty buffer; `Contained` while degraded mode is contained, as `NODE_SEND` answers.
pub fn sys_send_syscall(fd: u64, buf_ptr: u64, len: u64, _flags: u64) -> i64 {
    send_run(fd, buf_ptr, len, 0, &mut || azos_net::socket::socket_live(fd as i32), &|_| true)
}

/// The send behind `NODE_SEND` and `NODE_SENDTO` (`addr_ptr` 0: the connected peer).
///
/// A datagram goes whole or not at all: one the stack cannot carry unfragmented is refused with `MessageTooLong`
/// and nothing is sent. A stream takes as much of the buffer as one call moves (`IO_CALL_MAX`) and the window admits,
/// in 4 KiB steps; it answers the bytes taken. After the first step `held` (the authority the call started with) is
/// asked again, and so are the stop request and containment. `reach` says whether the capability's scope holds the address read
/// at `addr_ptr`.
fn send_run(
    fd: u64, buf_ptr: u64, len: u64, addr_ptr: u64, held: &mut dyn FnMut() -> bool, reach: &dyn Fn(&azos_abi::net::SockAddr) -> bool,
) -> i64 {
    let Some(on) = socket_use(fd) else { return -1 };
    // An empty datagram is a message; an empty write to a stream is nothing.
    let datagram = azos_net::socket::socket_is_datagram(fd as i32);
    if (buf_ptr == 0 || len == 0) && !(len == 0 && datagram) { return -1; }
    if untyped_write_contained() && !contained_send_exempt(fd) { return E_CONTAINED; }
    // A datagram names an IPv4 address only; an IPv6 datagram socket sends to the peer it connected to.
    let to = if addr_ptr == 0 {
        None
    } else {
        match read_native_addr(addr_ptr, azos_abi::net::SOCKADDR_LEN as u64) {
            Ok(a) if !reach(&crate::net_cap::native(&a)) => return crate::net_cap::out_of_scope(),
            Ok(azos_net::socket::WireAddr::V4(a)) => Some(a),
            Ok(azos_net::socket::WireAddr::V6(_)) => return azos_abi::error::Status::Unsupported.to_syscall_ret(),
            Err(e) => return e,
        }
    };
    if datagram {
        return send_datagram(on, fd, buf_ptr, len as usize, to.as_ref());
    }
    send_stream(on, fd, buf_ptr, io_total(len as usize), held)
}

/// One datagram of `len` bytes, copied once and handed to the stack whole.
#[inline(never)]
fn send_datagram(on: azos_net::socket::Use, fd: u64, buf_ptr: u64, len: usize, to: Option<&azos_net::socket::SockAddr>) -> i64 {
    let limit = azos_net::socket::socket_datagram_max(fd as i32);
    // Gate canary `udp-clamp-canary`: a datagram too long is cut to 1460 bytes and sent.
    let len = if cfg!(feature = "udp-clamp-canary") { len.min(1460) } else { len };
    if len > limit { return azos_abi::error::Status::MessageTooLong.to_syscall_ret(); }
    let mut tmp = [0u8; azos_net::socket::DATAGRAM_PAYLOAD_MAX];
    let data = &mut tmp[..len];
    if !copy_send_bytes(buf_ptr, data) { return -1; }
    match to {
        Some(a) => azos_net::socket::socket_sendto(on, data, a) as i64,
        None => azos_net::socket::socket_send(on, data) as i64,
    }
}

/// `dst` filled from the caller's memory (a kernel caller's own).
fn copy_send_bytes(buf_ptr: u64, dst: &mut [u8]) -> bool {
    if dst.is_empty() { return true; }
    if azos_sched::current_user_pt() != 0 {
        return azos_sched::UserSlice::<u8>::new(buf_ptr, dst.len()).read_into(dst).is_ok();
    }
    dst.copy_from_slice(kernel_send_bytes(buf_ptr, dst.len()));
    true
}

/// The `len` bytes a kernel caller vouches for at `buf_ptr`, as it does for every kernel-side send.
fn kernel_send_bytes<'a>(buf_ptr: u64, len: usize) -> &'a [u8] {
    // SAFETY: kernel context; the caller vouches for the range.
    unsafe { core::slice::from_raw_parts(buf_ptr as *const u8, len) }
}

/// Bytes of `total` the stream takes now: the count accepted, else what stopped the first step (`0`: the window is closed).
fn send_stream(on: azos_net::socket::Use, fd: u64, buf_ptr: u64, total: usize, held: &mut dyn FnMut() -> bool) -> i64 {
    let mut push = |data: &[u8], resolve: bool| push_segments(on, data, resolve);
    if azos_sched::current_user_pt() == 0 {
        return push(kernel_send_bytes(buf_ptr, total), true);
    }
    send_stream_user(fd, buf_ptr, total, held, &mut push)
}

/// The user's `total` bytes at `buf_ptr` in steps of `IO_BOUNCE`, each handed to `push` (the bytes, and whether this is
/// the call's first step), which answers how many the stack took.
#[inline(never)]
fn send_stream_user(
    fd: u64, buf_ptr: u64, total: usize, held: &mut dyn FnMut() -> bool, push: &mut dyn FnMut(&[u8], bool) -> i64,
) -> i64 {
    use azos_sched::domain::{self, BounceCharge};
    let owner = azos_sched::scheduler::current_domain().unwrap_or(domain::NONE);
    let Some(_charge) = BounceCharge::new(owner, IO_BOUNCE) else {
        return azos_abi::error::Status::NoMemory.to_syscall_ret();
    };
    let mut tmp = core::mem::MaybeUninit::<[u8; IO_BOUNCE]>::uninit();
    let bounce = bounce_zeroed(&mut tmp, total.min(IO_BOUNCE));
    let (mut at, mut done) = (buf_ptr, 0usize);
    while done < total {
        if done > 0 && !send_goes_on(fd, held) { break; }
        let step = (total - done).min(IO_BOUNCE);
        let chunk = &mut bounce[..step];
        let copied = copy_io_step(&mut at, chunk, true);
        if copied == 0 { return if done > 0 { done as i64 } else { -1 }; }
        // The peer's MAC is resolved once per call, by the first segment.
        let sent = push(&chunk[..copied], done == 0);
        if sent <= 0 { return if done > 0 { done as i64 } else { sent }; }
        done += sent as usize;
        if (sent as usize) < step { break; }
    }
    done as i64
}

/// `data` through the stack one segment at a time, as far as it takes it: the bytes accepted, else the first refusal.
/// With `resolve`, the first segment may yield while the peer's MAC is resolved, which is bounded
/// (`SEND_ARP_MAX_YIELDS`) and happens once per call.
fn push_segments(on: azos_net::socket::Use, data: &[u8], resolve: bool) -> i64 {
    let mut sent = 0usize;
    while sent < data.len() {
        let rest = &data[sent..];
        let r = if resolve && sent == 0 {
            azos_net::socket::socket_send_with_yield(on, rest, noting_wait(azos_sched::task_yield))
        } else {
            azos_net::socket::socket_send(on, rest)
        };
        if r <= 0 { return if sent > 0 { sent as i64 } else { i64::from(r) }; }
        sent += r as usize;
    }
    sent as i64
}

/// Whether a send goes on to its next step: the task is not being stopped, the socket is not contained for it, and
/// `held` still stands. A step is also a preemption point.
fn send_goes_on(fd: u64, held: &mut dyn FnMut() -> bool) -> bool {
    // Gate canary `send-loop-no-recheck-canary`: a long send is never asked again after its first step.
    if cfg!(feature = "send-loop-no-recheck-canary") { return true; }
    // Gate canary `tcp-send-loop-no-preempt-canary`: the loop never yields to a higher-priority task.
    if !cfg!(feature = "tcp-send-loop-no-preempt-canary") && azos_sync::preempt::need_resched() {
        azos_sched::task_yield();
    }
    !crate::sleep::stop_requested() && !(untyped_write_contained() && !contained_send_exempt(fd)) && held()
}

/// NODE_RECV / NODE_RECVFROM: a0=fd, a1=buf_ptr, a2=len, a3=flags (ignored). Non-blocking.
///
/// Gated here rather than in `dispatch.rs` because `NODE_RECV` and
/// `NODE_RECVFROM` both land on this one handler: one check covers both arms.
pub fn sys_recv_syscall(fd: u64, buf_ptr: u64, len: u64, _flags: u64) -> i64 {
    if buf_ptr == 0 || len == 0 { return -1; }
    // The poll runs from this frame, not from under the 4 KiB bounce buffer.
    // Declared in this function, the buffer was part of this frame for the
    // whole call, and `net_poll` → `tcp::handle_checked` →
    // `send_segment_opts` → `ip::send_flags` below it, with a nested trap on
    // top, ran past the 12 KiB a kernel task stack has above its guard page:
    // every ring-3 e-stop boot ended in a kernel page fault.
    //
    // only when no net-poll task runs. When it does, it is the receive
    // path's consumer (RX interrupt or its poll period), and a drain from
    // here would only queue a request on its pass (`azos_net::rx_owner`).
    if !azos_net::poller_running() {
        azos_net::net_poll();
    }
    recv_bounced(fd, buf_ptr, (len as usize).min(4096))
}

/// What a receive on a TCP socket answers once the connection has ended and
/// nothing is left to read: `Eof`, the end of the stream, where every other
/// refusal stays a bare `-1`. The `std` port reads the difference; a caller
/// that only tests for a negative result sees no change.
fn end_of_stream() -> i64 {
    azos_abi::error::Status::Eof.to_syscall_ret()
}

/// [`sys_recv_syscall`]'s copy, in a frame of its own so that the bounce
/// buffer does not exist while `net_poll` runs. `inline(never)` is what makes
/// that hold: inlined, the buffer is back in the caller's frame.
#[inline(never)]
fn recv_bounced(fd: u64, buf_ptr: u64, count: usize) -> i64 {
    // validated BEFORE the destructive `socket_recv` — it dequeues
    // from the socket's receive buffer, so a bad `buf_ptr` discovered only
    // after the recv succeeded would lose the data for good.
    if azos_sched::current_user_pt() != 0
        && !azos_sched::user_range_prepare_write(buf_ptr as usize, count)
    {
        return -1;
    }
    let mut tmp = [0u8; 4096];
    let (n, label) = azos_net::socket::socket_recv_labeled(fd as i32, &mut tmp[..count]);
    if n == -1 && azos_net::socket::socket_stream_ended(fd as i32) {
        return end_of_stream();
    }
    if label != 0 {
        azos_ipc::endpoint::label::absorb(azos_sched::current_task_tid(), label);
    }
    if n > 0 {
        if azos_sched::current_user_pt() != 0 {
            if azos_sched::UserSlice::<u8>::new(buf_ptr, n as usize).write_from(&tmp[..n as usize]).is_err() {
                return -1;
            }
        } else {
            unsafe { core::ptr::copy_nonoverlapping(tmp.as_ptr(), buf_ptr as *mut u8, n as usize); }
        }
    }
    n as i64
}

// ── Cap<Socket> typed handlers (567-570) ─────────────────────────────────────

pub(crate) fn errno_for_socket_err(kind: azos_abi::cap::CapType, e: azos_caps::cap::CapError) -> i64 {
    use azos_abi::error::Status;
    use azos_caps::cap::CapError;
    // Every typed refusal in this file reaches the recorder here — the one
    // choke point all twelve of these functions share. `Contained` is filtered
    // inside `note_typed_denial`, not here.
    note_typed_denial(kind, e);
    match e {
        CapError::Stale | CapError::Revoked => Status::CapStale.to_syscall_ret(),
        CapError::WrongKind => Status::CapKind.to_syscall_ret(),
        CapError::MissingPerms => Status::CapPerms.to_syscall_ret(),
        CapError::Contained => Status::Contained.to_syscall_ret(),
        CapError::Spent | CapError::OverQuota => Status::Quota.to_syscall_ret(),
        CapError::NoSpace => Status::TableFull.to_syscall_ret(),
    }
}

/// The answer for a capability whose socket closed: recorded as every stale handle is.
fn stale_socket(op: u16) -> i64 {
    errno_for_socket_err(crate::net_cap::type_of_op(op), azos_caps::cap::CapError::Stale)
}

/// `DOMAIN_SOCKET`: a0=kind (`azos_abi::net::SocketKind`), a1=the native
/// `SockAddr` to bind to (0: none), a2=its length. Creates a socket like
/// [`sys_socket_bound`] and mints a `Cap<Socket>` with `READ | WRITE` naming it
/// into the caller's own table. Returns the raw handle, the kind's or the
/// address's refusal, `-1` if the socket
/// could not be created or bound, `TableFull` if the cap table is full.
pub fn sys_socket_typed(kind: u64, addr_ptr: u64, addr_len: u64) -> i64 {
    use azos_abi::error::Status;

    let bind = if addr_ptr == 0 && addr_len == 0 {
        None
    } else {
        match read_native_addr(addr_ptr, addr_len) {
            Ok(a) => Some(a),
            Err(-1) if addr_ptr == 0 => return Status::Invalid.to_syscall_ret(),
            Err(-1) => return Status::Fault.to_syscall_ret(),
            Err(e) => return e,
        }
    };
    let fd = sys_socket_bound(kind, bind.as_ref());
    if fd < 0 {
        return fd;
    }
    let tid = running_tid();
    match crate::net_cap::name_socket::<azos_caps::cap::targets::Socket>(tid, fd as i32, &Under::NONE) {
        Ok(handle) => crate::caps::seal_ret(tid, handle),
        Err(e) => e,
    }
}

/// Resolve a `Cap<Socket>` to its socket number under the caller's table lock,
/// released before any network I/O — the shape of [`file_fd_for`]. A handle whose
/// socket closed is `CapStale`.
///
/// Holding the capability is the whole authority: the socket may be another
/// task's. The number stays good after the table is unlocked, because each
/// operation compares its generation again where it acts (`azos_net::socket`).
///
/// `op` is the op the use performs (`NODE_SEND`, `NODE_RECV`, ...): it
/// discharges an `OP_MASK` caveat of the capability.
fn socket_fd_for(cap_raw: u64, need: azos_abi::cap::CapPerms, op: u16) -> Result<u64, i64> {
    use crate::net_cap;

    let tid = running_tid();
    rt_socket_open(tid)?;
    let handle = crate::caps::open_handle(azos_sched::current_task_tid(), cap_raw)?;
    // The calls the companion-link exemption reaches: for the holder of
    // the link grant a containment refusal is retried without that step, and the
    // untyped handler they end in decides it. Every other caller is refused here.
    let link_op = matches!(op, azos_abi::invoke::NODE_CONNECT | azos_abi::invoke::NODE_SEND | azos_abi::invoke::NODE_SENDTO | azos_abi::invoke::NET_SEND);
    let resolved = match net_cap::resolve(tid, handle, need, op) {
        Some(Err(azos_caps::cap::CapError::Contained)) if link_op => azos_caps::cap_store::with_table(tid, |t| {
            if link_grant_in(t) { net_cap::resolve_uncontained(t, handle, need, op) } else { Err(azos_caps::cap::CapError::Contained) }
        }),
        r => r,
    };
    live_socket(resolved, op)
}

/// The socket a resolve for op `op` answered, if it is still open.
fn live_socket(resolved: Option<Result<u32, azos_caps::cap::CapError>>, op: u16) -> Result<u64, i64> {
    match resolved {
        Some(Ok(fd)) if azos_net::socket::socket_live(fd as i32) || cfg!(feature = "socket-closed-unnamed-canary") => Ok(fd as u64),
        Some(Ok(_)) => Err(stale_socket(op)),
        Some(Err(e)) => Err(errno_for_socket_err(crate::net_cap::type_of_op(op), e)),
        None => Err(azos_abi::error::Status::Invalid.to_syscall_ret()),
    }
}

/// [`socket_fd_for`] for an op that names an address: the socket, and what `f` must hold the address to.
fn on_scoped(cap_raw: u64, need: azos_abi::cap::CapPerms, op: u16, f: impl FnOnce(u64, &Under) -> i64) -> i64 {
    let tid = running_tid();
    let found = rt_socket_open(tid)
        .and_then(|()| crate::caps::open_handle(azos_sched::current_task_tid(), cap_raw))
        .and_then(|handle| match crate::net_cap::resolve_scoped(tid, handle, need, op) {
            Some(Ok((fd, under))) => live_socket(Some(Ok(fd)), op).map(|fd| (fd, under)),
            Some(Err(e)) => live_socket(Some(Err(e)), op).map(|fd| (fd, Under::NONE)),
            None => live_socket(None, op).map(|fd| (fd, Under::NONE)),
        });
    match found {
        Ok((fd, under)) => settle(fd, op, f(fd, &under)),
        Err(e) => e,
    }
}

/// Run `f` on the socket a capability names.
fn on_socket(cap_raw: u64, need: azos_abi::cap::CapPerms, op: u16, f: impl FnOnce(u64) -> i64) -> i64 {
    match socket_fd_for(cap_raw, need, op) {
        Ok(fd) => settle(fd, op, f(fd)),
        Err(e) => e,
    }
}

/// The answer `n` of op `op` on socket `fd`. A bare `-1` from an operation whose
/// socket closed while it ran is `CapStale`, as it is for a handle that was stale
/// before the call.
fn settle(fd: u64, op: u16, n: i64) -> i64 {
    match n {
        -1 if !azos_net::socket::socket_live(fd as i32) && !cfg!(feature = "socket-closed-unnamed-canary") => stale_socket(op),
        n => n,
    }
}

/// `NODE_CONNECT`: a0=cap, a1=addr_ptr, a2=addr_len, a3=deadline_ns. Requires
/// `WRITE`: choosing where a socket talks to is a write to it.
pub fn sys_connect_typed(cap_raw: u64, addr_ptr: u64, addrlen: u64, deadline_ns: u64) -> i64 {
    on_socket(cap_raw, azos_abi::cap::CapPerms::WRITE, azos_abi::invoke::NODE_CONNECT, |fd| sys_connect_syscall(fd, addr_ptr, addrlen, deadline_ns))
}

/// `NODE_SEND`: a0=cap, a1=buf, a2=len. Requires `WRITE`.
pub fn sys_send_typed(cap_raw: u64, buf_ptr: u64, len: u64) -> i64 {
    send_typed(cap_raw, buf_ptr, len, 0, azos_abi::invoke::NODE_SEND)
}

/// The send of op `op`: the capability is asked again between the steps of a long one.
pub(crate) fn send_typed(cap_raw: u64, buf_ptr: u64, len: u64, addr_ptr: u64, op: u16) -> i64 {
    let need = azos_abi::cap::CapPerms::WRITE;
    on_socket(cap_raw, need, op, |fd| send_run(fd, buf_ptr, len, addr_ptr, &mut || socket_cap_held(cap_raw, fd, need, op), &|_| true))
}

/// The datagram of op `op` to the address at `addr_ptr`, which each send holds to the object's scope.
pub(crate) fn send_scoped(cap_raw: u64, buf_ptr: u64, len: u64, addr_ptr: u64, op: u16) -> i64 {
    on_scoped(cap_raw, azos_abi::cap::CapPerms::WRITE, op, |fd, under| {
        send_run(fd, buf_ptr, len, addr_ptr, &mut || azos_net::socket::socket_live(fd as i32), &|to| under.sends_to(to))
    })
}

/// `cap_raw` still names a live capability for socket `fd` with `need`: asked again between the steps of a long
/// send, so a revocation or a deadline ends it at the next step. Charges no quota.
fn socket_cap_held(cap_raw: u64, fd: u64, need: azos_abi::cap::CapPerms, op: u16) -> bool {
    let tid = azos_sched::current_task_tid();
    let Ok(handle) = crate::caps::open_handle(tid, cap_raw) else { return false };
    azos_caps::cap_store::with_table(tid, |t| crate::net_cap::continues(t, handle, fd as u32, need, op)).unwrap_or(false)
}

/// Bind a `Cap<Socket>` to the local sockaddr at `addr_ptr` (`addrlen`
/// bytes). Requires `WRITE`.
pub fn sys_bind_typed(cap_raw: u64, addr_ptr: u64, addrlen: u64) -> i64 {
    on_socket(cap_raw, azos_abi::cap::CapPerms::WRITE, azos_abi::invoke::NODE_BIND, |fd| sys_bind(fd, addr_ptr, addrlen))
}

/// `NODE_LISTEN` with the default backlog.
pub fn sys_listen_typed(cap_raw: u64) -> i64 {
    sys_listen_backlog_typed(cap_raw, 0)
}

/// `NODE_LISTEN`: a0=cap, a1=backlog (0 is `TCP_ACCEPT_BACKLOG`; more than
/// `TCP_LISTEN_BACKLOG_MAX` is lowered to it). Requires `WRITE`: a listener
/// takes a port, and the connections that arrive on it. The socket is the one
/// `NODE_BIND` gave a port; containment refuses with `Contained` as `NODE_CONNECT` does.
pub fn sys_listen_backlog_typed(cap_raw: u64, backlog: u64) -> i64 {
    on_socket(cap_raw, azos_abi::cap::CapPerms::WRITE, azos_abi::invoke::NODE_LISTEN, |fd| {
        if untyped_write_contained() {
            return E_CONTAINED;
        }
        azos_net::socket_listen_bound_backlog(fd as i32, backlog as usize) as i64
    })
}

/// `NODE_ACCEPT`: a0=cap of a listening socket. Requires `READ`. Takes one
/// established connection and mints a `Cap<Socket>` for it, as
/// [`sys_socket_typed`] does for a socket the task made: owned by the caller,
/// whoever owns the listener, `READ | WRITE | DELEGATE`.
/// `Again` when none is waiting, `Contained` while containment is armed (a new
/// connection is a new write capability). `TableFull` when the capability table is
/// full, the connection then closed, or when the caller can hold no more sockets,
/// the connection then still waiting.
pub fn sys_accept_typed(cap_raw: u64) -> i64 {
    accept_typed(cap_raw, azos_abi::invoke::NODE_ACCEPT)
}

/// The accept of op `op`: a listener object gives a stream, a socket a socket.
pub(crate) fn accept_typed(cap_raw: u64, op: u16) -> i64 {
    on_scoped(cap_raw, azos_abi::cap::CapPerms::READ, op, |fd, under| {
        let Some(owner) = socket_owner_for_caller() else { return -1 };
        let tid = running_tid();
        match accept_into(fd as i32, owner, tid, op, under) {
            Ok(h) => crate::caps::seal_ret(tid, h),
            Err(e) => e,
        }
    })
}

/// Take one established connection from listening socket `fd`, stamp it
/// `owner`'s and mint its `Cap<Socket>` (`READ | WRITE | DELEGATE`) into the
/// table of `tid`: the handle word. The listener's capability was
/// checked by the caller. `Again` when none is waiting, `Contained` while containment
/// is armed (a new connection is a new write capability); -1 when the listener
/// closed; `TableFull` as [`sys_accept_typed`]. `NODE_ACCEPT` and the ring's
/// `OP_NET_ACCEPT` (for the ring's owner, whoever runs the pass) share it.
pub fn accept_into(fd: i32, owner: u32, tid: u32, op: u16, under: &Under) -> Result<azos_abi::cap::CapHandle, i64> {
    if untyped_write_contained() {
        return Err(E_CONTAINED);
    }
    let conn = azos_net::socket_accept_owned(fd, owner);
    if conn == -1 && !azos_net::socket::socket_live(fd) {
        return Err(-1);
    }
    if conn < 0 {
        return Err(accept_failure(conn));
    }
    if !crate::net_cap::accepts(conn, under) {
        socket_close(conn);
        note_typed_denial_for(tid, azos_abi::cap::ty::NET, azos_caps::cap::CapError::MissingPerms);
        return Err(azos_abi::error::Status::CapPerms.to_syscall_ret());
    }
    crate::net_cap::name_accepted(tid, conn, op, under)
}

/// Send on a `Cap<Socket>` to the sockaddr at `addr_ptr` (0: the connected
/// peer). Requires `WRITE`.
pub fn sys_sendto_typed(cap_raw: u64, buf_ptr: u64, len: u64, addr_ptr: u64) -> i64 {
    send_typed(cap_raw, buf_ptr, len, addr_ptr, azos_abi::invoke::NODE_SENDTO)
}

/// Receive on a `Cap<Socket>`, the sender's sockaddr into `addr_ptr` (0:
/// none). Requires `READ`.
pub fn sys_recvfrom_typed(cap_raw: u64, buf_ptr: u64, len: u64, addr_ptr: u64) -> i64 {
    recv_typed(cap_raw, buf_ptr, len, addr_ptr, azos_abi::invoke::NODE_RECVFROM)
}

/// The receive of op `op`, the sender's address into `addr_ptr` unless it is 0.
pub(crate) fn recv_typed(cap_raw: u64, buf_ptr: u64, len: u64, addr_ptr: u64, op: u16) -> i64 {
    on_socket(cap_raw, azos_abi::cap::CapPerms::READ, op, |fd| sys_recvfrom_syscall(fd, buf_ptr, len, addr_ptr))
}

/// `SYS_RECV_TYPED`: a0=cap, a1=buf, a2=len. Requires `READ`.
pub fn sys_recv_typed(cap_raw: u64, buf_ptr: u64, len: u64) -> i64 {
    recv_typed(cap_raw, buf_ptr, len, 0, azos_abi::invoke::NODE_RECV)
}

// ── Cap<Socket> multicast (571-572) ──────────────────────────────────────────

/// A refusal from the socket layer's multicast calls, as the errno the ABI
/// documents for `NODE_MCAST_JOIN` / `NODE_MCAST_LEAVE`.
///
/// Records nothing but a closed socket, unlike [`errno_for_socket_err`]: the
/// caller holds the capability, and asked for a group or a socket the operation
/// does not take.
fn errno_for_mcast_err(e: azos_net::socket::McastError) -> i64 {
    use azos_abi::error::Status;
    use azos_net::socket::McastError;
    match e {
        McastError::BadGroup | McastError::NotUdp | McastError::NotJoined => {
            Status::Invalid.to_syscall_ret()
        }
        McastError::SocketFull => Status::Quota.to_syscall_ret(),
        McastError::TableFull => Status::NoSpace.to_syscall_ret(),
        McastError::BadSocket => Status::CapStale.to_syscall_ret(),
    }
}

/// `a1` as an IPv4 group in network byte order, or `None` for a value wider
/// than 32 bits — truncating it would act on a group the caller did not name.
fn mcast_group_arg(a1: u64) -> Option<[u8; 4]> {
    if a1 > u32::MAX as u64 {
        return None;
    }
    Some((a1 as u32).to_be_bytes())
}

/// `NODE_MCAST_JOIN`: a0=cap, a1=group. Requires `WRITE`: a join
/// changes what the socket receives and puts a Membership Report on the wire.
///
/// The capability is resolved before the group is read, so a forged or
/// contained handle gets the capability's answer whatever group it names —
/// the order the rest of the family keeps with its buffers.
pub fn sys_mcast_join_typed(cap_raw: u64, group: u64) -> i64 {
    mcast_typed(cap_raw, group, azos_abi::invoke::NODE_MCAST_JOIN)
}

/// `NODE_MCAST_LEAVE`: a0=cap, a1=group. Needs only a live handle
/// (`CapPerms::NONE`), like `SYS_CAP_CLOSE`: giving a membership
/// back is cleanup, and containment must not keep a group joined.
pub fn sys_mcast_leave_typed(cap_raw: u64, group: u64) -> i64 {
    mcast_typed(cap_raw, group, azos_abi::invoke::NODE_MCAST_LEAVE)
}

/// The join or the leave of op `op`.
pub(crate) fn mcast_typed(cap_raw: u64, group: u64, op: u16) -> i64 {
    use azos_abi::cap::CapPerms;
    use azos_abi::invoke::{NET_MCAST_JOIN, NODE_MCAST_JOIN};
    let join = matches!(op, NODE_MCAST_JOIN | NET_MCAST_JOIN);
    on_scoped(cap_raw, if join { CapPerms::WRITE } else { CapPerms::NONE }, op, |fd, under| {
        let Some(g) = mcast_group_arg(group) else {
            return azos_abi::error::Status::Invalid.to_syscall_ret();
        };
        if join && !under.joins(g) {
            return crate::net_cap::out_of_scope();
        }
        let fd = fd as i32;
        let done = if join { azos_net::socket::socket_mcast_join(fd, &g) } else { azos_net::socket::socket_mcast_leave(fd, &g) };
        match done {
            Ok(()) => 0,
            Err(azos_net::socket::McastError::BadSocket) => stale_socket(op),
            Err(e) => errno_for_mcast_err(e),
        }
    })
}

/// DOMAIN_NET_GETIP: return IP address as u32 (big-endian).
pub fn sys_net_getip() -> i64 {
    let ip = net_get_ip();
    u32::from_be_bytes(ip) as i64
}

// ── MMAP / MUNMAP ────────────────────────────────────────────────────────────

/// `prot` bits `sys_mmap`/`sys_mprotect` honour ([`Prot`]).
pub const MMAP_PROT_READ: u64 = Prot::READ.bits();
pub const MMAP_PROT_WRITE: u64 = Prot::WRITE.bits();
/// `flags` bits `sys_mmap` honours (DEMANDPAGE): commit every page now
/// instead of on first touch. `LOCKED` implies it (a locked mapping must take
/// no fault).
pub const MMAP_MAP_POPULATE: u64 = MapFlags::POPULATE.bits();
pub const MMAP_MAP_LOCKED: u64 = MapFlags::LOCKED.bits();
/// `flags` bit `sys_mmap` honours: place the mapping exactly at `addr`, or
/// answer `Exists` and leave everything as it was. Never over another
/// mapping; replacing what a range holds has no bit. A native task's is its
/// module window's (`crate::module_window`).
pub const MMAP_MAP_EXACT: u64 = MapFlags::EXACT.bits();
/// Highest real-time `SchedClass` discriminant (SafetyCritical 0, HardRT 1,
/// SoftRT 2).
pub(crate) const RT_CLASS_MAX: u8 = 2;

/// Does this mapping commit every page at map time (DEMANDPAGE)?
/// Yes with demand paging off, with `POPULATE`/`LOCKED`, for a
/// `mem = "locked"` task (it must take no page fault), and with
/// `MM_PRECOMMIT_RT` for a real-time-class task (a control loop never takes a
/// demand fault inside its period).
fn mmap_precommit(flags: u64) -> bool {
    !pager::DEMAND_PAGING
        || flags & (MMAP_MAP_POPULATE | MMAP_MAP_LOCKED) != 0
        || azos_sched::current_mem_locked()
        || (pager::PRECOMMIT_RT && azos_sched::current_sched_params().1 <= RT_CLASS_MAX)
}

/// May a request of the current task grow its Domain's budget past the base
/// (`azos_sched::mm_charge_request`)? Not a locked or real-time task's: its
/// memory is sized at admission.
pub(crate) fn request_may_grow() -> bool {
    !azos_sched::current_mem_locked() && azos_sched::current_sched_params().1 > RT_CLASS_MAX
}

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub(crate) fn chunks_within_base_canary() -> bool { cfg!(feature = "fork-chunks-within-base-canary") }

/// Where a new mapping of `span` bytes (a page multiple) goes: `sys_mmap`'s
/// and a private file mapping's (`crate::file_map`). The start, or the
/// value to return (`-1` or a negative errno). [`mmap_placed`] records it once
/// the mapping is made.
///
/// * **A native task** (and a task the ring-3 Linux runtime hosts): at its
///   break, which the mapping then moves past, as always. `ualloc`'s guard
///   pages count on that bump. The hint is not consulted. Its
///   `MapFlags::EXACT` is the module window of a Linux driver server
///   (`crate::module_window`), which `sys_mmap` hands the request to before
///   any placement: exact and committed there, the break untouched, so it
///   never reaches this arm.
/// * **A Linux task**: in its mmap area (`azos_sched::user_mmap_area`),
///   top-down from the cursor (`azos_sched::update_user_mmap_low`, the lowest
///   address handed out), as Linux places mappings below its mmap base. The
///   area starts where the break stops, so the two never meet. Everything
///   between the floor and the cursor is vacant, so:
///   - a hint is honoured when its range lies there (and the page table has
///     nothing in it); otherwise the mapping goes below the cursor, as
///     Linux falls back. A libc that grows its heap downward by hints (zig's
///     `PageAllocator`) gets one contiguous run, one region record.
///   - `MapFlags::EXACT` takes exactly that range or nothing: `Invalid`
///     for an unaligned address, `NoMemory` outside the area, `Exists` when
///     the range reaches the cursor. Above the cursor a `PROT_NONE` mapping
///     leaves no record to tell it from a hole, so it is never presumed free.
pub(crate) fn mmap_place(user_pt: usize, addr: u64, span: usize, flags: u64) -> Result<usize, i64> {
    let page = azos_arch::PAGE_SIZE;
    if mmap_at_break() {
        // **WHY the brk itself has to be checked (null-guard follow-up).**
        // A task whose brk was never initialised reports **0** (`scheduler.rs`
        // zeroes `user_brk` at task creation). The range was then reserved
        // starting at VA 0 and the syscall answered `0` — a *successful*
        // allocation whose base is the null pointer. Callers cannot tell that
        // apart from a real address. `vmm::USER_GUARD_LIMIT` makes the first
        // access to such a pointer kill the task, but the allocation itself is
        // nonsense: refused here, at the only place that can tell.
        let base = azos_sched::update_user_brk(0) as usize;
        if base < azos_mm::vmm::USER_GUARD_LIMIT { return Err(-1); }
        let aligned = base.saturating_add(page - 1) & !(page - 1);
        // The mapping must end at or below the mmap area's ceiling (and so
        // strictly below the user VA ceiling: above it the "user" page table is
        // the kernel's): the area is where shared objects and physical ranges
        // are placed, and the vacancy check steps around them.
        let at_break = aligned
            .checked_add(span)
            .is_some_and(|end| end <= azos_sched::user_mmap_area().1 && azos_mm::vmm::user_range_vacant(user_pt, aligned, end));
        if at_break {
            return Ok(aligned);
        }
        // The break runs into the first device window the kernel keeps in low
        // user space (32 MiB up on riscv64, 128 MiB on aarch64 QEMU virt): the
        // rest of the address space is no less the task's, so the mapping goes
        // in the mmap area a Linux task places in.
        if cfg!(feature = "mmap-break-only-canary") {
            return Err(-1);
        }
    }
    place_in_area(user_pt, addr, span, flags)
}

/// Where a shared mapping (a shared object, a shared file window) of `span`
/// bytes goes: in the mmap area, top-down from the cursor, whatever the task
/// is. The break stays where it is. [`mmap_area_placed`] records it.
pub(crate) fn mmap_place_shared(user_pt: usize, span: usize) -> Result<usize, i64> {
    place_in_area(user_pt, 0, span, 0)
}

/// Move the cursor of the mmap area down to a mapping [`mmap_place_shared`] placed.
pub(crate) fn mmap_area_placed(start: usize) {
    let low = azos_sched::update_user_mmap_low(0) as usize;
    if low == 0 || start < low {
        azos_sched::update_user_mmap_low(start as u64);
    }
}

/// The mmap area's placement: the second half of [`mmap_place`].
fn place_in_area(user_pt: usize, addr: u64, span: usize, flags: u64) -> Result<usize, i64> {
    use azos_abi::error::Status;
    let page = azos_arch::PAGE_SIZE;
    let addr = if mmap_at_break() { 0 } else { addr };
    let (floor, ceiling) = azos_sched::user_mmap_area();
    let low = match azos_sched::update_user_mmap_low(0) as usize {
        0 => ceiling,
        c => c,
    };
    let fits = |s: usize| {
        cfg!(feature = "mmap-hint-window-canary")
            || (s >= floor && s.checked_add(span).is_some_and(|e| e <= low))
    };
    let vacant = |s: usize| azos_mm::vmm::user_range_vacant(user_pt, s, s + span);
    if flags & MMAP_MAP_EXACT != 0 && !cfg!(feature = "mmap-noreplace-canary") {
        let s = addr as usize;
        if s & (page - 1) != 0 {
            return Err(Status::Invalid.to_syscall_ret());
        }
        if s < floor || s.checked_add(span).is_none_or(|e| e > ceiling) {
            return Err(Status::NoMemory.to_syscall_ret());
        }
        return if fits(s) && vacant(s) { Ok(s) } else { Err(Status::Exists.to_syscall_ret()) };
    }
    if addr != 0 && !cfg!(feature = "mmap-hint-canary") {
        if let Some(s) = (addr as usize).checked_add(page - 1).map(|a| a & !(page - 1)) {
            if fits(s) && vacant(s) {
                return Ok(s);
            }
        }
    }
    // Top-down below the cursor, stepping under whatever the page table holds
    // there (a slot the kernel shares on this board).
    let mut end = low;
    while end >= floor.saturating_add(span) {
        let s = end - span;
        if vacant(s) {
            return Ok(s);
        }
        let mut p = end - page;
        while p > s && azos_mm::vmm::user_range_vacant(user_pt, p, p + page) {
            p -= page;
        }
        end = p;
    }
    Err(-1)
}

/// Does the calling task's mmap go at its break first (a native or hosted
/// task), not straight in the mmap area? [`mmap_place`]'s two arms.
fn mmap_at_break() -> bool {
    !azos_sched::scheduler::current_is_linux() || cfg!(feature = "mmap-brk-apart-canary")
}

/// Record a mapping [`mmap_place`] placed at `[start, end)`: a native task's
/// break moves past it when it went at the break, the cursor of the mmap area
/// down to it when it went there, as every Linux task's.
pub(crate) fn mmap_placed(start: usize, end: usize) {
    if mmap_at_break() {
        let page = azos_arch::PAGE_SIZE;
        let brk = azos_sched::update_user_brk(0) as usize;
        if start == brk.saturating_add(page - 1) & !(page - 1) {
            azos_sched::update_user_brk(end as u64);
            return;
        }
    }
    let low = azos_sched::update_user_mmap_low(0) as usize;
    if low == 0 || start < low {
        azos_sched::update_user_mmap_low(start as u64);
    }
}

/// `sys_munmap` emptied `[start, end)`: a Linux task's cursor climbs back over
/// it when the range began at or below the cursor, so the area below the
/// cursor stays vacant and a range given back next to it is placed again
/// (zig's allocator trims each slab's head, just below the cursor).
/// Called with `mm_lock` held, once no leaf, record, booking or lease names the range: the next map may have it.
pub(crate) fn mmap_unmapped(start: usize, end: usize) {
    let (_, ceiling) = azos_sched::user_mmap_area();
    let low = azos_sched::update_user_mmap_low(0) as usize;
    if low != 0 && start <= low && end > low {
        azos_sched::update_user_mmap_low(end.min(ceiling) as u64);
    }
}

/// Is `va` in the part of a Linux task's mmap area its mmaps handed out
/// (`[cursor, ceiling)`)? `sys_mprotect` maps a missing page there, as it does
/// below the break: musl reserves a thread stack `PROT_NONE` and opens it.
fn mmap_handed_out(va: usize) -> bool {
    if !azos_sched::scheduler::current_is_linux() {
        return false;
    }
    let (_, ceiling) = azos_sched::user_mmap_area();
    let low = azos_sched::update_user_mmap_low(0) as usize;
    low != 0 && va >= low && va < ceiling
}

/// A mapping the Domain's page budget has no room for. Canary `map-over-budget-unnamed-canary`: no
/// better word than `-1`.
pub(crate) fn over_budget() -> i64 {
    if cfg!(feature = "map-over-budget-unnamed-canary") { -1 } else { azos_abi::error::Status::Quota.to_syscall_ret() }
}

/// SYS_MO_MAP: anonymous memory mapping.
/// a0=addr (hint, 0=any), a1=length, a2=prot, a3=flags, a4=fd (-1 anon), a5=offset.
/// Placement: [`mmap_place`] (a native task's hint is not consulted).
/// Returns mapped virtual address, `Invalid` for a bit [`Prot`] or
/// [`MapFlags::ANON`] does not name, a Linux task's `EXACT` refusal
/// (`Exists`, `NoMemory`, `Invalid`), `Quota` past the Domain's page budget, or
/// -1 on any other error.
///
/// The range is reserved (a region record) and each
/// page committed on its first touch, unless [`mmap_precommit`] says
/// otherwise or the address space has no free record, in which case every
/// page is committed now, as before. Either way the whole request is charged
/// here (reserve-time charging).
pub fn sys_mmap(addr: u64, length: u64, prot: u64, flags: u64, fd: u64, _offset: u64) -> i64 {
    // One layout change at a time per thread group.
    let _mm = azos_sched::group::mm_lock();
    crate::ipc_handlers::reap_stale_mappings();
    // **No executable anonymous memory.** Every page below is mapped USER_RW
    // and never X, and `Prot` has no execute bit: a request with one could
    // only be answered with a mapping that does not do what was asked. Refused before anything else,
    // so the answer does not depend on the caller's break or page table: W^X
    // holds for ring 3 by construction, not by the flags a caller forgot.
    if Prot::from_bits(prot).is_none() || !MapFlags::from_bits(flags).is_some_and(|f| f.within(MapFlags::ANON)) {
        return azos_abi::error::Status::Invalid.to_syscall_ret();
    }
    // Only support anonymous mappings (fd == -1 or fd == u64::MAX)
    if fd != u64::MAX && fd as i64 != -1 { return -1; }
    let Some(space) = azos_sched::current_aspace() else { return -1 }; // kernel task
    let user_pt = space.root();

    let len = length as usize;
    if len == 0 { return -1; }
    // Cap the request.  `length` used to be unbounded, so a single
    // `mmap(0, u64::MAX, ..)` from ring 3 drained every free physical page —
    // and because the OOM path below returned without unwinding, the pages
    // already mapped stayed lost for the lifetime of the boot.
    if len > pager::MAX_MAP_BYTES { return -1; }
    // A native task's `EXACT`: a Linux driver server's module
    // memory, an exact address inside its module window, the break untouched
    // (module_window.rs). A Linux task's is placed in its mmap area below.
    if flags & MMAP_MAP_EXACT != 0 && mmap_at_break() {
        return crate::module_window::map_fixed(user_pt, addr, len, prot, crate::module_window::caller_may_place());
    }

    let page_size = azos_arch::PAGE_SIZE;
    let num_pages = len.saturating_add(page_size - 1) / page_size;

    let span = match num_pages.checked_mul(page_size) {
        Some(s) => s,
        None    => return -1,
    };
    let aligned_base = match mmap_place(user_pt, addr, span, flags) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let end_va = aligned_base + span;

    // Charge the whole request before taking one frame.
    //
    // All or nothing, as `brk`: a caller that asked for 64 pages cannot use 40.
    // Charging first also means a refusal leaves the allocator untouched.
    // `prot` is honoured. PROT_NONE reserves the range
    // (the break moves past it) and maps nothing; `mprotect` maps it later.
    // Anything else maps readable pages, writable only with PROT_WRITE: a
    // store to a PROT_READ mapping faults (128+SIGSEGV), as on Linux. It
    // used to be read-write whatever `prot` said. Gate canary
    // `mmap-prot-canary` brings that back.
    let canary = cfg!(feature = "mmap-prot-canary");
    let writable = canary || prot & MMAP_PROT_WRITE != 0;
    if prot & (MMAP_PROT_READ | MMAP_PROT_WRITE) == 0 && !canary {
        mmap_placed(aligned_base, end_va);
        return aligned_base as i64;
    }

    if !azos_sched::mm_charge_request(num_pages as u32, request_may_grow()) { return over_budget(); }

    // Reserve; the fault path commits each page from
    // the region's pager with exactly these permissions (never executable).
    if !mmap_precommit(flags)
        && pager::reserve(space, aligned_base, end_va, writable).is_ok()
    {
        mmap_placed(aligned_base, end_va);
        return aligned_base as i64;
    }
    if !commit_now(user_pt, aligned_base, num_pages, writable) {
        // The whole request was charged up front and none of it survives.
        azos_sched::mm_discharge(num_pages as u32);
        return -1;
    }
    mmap_placed(aligned_base, end_va);
    aligned_base as i64
}

/// Map `pages` zeroed frames from `base` on, writable iff `writable`: the
/// committed form of an anonymous mapping (`sys_mmap`, `sys_brk`) for a task
/// whose pages are never faulted in ([`mmap_precommit`]), or a space with no
/// record left. All or nothing: on `false` every frame mapped here is unmapped
/// and freed again. The caller charged the pages.
pub(crate) fn commit_now(user_pt: usize, base: usize, pages: usize, writable: bool) -> bool {
    let page_size = azos_arch::PAGE_SIZE;
    let flags = azos_arch_api::PagePerms {
        accessed: true, dirty: writable, write: writable,
        ..azos_arch_api::PagePerms::USER_RW
    };
    let mut va = base;
    for _ in 0..pages {
        let Ok(page) = azos_mm::pmm::alloc_page() else {
            mmap_unwind(user_pt, base, va);
            return false;
        };
        if azos_mm::vmm::map(user_pt, va, page.as_usize(), flags).is_err() {
            azos_mm::pmm::free_page(page);
            mmap_unwind(user_pt, base, va);
            return false;
        }
        va += page_size;
    }
    true
}

/// Free and unmap the pages `sys_mmap` installed in `[base, end)` after a
/// mid-loop failure.  No side table is needed: every page in that range was
/// allocated by this call and mapped USER_RW, so `translate_user` resolves it
/// and the physical page is exclusively ours to release.  `vmm::unmap` shoots
/// the address down on every hart that may hold it before it returns, so no
/// stale TLB entry survives the free.
fn mmap_unwind(user_pt: usize, base: usize, end: usize) {
    let page_size = azos_arch::PAGE_SIZE;
    let mut v = base;
    while v < end {
        if let Some(pa) = azos_mm::vmm::translate_user(user_pt, v, false) {
            azos_mm::vmm::unmap(user_pt, v);
            azos_mm::pmm::free_page(azos_mm::addr::PhysAddr(pa & !(page_size - 1)));
        }
        v = v.saturating_add(page_size);
    }
}

/// SYS_MO_UNMAP: unmap pages.  Simplified: just marks pages as unmapped.
/// `mprotect(addr, len, prot)` (security): give the pages of
/// `[addr, addr + len)` exactly `prot`'s read and write permissions. The
/// Linux personality's `mprotect` (no native number: it is the memory
/// authority `SYS_MO_MAP` already grants).
///
/// * Adding write to an executable page: refused, `Denied` (W^X: no
///   writable-then-executable path exists for user pages). [`Prot`] has no
///   execute bit (the personality refuses Linux's `PROT_EXEC` before asking).
/// * `Prot::NONE`: the pages are unmapped and freed (their contents are lost:
///   a divergence from Linux, which keeps them for a later `mprotect`).
/// * Read or read-write: present pages and demand reservations change
///   permission; a page with nothing behind it below the break, or in the
///   part of a Linux task's mmap area its mmaps handed out (a `PROT_NONE`
///   mapping's, or an unmapped one), is mapped zeroed and charged.
///   Copy-on-write pages keep their sharing (`vmm::protect_user_range`).
///
/// `Invalid` for a misaligned or empty range or unknown bits, `NoMemory` for a
/// page past those or one the kernel owns (a physical range, a kernel
/// mapping, a locked region). Nothing changes on a refusal.
pub fn sys_mprotect(addr: u64, length: u64, prot: u64) -> i64 {
    use azos_abi::error::Status;
    let page_size = azos_arch::PAGE_SIZE;
    if Prot::from_bits(prot).is_none() || addr as usize & (page_size - 1) != 0 || length == 0 {
        return Status::Invalid.to_syscall_ret();
    }
    let Some(space) = azos_sched::current_aspace() else { return -1 };
    // The reclaimer takes no page of the space meanwhile: a leaf it swapped
    // out under the rewrite would be written back as a valid leaf on a frame
    // it is about to free, and a store that fails restores the old permission.
    // Waiting for a running reclaim happens before the address-space lock.
    let _reclaim_off = pager::reclaim_pause(space);
    let _mm = azos_sched::group::mm_lock();
    let user_pt = space.root();
    let start = addr as usize;
    let Some(end) = start.checked_add(length as usize)
        .and_then(|e| e.checked_add(page_size - 1)).map(|e| e & !(page_size - 1))
    else { return Status::NoMemory.to_syscall_ret() };
    if crate::sealed_range::refused(space, crate::sealed_range::OP_MPROTECT, start, end) {
        return Status::Denied.to_syscall_ret();
    }
    let write = prot & MMAP_PROT_WRITE != 0;
    let vdso = azos_sched::current_vdso_base();
    // The data page has a physical-range record.
    // Its owner's permission takes precedence over both placement checks.
    if write && start < vdso + page_size && vdso < end && azos_mm::vmm::user_leaf_is_kernel_shared(user_pt, vdso) {
        return Status::Denied.to_syscall_ret();
    }
    if start < azos_mm::vmm::USER_GUARD_LIMIT || end > azos_sched::user_mmap_area().1 {
        return Status::NoMemory.to_syscall_ret();
    }
    // A file mapping keeps the permission it was made with: a shared one's
    // dirty record in the page cache is made from it (`crate::file_map`). A
    // shared object's mapping changes it through `SYS_MO_MAP`'s protect form,
    // which keeps the object's record and the leaves together. A physical
    // range's permission is its owner's (canary `phys-grant-ends-by-owner-canary`).
    if pager::has_whole(space, start, end)
        && !(cfg!(feature = "phys-grant-ends-by-owner-canary") && pager::has_phys(space, start, end))
    {
        return Status::Invalid.to_syscall_ret();
    }
    let none = prot & (MMAP_PROT_READ | MMAP_PROT_WRITE) == 0;
    let brk = azos_sched::update_user_brk(0) as usize;
    // Pass 1: refuse before anything changes.
    let mut missing = 0u32;
    let mut va = start;
    while va < end {
        if azos_mm::vmm::va_is_kernel_mapped(va) { return Status::NoMemory.to_syscall_ret(); }
        match azos_mm::vmm::user_page(user_pt, va) {
            azos_mm::vmm::UserPage::Other => return Status::NoMemory.to_syscall_ret(),
            azos_mm::vmm::UserPage::Leaf { exec: true } if write => {
                return Status::Denied.to_syscall_ret();
            }
            // The vDSO and signal-trampoline frames are the
            // kernel's, one for every address space; never writable.
            azos_mm::vmm::UserPage::Leaf { .. }
                if write && azos_mm::vmm::user_leaf_is_kernel_shared(user_pt, va) =>
            {
                return Status::Denied.to_syscall_ret();
            }
            // A reserved page is not missing (it is charged and
            // committed on first touch); its region takes the new `prot`.
            azos_mm::vmm::UserPage::Missing if !none && !pager::contains(space, va) => {
                if va >= brk && !mmap_handed_out(va) { return Status::NoMemory.to_syscall_ret(); }
                missing += 1;
            }
            _ => {}
        }
        va += page_size;
    }
    if cfg!(feature = "mmap-prot-canary") {
        return 0; // gate canary: permissions never change
    }
    if none {
        // A `PROT_NONE` range stops being reserved, before the
        // sweep (as in `sys_munmap`); its uncommitted pages are discharged.
        let reserved = match pager::release_range(space, start, end) {
            Ok(n) => n as u32,
            Err(_) => return Status::NoMemory.to_syscall_ret(),
        };
        let freed = azos_mm::vmm::unmap_user_range_and_free(user_pt, start, end).saturating_add(reserved);
        azos_sched::mm_discharge(freed);
        return 0;
    }
    // Pass 2: back what has nothing behind it, then set the permission.
    // Regions first. It is the step that can refuse for want of a
    // record, and a refusal here leaves everything as it was.
    if pager::protect_range(space, start, end, write).is_err() {
        return Status::NoMemory.to_syscall_ret();
    }
    if missing != 0 {
        if !azos_sched::mm_charge(missing) { return Status::NoMemory.to_syscall_ret(); }
        let flags = azos_arch_api::PagePerms {
            accessed: true, dirty: write, write,
            ..azos_arch_api::PagePerms::USER_RW
        };
        let mut v = start;
        while v < end {
            if azos_mm::vmm::user_page(user_pt, v) == azos_mm::vmm::UserPage::Missing
                && !pager::contains(space, v)
            {
                let ok = match azos_mm::pmm::alloc_page() {
                    Ok(page) => {
                        let r = azos_mm::vmm::map(user_pt, v, page.as_usize(), flags).is_ok();
                        if !r { azos_mm::pmm::free_page(page); }
                        r
                    }
                    Err(_) => false,
                };
                if !ok {
                    // What was mapped stays (and stays charged); the rest is not.
                    let mut left = 0u32;
                    let mut w = v;
                    while w < end {
                        if azos_mm::vmm::user_page(user_pt, w) == azos_mm::vmm::UserPage::Missing
                            && !pager::contains(space, w)
                        {
                            left += 1;
                        }
                        w += page_size;
                    }
                    azos_sched::mm_discharge(left);
                    return Status::NoMemory.to_syscall_ret();
                }
            }
            v += page_size;
        }
    }
    let _ = azos_mm::vmm::protect_user_range(user_pt, start, end, write);
    0
}

pub fn sys_munmap(addr: u64, length: u64) -> i64 {
    // One layout change at a time per thread group.
    let _mm = azos_sched::group::mm_lock();
    crate::ipc_handlers::reap_stale_mappings();
    let Some(space) = azos_sched::current_aspace() else { return -1 };
    let user_pt = space.root();

    let page_size = azos_arch::PAGE_SIZE;
    let len = length as usize;
    if len == 0 { return -1; }

    // Bound the request to the user half of the address space, and bound its
    // size.  Both checks are load-bearing:
    //
    //   * User and kernel page tables share their L1/L0 tables, so unmapping a
    //     VA at or above `USER_VA_TOP` zeroes a PTE the *kernel* is using.
    //     `munmap(0x1000_0000, 4096)` cleared the UART mapping for every hart;
    //     the next `kprintln!` took a fatal S-mode store fault and, with
    //     `panic = "abort"`, reset the board.  Kernel text at vpn2 = 2 also got
    //     its megapage split by `vmm::unmap` on the way through.
    //   * `length = u64::MAX` made the old `saturating_add` clamp `end` to
    //     `usize::MAX`, so the loop below ran ~2^52 iterations inside the
    //     kernel with interrupts on but no way out — an unkillable hang.
    //
    // Rejecting (rather than clamping) keeps the failure visible to the caller
    // instead of silently unmapping a different range than it asked for.
    let start = addr as usize & !(page_size - 1);
    if start >= USER_VA_TOP { return -1; }
    if len > pager::MAX_MAP_BYTES { return -1; }
    let end = (addr as usize).checked_add(len).and_then(|e| e.checked_add(page_size - 1));
    let end = match end.map(|e| e & !(page_size - 1)) {
        Some(e) if e <= USER_VA_TOP => e,
        _ => return -1,
    };
    // Rounding the start down would take a page the caller did not name, on the kernels
    // whose page is larger than the caller's.
    if addr as usize != start && !cfg!(feature = "munmap-rounds-start-canary") {
        return azos_abi::error::Status::Invalid.to_syscall_ret();
    }

    // The ceiling above is NOT what keeps ring 3 out of the kernel's page
    // table, and the incident recorded in this comment happened with it in
    // place. `USER_VA_TOP` is at least 1 GiB on every board this OS targets
    // (2 GiB on QEMU/K1, 1 GiB on VF2 -- see its derivation in `process.rs`);
    // CLINT (32 MiB), PLIC (192 MiB) and UART (256 MiB) are all below it on
    // every one of them and all inside the region every user page table
    // SHARES with the kernel -- shares, not copies: the merge writes the
    // kernel's non-leaf PTE, a pointer to the kernel's own next-level table.
    // So `vmm::unmap` walking a user root reaches the kernel's L0 entry and
    // clears it there. Losing the UART kills `kprintln!`; the next one takes a
    // fatal S-mode store fault and, with `panic = "abort"`, resets the board.
    //
    // Demonstrated from ring 3 with no capability and no privilege: three
    // calls, and the console stopped mid-line on the third.
    //
    // Checked here rather than by lowering the ceiling to the CLINT, because a
    // constant encoding where a board's MMIO starts is one port away from
    // being wrong in the direction that loses the console. Asking the kernel's
    // own page table cannot drift from the board, and a new window is covered
    // the moment it is mapped.
    //
    // Refused whole, not clamped: unmapping "the part you were allowed to"
    // leaves the caller believing a range is gone when it is not.
    let mut va = start;
    while va < end {
        if azos_mm::vmm::va_is_kernel_mapped(va) { return -1; }
        va += page_size;
    }
    if azos_mm::vdso::code_page_pinned(azos_sched::current_vdso_base(), start, end) {
        return azos_abi::error::Status::Denied.to_syscall_ret();
    }
    if crate::sealed_range::refused(space, crate::sealed_range::OP_MUNMAP, start, end) {
        return azos_abi::error::Status::Denied.to_syscall_ret();
    }
    // Release the frames, do not merely forget them.
    //
    // This loop used to call `vmm::unmap`, which clears the PTE and frees
    // nothing. There is no per-task frame list and exit teardown only frees
    // what is still mapped, so every `mmap` + `munmap` pair leaked its frames
    // for the rest of the boot -- and a fork+exec loop repeated it with a fresh
    // break each time. The end state is a PMM with nothing left: no further
    // fork, exec, mmap or page-table allocation. On a robot that is not a
    // crash, it is a machine that cannot respawn its controller, which is
    // worse, because it looks like it is still running.
    //
    // The rule for "the task's own frame" is `vmm`'s, shared with the exit
    // path rather than restated here: a `USER` leaf that no record of another
    // owner's frames covers (refused above), with no other COW holder.
    // Discharge exactly what was FREED, not what was
    // asked for. `unmap_user_range_and_free` counts exactly that: nothing for a VA
    // that held nothing of ours, or a frame another COW holder still owns. Discharging the requested length instead
    // would credit a task for frames it never had, which is the direction that
    // silently disables the budget.
    //
    // One TLB shootdown per batch of `vmm::UNMAP_BATCH_PAGES` pages,
    // not one per page; each batch's frames are freed only after its
    // shootdown, so no hart can still read a frame the PMM has reissued.
    //
    if let Some((r, whole)) = pager::loan_at(space, start).filter(|&(_, whole)| end <= whole) {
        crate::ipc_handlers::end_loan(space, r, start, whole);
        return 0;
    }
    // The range leaves its regions BEFORE the sweep,
    // so no fault can commit a page in it afterwards. The reserved pages
    // never committed were charged at mmap and come back here; the sweep
    // frees and counts the committed ones.
    // A cut with no free record is refused with `NoMemory`, not the `-1` of
    // the refusals above: it is Linux's answer past its map count, and the
    // Linux personality passes an errno through (it turns `-1` into EINVAL).
    // The file mappings the range holds (a file region goes whole or not at
    // all), listed first: the sweep below clears their PTEs, and only then may
    // their pages go back to the file and their bookings be given up.
    // A shared object's mapping ends with the object's release (`SYS_MO_UNMAP`),
    // which gives back the booking and the references it holds.
    // A physical range ends with its owner (a ring's destroy; a locked row's
    // region and a device window, with the task); canary
    // `phys-grant-ends-by-owner-canary`.
    if pager::has_obj(space, start, end)
        || (pager::has_phys(space, start, end) && !cfg!(feature = "phys-grant-ends-by-owner-canary"))
    {
        return azos_abi::error::Status::Invalid.to_syscall_ret();
    }
    let mut files = [pager::FileRegion::NONE; crate::file_map::MUNMAP_FILES];
    let nfiles = match pager::file_regions_in(space, start, end, &mut files) {
        Ok(n) => n,
        Err(_) => return azos_abi::error::Status::NoMemory.to_syscall_ret(),
    };
    let mut spans = [azos_mm::vmm::WrittenSpan::NONE; crate::file_map::MUNMAP_FILES];
    for (s, r) in spans.iter_mut().zip(&files[..nfiles]) {
        *s = azos_mm::vmm::WrittenSpan { start: r.start, end: r.end, bits: 0 };
    }
    let reserved = match pager::release_range_tracking(space, start, end, azos_sched::current_proc_tid(), &mut spans[..nfiles]) {
        Ok(n) => n as u32,
        Err(_) => return azos_abi::error::Status::NoMemory.to_syscall_ret(),
    };
    let freed: u32 = azos_mm::vmm::unmap_user_range_and_free_tracking(user_pt, start, end, &mut spans[..nfiles])
        .saturating_add(reserved);
    // Canary `budget-munmap-keeps-charge-canary`: the pages are freed and the
    // charge is kept, which ratchets a long-lived task to its limit.
    if !cfg!(feature = "budget-munmap-keeps-charge-canary") {
        azos_sched::mm_discharge(freed);
    }
    crate::file_map::unmap_forget(&files[..nfiles], &spans[..nfiles]);
    mmap_unmapped(start, end);
    // Write-back waits on the device.
    drop(_mm);
    crate::file_map::unmap_finish(space, &files[..nfiles]);
    0
}

// ── Network utility syscalls ─────────────────────────────────────────────────

/// `SYS_CAP_INFO`: a0 = `CapKind` as u8, a1 = resource index.
///
/// Returns the caller's own handle as a non-negative value, `NotFound` if it
/// holds no such capability, `Invalid` for a kind byte that is not a
/// `CapKind`.
///
/// # Three things this deliberately does not do
///
/// **It does not take a TID.** The table is always `current_task_tid()`'s, so
/// there is no argument by which a caller could ask about another task.
///
/// **It does not bypass for the kernel.** The answer for a
/// kernel task is its own table's contents, same as anyone's.
///
/// **It does not consult degraded mode.** Naming a capability is not using
/// one. `CapTable::get` returns `Contained` for a write while containment is
/// armed, which is where that belongs; refusing the lookup would tell a task
/// its authority was revoked when it was only suspended.
///
/// `CapKind::from_raw` has no catch-all arm, so an unknown kind byte is
/// `Invalid` rather than aliasing onto a real kind — fail-closed at the ABI
/// edge, which is the point of that match having stayed exhaustive.
pub fn sys_cap_lookup(kind_raw: u64, resource: u64) -> i64 {
    use azos_abi::error::Status;

    if kind_raw > u8::MAX as u64 {
        return Status::Invalid.to_syscall_ret();
    }
    let kind = match CapType::from_raw(kind_raw as u8) {
        Some(k) => k,
        None => return Status::Invalid.to_syscall_ret(),
    };
    // An endpoint the kernel hosts is asked for by interface and resource:
    // `resource = host_key << 32 | badge` (`azos_devif::key`, the badge the
    // topology row stamped: a pin, a bus and an address, a wheel pair...).
    // The pool reference the table stores is the kernel's.
    if kind == ty::ENDPOINT && resource > u32::MAX as u64 {
        return cap_lookup_kernel_endpoint((resource >> 32) as u16, resource as u32);
    }
    if resource > u32::MAX as u64 {
        return Status::Invalid.to_syscall_ret();
    }
    // A `Shm` lookup may name a kernel-owned region by its key
    // (`SHM_INSPECT_*`, `SHM_INPUT_EVENTS`, `SHM_INPUT_FOCUS`, `SHM_CONSOLE_SCREEN`), since the
    // consumer cannot know the region's packed
    // reference; the table is then asked about that region.
    if kind == ty::SHM {
        return cap_lookup_shm(resource as u32);
    }
    cap_lookup_in_own_table(kind, resource as u32)
}

/// SYS_CAP_INFO of a kernel-hosted `Endpoint`: this task's capability to the
/// interface with host key `key` that carries `badge`.
#[inline(never)]
fn cap_lookup_kernel_endpoint(key: u16, badge: u32) -> i64 {
    use azos_abi::error::Status;
    if key == 0 || (key as u64) >= azos_ipc::endpoint::KERNEL_HOST_KEYS as u64 {
        return Status::Invalid.to_syscall_ret();
    }
    let found = azos_caps::cap_store::read_own_table(|t| {
        t.lookup_where(azos_abi::cap::ty::ENDPOINT, |r, b, _| {
            b == badge && azos_ipc::endpoint::host_key_of_ref(r) == Some(key)
        })
    });
    match found {
        Some(Some(h)) => crate::caps::seal_ret(azos_sched::current_task_tid(), h),
        Some(None) => Status::NotFound.to_syscall_ret(),
        None => Status::Invalid.to_syscall_ret(),
    }
}

/// SYS_CAP_INFO of a `Shm`: the key may name a kernel-owned region. Out of
/// line so the common lookup keeps a small frame.
#[inline(never)]
fn cap_lookup_shm(resource: u32) -> i64 {
    let resource = azos_ipc::kregion::lookup_resource(azos_ipc::inspect_region::lookup_resource(resource));
    cap_lookup_in_own_table(azos_abi::cap::ty::SHM, resource)
}

#[inline(always)]
pub(crate) fn cap_lookup_in_own_table(kind: azos_abi::cap::CapType, resource: u32) -> i64 {
    use azos_abi::error::Status;
    // lock-free with Kconfig RCU_QSBR (`cap_store::read_own_table`).
    match azos_caps::cap_store::read_own_table(|t| t.lookup(kind, resource)) {
        Some(Some(h)) => crate::caps::seal_ret(azos_sched::current_task_tid(), h),
        // Holds no such capability. NOT recorded as a capability denial: a
        // program asking what it has is not a program reaching for what it
        // has not, and recording every miss would bury the real events under
        // ordinary discovery traffic — the same reasoning that keeps
        // `Contained` out of the recorder.
        Some(None) => Status::NotFound.to_syscall_ret(),
        None => Status::Invalid.to_syscall_ret(),
    }
}

// ── Former inline dispatch arms ─────────────────────────────────────
//
// The syscalls below were implemented inside `dispatch.rs`'s `match`, which no
// host test compiles. Their bodies moved here unchanged:
// same checks in the same order, same narrowing of each argument, same
// return codes. The ABI of each call is still documented at its arm.

// ── DNS (F05), 266 ───────────────────────────────────────────────────────────

// ── Device interrupts ─────────────────────────────────────────────────────────

/// ACK a wired binding. The controller write shares the hold that checked the
/// generation and consumed the outstanding delivery.
pub fn sys_irq_ack(irq: u32, generation: u32) -> i64 {
    use azos_ipc::irq_bind::{irq_ack_unmask_cap, Ack};
    match irq_ack_unmask_cap(&azos_irq::CHIP, irq, generation, !cfg!(feature = "irq-ack-canary")) {
        Ok(Ack::Unmask) => 0,
        Ok(Ack::Held) => 1,
        Ok(Ack::NotBound) | Err(_) => azos_abi::error::Status::CapStale.to_syscall_ret(),
    }
}

/// After an ACK that unmasked `irq`. It prints, so the caller holds no lock.
pub(crate) fn irq_ack_report(irq: u32) {
    if !cfg!(feature = "irq-ack-canary") {
        route_report::first_delivery(irq);
    }
}

/// riscv64's report of where a ring-3 line goes: the hart it was routed to at
/// its bind and the hart that took its first delivery since, which the
/// `riscv64 ring-3 irq` row compares with the owner's pin. A hart without
/// external interrupts sends a line elsewhere there; the other ISAs route
/// where asked and print nothing.
#[cfg(target_arch = "riscv64")]
mod route_report {
    use azos_irq::user_irq;

    pub(super) fn routed(irq: u32) -> Option<u32> {
        user_irq::routed_hart(irq)
    }

    /// The CPU a bind asks the controller for; canary `irq-route-canary`:
    /// the old rule, every ring-3 line on the boot hart.
    pub(super) fn cpu(cpu: u32) -> u32 {
        if cfg!(feature = "irq-route-canary") { user_irq::boot_hart() } else { cpu }
    }

    pub(super) fn bound(irq: u32, before: Option<u32>, hart: u32) {
        if before != Some(hart) {
            let tid = azos_sched::current_task_tid();
            azos_records::kprintln!(
                "[IRQ] ring-3 line {} -> hart {} (owner tid {}, pinned {}, was {})",
                irq, hart, tid, azos_sched::task_cpu_affinity(tid).unwrap_or(-1),
                before.map_or(-1, |h| h as i64));
        }
    }

    pub(super) fn first_delivery(irq: u32) {
        if let Some(taken) = user_irq::first_delivery(irq) {
            azos_records::kprintln!(
                "[IRQ] ring-3 line {} taken on hart {} (routed to hart {})",
                irq, taken, user_irq::routed_hart(irq).map_or(-1, |h| h as i64));
        }
    }
}

#[cfg(not(target_arch = "riscv64"))]
mod route_report {
    pub(super) fn routed(_irq: u32) -> Option<u32> {
        None
    }

    pub(super) fn cpu(cpu: u32) -> u32 {
        cpu
    }

    pub(super) fn bound(_irq: u32, _before: Option<u32>, _hart: u32) {}

    pub(super) fn first_delivery(_irq: u32) {}
}

/// Whether this build's interrupt controller can hand `irq` to ring 3,
/// checked before a binding is stored (`IrqChip::bindable`: a line the
/// controller has that the kernel did not take for itself, the console's
/// included). Host test builds take any line.
#[inline]
pub(crate) fn arch_irq_bindable(irq: u32) -> bool {
    #[cfg(target_os = "none")]
    {
        azos_irq::IrqChip::bindable(&azos_irq::CHIP, irq)
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = irq;
        true
    }
}

/// Program the controller only while the binding being routed is current.
fn route_stored_binding(irq: u32, tid: u32, serial: u64) -> bool {
    use azos_irq::{IrqChip, CHIP};
    let mut report = None;
    let ok = azos_ipc::irq_bind::irq_route_generation(irq, serial, |line, cpu| {
        let before = route_report::routed(line);
        let hart = CHIP.route_user(line, route_report::cpu(cpu))?;
        report = Some((before, hart));
        Some(hart)
    });
    if let Some((before, hart)) = report {
        route_report::bound(irq, before, hart);
    }
    if !ok {
        azos_ipc::irq_bind::irq_unbind_generation(&CHIP, irq, tid, serial);
        azos_records::kwarn!(
            "[IRQ] ring-3 line {} refused by the interrupt controller (tid {}): -ENODEV, bindings left on the line: {}",
            irq, tid, azos_ipc::irq_bind::irq_bindings_of(irq));
    }
    ok
}

/// A sharer's bind: the line goes to ring 3 once, the first time a sharer binds it. The reply is 0 (acknowledge with the line's seed);
/// the event tells the CPU the line is on, which may not be the one the caller asked for.
fn route_shared_line(irq: u32, tid: u32, bound: &azos_ipc::irq_bind::Bound) -> i64 {
    use azos_irq::CHIP;
    if azos_ipc::irq_shared::route(&CHIP, irq, bound.serial, route_report::cpu(bound.cpu)).is_none() {
        azos_ipc::irq_bind::irq_unbind_generation(&CHIP, irq, tid, bound.serial);
        return azos_abi::error::Status::NoDevice.to_syscall_ret();
    }
    if bound.throttled {
        azos_ipc::irq_bind::irq_hold_lines(&CHIP, tid);
    }
    0
}

// ── IRQ binding (L5) ─────────────────────────────────────────────────────────

/// `PORT_BIND_F_REMOVE` of an interrupt line: `tid`'s binding of `irq` (its
/// capability was checked) goes, the line is handed back masked, and the port
/// gets a `PORT_EVENT_SOURCE_GONE`. 0, or `NotFound` when `tid` binds none.
pub fn sys_irq_unbind(tid: u32, irq: u32) -> i64 {
    if azos_ipc::irq_bind::irq_remove(&azos_irq::CHIP, irq, tid) {
        0
    } else {
        azos_abi::error::Status::NotFound.to_syscall_ret()
    }
}

/// The CPU a line bound to a port (`PORT_SRC_IRQ`) is routed to when the caller does not say:
/// the task's pin, else the CPU it binds from.
fn default_irq_cpu(tid: u32) -> u32 {
    match azos_sched::task_cpu_affinity(tid) {
        Some(pin) if pin >= 0 => pin as u32,
        // percpu-hint: the CPU a ring-3 line is routed to when the caller does not say: a placement default, the line can be rebound
        _ => azos_sched::smp::current_cpu_id() as u32,
    }
}

/// Bind a seed to a port and return the new binding's ACK handle.
/// A message-signalled slot is `Unsupported`: a program that learnt its address
/// and data could make another device raise it.
pub fn sys_irq_bind(
    tid: u32, seed: azos_abi::cap::CapHandle, irq: u32, port_ref: u32, key: u64, cpu_word: u64,
) -> i64 {
    use azos_abi::error::Status;
    use azos_ipc::irq_bind::{irq_bind_port, irq_hold_lines, BindError, Route, MSI_LINE};
    // A message-signalled slot has no controller input to check or route. A sharer's slot stands on the line its device raises.
    let shared = azos_ipc::irq_shared::is_slot(irq);
    if irq & MSI_LINE != 0 && !shared {
        return Status::Unsupported.to_syscall_ret();
    }
    let wired = if shared { azos_ipc::irq_shared::line_of(irq) } else { Some(irq) };
    if !wired.is_some_and(arch_irq_bindable) {
        return Status::Invalid.to_syscall_ret();
    }
    let route = if cpu_word == azos_abi::invoke::DEVICE_IRQ_CPU_ANY {
        Route::Any(default_irq_cpu(tid))
    } else if cpu_word < azos_sched::smp::NUM_ONLINE_CPUS.load(core::sync::atomic::Ordering::Acquire) as u64 {
        Route::Cpu(cpu_word as u32)
    } else {
        return Status::Invalid.to_syscall_ret();
    };
    match irq_bind_port(irq, tid, port_ref, key, route) {
        Ok(bound) => {
            if shared {
                return route_shared_line(irq, tid, &bound);
            }
            if !route_stored_binding(irq, tid, bound.serial) {
                return Status::NoDevice.to_syscall_ret();
            }
            // The reservation was throttled while the bind ran: the line is
            // masked now that it is routed, not left live (no overrun to
            // record: it happened before the bind).
            if bound.throttled {
                irq_hold_lines(&azos_irq::CHIP, tid);
            }
            let resource = azos_ipc::irq_bind::binding_resource(irq, bound.gen);
            let minted = azos_caps::cap_store::with_table(tid, |t| {
                if !azos_ipc::irq_bind::irq_generation_live(irq, bound.serial) {
                    return Err(azos_caps::cap::CapError::Stale);
                }
                t.mint_irq_binding(seed, resource)
            }).unwrap_or(Err(azos_caps::cap::CapError::Stale));
            match minted {
                Ok(cap) => crate::caps::seal_ret(tid, cap),
                Err(e) => {
                    azos_ipc::irq_bind::irq_unbind_generation(&azos_irq::CHIP, irq, tid, bound.serial);
                    crate::invoke::errno_cap(e)
                }
            }
        }
        Err(BindError::Port(e)) => crate::ipc_handlers::errno_for_port_err(e),
        Err(BindError::Budget(_)) => Status::Refused.to_syscall_ret(),
        Err(BindError::Route) => Status::Invalid.to_syscall_ret(),
        Err(BindError::Busy | BindError::Sweeping | BindError::CpuGone) => Status::Busy.to_syscall_ret(),
        Err(BindError::NoMsi | BindError::NoLine) => Status::NoDevice.to_syscall_ret(),
    }
}

// ── Trace (AQ8), 518 ─────────────────────────────────────────────────────────

// ── Stubs for unimplemented subsystems ───────────────────────────────────────
