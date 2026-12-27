// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The emergency-stop latch, its release authority and safe mode.
//! The extension provider replaces the cached remote action with the stop when the latch arms.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use azos_sync::SpinLock;
use crate::liveness::Stall;
use crate::logger::{OperatorPin, OPERATOR_KEY_FP_BYTES};

/// Bit 0 is armed. The other 63 bits count armings, also while armed: a release
/// names one arming and clears only that one. The count wraps after 2^63 armings.
static ESTOP_STATE: AtomicU64 = AtomicU64::new(0);

/// Proofs start from any latch word.
#[cfg(any(test, kani))]
pub fn proof_set_state(word: u64) {
    ESTOP_STATE.store(word, Ordering::SeqCst);
}

/// The latch word has bit 0 armed and the rest as the arming count.
pub fn estop_state() -> u64 {
    ESTOP_STATE.load(Ordering::Acquire)
}

/// The arming number now: how many latch events have landed. A writer reads it before it writes, and a write whose number moved is a permit from before a stop.
pub fn estop_arming() -> u64 {
    arming_of(ESTOP_STATE.load(Ordering::Acquire))
}

/// How many latch events have landed. The operator signs this number to release that arming.
pub const fn arming_of(word: u64) -> u64 {
    word >> 1
}

/// Width of the arming count. A number of 2^63 or more names no arming.
pub const ARMING_BITS: u32 = 63;

/// Latch word for `arming`, which must be below 2^[`ARMING_BITS`].
const fn armed_word(arming: u64) -> u64 {
    (arming << 1) | 1
}

/// Every signed warrant is judged by the nonce floor and the arming number.
const WARRANTS_JUDGED: u8 = 0;
/// None is taken: the arming number that sets this boot apart is not drawn yet.
const WARRANTS_WAIT: u8 = 1;
/// Only a release that names the drawn arming is.
const WARRANTS_DRAWN: u8 = 2;
static WARRANTS: AtomicU8 = AtomicU8::new(WARRANTS_JUDGED);

/// The boot latched on a stop state its TPM does not vouch for, so the nonce floor may be behind warrants somebody recorded,
/// and a boot's first arming is always the same number. Move the latch to an arming drawn at random, which no recorded release
/// names and the operator reads in the status, and refuse the warrants that name none until that release. `draw` fills
/// bytes from the seeded pool; while it cannot, [`draw_arming`] tries again and no warrant is taken.
pub fn distrust_recorded_warrants(draw: fn(&mut [u8]) -> bool) {
    WARRANTS.store(WARRANTS_WAIT, Ordering::Release);
    draw_arming(draw);
}

/// Every flusher pass: nothing unless a boot still waits for its number.
pub fn draw_arming(draw: fn(&mut [u8]) -> bool) {
    let mut b = [0u8; 8];
    if WARRANTS.load(Ordering::Acquire) != WARRANTS_WAIT || !draw(&mut b) {
        return;
    }
    // Above every number a boot counts to, and room for as many again.
    let arming = 1 << 61 | u64::from_le_bytes(b) >> 3;
    ESTOP_STATE.store(armed_word(arming), Ordering::SeqCst);
    let _ = WARRANTS.compare_exchange(WARRANTS_WAIT, WARRANTS_DRAWN, Ordering::AcqRel, Ordering::Acquire);
}

/// This boot holds the stop for a control machine nobody accepted unfinished ([`crate::unfinished`]): no warrant is judged.
/// Kept apart from [`WARRANTS`], which the stop-state distrust moves, and from [`SAFE_MODE`], which the boot-good mark reads.
static UNFINISHED: AtomicBool = AtomicBool::new(false);
/// A bit per kind of release refused for it, so each kind is recorded once.
static UNFINISHED_TOLD: AtomicU8 = AtomicU8::new(0);

/// Hold the latch for the rest of this boot: no release is taken, a stop still is. Before any actuator exists.
pub fn hold_unfinished() {
    UNFINISHED.store(true, Ordering::Release);
    estop_activate();
}

/// Is the latch held for an unfinished machine?
pub fn unfinished_held() -> bool {
    UNFINISHED.load(Ordering::Acquire)
}

/// Host tests start every test from a boot that holds nothing.
#[cfg(not(target_os = "none"))]
pub fn test_lift_unfinished() {
    UNFINISHED.store(false, Ordering::Release);
    UNFINISHED_TOLD.store(0, Ordering::Release);
}

/// `Rule::EstopRelease` cause: this boot holds the latch for an unfinished machine. The second word is the kind of release:
/// [`RELEASE_PURPOSE_LATCH`], [`RELEASE_PURPOSE_HOLD`], [`UNFINISHED_PAST_DEAD`] or [`UNFINISHED_RELAX`].
pub const RELEASE_CAUSE_UNFINISHED: u64 = 8;
/// The kind of a release past a held source that is no longer evaluated.
pub const UNFINISHED_PAST_DEAD: u8 = 3;
/// The kind of a relaxation.
pub const UNFINISHED_RELAX: u8 = 4;

/// Refused before the key, the device and the signature, so the reason is always this one; the first refusal of each kind
/// is recorded, and a sender who repeats it fills nothing.
fn unfinished_open(kind: u8) -> Result<(), ReleaseDenial> {
    if !UNFINISHED.load(Ordering::Acquire) {
        return Ok(());
    }
    let bit = 1u8 << kind;
    if UNFINISHED_TOLD.fetch_or(bit, Ordering::AcqRel) & bit == 0 {
        azos_decision::record_receipt(azos_decision::Rule::EstopRelease, azos_decision::Verdict::Refuse, 0,
                                      [RELEASE_CAUSE_UNFINISHED, u64::from(kind), 0]);
    }
    Err(ReleaseDenial::Unfinished)
}

/// Whether a warrant that names an arming (`named`), or none, may be judged at all.
fn warrants_open(named: bool) -> Result<(), ReleaseDenial> {
    match WARRANTS.load(Ordering::Acquire) {
        WARRANTS_JUDGED => Ok(()),
        WARRANTS_DRAWN if named => Ok(()),
        _ => Err(ReleaseDenial::Distrusted),
    }
}

// REQ: SC-ESTOP-001
// REQ-008
/// Arm the latch, make the cached action the stop, and spend the clear stamp.
pub fn estop_activate() {
    // The stamp this stop answers, read before the latch: a release that stamps after the latch keeps its own.
    let stamp = ESTOP_CLEARED_AT.load(Ordering::Acquire);
    // Latch first: from this store, `motor_envelope` clamps every motor write to zero.
    let _ = ESTOP_STATE.fetch_update(Ordering::AcqRel, Ordering::Acquire, |w| Some(((w & !1).wrapping_add(2)) | 1));
    // Spend the clear stamp. Left standing, a later stop would look like it undid a clear
    // another source already answered. The record reads the stamp before this call.
    // Compare, not store: a release of this very arming that stamped meanwhile must keep its stamp, or a command from before it reads again.
    #[cfg(not(feature = "estop-spend-after-hooks-canary"))]
    let _ = ESTOP_CLEARED_AT.compare_exchange(stamp, 0, Ordering::AcqRel, Ordering::Acquire);
    // `last_action` outlives the latch. The behaviour tick recopies it and L2 re-emits
    // any action younger than 2 s, so a release would restore full speed with no new command.
    // The extension's `on_latch` replaces that cache here, so the next entry point cannot skip it.
    // Latch hooks run in task context and may take locks: never call this from the panic handler or an ISR.
    ISR_LATCHED.store(false, Ordering::Release);
    crate::providers::on_latch_all();
    ESTOP_REFUSED_CLEARS.store(0, Ordering::Relaxed);
    #[cfg(feature = "estop-spend-after-hooks-canary")]
    {
        let _ = stamp;
        ESTOP_CLEARED_AT.store(0, Ordering::Release);
    }
}

/// The latch was taken from the timer interrupt, which cannot run the latch hooks.
static ISR_LATCHED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Timer interrupt: arm the latch with atomics alone (no stamp, no hook, no record, no lock). `true` when this call took it, `false` when it was already armed.
/// The arming number moves either way: a stall seen again while the latch holds, or after a release that raced it, is a new arming, so no warrant signed before it releases it.
/// The hooks wait for [`estop_activate`] or the release, both task context. A caller runs the lock-free stops after this, never before.
#[inline]
pub fn estop_latch_from_isr() -> bool {
    #[cfg(not(feature = "isr-latch-skipped-canary"))]
    {
        #[cfg(not(feature = "isr-latch-keeps-number-canary"))]
        let old = match ESTOP_STATE.fetch_update(Ordering::AcqRel, Ordering::Acquire, |w| Some(((w & !1).wrapping_add(2)) | 1)) {
            Ok(w) | Err(w) => w,
        };
        #[cfg(feature = "isr-latch-keeps-number-canary")]
        let old = match ESTOP_STATE.fetch_update(Ordering::AcqRel, Ordering::Acquire, |w| if w & 1 == 1 { None } else { Some(((w & !1).wrapping_add(2)) | 1) }) {
            Ok(w) | Err(w) => w,
        };
        ISR_LATCHED.store(true, Ordering::Release);
        old & 1 == 0
    }
    #[cfg(feature = "isr-latch-skipped-canary")]
    {
        false
    }
}

/// Run the latch hooks an interrupt latch left pending. Task context.
fn run_isr_latch_hooks() {
    #[cfg(not(feature = "isr-hooks-lost-canary"))]
    if ISR_LATCHED.swap(false, Ordering::AcqRel) {
        crate::providers::on_latch_all();
    }
}

/// Outputs a stop holds against a later write (the wheels' pins and channels, the ESC channels, the pump pin). A stop sets it before it takes them, and the signed release lifts them.
static STOP_HELD: AtomicBool = AtomicBool::new(false);

azos_common::ro_hook! {
    /// Lift the holds a stop took on the outputs: the extension's own, never one a safe-state deadline took. Installed once, at boot.
    static STOP_RELEASE: fn();
}

pub fn set_stop_release(f: fn()) {
    STOP_RELEASE.set(f);
}

/// A stop calls this before it takes its first hold, so a release that lands in between lifts it too, and again after its last one, so a lift that raced the stop and cleared the flag does not leave the holds on with the latch clear.
#[inline]
pub fn note_stop_holds() {
    STOP_HELD.store(true, Ordering::Release);
}

/// Whether a stop or a landing's ground hold has noted holds on the outputs that nobody has lifted yet.
#[inline]
pub fn stop_holds_noted() -> bool {
    STOP_HELD.load(Ordering::Acquire)
}

/// Bit per watcher (CPU) whose last tick found a control loop stalled.
static STALLED_BY: AtomicU32 = AtomicU32::new(0);

/// Who keeps the ground outputs held for a landing: [`KEEP_FENCE`], [`KEEP_LANDING`], [`KEEP_FAULT`]. A stall that ends, or a release, does not lift what these still ask for.
static GROUND_KEPT: AtomicU32 = AtomicU32::new(0);
/// The vehicle is outside its fence.
pub const KEEP_FENCE: u32 = 1;
/// A flying vehicle was asked down for any other cause.
pub const KEEP_LANDING: u32 = 2;
/// A stop that waits for the landing asked it down ([`crate::fault_stop`]).
pub const KEEP_FAULT: u32 = 4;

/// Whether something still stands behind the held outputs.
fn holds_wanted() -> bool {
    STALLED_BY.load(Ordering::Acquire) != 0
        || ESTOP_STATE.load(Ordering::Acquire) & 1 != 0
        || GROUND_KEPT.load(Ordering::Acquire) != 0
}

/// Lift the stop's holds once the latch is clear, no watcher sees a stall and no landing keeps them: the loops that would rewrite the outputs are alive again.
fn lift_stop_holds() {
    #[cfg(not(feature = "stop-holds-kept-canary"))]
    if !holds_wanted() && STOP_HELD.swap(false, Ordering::AcqRel) {
        // A stop on another CPU may have latched, noted and begun to hold between the look above and the swap: look again, and leave its flag standing.
        if holds_wanted() {
            STOP_HELD.store(true, Ordering::Release);
            return;
        }
        if let Some(lift) = STOP_RELEASE.get() {
            lift();
        }
    }
}

/// Hold the ground outputs until `who` lifts them ([`lift_ground_hold`]).
pub fn keep_ground(who: u32) {
    GROUND_KEPT.fetch_or(who, Ordering::AcqRel);
    hold_ground();
}

/// `who` no longer needs the holds. They lift once nobody else does: another keeper, a stall or the latch.
pub fn lift_ground_hold(who: u32) {
    if GROUND_KEPT.fetch_and(!who, Ordering::AcqRel) & who != 0 {
        lift_stop_holds();
    }
}

/// Loops a timer interrupt found stalled, as [`STALL_GROUND`] and [`STALL_FLIGHT`], with [`STALL_LATCHED`] when it latched. Kept until task context records it.
static STALL_PENDING: AtomicU32 = AtomicU32::new(0);
/// The wheel loop or the enforcement task.
pub const STALL_GROUND: u32 = 1;
/// The flight loop.
pub const STALL_FLIGHT: u32 = 2;
/// The stall stop latched (and did not only hold the ground outputs).
pub const STALL_LATCHED: u32 = 4;

/// Timer interrupt of watcher `watcher`: the loops it found stalled, 0 for none. Atomics alone.
#[inline]
pub fn stall_found(watcher: usize, bits: u32) {
    let me = 1u32 << (watcher & 31);
    if bits != 0 {
        STALL_PENDING.fetch_or(bits, Ordering::AcqRel);
        STALLED_BY.fetch_or(me, Ordering::AcqRel);
        CALM_SINCE.store(0, Ordering::Release);
    } else {
        if STALLED_BY.fetch_and(!me, Ordering::AcqRel) & me != 0 {
            if STALLED_BY.load(Ordering::Acquire) == 0 {
                STALL_RECORDED.store(false, Ordering::Release);
                STALL_NOTED.store(0, Ordering::Release);
            }
            lift_stop_holds();
            // After the lift: the task that says the end says what is still held.
            STALL_ENDED.store(true, Ordering::Release);
        }
        if STALLED_BY.load(Ordering::Acquire) == 0 && LANDING.load(Ordering::Acquire) {
            let _ = CALM_SINCE.compare_exchange(0, azos_time::now().max(1), Ordering::AcqRel, Ordering::Relaxed);
        }
    }
}

/// Whether watcher `watcher`'s last tick found a loop stalled.
#[inline]
pub fn stall_seen_by(watcher: usize) -> bool {
    STALLED_BY.load(Ordering::Relaxed) & (1 << (watcher & 31)) != 0
}

/// The stall no task has said yet, and the newest one of this boot ([`Stall::pack`]). 0: none.
static STALL_UNSAID: AtomicU64 = AtomicU64::new(0);
static STALL_LAST: AtomicU64 = AtomicU64::new(0);
/// What the stall that lasts has been noted as: 0 not yet, 1 held, 2 latched.
static STALL_NOTED: AtomicU32 = AtomicU32::new(0);
/// A watcher saw its stall end, and no task has said so yet.
static STALL_ENDED: AtomicBool = AtomicBool::new(false);

/// Timer interrupt, each tick of a stall: keep its first tick, and the first that latches, for a task to say. Atomics alone.
#[inline]
pub fn note_stall(s: Option<Stall>) {
    let Some(s) = s else { return };
    let as_what = 1 + s.latched as u32;
    if STALL_NOTED.fetch_max(as_what, Ordering::AcqRel) < as_what {
        STALL_LAST.store(s.pack(), Ordering::Release);
        STALL_UNSAID.store(s.pack(), Ordering::Release);
    }
}

/// The newest stall the timer interrupt acted on in this boot.
pub fn last_stall() -> Option<Stall> {
    Stall::unpack(STALL_LAST.load(Ordering::Acquire))
}

/// Task context: say and record, once, a stall the timer interrupt acted on, and its end. The wheel loop and the system watchdog both call it, on different CPUs, so the one that is left says that the other stands still.
pub fn say_stall() {
    if STALL_UNSAID.load(Ordering::Relaxed) != 0 {
        if let Some(s) = Stall::unpack(STALL_UNSAID.swap(0, Ordering::AcqRel)) {
            crate::logger::log_safety_violation(crate::logger::SAFETY_LOOP_STALL, s.action(), s.detail());
            // The task that asks for the flushes may be the one that stands still.
            crate::logger::logger_request_flush();
            azos_records::kerr!(
                "[SAFETY] the {} loop stood still for {} ms on CPU {} ({}), seen by the timer of CPU {}: {}",
                s.which.name(), s.stood_ms, s.cpu,
                if s.cpu_stood_still() { "that CPU took no timer interrupt either" } else { "that CPU went on taking its timer interrupt" },
                s.watcher,
                if s.latched { "e-stop latched until the operator's signed release" } else { "wheels and pump held until the loops beat again" });
        }
    }
    // While another watcher still sees a stall, its end is said when that one ends.
    if STALL_ENDED.load(Ordering::Relaxed) && STALL_ENDED.swap(false, Ordering::AcqRel)
        && STALLED_BY.load(Ordering::Acquire) == 0
    {
        azos_records::kwarn!("[SAFETY] the control loops beat again: {}",
            if estop_is_active() { "the e-stop stays latched until the operator's signed release" }
            else if stop_holds_noted() { "wheels and pump stay held for the landing" }
            else { "wheels and pump are free" });
    }
}

/// `SAFETY_ESTOP` code of a stop the timer took because a control loop stopped beating. `detail` is the [`STALL_GROUND`] / [`STALL_FLIGHT`] bits. It latches, and the operator's signed release lifts it.
pub const ESTOP_ACTION_LOOP_STALL: u8 = 22;

/// A stall's latch record was written, until the watchers see the loops beat again: one record per stall, not one per flusher pass.
static STALL_RECORDED: AtomicBool = AtomicBool::new(false);

/// Task context (the logger's flusher pass, and a release): write the record of a stall the timer interrupt could not. Durable, so a reset that follows still replays the latch; the panic store has no interrupt-safe writer yet. Only a stall that latched is a latch record; one that held the ground outputs while the flight loop flew on is not.
pub fn record_pending_stall() {
    let bits = STALL_PENDING.swap(0, Ordering::AcqRel);
    if bits & STALL_LATCHED != 0 && !STALL_RECORDED.swap(true, Ordering::AcqRel) {
        // Durable: the hardware watchdog may reset the board next, and the boot replay must find the latch.
        let _ = crate::logger::log_safety_violation_durable(crate::logger::SAFETY_ESTOP, ESTOP_ACTION_LOOP_STALL, bits & !STALL_LATCHED);
    }
    // After the durable record: a console line must not hold it back from a reset.
    say_stall();
}

#[cfg(test)]
pub fn stall_pending_for_test() -> u32 {
    STALL_PENDING.load(Ordering::Acquire)
}

static LAND_REQUEST: AtomicBool = AtomicBool::new(false);
/// The vehicle was asked down and is not disarmed yet. No clock ends it: there is no ground detector, and cutting the ESCs of a vehicle that still descends drops it.
static LANDING: AtomicBool = AtomicBool::new(false);

/// Task context or the timer interrupt: ask the flight loop to land. Cutting the ESCs would drop the vehicle.
#[inline]
pub fn request_land() {
    LANDING.store(true, Ordering::Release);
    LAND_REQUEST.store(true, Ordering::Release);
}

/// Since when no watcher has seen a stall, in counter ticks, while a landing is under way; 0 = a stall now or no landing.
static CALM_SINCE: AtomicU64 = AtomicU64::new(0);

/// The flight loop: since when the loops have beaten without a stall during this landing.
pub fn ground_calm_since() -> Option<u64> {
    match CALM_SINCE.load(Ordering::Acquire) {
        0 => None,
        t => Some(t),
    }
}

/// Whether the vehicle is coming down, whatever asked for it.
pub fn landing() -> bool {
    LANDING.load(Ordering::Acquire)
}

/// The flight loop, once the ESCs are disarmed: the landing is over.
pub fn land_clear() {
    LANDING.store(false, Ordering::Release);
    CALM_SINCE.store(0, Ordering::Release);
}

azos_common::ro_hook! {
    /// Hold the outputs that are not the ESCs (the wheels and the pump) with the lock-free holds, and note them. A landing and a flight loop kept alive hold them at once: nothing on the ground side is needed while the vehicle comes down. Installed once, at boot.
    static GROUND_HOLD: fn();
}

pub fn set_ground_hold(f: fn()) {
    GROUND_HOLD.set(f);
}

/// Timer interrupt: the ground holds. Lifted with the stop's, when no watcher sees a stall.
#[inline]
pub fn hold_ground() {
    #[cfg(not(feature = "ground-hold-skipped-canary"))]
    if let Some(hold) = GROUND_HOLD.get() {
        hold();
    }
}

/// The flight loop, each tick: whether a land was asked since the last call. A request taken is always a landing: one cleared between the request and this call begins again.
pub fn take_land_request() -> bool {
    let asked = LAND_REQUEST.swap(false, Ordering::AcqRel);
    #[cfg(not(feature = "land-taken-no-clock-canary"))]
    if asked {
        LANDING.store(true, Ordering::Release);
    }
    asked
}

// REQ: SC-ESTOP-001
/// Latch first, then stop, so `estop_is_active` clamps every write.
/// Stopping the wheels first lets the next tick re-apply `CH_MOTOR_CMD`.
/// This does not record: the caller writes `SAFETY_ESTOP`.
/// Each registered provider stops the actuators it owns, last. The barrier between the latch and the stops pairs with [`azos_common::order::write_fenced`]: a writer either sees the latch in its second look and puts the output back, or these stops land after its write.
pub fn latch_and_stop() {
    crate::estop::estop_activate();
    #[cfg(not(feature = "estop-stop-unfenced-canary"))]
    azos_common::order::device_mb();
    crate::providers::stop_all();
}

/// If the latch already holds, arm it again so an earlier release no longer matches, and record `Rule::EstopRestop`.
/// Returns `true` when it was not held, so the caller writes its own `SAFETY_ESTOP` record (`source`, `reason`).
pub fn estop_stop(source: u8, reason: u32) -> bool {
    let held = ESTOP_STATE.load(Ordering::Acquire) & 1 != 0;
    if held && cfg!(feature = "estop-restop-no-bump-canary") {
        return false;
    }
    latch_and_stop();
    if held {
        azos_decision::record(azos_decision::Rule::EstopRestop, azos_decision::Verdict::Admit, source as u32,
                              [(ESTOP_STATE.load(Ordering::Acquire) >> 1) as u64, reason as u64, 0]);
    }
    !held
}

/// A polled source stops on a new assertion and re-arms a cleared latch while the condition persists.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Held {
    RcLinkLoss = 0,
    RcKill = 1,
    Geofence = 2,
    FlightFailsafe = 3,
    KillSwitch = 4,
}

impl Held {
    pub const ALL: [Held; 5] = [Held::RcLinkLoss, Held::RcKill, Held::Geofence, Held::FlightFailsafe, Held::KillSwitch];

    /// The `SAFETY_ESTOP` action code this source latches with.
    pub const fn action(self) -> u8 {
        match self {
            Held::RcLinkLoss => ESTOP_ACTION_RC_LINK_LOSS,
            Held::RcKill => ESTOP_ACTION_RC_KILL,
            Held::Geofence => ESTOP_ACTION_GEOFENCE,
            Held::FlightFailsafe => ESTOP_ACTION_FLIGHT_FAILSAFE,
            Held::KillSwitch => ESTOP_ACTION_KILL_SWITCH,
        }
    }

    /// Whether this pass stops: the rising edge, and every pass it stays set while the latch is clear.
    /// A release does not answer a condition that still holds.
    pub fn fires(self, asserted: bool) -> bool {
        HELD_SEEN[self as usize].store(azos_time::now().max(1), Ordering::Release);
        let was = HELD_ASSERTED[self as usize].swap(asserted, Ordering::AcqRel);
        asserted
            && (!was || cfg!(feature = "estop-held-per-tick-canary") || ESTOP_STATE.load(Ordering::Acquire) & 1 == 0)
    }

    /// [`Held::fires`], then [`estop_stop`]. `Some(true)` means the caller
    /// records; `Some(false)` armed the held latch again.
    pub fn stop(self, asserted: bool, reason: u32) -> Option<bool> {
        self.fires(asserted).then(|| estop_stop(self.action(), reason))
    }

    /// Whether the source's last pass found its condition set.
    pub fn asserted(self) -> bool {
        HELD_ASSERTED[self as usize].load(Ordering::Acquire)
    }

    /// The source whose action code is `code`, as a warrant names it.
    pub fn of_action(code: u8) -> Option<Held> {
        Held::ALL.into_iter().find(|h| h.action() == code)
    }

    /// True when the source is asserted and has had no pass for longer than Kconfig `ESTOP_HELD_DEAD_MS`.
    pub fn dead(self, now: u64) -> bool {
        let seen = HELD_SEEN[self as usize].load(Ordering::Acquire);
        HELD_ASSERTED[self as usize].load(Ordering::Acquire)
            && (cfg!(feature = "estop-dead-source-any-canary") || now.saturating_sub(seen) > HELD_DEAD_TICKS)
    }
}

/// The kill-switch task reads a stop pin: CONFIG.INI names one, and the controller took it.
static STOP_PIN_READ: AtomicBool = AtomicBool::new(false);

/// The kill-switch task, each time the pin it reads changes.
pub fn set_stop_pin_read(read: bool) {
    STOP_PIN_READ.store(read, Ordering::Release);
}

pub fn stop_pin_is_read() -> bool {
    STOP_PIN_READ.load(Ordering::Acquire)
}

/// The task that reads the signed stop.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum StopReader {
    /// This image has none.
    None = 0,
    /// The boot asked for the task, and it has not begun a pass.
    Awaited = 1,
    Begun = 2,
    /// The task could not be created.
    Unmade = 3,
}

static STOP_READER: AtomicU32 = AtomicU32::new(StopReader::None as u32);

pub fn set_stop_reader(r: StopReader) {
    STOP_READER.store(r as u32, Ordering::Release);
}

pub fn stop_reader() -> StopReader {
    match STOP_READER.load(Ordering::Acquire) {
        0 => StopReader::None,
        1 => StopReader::Awaited,
        2 => StopReader::Begun,
        _ => StopReader::Unmade,
    }
}

/// The boot CPU is done waking the others and goes on to its own queue.
static BOOT_DONE: AtomicBool = AtomicBool::new(false);

/// `true` once, by the boot CPU right before it enters the scheduler. `false` is for a test.
pub fn set_boot_done(done: bool) {
    BOOT_DONE.store(done, Ordering::Release);
}

pub fn boot_is_done() -> bool {
    BOOT_DONE.load(Ordering::Acquire)
}

/// The image has a signed stop and nobody is sure to read it yet: no drone arms, no wheel turns and no payload acts.
/// Until the boot ends a reader that has begun may be queued on a CPU that runs nothing yet.
pub fn stop_reader_missing() -> bool {
    match stop_reader() {
        StopReader::None => false,
        StopReader::Begun => !boot_is_done(),
        StopReader::Awaited | StopReader::Unmade => true,
    }
}

static HELD_ASSERTED: [AtomicBool; Held::ALL.len()] = [const { AtomicBool::new(false) }; Held::ALL.len()];
/// When each held source last ran, in timebase ticks. Zero means it never has.
static HELD_SEEN: [AtomicU64; Held::ALL.len()] = [const { AtomicU64::new(0) }; Held::ALL.len()];
/// Kconfig `ESTOP_HELD_DEAD_MS`, converted to timebase ticks.
pub const HELD_DEAD_TICKS: u64 = azos_time::TIMER_FREQ / 1000 * azos_limits::ESTOP_HELD_DEAD_MS as u64;
const _: () = assert!(azos_limits::ESTOP_HELD_DEAD_MS >= 2 * azos_limits::KILL_SWITCH_RECHECK_MS,
    "ESTOP_HELD_DEAD_MS below two kill-switch re-check periods: a live switch would read dead");

/// Asserted sources and those no longer evaluated (bit `i` is `Held::ALL[i]`), as STATUS reports them.
pub fn held_masks(now: u64) -> (u8, u8) {
    let (mut asserted, mut dead) = (0u8, 0u8);
    for h in Held::ALL {
        if HELD_ASSERTED[h as usize].load(Ordering::Acquire) {
            asserted |= 1 << h as u8;
        }
        if h.dead(now) {
            dead |= 1 << h as u8;
        }
    }
    (asserted, dead)
}

/// A proof starts from any evaluation stamp.
#[cfg(any(test, kani))]
pub fn proof_set_held_seen(h: Held, stamp: u64) {
    HELD_SEEN[h as usize].store(stamp, Ordering::Release);
}

/// Put every held source back to clear, as at boot.
#[cfg(test)]
pub fn test_reset_held() {
    for h in &HELD_ASSERTED {
        h.store(false, Ordering::Release);
    }
    for s in &HELD_SEEN {
        s.store(0, Ordering::Release);
    }
    STALL_PENDING.store(0, Ordering::Release);
    STALLED_BY.store(0, Ordering::Release);
    STOP_HELD.store(false, Ordering::Release);
    LAND_REQUEST.store(false, Ordering::Release);
    land_clear();
    GROUND_KEPT.store(0, Ordering::Release);
    STALL_RECORDED.store(false, Ordering::Release);
    STALL_NOTED.store(0, Ordering::Release);
    STALL_ENDED.store(false, Ordering::Release);
    STALL_UNSAID.store(0, Ordering::Release);
    STALL_LAST.store(0, Ordering::Release);
    STOP_RELEASE.clear_for_tests();
    GROUND_HOLD.clear_for_tests();
}

/// The first held source whose last pass found the condition set.
pub fn held_asserted() -> Option<Held> {
    held_blocking(None, 0)
}

/// The first asserted source that holds a release back, except `past` once [`Held::dead`].
fn held_blocking(past: Option<Held>, now: u64) -> Option<Held> {
    if cfg!(feature = "estop-release-past-held-canary") {
        return None;
    }
    let skip_switch = cfg!(feature = "estop-kill-switch-not-held-canary");
    Held::ALL.into_iter().find(|h| {
        !(skip_switch && *h == Held::KillSwitch)
            && HELD_ASSERTED[*h as usize].load(Ordering::Acquire)
            && !(past == Some(*h) && h.dead(now))
    })
}

/// Refused e-stop clears since the latch last armed.
static ESTOP_REFUSED_CLEARS: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// Count one refused clear. `Some(ordinal)` is the 1-based count to record, so one entry says which refusal it was.
pub fn note_refused_estop_clear() -> Option<u32> {
    let prior = ESTOP_REFUSED_CLEARS.fetch_add(1, Ordering::Relaxed);
    // Every refusal is one decision record: a durable `Refuse` for the first
    // `DENY_DURABLE_BURST` and the metered ones (a flood stays bounded in the
    // safety reserve), and a ring-only `Deny` for the rest. The recorder's own
    // metering is the flight record, not what an operator can ask later. The
    // cause stays off the wire.
    let n = u64::from(prior.saturating_add(1));
    let canary = cfg!(feature = "estop-refusal-metered-canary");
    let early = !canary && u64::from(prior) < azos_decision::DENY_DURABLE_BURST;
    if refusal_is_worth_recording(prior) || early {
        azos_decision::record_receipt(
            azos_decision::Rule::EstopRelease,
            azos_decision::Verdict::Refuse,
            0,
            [RELEASE_CAUSE_REFUSED_CLEAR, n, 0],
        );
    } else if !canary {
        azos_decision::record(
            azos_decision::Rule::EstopRelease,
            azos_decision::Verdict::Deny,
            0,
            [RELEASE_CAUSE_REFUSED_CLEAR, n, 0],
        );
    }
    if refusal_is_worth_recording(prior) {
        Some(prior.saturating_add(1))
    } else {
        None
    }
}

// REQ: SC-ESTOP-002 SC-ESTOP-004
/// Clear the latch. Not public: a companion may request a release but must not clear the latch itself.
fn estop_deactivate_unchecked(seen: Option<u64>, past: Option<Held>) -> Release {
    // A latch the timer interrupt took left its hooks undone: they replace the cached action, or a release would restore it.
    run_isr_latch_hooks();
    record_pending_stall();
    // Stamp before the latch bit drops, so a loop that sees the clear also sees
    // the stamp. A failed release restores the old stamp. Zero means never cleared.
    let stamp = azos_time::now().max(1);
    #[cfg(not(feature = "estop-stamp-after-canary"))]
    let prev = ESTOP_CLEARED_AT.swap(stamp, Ordering::AcqRel);
    #[cfg(feature = "estop-stamp-after-canary")]
    let prev = 0;
    #[cfg(feature = "estop-latch-store-canary")]
    let checked = ESTOP_STATE.load(Ordering::Acquire);
    #[cfg(not(target_os = "none"))]
    if let Some(f) = RELEASE_PROBE.get() {
        f();
    }
    // A release while a held source still asserts takes the next arming in the
    // same step, so the latch never reads clear while that condition holds.
    #[allow(unused_mut, reason = "assigned only when no canary feature replaces the latch update")]
    let mut relatch: Option<Held> = None;
    #[cfg(not(any(feature = "estop-release-race-canary", feature = "estop-latch-store-canary")))]
    let cleared = ESTOP_STATE
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |w| match seen {
            Some(s) if s != w => None,
            Some(_) => {
                relatch = held_blocking(past, stamp);
                Some(if relatch.is_some() { (w & !1).wrapping_add(2) | 1 } else { w & !1 })
            }
            None => Some(w & !1),
        })
        .is_ok();
    // Canary: the release clears whatever arming is current.
    #[cfg(feature = "estop-release-race-canary")]
    let cleared = {
        let _ = seen;
        ESTOP_STATE.fetch_and(!1, Ordering::AcqRel);
        true
    };
    // Canary: the arming is checked, then the bit is dropped with a plain
    // store, so a latch that lands between the two is lost.
    #[cfg(feature = "estop-latch-store-canary")]
    let cleared = {
        let w = checked;
        if seen.is_some_and(|s| s != w) {
            false
        } else {
            ESTOP_STATE.store(w & !1, Ordering::Release);
            true
        }
    };
    if !cleared || relatch.is_some() {
        let _ = ESTOP_CLEARED_AT.compare_exchange(stamp, prev, Ordering::AcqRel, Ordering::Acquire);
    }
    if !cleared {
        return Release::NotAtArming;
    }
    if let Some(held) = relatch {
        azos_decision::record(azos_decision::Rule::EstopRestop, azos_decision::Verdict::Admit, held.action() as u32,
                              [arming_of(ESTOP_STATE.load(Ordering::Acquire)), RESTOP_REASON_RELEASE, 0]);
        return Release::Relatched(held);
    }
    WARRANTS.store(WARRANTS_JUDGED, Ordering::Release);
    lift_stop_holds();
    let past_dead = past.filter(|h| HELD_ASSERTED[*h as usize].load(Ordering::Acquire));
    // The stamp lets a stop that lands right after the clear say so in its record.
    #[cfg(feature = "estop-stamp-after-canary")]
    ESTOP_CLEARED_AT.store(stamp, Ordering::Release);
    // A new arming starts a new refusal count, so its first refusal is recorded rather than metered away.
    ESTOP_REFUSED_CLEARS.store(0, Ordering::Relaxed);
    match past_dead {
        Some(h) => {
            azos_decision::record_receipt(azos_decision::Rule::EstopRelease, azos_decision::Verdict::Admit, 0,
                                          [RELEASE_CAUSE_PAST_DEAD_SOURCE, h.action() as u64, seen.map_or(0, arming_of)]);
            Release::ClearedPastDead(h)
        }
        None => Release::Cleared,
    }
}

/// `Rule::EstopRelease` cause: cleared past a held source the warrant named that is no longer evaluated.
/// The receipt words are the cause, the source's action code and the arming.
pub const RELEASE_CAUSE_PAST_DEAD_SOURCE: u64 = 7;

// Host tests run this between the release stamp and the latch bit dropping.
#[cfg(not(target_os = "none"))]
azos_common::ro_hook! {
    pub static RELEASE_PROBE: fn();
}

/// Release stamp in platform timebase ticks. Arming the latch spends the stamp.
static ESTOP_CLEARED_AT: AtomicU64 = AtomicU64::new(0);

/// Read the release stamp in platform timebase ticks. Zero means no outstanding clear.
pub fn estop_cleared_at() -> u64 {
    ESTOP_CLEARED_AT.load(Ordering::Acquire)
}

// A release needs an authority the companion does not hold: it may request one and must never clear the latch.
// Boot replay interprets ESTOP_ACTION_RELEASED as a clear. A refused MODE request
// uses ESTOP_ACTION_REFUSED_MIRROR so replay keeps the latch armed.

// REQ: SC-ESTOP-002
/// Proof of authority to release the latch. Only this module can construct one.
/// There is no public path to [`estop_deactivate_unchecked`].
#[derive(Debug)]
pub struct ReleaseAuthority {
    arming: Option<u64>,
    /// The held source the warrant names, released past once it is no longer evaluated.
    past: Option<Held>,
}

#[cfg(any(test, kani))]
impl ReleaseAuthority {
    /// Test-only, and not a public bypass: the gate canary expects this symbol absent from the kernel binary.
    pub fn for_test() -> Self {
        ReleaseAuthority { arming: None, past: None }
    }

    /// Test-only warrant for the arming numbered `arming`.
    pub fn for_test_arming(arming: u64) -> Self {
        ReleaseAuthority { arming: Some(arming), past: None }
    }

    /// Test-only warrant for `arming` past the held source `past`.
    pub fn for_test_past(arming: u64, past: Held) -> Self {
        ReleaseAuthority { arming: Some(arming), past: Some(past) }
    }
}

// REQ: SC-ESTOP-002
// REQ-008
/// Host helper that clears unconditionally. Kernel callers use [`estop_release_if`].
#[cfg(any(test, not(target_os = "none")))]
pub fn estop_release(_proof: ReleaseAuthority) {
    estop_deactivate_unchecked(None, None);
}

/// What [`estop_release_if`] did with a warrant.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Release {
    /// Armed at the warrant's arming, and now clear.
    Cleared,
    /// Not armed at that arming (a later stop, already released, or no arming named). Nothing changed.
    NotAtArming,
    /// A held source still asserts, so the latch took the next arming
    /// (`Rule::EstopRestop`) and never read clear.
    Relatched(Held),
    /// Clear past this source: asserted but no longer evaluated, and the warrant named it. A receipt records that.
    ClearedPastDead(Held),
}

impl Release {
    pub fn cleared(self) -> bool {
        matches!(self, Release::Cleared | Release::ClearedPastDead(_))
    }
}

/// `Rule::EstopRestop` reason of a release that a held source armed again.
pub const RESTOP_REASON_RELEASE: u64 = 1 << 32;

// REQ: SC-ESTOP-002 SC-ESTOP-004 SC-ESTOP-008
/// Release only the arming the warrant names. A held source that still asserts
/// is re-armed instead, unless the warrant names it and it is no longer evaluated.
pub fn estop_release_if(proof: ReleaseAuthority) -> Release {
    match proof.arming {
        _ if unfinished_held() => Release::NotAtArming,
        Some(arming) if arming < 1 << ARMING_BITS => estop_deactivate_unchecked(Some(armed_word(arming)), proof.past),
        _ => Release::NotAtArming,
    }
}

/// Verify a warrant for the latch at `arming` (past `past`, if named) and apply the release rule.
pub fn release_by_warrant(arming: u64, past: Option<Held>, nonce: u64, sig: &[u8; RELEASE_SIG_BYTES])
    -> Result<Release, ReleaseDenial>
{
    #[cfg(feature = "estop-release-unwarranted-canary")]
    let proof = {
        let _ = (nonce, sig);
        ReleaseAuthority { arming: Some(arming), past }
    };
    #[cfg(not(feature = "estop-release-unwarranted-canary"))]
    let proof = {
        let target = match past {
            Some(source) => ReleaseTarget::LatchPastDead { arming, source },
            None => ReleaseTarget::Latch { arming },
        };
        verify_operator_release_of(target, nonce, sig)?
    };
    Ok(estop_release_if(proof))
}

/// Context that opens every release message, so a signature for something else cannot be replayed under the same key.
/// A v1 signature (context and nonce only) and a v2 signature (no arming) are not warrants.
pub const RELEASE_CONTEXT: &[u8] = b"AZOS-RELEASE-v3";

/// What a warrant releases. It is part of the signed message, so a warrant for one target is no warrant for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseTarget {
    /// The latch at arming `arming`, and no later arming.
    Latch { arming: u64 },
    /// The latch at `arming`, past `source` once it is no longer evaluated.
    /// The kind byte is the source's action code; 0 names no source.
    LatchPastDead { arming: u64, source: Held },
    /// A device held in its safe state (`safe_state::release`): its kind and subject.
    Hold { kind: u8, subject: u16 },
}

/// The purpose byte of a latch release in the signed message.
pub const RELEASE_PURPOSE_LATCH: u8 = 1;
/// The purpose byte of a hold release in the signed message.
pub const RELEASE_PURPOSE_HOLD: u8 = 2;

/// Bytes of this robot's device-record id in the signed message, the id its
/// signed topology and `CONFIG.SIG` bind. Restated so a different length fails to compile.
pub const RELEASE_DEVICE_ID_BYTES: usize = 16;

/// Length in bytes of the message actually signed:
///
/// ```text
///   RELEASE_CONTEXT
///   1   purpose (RELEASE_PURPOSE_LATCH / _HOLD)
///   16  device id (this robot's device record)
///   1   kind      (0 for the latch)
///   2   subject, big-endian (0 for the latch)
///   8   arming, big-endian (the latch's arming number; 0 for a hold)
///   8   nonce, big-endian
/// ```
pub const RELEASE_MSG_LEN: usize = RELEASE_CONTEXT.len() + 1 + RELEASE_DEVICE_ID_BYTES + 3 + 8 + 8;

/// Context of a warrant to make the machine less restricted, separate so it is never a release warrant.
pub const RELAX_CONTEXT: &[u8] = b"AZOS-RELAX-v1";
/// The most bytes of a frame's body a relaxation binds.
pub const RELAX_BODY_MAX: usize = 8;
/// Length in bytes of a signed relaxation:
///
/// ```text
///   RELAX_CONTEXT
///   16  device id
///   1   kind (the protocol frame's type)
///   1   body length (at most RELAX_BODY_MAX)
///   8   body, zero-padded
///   8   nonce, big-endian
/// ```
pub const RELAX_MSG_LEN: usize = RELAX_CONTEXT.len() + RELEASE_DEVICE_ID_BYTES + 2 + RELAX_BODY_MAX + 8;
/// `Rule::EstopRelease` cause: a relaxation had no valid warrant.
/// The receipt words are the frame kind and its first body byte.
pub const RELEASE_CAUSE_UNSIGNED_RELAX: u64 = 5;
/// `Rule::EstopRelease` cause: a `PKT_MODE` did not clear the latch (no valid proof, or not the reset id).
/// The receipt words are the cause, the refusal ordinal since arming, and 0.
pub const RELEASE_CAUSE_REFUSED_CLEAR: u64 = 6;

/// Ed25519 signature length, so a caller can size a buffer without depending on `azos_crypto`.
pub const RELEASE_SIG_BYTES: usize = azos_crypto::ed25519::ED25519_SIGNATURE_SIZE;

/// Combined wire length of the big-endian nonce and signature. A `PKT_MODE`
/// latch reset needs [`LATCH_PROOF_BYTES`] after its mode byte.
pub const RELEASE_PROOF_BYTES: usize = 8 + RELEASE_SIG_BYTES;

/// Wire length of a latch-release proof: the 8-byte arming ahead of the nonce and signature.
/// A hold release carries [`RELEASE_PROOF_BYTES`].
pub const LATCH_PROOF_BYTES: usize = 8 + RELEASE_PROOF_BYTES;

/// The operator's Ed25519 public key, or `None` if never provisioned.
/// `None` refuses every release: there is no path that skips verification.
static OPERATOR_PUBKEY: SpinLock<Option<[u8; 32]>> = SpinLock::new(None);

/// Install the operator's Ed25519 public key. All-zero input returns `false` and preserves the current key.
pub fn operator_authority_init(pubkey: &[u8; 32]) -> bool {
    if pubkey.iter().all(|&b| b == 0) {
        return false;
    }
    *OPERATOR_PUBKEY.lock() = Some(*pubkey);
    true
}

/// The key previous boots pinned (`SAFETY_OPERATOR_KEY`), or `None` if none was ever pinned.
static OPERATOR_KEY_PIN: SpinLock<Option<OperatorPin>> = SpinLock::new(None);

/// Seed [`OPERATOR_KEY_PIN`] from the boot replay, once, before [`operator_key_pin_install`].
pub fn operator_key_pin_seed(pin: Option<OperatorPin>) {
    *OPERATOR_KEY_PIN.lock() = pin;
}

/// The key this robot obeys.
pub fn operator_key_pin() -> Option<OperatorPin> {
    *OPERATOR_KEY_PIN.lock()
}

/// Take `key` for the one with `pin`. The one caller is `operator_rotation::confirm`, with the change judged and stored.
/// The nonce floor and the latch are not touched: a warrant spent under the old key stays spent.
pub(crate) fn operator_key_replace(key: &[u8; 32], pin: OperatorPin) {
    *OPERATOR_PUBKEY.lock() = Some(*key);
    *OPERATOR_KEY_PIN.lock() = Some(pin);
}

/// Whether this robot ever pinned a signed release key.
pub fn operator_key_pinned() -> bool {
    OPERATOR_KEY_PIN.lock().is_some()
}

/// Leading bytes of the key's SHA-256. The key is public, so the pin hides nothing.
/// 128 bits fit a 20-byte record and leave a second key with the same fingerprint out of reach.
pub fn operator_key_fp(pubkey: &[u8; 32]) -> [u8; OPERATOR_KEY_FP_BYTES] {
    azos_crypto::key_handover::fingerprint(pubkey)
}

/// What [`operator_key_pin_install`] decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyPin {
    /// The pinned key, or the first key this robot has offered, which is now pinned.
    Installed,
    /// The key is all-zero, so nothing is installed.
    Zero,
    /// An earlier boot pinned a different key: nothing is installed, and every release is refused.
    Changed,
    /// The first pin write was refused while a recorder was active: nothing is installed.
    NotDurable,
}

/// Install the topology's release key, pinning the first one in the flight recorder.
/// A different key on a later boot yields [`KeyPin::Changed`]. The receipt carries
/// the leading word of each fingerprint and the offered key stays uninstalled.
/// A matching key is installed and the pin is written again: log serials wrap and overwrite the oldest file.
/// With no recorder the key is installed unpinned, and a release build still refuses release.
/// An active recorder that refuses the first write refuses the key, so the next boot cannot accept a different one.
pub fn operator_key_pin_install(pubkey: &[u8; 32]) -> KeyPin {
    if pubkey.iter().all(|&b| b == 0) {
        return KeyPin::Zero;
    }
    let fp = operator_key_fp(pubkey);
    let pinned = *OPERATOR_KEY_PIN.lock();
    match pinned {
        Some(pin) if pin.fp != fp => {
            release_refused(
                RELEASE_CAUSE_KEY_CHANGED,
                u64::from_le_bytes(pin.fp[..8].try_into().unwrap()),
                u64::from_le_bytes(fp[..8].try_into().unwrap()),
            );
            return KeyPin::Changed;
        }
        Some(pin) => {
            // Re-emit the pin: log serials wrap and overwrite the file that holds it.
            if crate::logger::logger_active() {
                crate::logger::logger_carry_key_pin(&pin);
                let _ = crate::logger::log_operator_key_pin_durable(&pin);
            }
        }
        None => {
            if crate::logger::logger_active() {
                let pin = OperatorPin { fp, sequence: 0 };
                if crate::logger::log_operator_key_pin_durable(&pin).is_err() {
                    release_refused(RELEASE_CAUSE_KEY_NOT_DURABLE, 0, 0);
                    return KeyPin::NotDurable;
                }
                *OPERATOR_KEY_PIN.lock() = Some(pin);
            }
        }
    }
    *OPERATOR_PUBKEY.lock() = Some(*pubkey);
    KeyPin::Installed
}

/// Where the release key comes from at boot. A release build trusts only the signed topology's `[operator]` key.
/// `/fat/OPERATOR.PUB` is unsigned, so a FAT writer could install a key and release a latched stop.
/// A development build may read it only when the topology declares no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorKeySource {
    /// The signed topology's `[operator]` key.
    SignedTopology,
    /// Development build, no signed key: `/fat/OPERATOR.PUB` may be read.
    UnsignedFatDevOnly,
    /// No acceptable source, so every release is refused.
    None,
}

/// `topology_has_key` is a non-zero signed `[operator]` key. `dev_build` is Kconfig `ESTOP_DEV_RELEASE`.
pub fn operator_key_source(topology_has_key: bool, dev_build: bool) -> OperatorKeySource {
    if topology_has_key {
        OperatorKeySource::SignedTopology
    } else if dev_build {
        OperatorKeySource::UnsignedFatDevOnly
    } else {
        OperatorKeySource::None
    }
}

/// This robot's device-record id, as a warrant names it. `None` until [`release_device_init`].
static RELEASE_DEVICE_ID: SpinLock<Option<[u8; RELEASE_DEVICE_ID_BYTES]>> = SpinLock::new(None);

/// Install the device-record id every warrant must name.
/// Without it a release build refuses release: a warrant naming no robot would fit every robot sharing the key.
pub fn release_device_init(id: &[u8; RELEASE_DEVICE_ID_BYTES]) {
    *RELEASE_DEVICE_ID.lock() = Some(*id);
}

/// The id every release warrant must name, once the boot read the device record.
pub fn release_device_id() -> Option<[u8; RELEASE_DEVICE_ID_BYTES]> {
    *RELEASE_DEVICE_ID.lock()
}

/// Whether an operator authority key is currently provisioned.
pub fn operator_authority_provisioned() -> bool {
    OPERATOR_PUBKEY.lock().is_some()
}

/// Test-only reset of the key, its pin and the nonce floor, so tests in one process do not inherit each other's state.
/// Absent from every kernel binary, like [`ReleaseAuthority::for_test`].
#[cfg(test)]
pub fn test_reset_operator_authority() {
    *OPERATOR_PUBKEY.lock() = None;
    *OPERATOR_KEY_PIN.lock() = None;
    *RELEASE_DEVICE_ID.lock() = None;
    RELEASE_NONCE_FLOOR.store(0, Ordering::Relaxed);
    WARRANTS.store(WARRANTS_JUDGED, Ordering::Relaxed);
}

fn operator_pubkey() -> Option<[u8; 32]> {
    *OPERATOR_PUBKEY.lock()
}

/// Monotonic floor for accepted release nonces, kept apart from the Noise
/// counter: a proof can arrive on a path with none (the UART) and must not
/// trust a counter it does not own.
/// Persisting the floor prevents reuse of an accepted nonce after reset.
/// The durable record is written before this atomic moves, and boot seeds it
/// before a key can be accepted.
static RELEASE_NONCE_FLOOR: AtomicU64 = AtomicU64::new(0);

/// The release nonce floor: a warrant must carry a larger nonce.
pub fn release_nonce_floor() -> u64 {
    RELEASE_NONCE_FLOOR.load(Ordering::Acquire)
}

/// Raise [`RELEASE_NONCE_FLOOR`] to at least `floor`, never lowering it.
/// Runs at boot before a key is accepted or a frame can be verified. `fetch_max`, so a later or lower call is safe.
pub fn release_nonce_floor_seed(floor: u64) {
    RELEASE_NONCE_FLOOR.fetch_max(floor, Ordering::AcqRel);
}

/// Why a release proof was refused. Callers record every variant as action
/// code 4 (refused), never 3: the latch stayed armed, and code 3 would replay as released.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReleaseDenial {
    /// No operator key is provisioned, so every release is refused.
    NoAuthorityKey,
    /// Signature verification failed or the nonce did not exceed the floor, including advances from earlier boots.
    BadOrReplayedProof,
    /// No device record identifies this robot. Refused except in a development
    /// build, which binds the all-zero id.
    NoDeviceIdentity,
    /// The proof was good, but the durable nonce write failed while a recorder was active.
    NonceNotDurable,
    /// The proof was good, but no recorder is active, so a captured proof could replay after reset.
    /// Refused except in a development build.
    NoDurableRecorder,
    /// This boot started from a stop state its TPM does not vouch for: only a release of the arming it drew is taken
    /// ([`distrust_recorded_warrants`]).
    Distrusted,
    /// This boot holds the latch for an unfinished machine ([`hold_unfinished`]): nothing is released until a new boot.
    Unfinished,
}

impl ReleaseDenial {
    /// The denial's number in a record, from 1 in declaration order.
    pub const fn code(self) -> u64 {
        match self {
            ReleaseDenial::NoAuthorityKey => 1,
            ReleaseDenial::BadOrReplayedProof => 2,
            ReleaseDenial::NoDeviceIdentity => 3,
            ReleaseDenial::NonceNotDurable => 4,
            ReleaseDenial::NoDurableRecorder => 5,
            ReleaseDenial::Distrusted => 6,
            ReleaseDenial::Unfinished => 7,
        }
    }
}

/// `Rule::EstopRelease` cause: no durable recorder was active.
pub const RELEASE_CAUSE_NO_RECORDER: u64 = 1;
/// `Rule::EstopRelease` cause: a recorder was active and refused the write.
pub const RELEASE_CAUSE_NOT_DURABLE: u64 = 2;
/// `Rule::EstopRelease` cause: the topology offered a key other than the one an earlier boot pinned.
/// The receipt's two words are the leading 8 bytes of the pinned and the offered fingerprints.
pub const RELEASE_CAUSE_KEY_CHANGED: u64 = 3;
/// `Rule::EstopRelease` cause: the first release key could not be pinned while a recorder refused the write.
pub const RELEASE_CAUSE_KEY_NOT_DURABLE: u64 = 4;

// REQ: SC-ESTOP-005
/// Build the exact bytes an operator signs to authorise one release of
/// `target` on the robot `device` names ([`RELEASE_MSG_LEN`] has the layout).
fn release_message(target: ReleaseTarget, device: &[u8; RELEASE_DEVICE_ID_BYTES], nonce: u64) -> [u8; RELEASE_MSG_LEN] {
    let (purpose, kind, subject, arming) = match target {
        ReleaseTarget::Latch { arming } => (RELEASE_PURPOSE_LATCH, 0, 0, arming),
        ReleaseTarget::LatchPastDead { arming, source } => (RELEASE_PURPOSE_LATCH, source.action(), 0, arming),
        ReleaseTarget::Hold { kind, subject } => (RELEASE_PURPOSE_HOLD, kind, subject, 0),
    };
    let c = RELEASE_CONTEXT.len();
    let d = c + 1 + RELEASE_DEVICE_ID_BYTES;
    let mut msg = [0u8; RELEASE_MSG_LEN];
    msg[..c].copy_from_slice(RELEASE_CONTEXT);
    msg[c] = purpose;
    msg[c + 1..d].copy_from_slice(device);
    msg[d] = kind;
    msg[d + 1..d + 3].copy_from_slice(&subject.to_be_bytes());
    msg[d + 3..d + 11].copy_from_slice(&arming.to_be_bytes());
    msg[d + 11..].copy_from_slice(&nonce.to_be_bytes());
    msg
}

/// The bytes an operator signs to relax `kind` with `body` on the robot
/// `device` names (`body` at most [`RELAX_BODY_MAX`]).
fn relax_message(device: &[u8; RELEASE_DEVICE_ID_BYTES], kind: u8, body: &[u8], nonce: u64) -> [u8; RELAX_MSG_LEN] {
    let c = RELAX_CONTEXT.len();
    let d = c + RELEASE_DEVICE_ID_BYTES;
    let mut msg = [0u8; RELAX_MSG_LEN];
    msg[..c].copy_from_slice(RELAX_CONTEXT);
    msg[c..d].copy_from_slice(device);
    msg[d] = kind;
    msg[d + 1] = body.len() as u8;
    msg[d + 2..d + 2 + body.len()].copy_from_slice(body);
    msg[d + 2 + RELAX_BODY_MAX..].copy_from_slice(&nonce.to_be_bytes());
    msg
}

/// Verify a warrant to relax `kind` with `body`, under the same key, device, nonce and durable floor as a release.
/// Tightening never needs a warrant; every relaxation does.
pub fn verify_operator_relax_for(
    dev_build: bool,
    kind: u8,
    body: &[u8],
    nonce: u64,
    sig: &[u8; RELEASE_SIG_BYTES],
) -> Result<(), ReleaseDenial> {
    unfinished_open(UNFINISHED_RELAX)?;
    if body.len() > RELAX_BODY_MAX {
        return Err(ReleaseDenial::BadOrReplayedProof);
    }
    let key = operator_pubkey().ok_or(ReleaseDenial::NoAuthorityKey)?;
    let device = device_for(dev_build)?;
    warrants_open(false)?;
    accept_signed(dev_build, &key, &relax_message(&device, kind, body, nonce), nonce, sig)
}

/// [`verify_operator_relax_for`] for this build.
pub fn verify_operator_relax(kind: u8, body: &[u8], nonce: u64, sig: &[u8; RELEASE_SIG_BYTES]) -> Result<(), ReleaseDenial> {
    verify_operator_relax_for(azos_limits::ESTOP_DEV_RELEASE, kind, body, nonce, sig)
}

/// Record a relaxation refused for want of a warrant (`Rule::EstopRelease`, [`RELEASE_CAUSE_UNSIGNED_RELAX`]).
pub fn record_unsigned_relax(kind: u8, first: u8) {
    azos_decision::record_receipt(
        azos_decision::Rule::EstopRelease,
        azos_decision::Verdict::Refuse,
        0,
        [RELEASE_CAUSE_UNSIGNED_RELAX, kind as u64, first as u64],
    );
}

/// Record an ingress refusal (`Rule::EstopIngress`): transport, code, ordinal since boot, and a detail.
pub fn record_ingress_refusal(transport: u32, why: u8, ordinal: u32, detail: u64) {
    azos_decision::record_receipt(
        azos_decision::Rule::EstopIngress,
        azos_decision::Verdict::Refuse,
        transport,
        [why as u64, ordinal as u64, detail],
    );
}

/// [`record_ingress_refusal`] in the decision ring only: a verified RELEASE between two durable markers of its code.
pub fn note_ingress_refusal(transport: u32, why: u8, ordinal: u32, detail: u64) {
    azos_decision::record(
        azos_decision::Rule::EstopIngress,
        azos_decision::Verdict::Deny,
        transport,
        [why as u64, ordinal as u64, detail],
    );
}

/// Record an AZES release that cleared the latch at `arming` (`Rule::EstopIngress`, admit, code `why`).
pub fn record_ingress_release(transport: u32, why: u8, arming: u64) {
    azos_decision::record(
        azos_decision::Rule::EstopIngress,
        azos_decision::Verdict::Admit,
        transport,
        [why as u64, 0, arming],
    );
}

/// Action code 4, "refused MODE clear", matching `mode_estop_record` for a wrong mode id.
/// A missing proof uses the same code, so the recorder cannot tell the two refusals apart.
/// Frozen as a mirror rather than a shared constant.
pub const ESTOP_ACTION_REFUSED_MIRROR: u8 = 4;

// REQ-008
/// Verify a signed release and return the [`ReleaseAuthority`], or [`ReleaseDenial`] on every failure.
/// The signature is checked before the nonce floor is read, so a caller without the key cannot burn nonces.
/// `log_release_nonce_floor_durable` runs before `fetch_max`. A reset can follow within milliseconds of a release.
/// If memory moved first, this boot would refuse the replay and the next boot would accept the same proof.
/// Durable first leaves the disk ahead of or equal to memory, never behind it.
/// An active recorder that cannot write the floor refuses ([`ReleaseDenial::NonceNotDurable`]).
/// With no recorder at all it refuses too ([`ReleaseDenial::NoDurableRecorder`]), unless the image is a
/// development build with Kconfig `ESTOP_DEV_RELEASE`: with nowhere to persist the floor, a captured proof
/// verifies again after reset, so a release build holds the latch.
/// A development build has no disk by default, and its operator still needs the release path.
/// Both refusals write a `Rule::EstopRelease` receipt and return no warrant, so the latch stays armed.
/// The recorder check follows the signature, so a caller without the key cannot fill the decision ring.
pub fn verify_operator_release(
    arming: u64,
    nonce: u64,
    sig: &[u8; RELEASE_SIG_BYTES],
) -> Result<ReleaseAuthority, ReleaseDenial> {
    verify_operator_release_of(ReleaseTarget::Latch { arming }, nonce, sig)
}

/// [`verify_operator_release`] for any target on this robot. The latch and held devices share the key and nonce floor.
pub fn verify_operator_release_of(
    target: ReleaseTarget,
    nonce: u64,
    sig: &[u8; RELEASE_SIG_BYTES],
) -> Result<ReleaseAuthority, ReleaseDenial> {
    verify_operator_release_for(azos_limits::ESTOP_DEV_RELEASE, target, nonce, sig)
}

// REQ: SC-ESTOP-002 SC-ESTOP-005
/// [`verify_operator_release_of`] for an explicit policy (`dev_build` is Kconfig `ESTOP_DEV_RELEASE`).
/// Host tests use it to show both builds in one binary.
/// With no device identity the refusal precedes the signature and writes no receipt: a peer cannot change it.
pub fn verify_operator_release_for(
    dev_build: bool,
    target: ReleaseTarget,
    nonce: u64,
    sig: &[u8; RELEASE_SIG_BYTES],
) -> Result<ReleaseAuthority, ReleaseDenial> {
    unfinished_open(match target {
        ReleaseTarget::Latch { .. } => RELEASE_PURPOSE_LATCH,
        ReleaseTarget::LatchPastDead { .. } => UNFINISHED_PAST_DEAD,
        ReleaseTarget::Hold { .. } => RELEASE_PURPOSE_HOLD,
    })?;
    let key = operator_pubkey().ok_or(ReleaseDenial::NoAuthorityKey)?;
    let device = device_for(dev_build)?;
    warrants_open(!matches!(target, ReleaseTarget::Hold { .. }))?;
    // Canary: the signature does not cover the arming, and the warrant
    // releases whichever arming is current when it is checked.
    #[cfg(feature = "estop-warrant-arming-canary")]
    let target = match target {
        ReleaseTarget::Latch { .. } => ReleaseTarget::Latch { arming: 0 },
        hold => hold,
    };
    accept_signed(dev_build, &key, &release_message(target, &device, nonce), nonce, sig)?;
    Ok(match target {
        #[cfg(not(feature = "estop-warrant-arming-canary"))]
        ReleaseTarget::Latch { arming } => ReleaseAuthority { arming: Some(arming), past: None },
        #[cfg(feature = "estop-warrant-arming-canary")]
        ReleaseTarget::Latch { .. } => ReleaseAuthority { arming: Some(arming_of(estop_state())), past: None },
        ReleaseTarget::LatchPastDead { arming, source } => ReleaseAuthority { arming: Some(arming), past: Some(source) },
        ReleaseTarget::Hold { .. } => ReleaseAuthority { arming: None, past: None },
    })
}

/// The device-record id a warrant must name, or the all-zero id in a development build that has none.
fn device_for(dev_build: bool) -> Result<[u8; RELEASE_DEVICE_ID_BYTES], ReleaseDenial> {
    match *RELEASE_DEVICE_ID.lock() {
        Some(id) => Ok(id),
        None if dev_build => Ok([0u8; RELEASE_DEVICE_ID_BYTES]),
        None => Err(ReleaseDenial::NoDeviceIdentity),
    }
}

// REQ: SC-ESTOP-003 SC-ESTOP-006
/// Checks every warrant passes, in order: the signature over `msg` first, then a
/// nonce strictly newer than the floor, written durably before the floor moves,
/// and a recorder outside a development build.
fn accept_signed(
    dev_build: bool,
    key: &[u8; 32],
    msg: &[u8],
    nonce: u64,
    sig: &[u8; RELEASE_SIG_BYTES],
) -> Result<(), ReleaseDenial> {
    if !azos_crypto::ed25519::sig_verify(key, sig, msg) {
        return Err(ReleaseDenial::BadOrReplayedProof);
    }
    let prev = RELEASE_NONCE_FLOOR.load(Ordering::Acquire);
    if nonce <= prev {
        return Err(ReleaseDenial::BadOrReplayedProof);
    }
    if crate::logger::logger_active() {
        if crate::logger::log_release_nonce_floor_durable(nonce).is_err() {
            release_refused(RELEASE_CAUSE_NOT_DURABLE, prev, nonce);
            return Err(ReleaseDenial::NonceNotDurable);
        }
    } else if !dev_build && !cfg!(feature = "estop-unrecorded-canary") {
        release_refused(RELEASE_CAUSE_NO_RECORDER, prev, nonce);
        return Err(ReleaseDenial::NoDurableRecorder);
    }
    // A warrant that races between the load and this `fetch_max` must still fail if its nonce is no longer the newest.
    let advanced = RELEASE_NONCE_FLOOR.fetch_max(nonce, Ordering::AcqRel);
    if nonce <= advanced {
        return Err(ReleaseDenial::BadOrReplayedProof);
    }
    Ok(())
}

/// Receipt of a refused release (`Rule::EstopRelease`): cause, nonce floor, and the nonce offered.
/// The subject is 0 because a release is the operator's, not a task's.
fn release_refused(cause: u64, floor: u64, nonce: u64) {
    azos_decision::record_receipt(
        azos_decision::Rule::EstopRelease,
        azos_decision::Verdict::Refuse,
        0,
        [cause, floor, nonce],
    );
}

/// `SAFETY_ESTOP` code of the companion's `PKT_ESTOP`. `detail` is 0. It latches, a drone in the air once it has landed.
pub const ESTOP_ACTION_COMPANION: u8 = 0;

/// `SAFETY_ESTOP` action code of a GPIO kill-switch stop. `detail` is the pin. It latches.
pub const ESTOP_ACTION_KILL_SWITCH: u8 = 2;

/// `SAFETY_ESTOP` code of a release that cleared the latch.
/// The one code `logger::estop_action_latches` replays as released.
pub const ESTOP_ACTION_RELEASED: u8 = 3;

/// `SAFETY_ESTOP` code of a ring-3 `motor.estop`, with [`ring3_estop_record`]'s `detail`. It latches, a drone in the air once it has landed.
/// Boot replay treats this action as a stop.
pub const ESTOP_ACTION_RING3: u8 = 6;

/// `SAFETY_ESTOP` code of a geofence breach. It latches, so a reset outside the fence comes back stopped.
/// `detail` is how many metres beyond the fence the position was.
pub const ESTOP_ACTION_GEOFENCE: u8 = 8;

/// `SAFETY_ESTOP` action code of a stop latched by `sys-wdt`'s stack-canary
/// check. Without the latch, the next `MotorCmd` rewrites the wheels within one tick.
/// `detail` is how many canaries were overwritten (`total - ok`).
pub const ESTOP_ACTION_STACK_OVERFLOW: u8 = 9;

/// `SAFETY_ESTOP` code of a `sys-wdt` stop when the timer stays frozen for `WDT_FROZEN_THRESHOLD` passes.
/// `detail` is the stall count when it latched.
pub const ESTOP_ACTION_TIMER_FROZEN: u8 = 10;

/// `SAFETY_ESTOP` code of a boot stop when a device that had a signed config (floor >= 1) loses it.
/// Absent, tampered, another device's, v1, or an older counter. `detail` is `AuthorityLoss::code`.
/// It latches, so fixing the files does not move the machine until an operator releases it.
pub const ESTOP_ACTION_CONFIG_AUTHORITY: u8 = 11;

/// `SAFETY_ESTOP` code of an RC link-loss stop: the receiver's failsafe bit, or
/// no fresh frame for `RC_LINK_TIMEOUT_MS` after a link was established.
/// `detail` is 0 for the receiver's bit, otherwise the frame age in ms. It latches.
pub const ESTOP_ACTION_RC_LINK_LOSS: u8 = 12;

/// `SAFETY_ESTOP` code of an RC kill-switch stop (`RC_KILL_CHANNEL`).
/// `detail` is the channel's pulse width in microseconds.
pub const ESTOP_ACTION_RC_KILL: u8 = 13;

/// `SAFETY_ESTOP` code of the stop when a motor commander exits or dies (`MOTOR_COMMANDER_EXIT_STOP`).
/// Wheels left at a non-zero duty go to 0. `detail` is [`commander_lost_detail`]. It does not latch:
/// the machine is stopped, not locked, and a restarted commander drives again.
pub const ESTOP_ACTION_COMMANDER_LOST: u8 = 14;

/// `SAFETY_ESTOP` code `sys-wdt` latches when a hung task or stuck CPU is reported and `HUNG_ACTION` is the safe stop.
/// `detail` is the hung task's tid, or the stuck CPU's id with the top bit set.
pub const ESTOP_ACTION_HANG: u8 = 15;

/// `SAFETY_ESTOP` code of a lost way in for the e-stop: a bridge build's UART line did not answer at boot (`estop_line::Line::Dead`, `detail` 0), or the task that reads the signed stop stood still ([`LINE_DEAD_READER`]).
/// A drone in the air lands first. It latches, and the operator's signed release lifts it.
pub const ESTOP_ACTION_LINE_DEAD: u8 = 16;
pub const LINE_DEAD_READER: u32 = 1;

/// `SAFETY_ESTOP` code of the stop when the flight failsafe disarms the ESCs (`FailsafeAction::Disarm`), or an ESC refuses its throttle.
/// `detail` is 0, or the ESC's channel + 1 when it was in the air and landed first. It latches, and the operator's signed release lifts it.
pub const ESTOP_ACTION_FLIGHT_FAILSAFE: u8 = 17;

/// `SAFETY_ESTOP` code of a release refused because a latch landed while its warrant was verified.
/// `detail` is the low 32 bits of the arming the warrant named. The latch holds, so this latches.
pub const ESTOP_ACTION_RELEASE_RACED: u8 = {
    #[cfg(not(feature = "release-race-code-canary"))]
    { 18 }
    #[cfg(feature = "release-race-code-canary")]
    { ESTOP_ACTION_REFUSED_MIRROR }
};

/// `SAFETY_ESTOP` code of a stop for a tag-verified AZES STOP (`ESTOP_INGRESS`).
/// `detail` is transport << 8 | the frame's reason byte. It latches.
pub const ESTOP_ACTION_REMOTE_FRAME: u8 = 19;

/// `SAFETY_ESTOP` code of a dead-man stop: no operator heartbeat for `ESTOP_DEADMAN_TIMEOUT_MS`.
/// `detail` is the configured timeout in milliseconds. It latches.
pub const ESTOP_ACTION_DEADMAN: u8 = 20;

/// `SAFETY_ESTOP` code of the stop when the component manager stays down (`MANAGER_LOST_*`).
/// `detail` is 0. It latches.
pub const ESTOP_ACTION_MANAGER_LOST: u8 = 21;

/// Source of the stop an orderly power-off or reboot takes first ([`crate::power_down::begin`]). No `SAFETY_ESTOP` record carries
/// it, so the next boot does not come up latched.
pub const ESTOP_ACTION_POWER_DOWN: u8 = 23;

/// `SAFETY_ESTOP` code of the stop when an output refused its safe state: after a missed deadline ([`crate::safe_state`]), or when the task that commanded a wheel ended.
/// `detail` is the device, `kind << 16 | subject`. A drone in the air lands first. It latches.
pub const ESTOP_ACTION_SAFE_STATE_REFUSED: u8 = 24;

/// `SAFETY_ESTOP` code of the stop when a setting that a person's stop or its watcher depends on is there and is not in force: the boot starts latched.
/// `detail` is a bit per key (`azos_config::cfg_protections_refused`), [`STOP_SETTING_PIN_UNREAD`] or [`STOP_SETTING_TOPOLOGY`]. It latches.
pub const ESTOP_ACTION_STOP_SETTING: u8 = 27;
/// `estop_gpio_pin` names a line that nothing reads: the controller did not take it, or the image has no kill switch.
pub const STOP_SETTING_PIN_UNREAD: u32 = 1 << 30;
/// The signed topology of a device that accepted one before was refused, and the fence's sources, the battery rows and the safe states in it.
pub const STOP_SETTING_TOPOLOGY: u32 = 1 << 31;

/// `SAFETY_ESTOP` code of the latch an unfinished control machine starts with on a real board ([`hold_unfinished`]).
/// `detail` 0. Recorded and never replayed: it is a state of this boot, not a stop somebody gave.
pub const ESTOP_ACTION_UNFINISHED: u8 = 28;

/// Does a stack-canary pass that found `ok` of `total` canaries intact latch
/// the e-stop? Not while the latch holds: a corrupt stack would otherwise repeat the stop and its record every pass.
pub const fn stack_overflow_needs_latch(ok: usize, total: usize, latched: bool) -> bool {
    #[cfg(not(feature = "stack-latch-once-canary"))]
    {
        ok < total && !latched
    }
    #[cfg(feature = "stack-latch-once-canary")]
    {
        let _ = latched;
        ok < total
    }
}

/// `detail` of [`ESTOP_ACTION_COMMANDER_LOST`]: tid in the low 24 bits,
/// commanded wheels (bit `i` = wheel `i`) in the top 8.
pub const fn commander_lost_detail(tid: u32, wheels: u32) -> u32 {
    ((wheels & 0xff) << 24) | (tid & 0x00ff_ffff)
}

/// Top bit of a ring-3 stop's `detail`: the latch was taken within [`ESTOP_RELATCH_WINDOW_TICKS`] of a clear.
/// The low 31 bits are the latching tid.
pub const ESTOP_DETAIL_RELATCHED: u32 = 0x8000_0000;

/// How soon after a clear a ring-3 stop is recorded as re-latching it: 10 s.
/// It changes the record, never whether the stop happens.
pub const ESTOP_RELATCH_WINDOW_TICKS: u64 = azos_time::TIMER_FREQ * 10;

/// `(action_code, detail)` a ring-3 stop writes for `SAFETY_ESTOP`.
/// A stop is never refused, even seconds after a clear: the program may be the only thing that saw why to stay stopped.
/// The record names the task and whether it undid a clear, so a program fighting the operator is visible.
pub fn ring3_estop_record(tid: u32, cleared_at: u64, now: u64) -> (u8, u32) {
    let relatched = relatched_within_window(
        cleared_at, now, ESTOP_RELATCH_WINDOW_TICKS);
    let flag = if relatched { ESTOP_DETAIL_RELATCHED } else { 0 };
    (ESTOP_ACTION_RING3, (tid & !ESTOP_DETAIL_RELATCHED) | flag)
}

/// True when the latch is armed or safe mode is on. Every actuation chokepoint holds the machine through this call.
pub fn estop_is_active() -> bool {
    ESTOP_STATE.load(Ordering::Acquire) & 1 != 0 || SAFE_MODE.load(Ordering::Acquire)
}

/// The boot's attempts are exhausted: hold every actuator for the whole boot.
/// Entered once, before any actuator is energised, and nothing clears it. A new boot is the only way out.
/// Kept apart from [`ESTOP_STATE`] so it writes no e-stop record, is not replayed, and a signed release cannot lift it.
static SAFE_MODE: AtomicBool = AtomicBool::new(false);

/// Enter safe mode for the rest of this boot.
pub fn safe_mode_enter() {
    SAFE_MODE.store(true, Ordering::Release);
}

/// Is this boot in safe mode?
pub fn safe_mode_active() -> bool {
    SAFE_MODE.load(Ordering::Acquire)
}

/// Whether this refused clear is worth a flight-recorder entry: the 1st, 10th, 100th, and so on.
/// `prior` is refusals since the latch armed. No clock and no state, so tests drive this half directly.
/// An unmetered refusal can fill the recorder and evict the real stop. The sender
/// pays nothing, because the machine is already stopped.
/// A timed window still admits one record per interval and can be aimed at. Powers
/// of ten bound the run and still show that it happened and roughly how often.
pub const fn refusal_is_worth_recording(prior: u32) -> bool {
    let n = match prior.checked_add(1) {
        Some(v) => v,
        None => return false,
    };
    let mut p: u32 = 1;
    while p < n {
        p = match p.checked_mul(10) {
            Some(v) => v,
            None => return false,
        };
    }
    p == n
}

/// True when a clear stamped at `cleared_at` came first and at most `window` ticks before `now`, inclusive.
/// Zero means never cleared and is never a re-latch.
/// A stamp after `now` released this stop rather than being undone by it.
pub const fn relatched_within_window(cleared_at: u64, now: u64, window: u64) -> bool {
    cleared_at != 0 && now >= cleared_at && now - cleared_at <= window
}
