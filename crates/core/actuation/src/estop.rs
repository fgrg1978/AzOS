// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The emergency-stop latch, its signed release, and safe mode. Every domain
//! with an actuator uses it. The robot extension's effect provider
//! (`crate::providers`) replaces the cached remote action when the latch arms.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use azos_sync::SpinLock;
use crate::logger::OPERATOR_KEY_FP_BYTES;

/// Bit 0: the latch is armed. The other 63 bits count armings (every latch
/// event, also while armed): a release names the arming it answers
/// ([`ReleaseAuthority`], [`estop_release_if`]) and clears exactly that one. A
/// 63-bit count does not wrap in the life of a device.
static ESTOP_STATE: AtomicU64 = AtomicU64::new(0);

/// Put the latch word in an arbitrary state: the proofs start from any word.
#[cfg(any(test, kani))]
pub fn proof_set_state(word: u64) {
    ESTOP_STATE.store(word, Ordering::SeqCst);
}

/// The latch word: bit 0 is the armed bit, the rest is [`arming_of`].
pub fn estop_state() -> u64 {
    ESTOP_STATE.load(Ordering::Acquire)
}

/// The arming number of a latch word: how many latch events have landed. The
/// operator signs the number of the arming being released.
pub const fn arming_of(word: u64) -> u64 {
    word >> 1
}

/// Bits of the arming number: the latch word's other bit is the armed bit. A
/// number of 2^63 or more names no arming.
pub const ARMING_BITS: u32 = 63;

/// The latch word of the arming numbered `arming` (below 2^[`ARMING_BITS`]).
const fn armed_word(arming: u64) -> u64 {
    (arming << 1) | 1
}

/// Arm the latch.
pub fn estop_activate() {
    // From this store, `motor_envelope` clamps every motor write to zero.
    let _ = ESTOP_STATE.fetch_update(Ordering::AcqRel, Ordering::Acquire, |w| Some(((w & !1).wrapping_add(2)) | 1));
    // The latch alone does not stop a cached command: the behaviour tick
    // recopies `last_action`, and L2 re-emits anything younger than 2 s, so a
    // clear inside that window would re-apply the pre-stop command. The
    // provider's latch work runs here, the one function every entry point
    // calls. Task context only; not an ISR.
    crate::providers::on_latch_all();
    ESTOP_REFUSED_CLEARS.store(0, Ordering::Relaxed);
    // Spend the clear. Left standing, a later stop within 10 s would be marked
    // as undoing a clear another source already answered. `ring3_estop_record`
    // reads the stamp from before this call.
    ESTOP_CLEARED_AT.store(0, Ordering::Release);
}

/// Latch, then stop. The latch is first: from `estop_is_active` on, every
/// motor write is clamped to 0, including a control tick that would re-apply
/// the last command. This does not record; each caller writes its own
/// `SAFETY_ESTOP` with its source, and a ring-3 stop must read
/// `estop_cleared_at` before calling. The stop work is the effect provider's.
pub fn latch_and_stop() {
    crate::estop::estop_activate();
    // Pairs with the fence of a motion command that read no latch before its
    // writes (`azos_robot::motor_set_reporting`): either it sees the latch
    // after them and writes the coast again, or the stops below land after
    // its writes.
    core::sync::atomic::fence(Ordering::SeqCst);
    crate::providers::stop_all();
}

/// A stop source asks for the stop: the one rule every operator stop follows
/// (the AZES ingress on each transport, the dead-man, the companion link's
/// `PKT_ESTOP` over TCP or the UART line, ring 3, the GPIO kill switch).
/// The latch is taken and the stop work runs, and a stop on a latch that
/// already holds arms it again: the arming moves on, so a release prepared
/// before this stop no longer matches ([`estop_release_if`], the ingress's
/// arming check), and a `Rule::EstopRestop` record says who stopped again
/// and why. `source` is the `SAFETY_ESTOP` action code the source writes
/// when it latches first, `reason` that record's detail. `true` when the
/// latch was not held: the caller writes its own durable record then.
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

/// A stop source whose condition is read again every pass (the RC receiver's
/// lost link and kill switch, the geofence, the flight failsafe, the GPIO kill
/// switch while it is pressed). It goes
/// through [`estop_stop`] on a new assertion only, so a condition held for a
/// thousand passes arms the latch once, not a thousand times.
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

    /// The source's condition at this pass: does it stop now? On the pass it
    /// goes from clear to set, and on every pass it is set while the latch is
    /// released: a release does not answer a condition that still holds.
    pub fn fires(self, asserted: bool) -> bool {
        HELD_SEEN[self as usize].store(azos_time::now().max(1), Ordering::Release);
        let was = HELD_ASSERTED[self as usize].swap(asserted, Ordering::AcqRel);
        asserted
            && (!was || cfg!(feature = "estop-held-per-tick-canary") || ESTOP_STATE.load(Ordering::Acquire) & 1 == 0)
    }

    /// [`Held::fires`], then [`estop_stop`] with this source's action code:
    /// `Some(true)` it latched and the caller writes its own record,
    /// `Some(false)` it armed the held latch again.
    pub fn stop(self, asserted: bool, reason: u32) -> Option<bool> {
        self.fires(asserted).then(|| estop_stop(self.action(), reason))
    }

    /// The source whose action code is `code`, as a warrant names it.
    pub fn of_action(code: u8) -> Option<Held> {
        Held::ALL.into_iter().find(|h| h.action() == code)
    }

    /// Is the source no longer evaluated: asserted, and no pass of it for
    /// longer than Kconfig `ESTOP_HELD_DEAD_MS`?
    pub fn dead(self, now: u64) -> bool {
        let seen = HELD_SEEN[self as usize].load(Ordering::Acquire);
        HELD_ASSERTED[self as usize].load(Ordering::Acquire)
            && (cfg!(feature = "estop-dead-source-any-canary") || now.saturating_sub(seen) > HELD_DEAD_TICKS)
    }
}

static HELD_ASSERTED: [AtomicBool; Held::ALL.len()] = [const { AtomicBool::new(false) }; Held::ALL.len()];
/// When each held source's pass last ran (timebase ticks), 0 never.
static HELD_SEEN: [AtomicU64; Held::ALL.len()] = [const { AtomicU64::new(0) }; Held::ALL.len()];
/// Kconfig `ESTOP_HELD_DEAD_MS` in timebase ticks.
pub const HELD_DEAD_TICKS: u64 = azos_time::TIMER_FREQ / 1000 * azos_limits::ESTOP_HELD_DEAD_MS as u64;
const _: () = assert!(azos_limits::ESTOP_HELD_DEAD_MS >= 2 * azos_limits::KILL_SWITCH_RECHECK_MS,
    "ESTOP_HELD_DEAD_MS below two kill-switch re-check periods: a live switch would read dead");

/// The held sources asserted (bit `i` for `Held::ALL[i]`) and those of them no
/// longer evaluated, as STATUS reports them to the station.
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

/// Every held source back to clear, as at boot.
#[cfg(test)]
pub fn test_reset_held() {
    for h in &HELD_ASSERTED {
        h.store(false, Ordering::Release);
    }
    for s in &HELD_SEEN {
        s.store(0, Ordering::Release);
    }
}

/// The first held source whose condition its last pass found set.
pub fn held_asserted() -> Option<Held> {
    held_blocking(None, 0)
}

/// The first held source asserted that holds a release back: every one, but
/// `past` when it is no longer evaluated ([`Held::dead`]).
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

/// Refused e-stop clears since the latch last armed — see
/// [`note_refused_estop_clear`].
static ESTOP_REFUSED_CLEARS: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// Count one refused e-stop clear; `Some(ordinal)` when it should be recorded.
///
/// The ordinal is 1-based and is what the caller puts in the record's detail
/// field, so a single entry says "this was the 100th" rather than "it happened
/// again". `companion_protocol::refusal_is_worth_recording` holds the policy and
/// the reasoning.
pub fn note_refused_estop_clear() -> Option<u32> {
    let prior = ESTOP_REFUSED_CLEARS.fetch_add(1, Ordering::Relaxed);
    // One decision record each: a durable `Refuse` for the first
    // `DENY_DURABLE_BURST` and the metered ones, a ring-only `Deny` for the rest.
    // The recorder's own 1, 10, 100 metering is the flight record, not this.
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

/// Clear the latch. Not public: the companion may request a release, never
/// clear it. Only [`estop_release`] / [`estop_release_if`] reach this.
fn estop_deactivate_unchecked(seen: Option<u64>, past: Option<Held>) -> Release {
    // Stamp before the latch bit drops, so the drivetrain loop that sees the
    // clear also sees the stamp; a release that fails gives the old stamp back.
    // `max(1)`: zero is "never cleared".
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
    // A warrant's release on a latch some held source still asserts takes the
    // next arming instead of the clear, in the same step: the latch never
    // reads clear while that condition holds, and the warrant is spent.
    #[allow(unused_mut)]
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
    let past_dead = past.filter(|h| HELD_ASSERTED[*h as usize].load(Ordering::Acquire));
    // The stamp lets a stop that lands right after the clear say so in its
    // record — see [`ring3_estop_record`].
    #[cfg(feature = "estop-stamp-after-canary")]
    ESTOP_CLEARED_AT.store(stamp, Ordering::Release);
    // A fresh arming starts a fresh refusal count, so the next incident's
    // first refused clear is recorded rather than metered away by the last
    // one's tally.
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

/// `Rule::EstopRelease` cause of a release that cleared the latch past a held
/// source no longer evaluated, which the warrant named. The receipt's words
/// are the cause, the source's action code and the arming.
pub const RELEASE_CAUSE_PAST_DEAD_SOURCE: u64 = 7;

// Host tests: runs between a release's stamp and the drop of the latch bit.
#[cfg(not(target_os = "none"))]
azos_common::ro_hook! {
    pub static RELEASE_PROBE: fn();
}

/// CLINT tick of the last release; zero if the latch has never been cleared
/// this boot.
static ESTOP_CLEARED_AT: AtomicU64 = AtomicU64::new(0);

/// When the e-stop was last cleared (CLINT ticks), or 0 if never.
pub fn estop_cleared_at() -> u64 {
    ESTOP_CLEARED_AT.load(Ordering::Acquire)
}

// A release needs an authority the companion does not hold. The proof is an
// Ed25519 signature over [`RELEASE_CONTEXT`], the target, this robot's device
// id and a nonce, appended to the existing `PKT_MODE` payload.
// `logger::estop_action_latches` reads action 3 as released and every other
// code, including 4, as still latched: a refused request must be recorded as
// 4, or the next boot replays the latch as released.

/// Proof the caller may release the latch. Only this module constructs one
/// ([`verify_operator_release`]). [`estop_release`] and [`estop_release_if`]
/// are the public clears.
#[derive(Debug)]
pub struct ReleaseAuthority {
    arming: Option<u64>,
    /// The held source the warrant names, released past while it is no longer
    /// evaluated.
    past: Option<Held>,
}

#[cfg(any(test, kani))]
impl ReleaseAuthority {
    /// Test-only proof. `cfg(test)` only, so the kernel binary has no symbol.
    /// The canary in the gate row greps for it and expects it absent.
    pub fn for_test() -> Self {
        ReleaseAuthority { arming: None, past: None }
    }

    /// Test-only proof of a warrant for the arming numbered `arming`.
    pub fn for_test_arming(arming: u64) -> Self {
        ReleaseAuthority { arming: Some(arming), past: None }
    }

    /// Test-only proof of a warrant for `arming` past the held source `past`.
    pub fn for_test_past(arming: u64, past: Held) -> Self {
        ReleaseAuthority { arming: Some(arming), past: Some(past) }
    }
}

/// Release the latch. The caller must hold a [`ReleaseAuthority`], which
/// outside a test only [`verify_operator_release`] produces.
#[cfg(any(test, not(target_os = "none")))]
pub fn estop_release(_proof: ReleaseAuthority) {
    estop_deactivate_unchecked(None, None);
}

/// What the release rule did with a warrant ([`estop_release_if`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Release {
    /// The latch was armed at the warrant's arming and is clear.
    Cleared,
    /// The latch is not armed at that arming (a later stop landed, it was
    /// released already, or the warrant names none); nothing changed.
    NotAtArming,
    /// It was, and this held source still asserts its condition: the latch
    /// took the next arming instead (a `Rule::EstopRestop` record), so it
    /// never read clear, and a new warrant must name the new arming.
    Relatched(Held),
    /// Clear, past this held source: asserted, but no longer evaluated
    /// ([`Held::dead`]), and the warrant named it
    /// ([`ReleaseTarget::LatchPastDead`]); a `Rule::EstopRelease` receipt
    /// ([`RELEASE_CAUSE_PAST_DEAD_SOURCE`]) says so.
    ClearedPastDead(Held),
}

impl Release {
    pub fn cleared(self) -> bool {
        matches!(self, Release::Cleared | Release::ClearedPastDead(_))
    }
}

/// `Rule::EstopRestop` reason of a release that a held source armed again.
pub const RESTOP_REASON_RELEASE: u64 = 1 << 32;

/// The one release rule, for every path a warrant comes by (the companion's
/// `PKT_MODE`, an AZES RELEASE frame): release the arming the warrant names,
/// and only that one. [`Release::NotAtArming`], with the latch untouched, when
/// the latch is not armed at that arming (a later latch event landed, or it
/// was released already); a warrant for a target other than the latch names
/// no arming and releases nothing. [`Release::Relatched`] when a held source
/// ([`Held`]) still asserts its condition: a release does not answer it, but
/// for the one a [`ReleaseTarget::LatchPastDead`] warrant names when it is no
/// longer evaluated ([`Release::ClearedPastDead`]).
pub fn estop_release_if(proof: ReleaseAuthority) -> Release {
    match proof.arming {
        Some(arming) if arming < 1 << ARMING_BITS => estop_deactivate_unchecked(Some(armed_word(arming)), proof.past),
        _ => Release::NotAtArming,
    }
}

/// An operator's warrant for the latch at `arming` (past the held source
/// `past` names, if any), verified ([`verify_operator_release_of`]) and then
/// handed to the one rule ([`estop_release_if`]).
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

/// Fixed context that opens every operator-release message, so a signature
/// produced for something else entirely (an OTA image, a configuration)
/// cannot be replayed here even under the same key. v2: the message also
/// names what is released and on which robot ([`ReleaseTarget`],
/// [`release_device_init`]); a v1 signature (context and nonce only) is no
/// warrant. v3: a latch release also names the arming it releases
/// ([`ReleaseTarget::Latch`]); a v2 signature is no warrant.
pub const RELEASE_CONTEXT: &[u8] = b"AZOS-RELEASE-v3";

/// What a warrant releases. It is part of the signed message, so a warrant for
/// one target is no warrant for another: a hold release of one wheel does not
/// clear the e-stop latch or release the other wheel, and a latch release
/// lifts no hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseTarget {
    /// The e-stop latch, at the arming numbered `arming` ([`arming_of`]): the
    /// warrant releases that arming and no later one.
    Latch { arming: u64 },
    /// The latch at `arming`, past the held source `source` when it is no
    /// longer evaluated: signed as a latch release whose kind byte is the
    /// source's action code (0, a plain latch release, names none).
    LatchPastDead { arming: u64, source: Held },
    /// A device the kernel holds in its safe state (
    /// `safe_state::release`): its kind and subject.
    Hold { kind: u8, subject: u16 },
}

/// The purpose byte of a latch release in the signed message.
pub const RELEASE_PURPOSE_LATCH: u8 = 1;
/// The purpose byte of a hold release in the signed message.
pub const RELEASE_PURPOSE_HOLD: u8 = 2;

/// Bytes of the robot's identity in the signed message: the id of its device
/// record (`azos_topology::device_record::DEVICE_ID_LEN`), which its signed
/// topology and `CONFIG.SIG` are bound to. Restated, not named, so the host
/// suites that pull this file in need no topology crate; the kernel's
/// [`release_device_init`] call passes the record's id array, so a record of
/// another length does not compile.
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

/// The context of a signed relaxation (the operator's warrant to make the
/// machine less restricted: clear degraded mode, lower the semantic level, a
/// payload or configuration effect while contained), apart from the release
/// context so a warrant for one is never a warrant for the other.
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
/// `Rule::EstopRelease` cause: a relaxation came without a valid warrant. The
/// receipt's two words are the frame kind and its first body byte.
pub const RELEASE_CAUSE_UNSIGNED_RELAX: u64 = 5;
/// `Rule::EstopRelease` cause: a PKT_MODE did not clear the latch (no valid
/// proof, or not the reset id). The receipt's words are the cause, the
/// refusal's ordinal since the latch armed (the floor field) and 0.
pub const RELEASE_CAUSE_REFUSED_CLEAR: u64 = 6;

/// Ed25519 signature length, re-exported so callers (the two `crates/domains/robot/safety-core/src/frames.rs`
/// dispatch sites) do not need to depend on `azos_crypto` directly just
/// to size a buffer.
pub const RELEASE_SIG_BYTES: usize = azos_crypto::ed25519::ED25519_SIGNATURE_SIZE;

/// Wire length of the operator-release proof appended to a `PKT_MODE`
/// payload past the 1-byte `mode_id`: an 8-byte big-endian nonce plus a
/// 64-byte Ed25519 signature. A payload of exactly `MODE_PAYLOAD_SIZE`
/// (1 byte) is a bare request; only one at least this much longer carries a
/// proof.
pub const RELEASE_PROOF_BYTES: usize = 8 + RELEASE_SIG_BYTES;

/// Wire length of the proof of a LATCH release: the arming it releases
/// (8 bytes, big-endian) ahead of the nonce and signature. A hold release
/// carries [`RELEASE_PROOF_BYTES`].
pub const LATCH_PROOF_BYTES: usize = 8 + RELEASE_PROOF_BYTES;

/// The operator authority's Ed25519 public key, or `None` if never
/// provisioned. `None` is the fail-closed default: with no key, every release
/// attempt is refused regardless of what signature it offers — there is no
/// "verification skipped" branch, only "no key, so no proof can exist."
static OPERATOR_PUBKEY: SpinLock<Option<[u8; 32]>> = SpinLock::new(None);

/// Install the operator authority's Ed25519 public key at boot.
///
/// An all-zero key returns `false` and leaves the authority unset. That key
/// verifies any signature made with an all-zero private scalar, so accepting
/// it would make a release easier.
pub fn operator_authority_init(pubkey: &[u8; 32]) -> bool {
    if pubkey.iter().all(|&b| b == 0) {
        return false;
    }
    *OPERATOR_PUBKEY.lock() = Some(*pubkey);
    true
}

/// The release-key fingerprint the previous boots pinned (`logger`'s
/// `SAFETY_OPERATOR_KEY`), seeded by `boot_latch::apply` from the boot replay.
/// `None`: no boot ever pinned one.
static OPERATOR_KEY_PIN: SpinLock<Option<[u8; OPERATOR_KEY_FP_BYTES]>> = SpinLock::new(None);

/// Seed [`OPERATOR_KEY_PIN`] from the boot replay. Called once at boot, from
/// `boot_latch::apply`, before [`operator_key_pin_install`] can run.
pub fn operator_key_pin_seed(pin: Option<[u8; OPERATOR_KEY_FP_BYTES]>) {
    *OPERATOR_KEY_PIN.lock() = pin;
}

/// The fingerprint of a release key: the leading bytes of its SHA-256. The key
/// is public, so the pin hides nothing; it is short because a record's payload
/// is 20 bytes, and 128 bits leave a second key with the same fingerprint out
/// of reach.
pub fn operator_key_fp(pubkey: &[u8; 32]) -> [u8; OPERATOR_KEY_FP_BYTES] {
    let digest = azos_crypto::sha256::sha256(pubkey);
    let mut fp = [0u8; OPERATOR_KEY_FP_BYTES];
    fp.copy_from_slice(&digest[..OPERATOR_KEY_FP_BYTES]);
    fp
}

/// What [`operator_key_pin_install`] decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyPin {
    /// The key is installed; it is the one an earlier boot pinned, or the
    /// first this robot has offered, now pinned.
    Installed,
    /// The key is all-zero: nothing is installed.
    Zero,
    /// An earlier boot pinned a different key: nothing is installed, and
    /// every release is refused.
    Changed,
    /// The first key could not be pinned, a recorder being active and
    /// refusing the write: nothing is installed.
    NotDurable,
}

/// Install the release key the signed topology declares, and pin it.
///
/// The signed topology is the one source a release build trusts
/// ([`operator_key_source`]), but a topology can be replaced, by a rebuilt
/// image or a stolen signing key. The first key a boot installs is therefore
/// pinned in the flight recorder, and a later boot that offers another key is
/// refused: [`KeyPin::Changed`], a `Rule::EstopRelease` receipt carrying both
/// fingerprints' leading words, and no key installed, so every release is
/// refused until the recorder is reprovisioned. A key that matches the pin is
/// installed, and the pin is written again into this boot's log file and every
/// later one (the log serials wrap, and the wrap overwrites the oldest file).
///
/// With no recorder active there is nowhere to pin: the key is installed
/// unpinned, and [`verify_operator_release`] still refuses a release in every
/// build but a development one. A recorder that is active and refuses the
/// first write refuses the key: a pin that did not land would let the next
/// boot accept a different key.
pub fn operator_key_pin_install(pubkey: &[u8; 32]) -> KeyPin {
    if pubkey.iter().all(|&b| b == 0) {
        return KeyPin::Zero;
    }
    let fp = operator_key_fp(pubkey);
    let pinned = *OPERATOR_KEY_PIN.lock();
    match pinned {
        Some(pin) if pin != fp => {
            release_refused(
                RELEASE_CAUSE_KEY_CHANGED,
                u64::from_le_bytes(pin[..8].try_into().unwrap()),
                u64::from_le_bytes(fp[..8].try_into().unwrap()),
            );
            return KeyPin::Changed;
        }
        Some(_) => {
            // The pin is already on disk, but the file that holds it is
            // overwritten when the log serials wrap. Re-emit it into this
            // boot's file and carry it into every rotation's.
            if crate::logger::logger_active() {
                crate::logger::logger_carry_key_pin(&fp);
                let _ = crate::logger::log_operator_key_pin_durable(&fp);
            }
        }
        None => {
            if crate::logger::logger_active() {
                if crate::logger::log_operator_key_pin_durable(&fp).is_err() {
                    release_refused(RELEASE_CAUSE_KEY_NOT_DURABLE, 0, 0);
                    return KeyPin::NotDurable;
                }
                *OPERATOR_KEY_PIN.lock() = Some(fp);
            }
        }
    }
    *OPERATOR_PUBKEY.lock() = Some(*pubkey);
    KeyPin::Installed
}

/// Where the e-stop release key may come from at boot.
///
/// The signed topology's `[operator]` key is the only source a release build
/// trusts. The loose `/fat/OPERATOR.PUB` carries no signature: anyone who can
/// write the FAT could install their own key and release a latched e-stop. It
/// is accepted only in a development build, and only when the signed topology
/// declares no key. Used by `kernel/src/main.rs`'s boot provisioning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorKeySource {
    /// Use the signed topology's `[operator]` key.
    SignedTopology,
    /// Development build, no signed key: `/fat/OPERATOR.PUB` may be read.
    UnsignedFatDevOnly,
    /// No acceptable source: every release is refused.
    None,
}

/// Pick the release-key source. `topology_has_key`: the signed topology
/// declared a non-zero `[operator]` key. `dev_build`: Kconfig
/// `BUILD_TYPE_DEV`.
pub fn operator_key_source(topology_has_key: bool, dev_build: bool) -> OperatorKeySource {
    if topology_has_key {
        OperatorKeySource::SignedTopology
    } else if dev_build {
        OperatorKeySource::UnsignedFatDevOnly
    } else {
        OperatorKeySource::None
    }
}

/// This robot's identity as a warrant names it: the id of its device record,
/// `None` until [`release_device_init`] (no record on this boot's medium).
static RELEASE_DEVICE_ID: SpinLock<Option<[u8; RELEASE_DEVICE_ID_BYTES]>> = SpinLock::new(None);

/// Install the id of this robot's device record as the identity every
/// release warrant must name (the kernel, at boot, once it has read the
/// record). Without it a release build refuses every release
/// ([`ReleaseDenial::NoDeviceIdentity`]): a warrant that names no robot would
/// be good on every robot sharing the key.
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

/// Test-only: clear the key, its pin, the device id and the nonce floor.
/// Host tests share one process. `cfg(test)`, absent from the kernel binary.
#[cfg(test)]
pub fn test_reset_operator_authority() {
    *OPERATOR_PUBKEY.lock() = None;
    *OPERATOR_KEY_PIN.lock() = None;
    *RELEASE_DEVICE_ID.lock() = None;
    RELEASE_NONCE_FLOOR.store(0, Ordering::Relaxed);
}

fn operator_pubkey() -> Option<[u8; 32]> {
    *OPERATOR_PUBKEY.lock()
}

/// Monotonic floor for accepted release nonces. Separate from the companion
/// link's Noise counter: the proof can also arrive on the UART bridge, which
/// has none.
///
/// Persisted. A captured proof replays after reset if this returns to 0, and
/// there is no TRNG for a per-boot challenge. [`verify_operator_release`]
/// records each advance through `log_release_nonce_floor_durable` before this
/// atomic moves. [`release_nonce_floor_seed`] raises it at boot, before a key
/// can be accepted.
static RELEASE_NONCE_FLOOR: AtomicU64 = AtomicU64::new(0);

/// The release nonce floor: a warrant must carry a larger nonce.
pub fn release_nonce_floor() -> u64 {
    RELEASE_NONCE_FLOOR.load(Ordering::Acquire)
}

/// Raise [`RELEASE_NONCE_FLOOR`] to at least `floor`, never lowering it.
/// Call once at boot, before a key can be accepted. `fetch_max`, so a later
/// or lower call cannot move it backwards.
pub fn release_nonce_floor_seed(floor: u64) {
    RELEASE_NONCE_FLOOR.fetch_max(floor, Ordering::AcqRel);
}

/// Why an operator-release proof was refused. Callers record every variant
/// as `SAFETY_ESTOP` action 4 (a refused clear, not 3): the latch stayed
/// armed, and the recorder must not show a release.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReleaseDenial {
    /// No operator key is provisioned on this robot — every release is
    /// refused regardless of the signature offered.
    NoAuthorityKey,
    /// A key is provisioned, but the signature does not verify under it (it
    /// was made for another robot, another target, or by another key), or
    /// its nonce is not strictly newer than the last one this boot accepted.
    BadOrReplayedProof,
    /// No device record identifies this robot ([`release_device_init`] never
    /// ran), so no warrant can name it. Refused in every build but a
    /// development one (Kconfig `BUILD_TYPE_DEV`), which binds the all-zero
    /// id instead.
    NoDeviceIdentity,
    /// The signature verified and the nonce was fresh, but the durable
    /// record of it could not be written while a recorder IS active — see
    /// [`verify_operator_release`]'s doc for why this refuses rather than
    /// proceeding un-persisted.
    NonceNotDurable,
    /// The signature verified and the nonce was fresh, but no durable
    /// recorder is active, so the nonce floor has nowhere to be persisted and
    /// a captured proof could replay after a reset. Refused in every build
    /// but a development one (Kconfig `BUILD_TYPE_DEV`).
    NoDurableRecorder,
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
        }
    }
}

/// `Rule::EstopRelease` cause: no durable recorder was active.
pub const RELEASE_CAUSE_NO_RECORDER: u64 = 1;
/// `Rule::EstopRelease` cause: a recorder was active and refused the write.
pub const RELEASE_CAUSE_NOT_DURABLE: u64 = 2;
/// `Rule::EstopRelease` cause: the signed topology offered a release key other
/// than the one an earlier boot pinned. The receipt's two words are the leading
/// 8 bytes of the pinned and of the offered key's fingerprint.
pub const RELEASE_CAUSE_KEY_CHANGED: u64 = 3;
/// `Rule::EstopRelease` cause: the first release key could not be pinned, a
/// recorder being active and refusing the write.
pub const RELEASE_CAUSE_KEY_NOT_DURABLE: u64 = 4;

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

/// Verify an operator's warrant to relax `kind` with `body`: the same key,
/// device binding, strictly newer nonce and durable floor as a release
/// ([`verify_operator_release_for`]), over the relaxation's own message.
/// Tightening never needs one; every relaxation does.
pub fn verify_operator_relax_for(
    dev_build: bool,
    kind: u8,
    body: &[u8],
    nonce: u64,
    sig: &[u8; RELEASE_SIG_BYTES],
) -> Result<(), ReleaseDenial> {
    if body.len() > RELAX_BODY_MAX {
        return Err(ReleaseDenial::BadOrReplayedProof);
    }
    let key = operator_pubkey().ok_or(ReleaseDenial::NoAuthorityKey)?;
    let device = device_for(dev_build)?;
    accept_signed(dev_build, &key, &relax_message(&device, kind, body, nonce), nonce, sig)
}

/// [`verify_operator_relax_for`] for this build.
pub fn verify_operator_relax(kind: u8, body: &[u8], nonce: u64, sig: &[u8; RELEASE_SIG_BYTES]) -> Result<(), ReleaseDenial> {
    verify_operator_relax_for(azos_limits::BUILD_TYPE_DEV, kind, body, nonce, sig)
}

/// Record a relaxation refused for want of a valid warrant (`Rule::EstopRelease`,
/// [`RELEASE_CAUSE_UNSIGNED_RELAX`]).
pub fn record_unsigned_relax(kind: u8, first: u8) {
    azos_decision::record_receipt(
        azos_decision::Rule::EstopRelease,
        azos_decision::Verdict::Refuse,
        0,
        [RELEASE_CAUSE_UNSIGNED_RELAX, kind as u64, first as u64],
    );
}

/// Record a frame or a release the e-stop ingress refused (`Rule::EstopIngress`):
/// the transport, the refusal's code, its ordinal since boot and a detail.
pub fn record_ingress_refusal(transport: u32, why: u8, ordinal: u32, detail: u64) {
    azos_decision::record_receipt(
        azos_decision::Rule::EstopIngress,
        azos_decision::Verdict::Refuse,
        transport,
        [why as u64, ordinal as u64, detail],
    );
}

/// [`record_ingress_refusal`] in the decision ring only: a refusal of a
/// verified RELEASE frame between two of its code's durable markers.
pub fn note_ingress_refusal(transport: u32, why: u8, ordinal: u32, detail: u64) {
    azos_decision::record(
        azos_decision::Rule::EstopIngress,
        azos_decision::Verdict::Deny,
        transport,
        [why as u64, ordinal as u64, detail],
    );
}

/// Record a release over AZES that cleared the latch at `arming`
/// (`Rule::EstopIngress`, `Admit`, code `why`).
pub fn record_ingress_release(transport: u32, why: u8, arming: u64) {
    azos_decision::record(
        azos_decision::Rule::EstopIngress,
        azos_decision::Verdict::Admit,
        transport,
        [why as u64, 0, arming],
    );
}

/// Action code 4, a refused MODE clear, matching
/// `companion_protocol::mode_estop_record`. "Wrong mode id" and "right id, no
/// valid proof" must look the same to the flight recorder.
pub const ESTOP_ACTION_REFUSED_MIRROR: u8 = 4;

/// Verify an operator-signed release and return the [`ReleaseAuthority`].
/// Fails closed: no key, a bad signature, a nonce not strictly newer than the
/// floor, or a floor that could not be persisted while a recorder is active.
///
/// The signature is checked before the floor is read, so a peer without the
/// key cannot burn nonces. The durable write happens before the in-memory
/// `fetch_max`: a crash must leave the disk ahead of or equal to memory, or a
/// captured proof replays after reset. No active recorder refuses too
/// ([`ReleaseDenial::NoDurableRecorder`]) except `BUILD_TYPE_DEV`. Both
/// refusals write a `Rule::EstopRelease` receipt and leave the latch engaged.
/// The recorder check follows the signature, so a peer without the key cannot
/// fill the decision ring.
pub fn verify_operator_release(
    arming: u64,
    nonce: u64,
    sig: &[u8; RELEASE_SIG_BYTES],
) -> Result<ReleaseAuthority, ReleaseDenial> {
    verify_operator_release_of(ReleaseTarget::Latch { arming }, nonce, sig)
}

/// [`verify_operator_release`] of any target: the warrant must have been
/// signed for `target` on this robot. The e-stop latch and every held device
/// share the key and the nonce floor.
pub fn verify_operator_release_of(
    target: ReleaseTarget,
    nonce: u64,
    sig: &[u8; RELEASE_SIG_BYTES],
) -> Result<ReleaseAuthority, ReleaseDenial> {
    verify_operator_release_for(azos_limits::BUILD_TYPE_DEV, target, nonce, sig)
}

/// [`verify_operator_release_of`] for an explicit build type: `dev_build` is
/// Kconfig `BUILD_TYPE_DEV`. The seam the host tests drive to state both
/// builds' behaviour in one binary.
///
/// Without a device identity the refusal comes before the signature is
/// checked and writes no receipt, as with no key: nothing a peer sends can
/// change it.
pub fn verify_operator_release_for(
    dev_build: bool,
    target: ReleaseTarget,
    nonce: u64,
    sig: &[u8; RELEASE_SIG_BYTES],
) -> Result<ReleaseAuthority, ReleaseDenial> {
    let key = operator_pubkey().ok_or(ReleaseDenial::NoAuthorityKey)?;
    let device = device_for(dev_build)?;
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

/// This robot's identity for a warrant: its device record's id, or in a
/// development build without one the all-zero id.
fn device_for(dev_build: bool) -> Result<[u8; RELEASE_DEVICE_ID_BYTES], ReleaseDenial> {
    match *RELEASE_DEVICE_ID.lock() {
        Some(id) => Ok(id),
        None if dev_build => Ok([0u8; RELEASE_DEVICE_ID_BYTES]),
        None => Err(ReleaseDenial::NoDeviceIdentity),
    }
}

/// The checks every warrant passes, in their order: the signature over `msg`
/// first, then the nonce strictly newer than the floor, the floor written
/// durably before it moves in memory, and the recorder required outside a
/// development build.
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
    // Two warrants can pass the load before either `fetch_max`. The loser
    // is refused: its nonce is no longer the newest accepted.
    let advanced = RELEASE_NONCE_FLOOR.fetch_max(nonce, Ordering::AcqRel);
    if nonce <= advanced {
        return Err(ReleaseDenial::BadOrReplayedProof);
    }
    Ok(())
}

/// The receipt of a refused release (`Rule::EstopRelease`): the cause, the
/// nonce floor and the nonce offered. The subject is 0: a release is the
/// operator's, not a task's.
fn release_refused(cause: u64, floor: u64, nonce: u64) {
    azos_decision::record_receipt(
        azos_decision::Rule::EstopRelease,
        azos_decision::Verdict::Refuse,
        0,
        [cause, floor, nonce],
    );
}

/// `SAFETY_ESTOP` action code of a stop the GPIO kill switch latched
/// (`kill-switch`, `Held::KillSwitch`). `detail` is the pin. It latches.
pub const ESTOP_ACTION_KILL_SWITCH: u8 = 2;

/// `SAFETY_ESTOP` action code of an operator release that cleared the latch:
/// the one code `logger::estop_action_latches` replays as released.
pub const ESTOP_ACTION_RELEASED: u8 = 3;

/// `SAFETY_ESTOP` action code of a ring-3 `motor.estop`, with
/// [`ring3_estop_record`]'s `detail`. Not 4: that is a refused MODE clear, and
/// a shared code could not name the program or tell a stop from a refusal.
/// `estop_action_latches` reads every code but 3 and 7 as latched.
pub const ESTOP_ACTION_RING3: u8 = 6;

/// `SAFETY_ESTOP` action code of a geofence breach. `detail` is metres past
/// the fence. It latches, so a reset outside the fence comes back stopped.
pub const ESTOP_ACTION_GEOFENCE: u8 = 8;

/// `SAFETY_ESTOP` action code of `sys-wdt`'s stack-canary check. A bare motor
/// stop would not hold: the next control tick rewrites the wheels unless the
/// latch is set. `detail` is how many canaries were overwritten (`total - ok`).
pub const ESTOP_ACTION_STACK_OVERFLOW: u8 = 9;

/// `SAFETY_ESTOP` action code of a stop latched by `sys-wdt`'s timer-liveness
/// check finding the timer frozen for `WDT_FROZEN_THRESHOLD` consecutive
/// passes (same decision as [`ESTOP_ACTION_STACK_OVERFLOW`]).
/// `detail` carries the stall count at the moment it latched.
pub const ESTOP_ACTION_TIMER_FROZEN: u8 = 10;

/// `SAFETY_ESTOP` action code of a stop latched at boot because the config
/// authority this device had is gone: it
/// accepted a signed `CONFIG.INI` before (the floor in its device record is
/// >= 1) and this boot's `CONFIG.INI`/`CONFIG.SIG` is absent, tampered,
/// another device's, the v1 format, or an older counter (a replay). `detail`
/// carries `azos_config::AuthorityLoss::code`. Latches like any other
/// source, so the machine stays stopped across resets until an operator
/// releases it — fixing the files alone does not move it.
pub const ESTOP_ACTION_CONFIG_AUTHORITY: u8 = 11;

/// `SAFETY_ESTOP` action code of a stop latched by RC link loss (
/// `kernel/src/tasks/rc_safety.rs`): the receiver's own failsafe bit, or no
/// fresh frame for Kconfig `RC_LINK_TIMEOUT_MS` after a link was established.
/// `detail` is 0 for the receiver's bit, else the frame age in ms. Latches
/// like every source but 3 and 7 (`logger::estop_action_latches`).
pub const ESTOP_ACTION_RC_LINK_LOSS: u8 = 12;

/// `SAFETY_ESTOP` action code of a stop latched by the RC kill switch (Kconfig
/// `RC_KILL_CHANNEL`). `detail` is the switch channel's pulse
/// width in microseconds.
pub const ESTOP_ACTION_RC_KILL: u8 = 13;

/// `SAFETY_ESTOP` action code of the SAFE STOP a dead motor commander's
/// exit makes (Kconfig `MOTOR_COMMANDER_EXIT_STOP`,
/// `crates/core/devhost/src/motor_commander.rs`): the wheels a ring-3 task
/// left at a non-zero duty are set to duty 0 when it exits or dies.
/// `detail` is [`commander_lost_detail`]. It does NOT latch
/// (`logger::estop_action_latches` answers `None`, as for the self-check's
/// 7): the machine is stopped, not locked, and a restarted commander drives
/// again.
pub const ESTOP_ACTION_COMMANDER_LOST: u8 = 14;

/// `SAFETY_ESTOP` action code of the stop `sys-wdt` latches when its hung-task
/// or stuck-CPU detector reports and Kconfig `HUNG_ACTION` is the safe stop.
/// `detail` is the hung task's tid, or the stuck CPU's id with the top bit set.
/// It latches like the other watchdog stops.
pub const ESTOP_ACTION_HANG: u8 = 15;

/// `SAFETY_ESTOP` action code of the stop the enforcer latches at its first pass
/// when the UART e-stop line of a bridge build did not answer at boot
/// (`estop_line::Line::Dead`). `detail` is 0. It latches like the other stops;
/// the operator's signed release lifts it.
pub const ESTOP_ACTION_LINE_DEAD: u8 = 16;

/// `SAFETY_ESTOP` action code of the stop the flight controller latches when its
/// failsafe disarms the ESCs (`FailsafeAction::Disarm`). `detail` is 0. It
/// latches like the other stops; the operator's signed release lifts it.
pub const ESTOP_ACTION_FLIGHT_FAILSAFE: u8 = 17;

/// `SAFETY_ESTOP` action code of an operator release that was refused because a
/// latch landed while its warrant was being verified (`estop_release_if`).
/// `detail` is the low 32 bits of the arming the warrant named. The latch holds,
/// so it latches like every code but the release and the neutral ones.
pub const ESTOP_ACTION_RELEASE_RACED: u8 = {
    #[cfg(not(feature = "release-race-code-canary"))]
    { 18 }
    #[cfg(feature = "release-race-code-canary")]
    { ESTOP_ACTION_REFUSED_MIRROR }
};

/// `SAFETY_ESTOP` action code of a stop the e-stop ingress latched for a
/// tag-verified AZES STOP frame (Kconfig `ESTOP_INGRESS`). `detail` is the
/// transport << 8 | the frame's reason byte. It latches.
pub const ESTOP_ACTION_REMOTE_FRAME: u8 = 19;

/// `SAFETY_ESTOP` action code of a stop the ingress's dead-man latched: the
/// operator's heartbeats stopped for longer than Kconfig
/// `ESTOP_DEADMAN_TIMEOUT_MS`. `detail` is the silence in ms. It latches.
pub const ESTOP_ACTION_DEADMAN: u8 = 20;

/// Does a stack-canary pass that found `ok` of `total` canaries intact latch
/// the e-stop? Not when the latch already holds: a corrupt stack stays corrupt
/// and would otherwise repeat the stop and its durable record every pass.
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

/// `detail` of an [`ESTOP_ACTION_COMMANDER_LOST`] record: the dead task's
/// TID in the low 24 bits, the wheels it commanded (bit `i` = wheel `i`) in
/// the top 8.
pub const fn commander_lost_detail(tid: u32, wheels: u32) -> u32 {
    ((wheels & 0xff) << 24) | (tid & 0x00ff_ffff)
}

/// Top bit of a ring-3 stop's `detail`: the latch was taken within
/// [`ESTOP_RELATCH_WINDOW_TICKS`] of an operator clear. The low 31 bits carry
/// the latching tid.
pub const ESTOP_DETAIL_RELATCHED: u32 = 0x8000_0000;

/// How soon after an operator clear a ring-3 stop is recorded as re-latching
/// it: 10 s. It changes only the record, never whether the stop happens.
pub const ESTOP_RELATCH_WINDOW_TICKS: u64 = azos_time::TIMER_FREQ * 10;

/// What a ring-3 stop latched at `now` by task `tid` writes to the flight
/// recorder, as `(action_code, detail)` for `SAFETY_ESTOP`.
///
/// **A stop is never refused**, including one that re-latches seconds after an
/// operator cleared the latch: the program doing it may be the only thing that
/// saw why the machine should stay stopped. What an operator-clear-then-relatch
/// needs is to be attributable — which task, and whether it undid a clear — so
/// that a program fighting the operator is visible in the record rather than
/// indistinguishable from any other stop.
pub fn ring3_estop_record(tid: u32, cleared_at: u64, now: u64) -> (u8, u32) {
    let relatched = relatched_within_window(
        cleared_at, now, ESTOP_RELATCH_WINDOW_TICKS);
    let flag = if relatched { ESTOP_DETAIL_RELATCHED } else { 0 };
    (ESTOP_ACTION_RING3, (tid & !ESTOP_DETAIL_RELATCHED) | flag)
}

/// Check if remote ESTOP is active — or safe mode is: every actuation
/// chokepoint that honours the e-stop (the motor gate and envelope, the
/// direction-pin halt, the payload, the flight loop's ESC throttle, L0's
/// `safety_check`) holds the machine in safe mode through this one call.
pub fn estop_is_active() -> bool {
    ESTOP_STATE.load(Ordering::Acquire) & 1 != 0 || SAFE_MODE.load(Ordering::Acquire)
}

/// The boot's attempts are exhausted (`azos_ota::recovery`, armed by
/// `kernel/src/boot/ota.rs`'s `boot_count_loaded`): hold every actuator for the
/// whole boot. Entered once, early in boot, before any actuator is energised;
/// nothing clears it — not [`estop_release`], not anything else. A new boot
/// with a good image is the only way out. Kept apart from [`ESTOP_STATE`] so
/// it writes no e-stop record, is not replayed by the boot latch, and cannot
/// be released by an operator's signed release.
static SAFE_MODE: AtomicBool = AtomicBool::new(false);

/// Enter safe mode for the rest of this boot.
pub fn safe_mode_enter() {
    SAFE_MODE.store(true, Ordering::Release);
}

/// Is this boot in safe mode?
pub fn safe_mode_active() -> bool {
    SAFE_MODE.load(Ordering::Acquire)
}

/// Is this refused e-stop clear worth a flight-recorder entry? Yes for the
/// 1st, 10th, 100th, … refusal since the latch armed. Powers of ten bound a
/// peer that changes nothing; a time window would still admit one record per
/// interval. No clock: the counter lives in [`note_refused_estop_clear`].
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

/// Did a stop at `now` re-latch a clear stamped at `cleared_at`? True when the
/// clear came first and at most `window` ticks earlier. `cleared_at == 0` is
/// never a re-latch, nor is a clear stamped after `now`.
pub const fn relatched_within_window(cleared_at: u64, now: u64, window: u64) -> bool {
    cleared_at != 0 && now >= cleared_at && now - cleared_at <= window
}