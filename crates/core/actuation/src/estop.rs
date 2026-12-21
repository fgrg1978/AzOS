// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The emergency-stop latch, its release authority and safe mode.
//! The extension provider replaces the cached remote action with the stop when the latch arms.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use azos_sync::SpinLock;
use crate::logger::OPERATOR_KEY_FP_BYTES;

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

// REQ: SC-ESTOP-001
// REQ-008
/// Arm the latch, make the cached action the stop, and spend the clear stamp.
pub fn estop_activate() {
    // Latch first: from this store, `motor_envelope` clamps every motor write to zero.
    let _ = ESTOP_STATE.fetch_update(Ordering::AcqRel, Ordering::Acquire, |w| Some(((w & !1).wrapping_add(2)) | 1));
    // `last_action` outlives the latch. The behaviour tick recopies it and L2 re-emits
    // any action younger than 2 s, so a release would restore full speed with no new command.
    // The extension's `on_latch` replaces that cache here, so the next entry point cannot skip it.
    // Latch hooks run in task context and may take locks: never call this from the panic handler or an ISR.
    crate::providers::on_latch_all();
    ESTOP_REFUSED_CLEARS.store(0, Ordering::Relaxed);
    // Spend the clear stamp. Left standing, a later stop would look like it undid a clear
    // another source already answered. The record reads the stamp before this call.
    ESTOP_CLEARED_AT.store(0, Ordering::Release);
}

// REQ: SC-ESTOP-001
/// Latch first, then stop, so `estop_is_active` clamps every write.
/// Stopping the wheels first lets the next tick re-apply `CH_MOTOR_CMD`.
/// This does not record: the caller writes `SAFETY_ESTOP`.
/// A ring-3 stop reads the clear stamp first, because arming spends it.
/// Each registered provider stops the actuators it owns.
pub fn latch_and_stop() {
    crate::estop::estop_activate();
    // Pairs with a motion command that read no latch before its writes: either it sees
    // the latch afterwards and coasts again, or these stops land after its writes.
    core::sync::atomic::fence(Ordering::SeqCst);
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

/// Fingerprint previous boots pinned (`SAFETY_OPERATOR_KEY`), or `None` if none was ever pinned.
static OPERATOR_KEY_PIN: SpinLock<Option<[u8; OPERATOR_KEY_FP_BYTES]>> = SpinLock::new(None);

/// Seed [`OPERATOR_KEY_PIN`] from the boot replay, once, before [`operator_key_pin_install`].
pub fn operator_key_pin_seed(pin: Option<[u8; OPERATOR_KEY_FP_BYTES]>) {
    *OPERATOR_KEY_PIN.lock() = pin;
}

/// Leading bytes of the key's SHA-256. The key is public, so the pin hides nothing.
/// 128 bits fit a 20-byte record and leave a second key with the same fingerprint out of reach.
pub fn operator_key_fp(pubkey: &[u8; 32]) -> [u8; OPERATOR_KEY_FP_BYTES] {
    let digest = azos_crypto::sha256::sha256(pubkey);
    let mut fp = [0u8; OPERATOR_KEY_FP_BYTES];
    fp.copy_from_slice(&digest[..OPERATOR_KEY_FP_BYTES]);
    fp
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
        Some(pin) if pin != fp => {
            release_refused(
                RELEASE_CAUSE_KEY_CHANGED,
                u64::from_le_bytes(pin[..8].try_into().unwrap()),
                u64::from_le_bytes(fp[..8].try_into().unwrap()),
            );
            return KeyPin::Changed;
        }
        Some(_) => {
            // Re-emit the pin: log serials wrap and overwrite the file that holds it.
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

/// `topology_has_key` is a non-zero signed `[operator]` key. `dev_build` is Kconfig `BUILD_TYPE_DEV`.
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
/// development build (Kconfig `BUILD_TYPE_DEV`): with nowhere to persist the floor, a captured proof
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
    verify_operator_release_for(azos_limits::BUILD_TYPE_DEV, target, nonce, sig)
}

// REQ: SC-ESTOP-002 SC-ESTOP-005
/// [`verify_operator_release_of`] for an explicit build type (`dev_build` is Kconfig `BUILD_TYPE_DEV`).
/// Host tests use it to show both builds in one binary.
/// With no device identity the refusal precedes the signature and writes no receipt: a peer cannot change it.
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

/// `SAFETY_ESTOP` action code of a GPIO kill-switch stop. `detail` is the pin. It latches.
pub const ESTOP_ACTION_KILL_SWITCH: u8 = 2;

/// `SAFETY_ESTOP` code of a release that cleared the latch.
/// The one code `logger::estop_action_latches` replays as released.
pub const ESTOP_ACTION_RELEASED: u8 = 3;

/// `SAFETY_ESTOP` code of a ring-3 `motor.estop`, with [`ring3_estop_record`]'s `detail`.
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

/// `SAFETY_ESTOP` code when a bridge build's UART e-stop line did not answer at boot (`estop_line::Line::Dead`).
/// `detail` is 0. It latches, and the operator's signed release lifts it.
pub const ESTOP_ACTION_LINE_DEAD: u8 = 16;

/// `SAFETY_ESTOP` code of the stop when the flight failsafe disarms the ESCs (`FailsafeAction::Disarm`).
/// `detail` is 0. It latches, and the operator's signed release lifts it.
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
