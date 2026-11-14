// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The latch properties, stated once over the shipped functions.

use crate::estop::{
    arming_of, estop_activate, estop_release, estop_release_if, estop_state, proof_set_state, ReleaseAuthority,
    ARMING_BITS, RELEASE_PROBE,
};
use core::sync::atomic::{AtomicBool, Ordering};

/// Counter bits of the latch word: everything above the armed bit.
pub const COUNTER_BITS: u32 = ARMING_BITS;

pub fn counter(word: u64) -> u64 {
    arming_of(word)
}

pub fn armed(word: u64) -> bool {
    word & 1 != 0
}

/// One step of the adversary: a latch event, a release with an arming, or an
/// authorised release that names none. `race`: a latch event lands between the
/// release's check and its write (the hook the release runs in host builds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Activate,
    ReleaseIf { arming: u64, race: bool },
    Release,
}

static RACE: AtomicBool = AtomicBool::new(false);

fn probe() {
    if RACE.swap(false, Ordering::SeqCst) {
        estop_activate();
    }
}

/// Start a run from `word`, with the race hook installed.
pub fn start(word: u64) {
    proof_set_state(word);
    RACE.store(false, Ordering::SeqCst);
    RELEASE_PROBE.clear_for_tests();
    RELEASE_PROBE.set(probe);
}

/// Apply `op` and assert P1, P2 and P3 against the word before it.
pub fn step(op: Op) {
    let before = estop_state();
    match op {
        Op::Activate => {
            estop_activate();
            let after = estop_state();
            assert!(armed(after), "a latch event must leave the latch armed");
            assert_eq!(counter(after), (counter(before) + 1) & ((1 << COUNTER_BITS) - 1), "P3: the arming counter advances by one, modulo 2^63");
        }
        Op::ReleaseIf { arming, race } => {
            RACE.store(race, Ordering::SeqCst);
            let cleared = estop_release_if(ReleaseAuthority::for_test_arming(arming)).cleared();
            let after = estop_state();
            RACE.store(false, Ordering::SeqCst);
            // A number no arming has is refused before the release reaches the write.
            let landed = race && arming >> ARMING_BITS == 0;
            let at_cas = if landed { (before & !1).wrapping_add(2) | 1 } else { before };
            let names_it = armed(at_cas) && arming == counter(at_cas);
            assert_eq!(counter(after), counter(at_cas), "P3: a release never moves the counter");
            if !names_it {
                assert!(!cleared, "P2: a release for another arming reported success");
                assert_eq!(after, at_cas, "P2: a release for another arming touched the latch word");
            }
            if armed(before) && !armed(after) {
                assert!(cleared && names_it, "P1: the latch dropped without a release of the current arming");
            }
            #[cfg(kani)]
            {
                kani::cover!(cleared && armed(before), "a release of the current arming drops a held latch");
                kani::cover!(landed && !cleared, "a latch landed inside a release and survived it");
                kani::cover!(!race && !cleared && !names_it, "a stale release was refused");
            }
            if landed {
                assert!(armed(after) || names_it, "P2: a latch landed inside the release was lost");
            }
        }
        Op::Release => {
            estop_release(ReleaseAuthority::for_test());
            let after = estop_state();
            assert_eq!(counter(after), counter(before), "P3: a release never moves the counter");
            assert!(!armed(after), "an authorised release clears the latch");
        }
    }
}

use crate::estop::{
    operator_authority_init, verify_operator_release_for, ReleaseDenial, ReleaseTarget, RELEASE_SIG_BYTES,
};

/// What the proof is allowed to assume about the signature check: it either
/// accepts a signature or not. `Sig` is how a run chooses.
pub type Sig = [u8; RELEASE_SIG_BYTES];

/// P4 over the shipped nonce floor, for a build with no recorder (dev build:
/// `accept_signed` takes the in-memory floor alone). `sig1`/`sig2` are what the
/// peer sends; whether they verify is the signature check's call.
///
/// A warrant that was accepted (`Ok`) is spent: any later warrant, for any
/// target, whose nonce is not strictly newer is refused, whatever its
/// signature. The same signature replayed is the `n2 == n1` case. Returns
/// whether the first warrant was accepted.
pub fn replay_is_refused(t1: ReleaseTarget, n1: u64, sig1: &Sig, t2: ReleaseTarget, n2: u64, sig2: &Sig) -> bool {
    let first = verify_operator_release_for(true, t1, n1, sig1);
    let second = verify_operator_release_for(true, t2, n2, sig2);
    let replay_refused = matches!(second, Err(ReleaseDenial::BadOrReplayedProof));
    #[allow(unused_variables)]
    let second_ok = second.is_ok();
    if first.is_ok() && n2 <= n1 {
        assert!(replay_refused, "P4: a spent nonce was accepted again");
    }
    #[cfg(kani)]
    {
        kani::cover!(first.is_ok() && n2 <= n1 && replay_refused, "an accepted warrant was replayed and refused");
        kani::cover!(first.is_ok() && second_ok, "two warrants were accepted in order");
    }
    first.is_ok()
}

/// A warrant releases at most the arming it names, and once: verify it, hand
/// the authority to the release against ANY latch word, then offer the same
/// warrant again. The latch drops only when it was armed at exactly that
/// arming, and the second offer is refused.
pub fn warrant_releases_only_its_arming(start_word: u64, arming: u64, nonce: u64, sig: &Sig) {
    proof_set_state(start_word);
    let first = verify_operator_release_for(true, ReleaseTarget::Latch { arming }, nonce, sig);
    let accepted = first.is_ok();
    if let Ok(authority) = first {
        let word = estop_state();
        let cleared = crate::estop::estop_release_if(authority).cleared();
        let after = estop_state();
        let names_it = armed(word) && arming == counter(word);
        assert_eq!(cleared, names_it, "P4: a warrant released an arming it does not name");
        assert_eq!(after, if cleared { word & !1 } else { word }, "P4: a warrant for another arming touched the latch");
        #[cfg(kani)]
        {
            kani::cover!(cleared, "a warrant released the arming it names");
            kani::cover!(!cleared, "a warrant for another arming released nothing");
        }
    }
    let again = verify_operator_release_for(true, ReleaseTarget::Latch { arming }, nonce, sig);
    if accepted {
        assert_eq!(again.err(), Some(ReleaseDenial::BadOrReplayedProof), "P4: a warrant was good twice");
    }
}

/// With no operator key provisioned every release is refused, whatever it
/// offers: there is no "verification skipped" branch.
pub fn no_key_refuses_everything(t: ReleaseTarget, nonce: u64, sig: &Sig) {
    assert_eq!(verify_operator_release_for(true, t, nonce, sig).err(), Some(ReleaseDenial::NoAuthorityKey));
}

/// Two warrants with the same nonce: at most one is accepted (the floor's
/// `fetch_max` decides, so the order the two run in does not matter).
pub fn one_nonce_buys_one_release(t1: ReleaseTarget, t2: ReleaseTarget, nonce: u64, sig: &Sig) {
    let a = verify_operator_release_for(true, t1, nonce, sig).is_ok();
    let b = verify_operator_release_for(true, t2, nonce, sig).is_ok();
    assert!(!(a && b), "P4: one nonce released twice");
}

use crate::estop::{Held, Release};

/// Every held source's condition set as `held` says (one or none).
fn assert_held(held: Option<Held>) {
    for h in Held::ALL {
        let _ = h.fires(held == Some(h));
    }
}

/// P5: a release never leaves the latch clear while a held source asserts its
/// condition. From `start_word`, with `held` asserted (or none), a warrant for
/// `arming`: a release that names the current arming clears it with no held
/// source, and with one takes the next arming instead (modulo 2^63) and leaves
/// the latch armed; a release that names another arming changes nothing.
pub fn release_past_a_held_source(start_word: u64, arming: u64, held: Option<Held>) -> Release {
    proof_set_state(start_word);
    assert_held(held);
    let before = estop_state();
    let r = estop_release_if(ReleaseAuthority::for_test_arming(arming));
    let after = estop_state();
    let names_it = armed(before) && arming == counter(before);
    match (names_it, held) {
        (false, _) => {
            assert_eq!(r, Release::NotAtArming, "P5: a release of another arming did something");
            assert_eq!(after, before, "P5: a release of another arming touched the latch word");
        }
        (true, None) => {
            assert_eq!(r, Release::Cleared, "P5: a release of the current arming with no held source did not clear");
            assert_eq!(after, before & !1);
        }
        (true, Some(h)) => {
            assert_eq!(r, Release::Relatched(h), "P5: a release past a held source was not armed again");
            assert!(armed(after), "P5: the latch read clear while a held source asserted its condition");
            assert_eq!(counter(after), (counter(before) + 1) & ((1 << COUNTER_BITS) - 1),
                       "P5: the release past a held source did not take the next arming");
        }
    }
    #[cfg(kani)]
    {
        kani::cover!(matches!(r, Release::Relatched(_)), "a release past a held source armed the latch again");
        kani::cover!(r == Release::Cleared, "a release with no held source cleared the latch");
    }
    assert_held(None);
    r
}

/// P4 and P5 over the path a release over AZES and the companion's `PKT_MODE`
/// both take (`release_by_warrant`: the warrant verified, then the one rule):
/// the latch reads clear afterwards only when the warrant was accepted, named
/// the arming the latch was in and no held source asserted; a warrant that was
/// refused, or named another arming, leaves the word as it was.
pub fn release_by_warrant_end_to_end(start_word: u64, arming: u64, nonce: u64, sig: &Sig, held: Option<Held>) {
    release_by_warrant_past(start_word, arming, None, nonce, sig, held);
}

/// [`release_by_warrant_end_to_end`] with a warrant that may name a held
/// source to release past (`past`): with the source's pass running (the
/// stamp of now), it is still evaluated and holds the release back.
pub fn release_by_warrant_past(start_word: u64, arming: u64, past: Option<Held>, nonce: u64, sig: &Sig, held: Option<Held>) {
    proof_set_state(start_word);
    assert_held(held);
    let before = estop_state();
    let floor = crate::estop::release_nonce_floor();
    let r = crate::estop::release_by_warrant(arming, past, nonce, sig);
    let after = estop_state();
    let names_it = armed(before) && arming == counter(before);
    match r {
        Ok(Release::Cleared) => {
            assert!(names_it && held.is_none() && nonce > floor, "P4: a release cleared what its warrant did not name");
            assert_eq!(crate::estop::release_nonce_floor(), nonce, "P4: a release cleared with no warrant accepted");
            assert_eq!(after, before & !1);
        }
        Ok(Release::Relatched(h)) => assert!(names_it && held == Some(h) && armed(after), "P5: a release past a held source"),
        Ok(Release::ClearedPastDead(_)) => panic!("P6: a warrant released past a source still evaluated"),
        Ok(Release::NotAtArming) | Err(_) => assert_eq!(after, before, "a refused release touched the latch word"),
    }
    #[cfg(kani)]
    {
        kani::cover!(matches!(r, Ok(Release::Cleared)), "a warrant released the latch");
        kani::cover!(r.is_err(), "a warrant was refused");
    }
    assert_held(None);
}

/// P6: a held source no longer evaluated keeps holding a release back, but
/// for a warrant that names it. From `start_word`, with `held` asserted (its
/// last pass at `seen`, the release at `now`, the clock both stubs read) and
/// a warrant for `arming` past `past`: a release that names the current
/// arming clears past `held` only when `past` names it and its pass is older
/// than `HELD_DEAD_TICKS` (`ClearedPastDead`, the latch clear); with any
/// other held source asserted, or a live one, it takes the next arming.
pub fn release_past_a_dead_source(start_word: u64, arming: u64, held: Option<Held>, past: Option<Held>, seen: u64,
                                  now: u64) -> Release {
    proof_set_state(start_word);
    assert_held(held);
    if let Some(h) = held {
        crate::estop::proof_set_held_seen(h, seen);
    }
    let before = estop_state();
    let proof = match past {
        Some(p) => ReleaseAuthority::for_test_past(arming, p),
        None => ReleaseAuthority::for_test_arming(arming),
    };
    let r = estop_release_if(proof);
    let after = estop_state();
    let names_it = armed(before) && arming == counter(before);
    let dead = held.is_some() && now.max(1).saturating_sub(seen) > crate::estop::HELD_DEAD_TICKS;
    match (names_it, held) {
        (false, _) => assert_eq!((r, after), (Release::NotAtArming, before), "P6: a release of another arming did something"),
        (true, None) => assert_eq!(r, Release::Cleared),
        (true, Some(h)) if past == Some(h) && dead => {
            assert_eq!(r, Release::ClearedPastDead(h), "P6: a warrant naming a dead source did not release past it");
            assert_eq!(after, before & !1);
        }
        (true, Some(h)) => {
            assert_eq!(r, Release::Relatched(h), "P6: a release went past a source it did not name, or a live one");
            assert!(armed(after));
        }
    }
    #[cfg(kani)]
    {
        kani::cover!(matches!(r, Release::ClearedPastDead(_)), "a warrant released past a dead source");
        kani::cover!(matches!(r, Release::Relatched(_)) && past.is_some(), "a warrant naming a live source was held back");
    }
    assert_held(None);
    r
}

/// A key is provisioned for the P4 runs (any non-zero key does: the signature
/// check is the only consumer of it).
pub fn provision_key(key: &[u8; 32]) {
    assert!(operator_authority_init(key));
}

/// `ReleaseAuthority` is neither `Clone` nor `Copy`: a warrant's proof is
/// consumed by the one release it is handed to. Ambiguity makes this fail to
/// compile if either impl appears.
#[allow(dead_code)]
const _AUTHORITY_IS_NOT_CLONE: () = {
    trait AmbiguousIfClone<A> {
        fn probe() {}
    }
    impl<T: ?Sized> AmbiguousIfClone<()> for T {}
    impl<T: ?Sized + Clone> AmbiguousIfClone<u8> for T {}
    let _ = <ReleaseAuthority as AmbiguousIfClone<_>>::probe;
};
