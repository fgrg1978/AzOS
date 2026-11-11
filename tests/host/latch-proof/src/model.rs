//! The latch properties, stated once over the shipped functions.

use crate::estop::{
    estop_activate, estop_release, estop_release_if, estop_state, proof_set_state, ReleaseAuthority, RELEASE_PROBE,
};
use core::sync::atomic::{AtomicBool, Ordering};

/// Counter bits of the latch word: everything above the armed bit.
pub const COUNTER_BITS: u32 = 31;

pub fn counter(word: u32) -> u32 {
    word >> 1
}

pub fn armed(word: u32) -> bool {
    word & 1 != 0
}

/// One step of the adversary: a latch event, a release with an arming, or an
/// authorised release that names none. `race`: a latch event lands between the
/// release's check and its write (the hook the release runs in host builds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Activate,
    ReleaseIf { seen: u32, race: bool },
    Release,
}

static RACE: AtomicBool = AtomicBool::new(false);

fn probe() {
    if RACE.swap(false, Ordering::SeqCst) {
        estop_activate();
    }
}

/// Start a run from `word`, with the race hook installed.
pub fn start(word: u32) {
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
            assert_eq!(counter(after), (counter(before) + 1) & ((1 << COUNTER_BITS) - 1), "P3: the arming counter advances by one, modulo 2^31");
        }
        Op::ReleaseIf { seen, race } => {
            RACE.store(race, Ordering::SeqCst);
            let cleared = estop_release_if(ReleaseAuthority::for_test(), seen);
            let after = estop_state();
            let at_cas = if race { (before & !1).wrapping_add(2) | 1 } else { before };
            assert_eq!(counter(after), counter(at_cas), "P3: a release never moves the counter");
            if seen != at_cas {
                assert!(!cleared, "P2: a release for another arming reported success");
                assert_eq!(after, at_cas, "P2: a release for another arming touched the latch word");
            }
            if armed(before) && !armed(after) {
                assert!(cleared && seen == at_cas, "P1: the latch dropped without a release of the current arming");
            }
            #[cfg(kani)]
            {
                kani::cover!(cleared && armed(before), "a release of the current arming drops a held latch");
                kani::cover!(race && !cleared, "a latch landed inside a release and survived it");
                kani::cover!(!race && !cleared && seen != at_cas, "a stale release was refused");
            }
            if race {
                assert!(armed(after) || seen == at_cas, "P2: a latch landed inside the release was lost");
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
