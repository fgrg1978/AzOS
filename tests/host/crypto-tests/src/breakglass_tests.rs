// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The break-glass cap: how it is reached, what does not clear it, and the two acts that do.

use azos_crypto::breakglass::{AtMachine, Attempts, CodeTries, Limits, Listener};

const LIMITS: Limits = Limits { hard_cap: 6, delay_s: 30, delay_max_s: 200, code_tries: 3, code_lock_s: 60 };

fn failures(n: u32) -> Attempts {
    let mut a = Attempts { failed: 40, settled: 40, button_spent: false };
    (0..n).for_each(|_| a.fail());
    a
}

fn code() -> AtMachine {
    AtMachine::Code(CodeTries::default().entered(9, true, true, &LIMITS).unwrap())
}

const BUTTON: AtMachine = AtMachine::Button { whole_boot: true, screen: false };

/// **Mutant** `breakglass-delay-flat`: the delay does not double, red.
#[test]
fn delay_doubles_to_a_ceiling() {
    let seen: Vec<_> = (0..6).map(|n| failures(n).listener(&LIMITS)).collect();
    assert_eq!(seen, [0, 30, 60, 120, 200, 200].map(Listener::AfterSeconds));
}

/// **Mutant** `breakglass-cap-off-by-one`: one failure more is allowed, red.
#[test]
fn cap_closes_the_listener() {
    assert_eq!(failures(6).listener(&LIMITS), Listener::Capped);
    assert_eq!(failures(7).listener(&LIMITS), Listener::Capped);
    let never = Limits { hard_cap: 0, ..LIMITS };
    assert_eq!(failures(1).listener(&never), Listener::Capped);
}

/// A long run of failures neither wraps nor shifts the delay out.
#[test]
fn counts_do_not_wrap() {
    let wide = Limits { hard_cap: u32::MAX, ..LIMITS };
    assert_eq!(Attempts { failed: 70, ..Attempts::default() }.listener(&wide), Listener::AfterSeconds(200));
    let mut a = Attempts { failed: u32::MAX, ..Attempts::default() };
    a.fail();
    assert_eq!(a.listener(&wide), Listener::Capped);
}

/// A record that says more was settled than ever failed was written by somebody else.
/// **Mutant** `breakglass-forged-settled`: it counts as no failure, red.
#[test]
fn forged_settled_stays_shut() {
    assert_eq!(Attempts { failed: 3, settled: 9, button_spent: false }.listener(&LIMITS), Listener::Capped);
}

/// **Mutants** `breakglass-short-press`, `breakglass-button-with-screen`: each drops one condition, red.
#[test]
fn weaker_acts_do_not_clear() {
    for (whole_boot, screen) in [(false, false), (true, true), (false, true)] {
        let mut a = failures(6);
        let act = AtMachine::Button { whole_boot, screen };
        assert!(!a.clear(act), "{act:?}");
        assert_eq!(a, failures(6), "{act:?}");
        assert_eq!(a.listener(&LIMITS), Listener::Capped, "{act:?}");
    }
}

/// Another keyboard is not looked at: a right code there is nothing, and a wrong one spends no try. The third wrong one on
/// the trusted keyboard shuts it for a minute, the right code included.
/// **Mutants** `breakglass-any-keyboard`, `breakglass-code-unlocked`, `breakglass-code-spent-elsewhere`: red.
#[test]
fn code_has_its_own_tries() {
    let mut c = CodeTries::default();
    for now in 0..9 {
        assert!(c.entered(now, false, now % 2 == 0, &LIMITS).is_none());
    }
    assert_eq!(c, CodeTries::default());
    assert!(c.entered(10, true, false, &LIMITS).is_none() && c.entered(11, true, false, &LIMITS).is_none());
    let mut lucky = c;
    assert!(lucky.entered(12, true, true, &LIMITS).is_some(), "the third try may be right");
    assert!(c.entered(12, true, false, &LIMITS).is_none());
    assert!(c.entered(71, true, true, &LIMITS).is_none(), "shut");
    assert!(c.entered(72, true, true, &LIMITS).is_some());
}

/// A stuck or shorted button is held at every boot: it clears the cap once, and again only after it was seen up.
/// **Mutant** `breakglass-stuck-button`: red.
#[test]
fn stuck_button_clears_once() {
    let mut a = failures(6);
    assert!(a.clear(BUTTON));
    (0..6).for_each(|_| a.fail());
    assert!(!a.clear(BUTTON), "held since");
    assert_eq!(a.listener(&LIMITS), Listener::Capped);
    assert!(a.clear(code()), "the code does not depend on it");
    (0..6).for_each(|_| a.fail());
    a.button_up();
    assert!(a.clear(BUTTON));
}

/// Both acts lift the cap and the delay; the count of failures itself never goes down, and the cap can be reached again.
/// **Mutant** `breakglass-clear-nothing`: the act is accepted and changes nothing, red.
#[test]
fn both_acts_clear_the_cap() {
    for act in [code(), BUTTON] {
        let mut a = failures(6);
        assert!(a.clear(act), "{act:?}");
        assert_eq!(a.listener(&LIMITS), Listener::AfterSeconds(0), "{act:?}");
        assert_eq!(a.failed, 46);
        (0..6).for_each(|_| a.fail());
        assert_eq!(a.listener(&LIMITS), Listener::Capped);
    }
}

#[test]
fn a_success_ends_the_delay() {
    let mut a = failures(3);
    a.succeed();
    assert_eq!(a.listener(&LIMITS), Listener::AfterSeconds(0));
}
