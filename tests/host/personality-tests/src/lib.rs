// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The personality contract's generated dispatch (`azos_personality::
//! personalities!`) over a list like the kernel's: native first, then a
//! personality behind a feature (`fake`, as Linux is behind `personality-linux`).
//!
//! With `fake` on, its arm exists and takes its own id; with it off, the type
//! is not compiled (so the list cannot name it unless the arm goes with it)
//! and its id falls to the `else` answer. Canary:
//! `personality-first-arm-canary` (every id takes the first arm) turns
//! `each_id_takes_its_own_arm` red.
#![cfg(test)]

use azos_abi::error::Status;
use azos_personality::{Native, Personality, PersonalityId};

/// What a call routed through the list reached.
#[derive(Debug, PartialEq, Eq)]
enum Reached {
    Native(u64),
    #[cfg(feature = "fake")]
    Fake(u64),
    Nobody(u8),
}

/// The call the list routes, as the syscall crate's own trait is.
trait Call {
    fn call(x: u64) -> Reached;
}

impl Call for Native {
    fn call(x: u64) -> Reached {
        Reached::Native(x)
    }
}

#[cfg(feature = "fake")]
struct Fake;

#[cfg(feature = "fake")]
const FAKE: PersonalityId = PersonalityId(7);

#[cfg(feature = "fake")]
impl Personality for Fake {
    const ID: PersonalityId = FAKE;
    fn encode_status(s: Status) -> i64 {
        -1000 - s.index() as i64
    }
}

#[cfg(feature = "fake")]
impl Call for Fake {
    fn call(x: u64) -> Reached {
        Reached::Fake(x)
    }
}

azos_personality::personalities! {
    [Native, #[cfg(feature = "fake")] Fake]
    fn call[id](x: u64) -> Reached = call(x) else Reached::Nobody(id.0);
    fn encode_status[id](s: Status) -> i64 = encode_status(s) else i64::MIN;
}

mod dispatch {
    use super::*;

    #[test]
    fn the_native_arm_takes_a_native_id() {
        assert_eq!(call(PersonalityId::NATIVE, 5), Reached::Native(5));
        assert_eq!(encode_status(PersonalityId::NATIVE, Status::Denied), Status::Denied.to_syscall_ret());
    }

    #[test]
    fn an_id_no_arm_takes_gets_the_else_answer() {
        assert_eq!(call(PersonalityId(200), 1), Reached::Nobody(200));
        assert_eq!(encode_status(PersonalityId(200), Status::Denied), i64::MIN);
    }

    /// **Each enabled personality's arm exists and takes its own id.**
    #[cfg(feature = "fake")]
    #[test]
    fn each_id_takes_its_own_arm() {
        assert_eq!(call(FAKE, 9), Reached::Fake(9));
        assert_eq!(encode_status(FAKE, Status::Denied), -1000 - Status::Denied.index() as i64);
        assert_eq!(call(PersonalityId::NATIVE, 9), Reached::Native(9));
    }

    /// **A disabled personality compiles out**: its type does not exist in this
    /// build, the list still expands, and its id is no arm's.
    #[cfg(not(feature = "fake"))]
    #[test]
    fn a_disabled_personality_has_no_arm() {
        assert_eq!(call(PersonalityId(7), 9), Reached::Nobody(7));
    }
}
