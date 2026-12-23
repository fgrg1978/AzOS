// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a stop or a disarm asked for through an endpoint did.

use azos_idl::{Reader, Wire, Writer};

/// `OK` alone does not say that the machine stands still: the motors of a vehicle in the air are its lift.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u32)]
pub enum StopTaken {
    /// The call was no stop, or it took none.
    #[default]
    NotTaken = 0,
    /// The actuators are stopped. After an e-stop its latch holds; after a disarm (`Flight::disarm`) the motors are off and nothing latches.
    Stopped = 1,
    /// A drone comes down with its motors on, with no time limit. An e-stop's latch is taken once it is disarmed; one that is armed and never left the ground is disarmed at the flight loop's next tick.
    Landing = 2,
}

impl StopTaken {
    /// The answer to a stop that was carried out.
    pub const fn of(landing: bool) -> Self {
        if landing { StopTaken::Landing } else { StopTaken::Stopped }
    }
}

impl Wire for StopTaken {
    const WORDS: usize = 1;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        w.word(*self as u64);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        match r.word() {
            0 => StopTaken::NotTaken,
            1 => StopTaken::Stopped,
            2 => StopTaken::Landing,
            _ => {
                r.fail();
                StopTaken::NotTaken
            }
        }
    }
}
