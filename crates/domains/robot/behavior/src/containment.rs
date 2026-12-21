// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Lost-session effects per profile, shared so the kernel and the ring-3 engine cannot drift.
//! A drone stays powered and hands off to the flight failsafe. A humanoid hold is a stop: nothing in the tree holds a posture.

/// `PKT_LINK_STATE` payload. The session is up, also sent as a beat while it stays up.
pub const LINK_UP: u8 = 1;
pub const LINK_LOST: u8 = 0;
pub const LINK_VERDICT_LOST: u8 = 2;
pub const LINK_BEAT_MS: u64 = 250;
/// The kernel arms containment when a session reported up has gone this long without a report: the engine stopped.
pub const LINK_SILENCE_MS: u64 = 1_000;
/// A session whose companion sends no frame for this long is lost.
pub const LINK_RX_SILENCE_MS: u64 = 3_000;
pub const VERDICT_LOSS_MS: u64 = 2_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Wheeled,
    Drone,
    Humanoid,
    Ackermann,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Effects {
    /// Duty 0 now, and every motor write refused after.
    pub stop_drive: bool,
    pub posture_hold: bool,
    pub flight_handoff: bool,
}

impl Profile {
    pub const fn from_id(id: u8) -> Option<Profile> {
        match id {
            0 => Some(Profile::Wheeled),
            1 => Some(Profile::Drone),
            2 => Some(Profile::Humanoid),
            3 => Some(Profile::Ackermann),
            _ => None,
        }
    }

    pub const fn effects(self) -> Effects {
        if cfg!(feature = "drone-cut-canary") && matches!(self, Profile::Drone) {
            return Effects { stop_drive: true, posture_hold: false, flight_handoff: true };
        }
        if cfg!(feature = "ground-drives-canary") && matches!(self, Profile::Wheeled) {
            return Effects { stop_drive: false, posture_hold: false, flight_handoff: false };
        }
        match self {
            Profile::Wheeled | Profile::Ackermann => Effects { stop_drive: true, posture_hold: false, flight_handoff: false },
            Profile::Drone => Effects { stop_drive: false, posture_hold: false, flight_handoff: true },
            Profile::Humanoid => Effects { stop_drive: true, posture_hold: true, flight_handoff: false },
        }
    }
}
