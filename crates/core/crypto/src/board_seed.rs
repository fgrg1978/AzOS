// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One key per use of the board seed (reserved tail sector 0): a holder of one key cannot compute another or the seed. No key
//! of the seed leaves the board: the companion link's only public half is the robot's static public key.

use crate::ct::secure_zero;
use crate::hkdf;

pub const SEED_LEN: usize = 32;

/// HKDF salt of every use; `tools/sign/companion_pin_provision.py` derives the robot's static key with it.
pub const SALT: &[u8] = b"azos board seed v1";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Use {
    /// The companion link's static key (`Noise_IK`): only its public half is ever shown.
    RobotStatic,
    Dice,
    Keystore,
    Azvol,
    /// The station address of an interface that brings none ([`crate::nic_mac`]).
    NicMac,
}

impl Use {
    pub const ALL: [Use; 5] = [Use::RobotStatic, Use::Dice, Use::Keystore, Use::Azvol, Use::NicMac];

    pub const fn label(self) -> &'static [u8] {
        match self {
            Use::RobotStatic => b"azos-companion-link-v3 robot static",
            Use::Dice => b"dice",
            Use::Keystore => b"keystore",
            Use::Azvol => b"azvol",
            Use::NicMac => b"nic-mac",
        }
    }
}

/// HKDF-SHA256(salt = [`SALT`], ikm = `seed`, info = label of `u`). `None` for an
/// all-zero seed: no seed is provisioned.
pub fn derive(seed: &[u8; SEED_LEN], u: Use) -> Option<[u8; SEED_LEN]> {
    if seed.iter().all(|&b| b == 0) {
        return None;
    }
    let mut key = [0u8; SEED_LEN];
    if hkdf::hkdf(SALT, seed, u.label(), &mut key) {
        Some(key)
    } else {
        secure_zero(&mut key);
        None
    }
}
