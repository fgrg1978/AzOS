// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `sig_ok == false` never parses the bytes. Factory defaults are applied, and the estop pin is forced to [`ESTOP_GPIO_PIN_FAIL_CLOSED`].
//! The caller verifies the signature. This module never sees a key. A device that has accepted a signed file before latches the e-stop when that authority is gone.

use core::sync::atomic::Ordering;

/// Pin forced when authority is missing. 255 means no switch is configured.
pub const ESTOP_GPIO_PIN_FAIL_CLOSED: u32 = 255;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConfigTrust {
    Verified,
    FailClosed,
    Rejected(crate::CfgError),
}

/// Load only when `sig_ok` and the bytes are non-empty. A repeated key is [`ConfigTrust::Rejected`] and still takes the fail-closed stores.
pub fn cfg_load_verified(ini_bytes: &[u8], sig_ok: bool) -> ConfigTrust {
    let parsed = if sig_ok && !ini_bytes.is_empty() {
        Some(crate::cfg_load(ini_bytes))
    } else {
        None
    };
    if let Some(Ok(())) = parsed {
        crate::cfg_apply();
        ConfigTrust::Verified
    } else {
        crate::cfg_defaults();
        crate::cfg_apply();
        crate::CFG_ESTOP_GPIO_PIN.store(ESTOP_GPIO_PIN_FAIL_CLOSED, Ordering::Release);
        match parsed {
            Some(Err(e)) => ConfigTrust::Rejected(e),
            _ => ConfigTrust::FailClosed,
        }
    }
}

// v2 binds a device id and a counter. The floor is the lowest counter still accepted. Below it is a replay.

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConfigSigCheck {
    NoIni,
    NoSig,
    NoDeviceId,
    /// A bare 64-byte signature: the replayable v1 format.
    V1,
    /// Wrong length, magic, version, padding, or counter 0.
    BadFormat,
    WrongDevice,
    BadSignature,
    /// Larger than `BOOT_INI_MAX_KB`, so it was not verified at all: not tampering.
    TooLarge,
    /// The counter the sidecar signs.
    Valid(u64),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DeviceFloor {
    Unprovisioned,
    /// Lowest counter still accepted. 0: no signed `CONFIG.INI` has been accepted yet.
    Provisioned(u64),
}

/// `code()` is the `detail` of the durable record a latch writes. Never renumber.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AuthorityLoss {
    NoIni,
    NoSig,
    Unprovisioned,
    V1,
    BadFormat,
    WrongDevice,
    BadSignature,
    Replay,
    Ambiguous,
    TooLarge,
}

impl AuthorityLoss {
    pub const fn code(self) -> u32 {
        match self {
            AuthorityLoss::NoIni => 1,
            AuthorityLoss::NoSig => 2,
            AuthorityLoss::Unprovisioned => 3,
            AuthorityLoss::V1 => 4,
            AuthorityLoss::BadFormat => 5,
            AuthorityLoss::WrongDevice => 6,
            AuthorityLoss::BadSignature => 7,
            AuthorityLoss::Replay => 8,
            AuthorityLoss::Ambiguous => 9,
            AuthorityLoss::TooLarge => 10,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            AuthorityLoss::NoIni => "CONFIG.INI absent",
            AuthorityLoss::NoSig => "CONFIG.SIG absent",
            AuthorityLoss::Unprovisioned => "device not provisioned",
            AuthorityLoss::V1 => "CONFIG.SIG is the v1 format, refused",
            AuthorityLoss::BadFormat => "CONFIG.SIG malformed",
            AuthorityLoss::WrongDevice => "CONFIG.SIG names another device",
            AuthorityLoss::BadSignature => "CONFIG.SIG did not verify",
            AuthorityLoss::Replay => "CONFIG.SIG counter below the floor (replay)",
            AuthorityLoss::Ambiguous => "CONFIG.INI repeats a key",
            AuthorityLoss::TooLarge => "CONFIG.INI larger than BOOT_INI_MAX_KB, not verified",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConfigDecision {
    Load {
        counter: u64,
        /// `counter` is above the floor.
        raise_floor: bool,
    },
    /// Nothing signed was ever accepted, so there is no authority to have lost.
    Defaults(AuthorityLoss),
    /// Floor >= 1 and the authority is gone: factory defaults, and the e-stop latched.
    LatchEstop(AuthorityLoss),
}

const fn loss_of(check: ConfigSigCheck) -> AuthorityLoss {
    match check {
        ConfigSigCheck::NoIni => AuthorityLoss::NoIni,
        ConfigSigCheck::NoSig => AuthorityLoss::NoSig,
        ConfigSigCheck::NoDeviceId => AuthorityLoss::Unprovisioned,
        ConfigSigCheck::V1 => AuthorityLoss::V1,
        ConfigSigCheck::BadFormat => AuthorityLoss::BadFormat,
        ConfigSigCheck::WrongDevice => AuthorityLoss::WrongDevice,
        ConfigSigCheck::BadSignature => AuthorityLoss::BadSignature,
        ConfigSigCheck::TooLarge => AuthorityLoss::TooLarge,
        ConfigSigCheck::Valid(_) => AuthorityLoss::Replay,
    }
}

/// Unprovisioned or floor 0: defaults, never latch. Floor >= 1: load a counter at or above the floor, and latch on anything else.
pub const fn config_authority_decision(floor: DeviceFloor, check: ConfigSigCheck) -> ConfigDecision {
    match floor {
        DeviceFloor::Unprovisioned => ConfigDecision::Defaults(match check {
            ConfigSigCheck::NoIni => AuthorityLoss::NoIni,
            ConfigSigCheck::NoSig => AuthorityLoss::NoSig,
            _ => AuthorityLoss::Unprovisioned,
        }),
        DeviceFloor::Provisioned(f) => match check {
            ConfigSigCheck::Valid(c) if c >= f => ConfigDecision::Load { counter: c, raise_floor: c > f },
            _ if f == 0 => ConfigDecision::Defaults(loss_of(check)),
            _ => ConfigDecision::LatchEstop(loss_of(check)),
        },
    }
}

/// A repeated key after a load: latch when a signed file was accepted before (floor >= 1).
pub const fn config_after_rejected(floor: DeviceFloor) -> Option<AuthorityLoss> {
    match floor {
        DeviceFloor::Provisioned(f) if f >= 1 => Some(AuthorityLoss::Ambiguous),
        _ => None,
    }
}

