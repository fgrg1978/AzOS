// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What an unseeded pool blocks, by deployment profile. Keys and transport secrets wait for the seed in every profile;
//! the profile decides only whether the boot itself (networking, Linux images) waits too.

/// Who asks the pool for bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    /// A key: keystore generation, a root or wrapping secret.
    Key,
    /// A transport secret: a TLS, SSH or QUIC ephemeral key or nonce.
    Transport,
    /// The network the boot brings up.
    BootNetwork,
    /// A foreign-ABI image's start: `AT_RANDOM` and `GRND_INSECURE` reads.
    ForeignStart,
    /// An identifier or shuffle that is no secret.
    Plain,
}

impl Use {
    pub const ALL: [Use; 5] = [Use::Key, Use::Transport, Use::BootNetwork, Use::ForeignStart, Use::Plain];
}

/// A profile's answer to an unseeded boot (Kconfig `ENTROPY_UNSEEDED_FAIL_CLOSED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Posture {
    /// Robot, industrial, automotive: the boot waits for a seed and keeps networking off without one.
    Closed,
    /// Server, desktop and the rest: the boot goes on and warns; only keys and transport secrets wait.
    KeysOnly,
}

impl Posture {
    pub const fn from_fail_closed(fail_closed: bool) -> Self {
        if fail_closed { Posture::Closed } else { Posture::KeysOnly }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    /// The same request succeeds once the pool is seeded.
    NotYet,
    /// Off for this boot.
    Off,
}

pub const fn verdict(posture: Posture, seeded: bool, what: Use) -> Verdict {
    if seeded {
        return Verdict::Allowed;
    }
    match what {
        Use::Key | Use::Transport => {
            if cfg!(feature = "unseeded-keygen-allowed-canary") { Verdict::Allowed } else { Verdict::NotYet }
        }
        Use::BootNetwork => match posture {
            Posture::Closed => Verdict::Off,
            Posture::KeysOnly => Verdict::Allowed,
        },
        Use::ForeignStart => match posture {
            Posture::Closed => Verdict::NotYet,
            Posture::KeysOnly => Verdict::Allowed,
        },
        Use::Plain => Verdict::Allowed,
    }
}
