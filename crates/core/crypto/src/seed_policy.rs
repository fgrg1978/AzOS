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

/// Whether a boot with no seed yet waits for one, for `ENTROPY_UNSEEDED_WAIT_MS` at most: it does when it would otherwise refuse,
/// until the next boot, its network (`fail_closed`) or a system image and every program on it (`SYSIMAGE_PLACE_REQUIRE`).
pub const fn boot_waits(fail_closed: bool, image_place_required: bool) -> bool {
    fail_closed || image_place_required
}

/// How far a start may go with the seed it has or lacks (Kconfig `ENTROPY_UNSEEDED_HOLD`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// It goes on by the rules of [`verdict`].
    Free,
    /// No program runs and no network comes up. Once there is a seed the machine starts again.
    Held,
    /// A person at the machine opened safe mode. The pool stays unseeded, so this start makes no key, or its seed came late and no
    /// restart would help.
    Opened,
}

impl Start {
    pub const fn at_boot(holds: bool, seeded: bool) -> Self {
        if holds && !seeded { Start::Held } else { Start::Free }
    }

    /// After a person's yes. `stays`: no source counts any more, or no restart would help ([`restart_helps`]). Else the machine
    /// starts again instead.
    #[must_use]
    pub const fn opened(self, stays: bool) -> Self {
        match self {
            Start::Held if stays => Start::Opened,
            as_it_was => as_it_was,
        }
    }
}

/// Does whoever opens a held start get the recovery console (`chosen`: Kconfig `ENTROPY_HOLD_CONSOLE`)? Only where a person reads
/// it: on a `screen`, or on a serial `line` that leads to no other device. With no screen, a build whose safe mode runs no
/// `services` has no person to repair it by hand: it only waits.
pub const fn held_console(chosen: bool, screen: bool, line: bool, services: bool) -> bool {
    chosen && (screen || (line && services))
}

/// Does starting again end the wait of a start whose seed came late? `kept`: the disk holds a seed that the next start counts.
/// `gives_way`: the start counts against an update on trial, so the system before it comes back. Else each start would wait as long
/// and start again for ever.
pub const fn restart_helps(kept: bool, gives_way: bool) -> bool {
    kept || gives_way
}

/// What a start waits beyond `ENTROPY_UNSEEDED_WAIT_MS` for the seed without which it is held, or that alone reads its rollback
/// floor, before it ends.
pub const FLOOR_SEED_WAIT_MS: u64 = 60_000;

/// Wait `ms` for the seed. Where the start is held without one, or `ends` for a floor it cannot read and `floor_needs_seed`, go
/// on for [`FLOOR_SEED_WAIT_MS`]. `wait` answers whether the pool is seeded, and so does this.
pub fn wait_in_steps(ms: u64, holds: bool, ends: bool, floor_needs_seed: impl FnOnce() -> bool, mut wait: impl FnMut(u64) -> bool) -> bool {
    wait(ms) || ((holds || (ends && floor_needs_seed())) && wait(FLOOR_SEED_WAIT_MS))
}

/// The waits for a seed that a source sits out, one per [`HeldWaits::sits_out`] call: the gate's late-seed builds.
pub struct HeldWaits(core::sync::atomic::AtomicU32);

/// Kconfig `ENTROPY_CPU_TEST_LATE`: the waits for a seed in which the CPU's instruction gives nothing. One is over in the
/// clock floor's minute, two after it.
pub const fn cpu_late_waits(after: bool, floor: bool) -> u32 {
    if after {
        2
    } else if floor {
        1
    } else {
        0
    }
}

impl HeldWaits {
    pub const fn new(waits: u32) -> Self {
        Self(core::sync::atomic::AtomicU32::new(waits))
    }

    /// Does the source sit out the wait that begins now?
    pub fn sits_out(&self) -> bool {
        use core::sync::atomic::Ordering;
        self.0.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)).is_ok()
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
