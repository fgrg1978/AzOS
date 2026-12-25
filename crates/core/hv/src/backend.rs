// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A guest store whose [`Reach`] is past [`allows`] is refused at the trap (`Rule::GuestEgress`) before any device model sees it. Loads are not egress. [`Reach::Inert`] is always allowed.

use azos_topology::Envelope;

/// [`pack`] stores this discriminant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Backend {
    Blk = 1,
    Net = 2,
    Console = 3,
    Rng = 4,
    Input = 5,
    Gpio = 6,
}

/// How far a backend's effects travel, nearest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Reach {
    /// Causes no effect outside the guest (entropy, input).
    Inert = 0,
    /// The monitor's own console.
    Console = 1,
    /// The guest's disk image.
    Disk = 2,
    Net = 3,
    Physical = 4,
}

/// Four bits per device in [`pack`]. Sixteen fit, the `TOPOLOGY_GUEST_DEVICES` ceiling.
pub const KIND_BITS: u32 = 4;

/// Numbers and names kept for backends nobody serves: a row that lists one is refused like any unknown name.
pub const RESERVED: [(u8, &str); 4] = [(7, "virtio-fs"), (8, "virtio-gpu"), (9, "virtio-snd"), (10, "virtio-vsock")];

impl Backend {
    pub const ALL: [Backend; 6] =
        [Backend::Blk, Backend::Net, Backend::Console, Backend::Rng, Backend::Input, Backend::Gpio];

    /// The name a row lists it by.
    pub const fn name(self) -> &'static str {
        match self {
            Backend::Blk => "virtio-blk",
            Backend::Net => "virtio-net",
            Backend::Console => "virtio-console",
            Backend::Rng => "virtio-rng",
            Backend::Input => "virtio-input",
            Backend::Gpio => "gpio",
        }
    }

    pub fn from_name(name: &[u8]) -> Option<Backend> {
        Backend::ALL.into_iter().find(|b| b.name().as_bytes() == name)
    }

    pub fn from_code(code: u8) -> Option<Backend> {
        Backend::ALL.into_iter().find(|b| *b as u8 == code)
    }

    pub const fn reach(self) -> Reach {
        match self {
            Backend::Rng | Backend::Input => Reach::Inert,
            Backend::Console => Reach::Console,
            Backend::Blk => Reach::Disk,
            Backend::Net => Reach::Net,
            Backend::Gpio => Reach::Physical,
        }
    }
}

/// Farthest [`Reach`] `envelope` allows. `None` allows no effect.
pub const fn ceiling(envelope: Envelope) -> Option<Reach> {
    match envelope {
        Envelope::Full => Some(Reach::Physical),
        Envelope::Cautious => Some(Reach::Net),
        Envelope::Slow => Some(Reach::Disk),
        Envelope::Contained => None,
    }
}

/// [`Reach::Inert`] is allowed under every envelope.
pub fn allows(envelope: Envelope, reach: Reach) -> bool {
    if reach == Reach::Inert {
        return true;
    }
    if cfg!(feature = "canary-egress-open") {
        return true;
    }
    ceiling(envelope).is_some_and(|c| reach <= c)
}

/// 4 bits each, device 0 in the low bits. 0 is an unknown name; admission refuses that row.
pub fn pack(devices: &[azos_topology::MaybeStr<'_>]) -> u64 {
    devices.iter().take(16).enumerate().fold(0u64, |w, (i, d)| {
        let code = Backend::from_name(d.as_bytes()).map_or(0, |b| b as u8) as u64;
        w | code << (i as u32 * KIND_BITS)
    })
}

pub fn kind_at(packed: u64, index: usize) -> Option<Backend> {
    if index >= 16 {
        return None;
    }
    Backend::from_code(((packed >> (index as u32 * KIND_BITS)) & 0xF) as u8)
}
