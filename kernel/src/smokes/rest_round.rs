// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A service that waits for work, asked many times and looked at again. No kernel state: topology-tests includes this file.

use azos_devif::MsgDesc;

/// Requests before the first look: they take the pages a service touches once.
pub const WARM: u32 = 32;
pub const REQUESTS: u32 = 1000;
/// Pages a service may hold more after [`REQUESTS`]. One lost page in 200 requests is past it.
pub const SLACK: u32 = 4;

/// A service and one request that changes nothing. The interfaces are ring 3's, so the words are written out and
/// topology-tests compares each request with its client's.
pub struct Service {
    pub image: &'static [u8],
    pub endpoint: &'static [u8],
    id: u32,
    level: u16,
    op: u16,
    args: &'static [u64],
}

pub const SERVICES: [Service; 3] = [
    // `Packages::installed(0)`: reads the package volume.
    Service { image: b"PKGD.ELF", endpoint: b"packages", id: 0x504B_4753, level: 5, op: 4, args: &[0] },
    // `Compositor::status`.
    Service { image: b"COMPSRV.ELF", endpoint: b"compositor", id: 0x434D_5053, level: 1, op: 3, args: &[] },
    // `Input::status`.
    Service { image: b"INPUTD.ELF", endpoint: b"input", id: 0x494E_5054, level: 1, op: 4, args: &[] },
];

impl Service {
    pub fn request(&self, deadline: u64) -> MsgDesc {
        let mut msg = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, deadline, ..MsgDesc::default() };
        let head = (self.id as u64) << 32 | (self.level as u64) << 16 | self.op as u64;
        for (to, word) in msg.words.iter_mut().zip([head].iter().chain(self.args)) {
            *to = *word;
            msg.n_words += 1;
        }
        msg
    }
}

/// Pages held once warm and after the requests, and the requests answered of [`REQUESTS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Round {
    pub warm: u32,
    pub after: u32,
    pub answered: u32,
}

impl Round {
    /// `ask` makes one request and says if it was answered. `held` reads the pages the idle service holds.
    pub fn run(mut ask: impl FnMut() -> bool, mut held: impl FnMut() -> u32) -> Self {
        for _ in 0..WARM {
            ask();
        }
        let warm = held();
        let answered = (0..REQUESTS).map(|_| u32::from(ask())).sum();
        Self { warm, after: held(), answered }
    }

    pub fn verdict(&self) -> &'static str {
        if self.answered != REQUESTS {
            "UNANSWERED"
        } else if self.after == 0 {
            // Its Domain ended: another instance answered the rest.
            "GONE"
        } else if self.after > self.warm.saturating_add(SLACK) {
            "KEPT"
        } else {
            "ok"
        }
    }
}
