// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An end of a byte pipe this process maps, as its programs name it.

use azos_abi::cap::HandleWord;

/// The most pipes a process maps at once.
pub const MAX_PIPES: usize = 8;

/// Which pipe of this process and which end of it. It is no handle: the kernel is never given one, and no handle converts to one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PipeEnd {
    entry: u8,
    write: bool,
}

const TAG: u32 = 0x0010_0000;
// The word's kind field is zero, which no minted capability has.
const _: () = assert!(matches!(azos_abi::cap::CapHandle::from_wire((TAG | 0xF) as u64), Some(h) if h.kind() == 0));

impl PipeEnd {
    /// For the pipe table: the read or the write end of its entry `entry`. `None` past [`MAX_PIPES`].
    pub const fn new(entry: usize, write: bool) -> Option<Self> {
        if entry < MAX_PIPES { Some(Self { entry: entry as u8, write }) } else { None }
    }

    pub const fn entry(self) -> usize {
        self.entry as usize
    }

    pub const fn writes(self) -> bool {
        self.write
    }

    /// The end as a number, for a layer that keeps handles and pipes in one table of integers (relibc, the Linux runtime). It is no capability handle.
    pub const fn token(self) -> u32 {
        TAG | (self.entry as u32) << 1 | self.write as u32
    }

    /// [`token`](Self::token) in a table of handle words.
    pub const fn to_word(self) -> HandleWord {
        self.token() as HandleWord
    }

    /// The end [`to_word`](Self::to_word) made `w` of. `None` for any other word, every handle included.
    pub const fn from_word(w: HandleWord) -> Option<Self> {
        if w & !0xF == TAG as HandleWord { Self::new((w >> 1) & 7, w & 1 == 1) } else { None }
    }
}
