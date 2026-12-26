// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `components/<n>/start`: what the component manager does with a row.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowStart {
    /// The kernel cannot start it: a fault of this boot.
    No,
    Yes,
    /// It has nothing to do on this boot: left out, and no fault.
    Unneeded,
}

impl RowStart {
    pub const fn word(self) -> u64 {
        match self {
            RowStart::No => 0,
            RowStart::Yes => 1,
            RowStart::Unneeded => 2,
        }
    }

    /// A word this reader does not know, or none, is a row that does not start.
    pub const fn from_word(w: Option<u64>) -> RowStart {
        match w {
            Some(1) => RowStart::Yes,
            Some(2) => RowStart::Unneeded,
            _ => RowStart::No,
        }
    }
}
