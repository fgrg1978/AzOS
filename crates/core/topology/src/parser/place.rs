// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which row and key of a topology file a parse stopped at.

use super::trim_trailing_ws;

/// The row a parser is in and the key it reads. After a refusal, what was refused: a row refused as a whole, when it
/// ends, has no key, and a rule over the whole file has neither (the default).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Place<'a> {
    row: &'a [u8],
    key: &'a [u8],
}

impl<'a> Place<'a> {
    /// The section header as written (`[task.A.ELF]`); empty before the first one.
    pub fn row(&self) -> &'a str {
        core::str::from_utf8(self.row).unwrap_or("?")
    }

    /// The key; empty when no single key was refused.
    pub fn key(&self) -> &'a str {
        core::str::from_utf8(self.key).unwrap_or("?")
    }

    /// A section header was read, and the row before it is in the topology.
    pub(super) fn open_row(&mut self, header: &'a [u8]) {
        *self = Self { row: header, key: &[] };
    }

    /// The row ends: what is refused from here is the row, not one key.
    pub(super) fn end_row(&mut self) {
        self.key = &[];
    }

    /// A line of the row: what is before its `=`, or the whole line without one.
    pub(super) fn read_line(&mut self, line: &'a [u8]) {
        let end = line.iter().position(|&b| b == b'=').unwrap_or(line.len());
        self.key = trim_trailing_ws(&line[..end]);
    }
}

impl core::fmt::Display for Place<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match (self.row(), self.key()) {
            ("", "") => f.write_str("the file as a whole"),
            ("", key) => write!(f, "key {key}, before the first row"),
            (row, "") => write!(f, "row {row}"),
            (row, key) => write!(f, "row {row}, key {key}"),
        }
    }
}
