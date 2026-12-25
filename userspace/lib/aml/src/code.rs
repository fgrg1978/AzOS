// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The byte stream: numbers, package lengths and names. Every read is bounded by the slice in hand.

use crate::{Error, Seg};

#[derive(Clone, Copy)]
pub(crate) struct Code<'a> {
    pub rest: &'a [u8],
}

#[derive(Clone, Copy)]
pub(crate) struct Path<'a> {
    pub root: bool,
    /// `^` prefixes.
    pub up: usize,
    segs: &'a [u8],
}

impl<'a> Path<'a> {
    pub fn segs(&self) -> impl DoubleEndedIterator<Item = Seg> + 'a {
        self.segs.chunks_exact(4).map(|s| [s[0], s[1], s[2], s[3]])
    }

    /// One name and no prefix: looked for in the enclosing scopes too.
    pub fn lone(&self) -> Option<Seg> {
        (!self.root && self.up == 0 && self.segs.len() == 4).then(|| self.segs().next()).flatten()
    }

    /// Everything but the last name, and that name.
    pub fn split_last(&self) -> Option<(Path<'a>, Seg)> {
        let last = self.segs().next_back()?;
        Some((Path { segs: &self.segs[..self.segs.len() - 4], ..*self }, last))
    }

    pub fn last(&self) -> Seg {
        self.segs().next_back().unwrap_or(*b"\\___")
    }
}

pub(crate) const fn starts_name(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'_' | b'\\' | b'^' | 0x2E | 0x2F)
}

impl<'a> Code<'a> {
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub fn peek(&self) -> Result<u8, Error> {
        self.rest.first().copied().ok_or(Error::Truncated)
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.rest.split_at_checked(n).ok_or(Error::Truncated)?;
        self.rest = tail;
        Ok(head)
    }

    pub fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    /// `bytes` little-endian bytes, at most eight.
    pub fn number(&mut self, bytes: usize) -> Result<u64, Error> {
        Ok(self.take(bytes)?.iter().rev().fold(0, |n, &b| n << 8 | u64::from(b)))
    }

    /// `0x5Bxx` for an extended one.
    pub fn opcode(&mut self) -> Result<u16, Error> {
        let b = self.byte()?;
        Ok(if b == 0x5B { 0x5B00 | u16::from(self.byte()?) } else { u16::from(b) })
    }

    /// A PkgLength. In a field list it counts bits.
    pub fn length(&mut self) -> Result<usize, Error> {
        let lead = self.byte()?;
        let more = usize::from(lead >> 6);
        if more == 0 {
            return Ok(usize::from(lead & 0x3F));
        }
        let mut n = usize::from(lead & 0xF);
        for i in 0..more {
            n |= usize::from(self.byte()?) << (4 + 8 * i);
        }
        Ok(n)
    }

    /// The contents of the object whose PkgLength is next. The length counts itself.
    pub fn package(&mut self) -> Result<Code<'a>, Error> {
        let whole = self.rest;
        let len = self.length()?;
        let used = whole.len() - self.rest.len();
        let (object, after) = whole.split_at_checked(len).ok_or(Error::Truncated)?;
        self.rest = after;
        Ok(Code { rest: object.get(used..).ok_or(Error::Truncated)? })
    }

    pub fn path(&mut self) -> Result<Path<'a>, Error> {
        let mut p = Path { root: false, up: 0, segs: &[] };
        if self.peek()? == b'\\' {
            self.byte()?;
            p.root = true;
        }
        while self.peek()? == b'^' {
            self.byte()?;
            p.up += 1;
        }
        let count = match self.peek()? {
            0x00 => {
                self.byte()?;
                0
            }
            0x2E => {
                self.byte()?;
                2
            }
            0x2F => {
                self.byte()?;
                usize::from(self.byte()?)
            }
            _ => 1,
        };
        p.segs = self.take(4 * count)?;
        let word = |b: &u8| matches!(*b, b'A'..=b'Z' | b'_' | b'0'..=b'9');
        if p.segs.chunks_exact(4).any(|s| s[0].is_ascii_digit() || !s.iter().all(word)) {
            return Err(Error::BadName);
        }
        Ok(p)
    }

    /// The bytes up to a zero, which is taken too.
    pub fn text(&mut self) -> Result<&'a [u8], Error> {
        let n = self.rest.iter().position(|&b| b == 0).ok_or(Error::Truncated)?;
        let s = self.take(n)?;
        self.byte()?;
        Ok(s)
    }
}
