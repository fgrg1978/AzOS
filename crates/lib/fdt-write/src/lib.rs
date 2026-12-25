// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A flattened device tree (devicetree specification v0.4) written into the caller's buffer, with no allocation.
//! A tree that does not fit is no tree, never a short one.
#![no_std]
#![forbid(unsafe_code)]

use core::fmt::Write;

const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_END: u32 = 9;
const HEADER: usize = 40;
/// The memory reservation block: its terminating entry only.
const RSVMAP: usize = 16;
const STRINGS: usize = 1024;

/// A node name or a path, 64 bytes at most: longer is an error of `write!`.
pub struct Name {
    b: [u8; 64],
    n: usize,
}

impl Name {
    pub fn new() -> Name {
        Name { b: [0; 64], n: 0 }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.b[..self.n]
    }
}

impl Write for Name {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.n + s.len();
        if end > self.b.len() {
            return Err(core::fmt::Error);
        }
        self.b[self.n..end].copy_from_slice(s.as_bytes());
        self.n = end;
        Ok(())
    }
}

/// `prefix@addr`.
pub fn unit(prefix: &str, addr: u64) -> Name {
    let mut n = Name::new();
    // Cannot overflow 64 bytes: the prefixes are short and the address has 16 digits.
    let _ = write!(n, "{prefix}@{addr:x}");
    n
}

/// A tree in the making. What does not fit is remembered, and [`Fdt::finish`] gives nothing.
pub struct Fdt<'a> {
    out: &'a mut [u8],
    at: usize,
    strs: [u8; STRINGS],
    nstr: usize,
    full: bool,
}

impl<'a> Fdt<'a> {
    pub fn new(out: &'a mut [u8]) -> Fdt<'a> {
        Fdt { out, at: HEADER + RSVMAP, strs: [0; STRINGS], nstr: 0, full: false }
    }

    fn put(&mut self, bytes: &[u8]) {
        match self.at.checked_add(bytes.len()).filter(|&e| e <= self.out.len()) {
            Some(end) => {
                self.out[self.at..end].copy_from_slice(bytes);
                self.at = end;
            }
            None => self.full = true,
        }
    }

    fn pad(&mut self) {
        while self.at % 4 != 0 && !self.full {
            self.put(&[0]);
        }
    }

    fn token(&mut self, t: u32) {
        self.put(&t.to_be_bytes());
    }

    pub fn begin(&mut self, name: &[u8]) {
        self.token(FDT_BEGIN_NODE);
        self.put(name);
        self.put(&[0]);
        self.pad();
    }

    pub fn end(&mut self) {
        self.token(FDT_END_NODE);
    }

    /// Offset of `name` in the strings block, adding it if it is new.
    fn string(&mut self, name: &str) -> u32 {
        let name = name.as_bytes();
        let mut at = 0;
        while at < self.nstr {
            let len = self.strs[at..self.nstr].iter().position(|&c| c == 0).unwrap_or(0);
            if &self.strs[at..at + len] == name {
                return at as u32;
            }
            at += len + 1;
        }
        let end = self.nstr + name.len() + 1;
        if end > STRINGS {
            self.full = true;
            return 0;
        }
        self.strs[self.nstr..end - 1].copy_from_slice(name);
        self.strs[end - 1] = 0;
        let off = self.nstr;
        self.nstr = end;
        off as u32
    }

    pub fn prop(&mut self, name: &str, data: &[u8]) {
        let off = self.string(name);
        self.token(FDT_PROP);
        self.put(&(data.len() as u32).to_be_bytes());
        self.put(&off.to_be_bytes());
        self.put(data);
        self.pad();
    }

    pub fn flag(&mut self, name: &str) {
        self.prop(name, &[]);
    }

    pub fn u32(&mut self, name: &str, v: u32) {
        self.prop(name, &v.to_be_bytes());
    }

    /// A NUL-terminated string (`strs` several: a string list).
    pub fn strings(&mut self, name: &str, strs: &[&[u8]]) {
        let off = self.string(name);
        let len: usize = strs.iter().map(|s| s.len() + 1).sum();
        self.token(FDT_PROP);
        self.put(&(len as u32).to_be_bytes());
        self.put(&off.to_be_bytes());
        for s in strs {
            self.put(s);
            self.put(&[0]);
        }
        self.pad();
    }

    pub fn str(&mut self, name: &str, s: &[u8]) {
        self.strings(name, &[s]);
    }

    /// A list of 32-bit cells.
    pub fn cells(&mut self, name: &str, cells: &[u32]) {
        self.cells_from(name, cells.len(), cells.iter().copied());
    }

    /// `count` cells taken from `cells` one at a time; fewer than `count` is a tree that does not fit.
    pub fn cells_from(&mut self, name: &str, count: usize, cells: impl Iterator<Item = u32>) {
        let off = self.string(name);
        self.token(FDT_PROP);
        self.put(&(count as u32 * 4).to_be_bytes());
        self.put(&off.to_be_bytes());
        let mut left = count;
        for c in cells.take(count) {
            if self.full {
                return;
            }
            self.put(&c.to_be_bytes());
            left -= 1;
        }
        self.full |= left != 0;
    }

    /// `reg` of a parent with two address and two size cells.
    pub fn reg(&mut self, base: u64, len: u64) {
        self.cells("reg", &[(base >> 32) as u32, base as u32, (len >> 32) as u32, len as u32]);
    }

    /// Header, empty reservation block, then the strings. The tree's size, `None` when it did not fit.
    pub fn finish(mut self) -> Option<usize> {
        self.token(FDT_END);
        let off_strings = self.at;
        let nstr = self.nstr;
        let strs = self.strs;
        self.put(&strs[..nstr]);
        self.pad();
        if self.full {
            return None;
        }
        let total = self.at;
        let o = &mut *self.out;
        o[..HEADER + RSVMAP].fill(0);
        let header = [
            FDT_MAGIC,
            total as u32,
            (HEADER + RSVMAP) as u32,
            off_strings as u32,
            HEADER as u32,
            17, // version
            16, // last compatible version
            0,  // boot cpu
            nstr as u32,
            (off_strings - HEADER - RSVMAP) as u32,
        ];
        for (i, w) in header.iter().enumerate() {
            o[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        Some(total)
    }
}
