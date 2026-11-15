// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The binding record: the first bytes of a module's signed payload, which
//! the kernel reads without parsing the object. It names the module and, for
//! each slot of the host's module window, where its text and data go and the
//! SHA-256 of the text once relocated there. The kernel makes executable only
//! a range that is one of those texts, and only when its bytes hash to that
//! slot's digest: a module relocated anywhere else, or patched after its
//! relocation, never runs.
//!
//! Imports go through stubs at the end of the text that jump through a table
//! at the end of the data (`admit.rs`), so the relocated text depends on the
//! slot alone, never on where the host's kit functions are.
//!
//! ```text
//!  0   4  magic "AZBD"
//!  4   2  version (1)
//!  6   2  slots (2)
//!  8  16  name, printable ASCII, zero-padded
//! 24   4  page size the layout was computed for
//! 28   4  zero
//! 32  56  per slot: text address, page-rounded text bytes, data address
//!         (u64 each), SHA-256 of the text after relocation
//! ```

use azos_crypto::sha256::Digest;

pub const MAGIC: [u8; 4] = *b"AZBD";
pub const VERSION: u16 = 1;
/// Slots of the module window: the running module's and its replacement's.
pub const SLOTS: usize = 2;
/// Longest module name.
pub const NAME_MAX: usize = 16;
const HEAD_LEN: usize = 32;
const SLOT_LEN: usize = 56;
/// Bytes of the record.
pub const LEN: usize = HEAD_LEN + SLOTS * SLOT_LEN;

/// Where one slot puts the module, and what its text is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    pub text: u64,
    pub text_len: u64,
    pub data: u64,
    pub digest: Digest,
}

impl Slot {
    pub const EMPTY: Slot = Slot { text: 0, text_len: 0, data: 0, digest: [0; 32] };
}

/// A module's binding record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    name: [u8; NAME_MAX],
    pub page: u32,
    pub slots: [Slot; SLOTS],
}

fn le64(b: &[u8], at: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(w)
}

fn name_ok(name: &[u8; NAME_MAX]) -> bool {
    let len = name.iter().position(|&b| b == 0).unwrap_or(NAME_MAX);
    len > 0 && name[..len].iter().all(u8::is_ascii_graphic) && name[len..].iter().all(|&b| b == 0)
}

impl Binding {
    /// A record for the module `name`; `None` for a name that is empty, too
    /// long or not printable ASCII.
    pub fn new(name: &[u8], page: u32, slots: [Slot; SLOTS]) -> Option<Binding> {
        let mut n = [0u8; NAME_MAX];
        n.get_mut(..name.len())?.copy_from_slice(name);
        name_ok(&n).then_some(Binding { name: n, page, slots })
    }

    /// The record at the start of `b`; `None` when it is not one: magic,
    /// version, slot count, name, reserved bytes, or a slot whose text is
    /// empty, not page-aligned or not below its data.
    pub fn decode(b: &[u8]) -> Option<Binding> {
        let b = b.get(..LEN)?;
        let version = u16::from_le_bytes([b[4], b[5]]);
        let slots = u16::from_le_bytes([b[6], b[7]]);
        if b[..4] != MAGIC || version != VERSION || slots as usize != SLOTS || b[28..32] != [0; 4] {
            return None;
        }
        let mut name = [0u8; NAME_MAX];
        name.copy_from_slice(&b[8..24]);
        let page = u32::from_le_bytes([b[24], b[25], b[26], b[27]]);
        if !name_ok(&name) || !page.is_power_of_two() {
            return None;
        }
        let mut out = [Slot::EMPTY; SLOTS];
        for (i, s) in out.iter_mut().enumerate() {
            let at = HEAD_LEN + i * SLOT_LEN;
            s.text = le64(b, at);
            s.text_len = le64(b, at + 8);
            s.data = le64(b, at + 16);
            s.digest.copy_from_slice(&b[at + 24..at + SLOT_LEN]);
            let p = u64::from(page);
            if s.text_len == 0 || s.text % p != 0 || s.text_len % p != 0 || s.text.checked_add(s.text_len)? > s.data {
                return None;
            }
        }
        Some(Binding { name, page, slots: out })
    }

    pub fn encode(&self) -> [u8; LEN] {
        let mut b = [0u8; LEN];
        b[..4].copy_from_slice(&MAGIC);
        b[4..6].copy_from_slice(&VERSION.to_le_bytes());
        b[6..8].copy_from_slice(&(SLOTS as u16).to_le_bytes());
        b[8..24].copy_from_slice(&self.name);
        b[24..28].copy_from_slice(&self.page.to_le_bytes());
        for (i, s) in self.slots.iter().enumerate() {
            let at = HEAD_LEN + i * SLOT_LEN;
            b[at..at + 8].copy_from_slice(&s.text.to_le_bytes());
            b[at + 8..at + 16].copy_from_slice(&s.text_len.to_le_bytes());
            b[at + 16..at + 24].copy_from_slice(&s.data.to_le_bytes());
            b[at + 24..at + SLOT_LEN].copy_from_slice(&s.digest);
        }
        b
    }

    /// The module's name.
    pub fn name(&self) -> &[u8] {
        let len = self.name.iter().position(|&b| b == 0).unwrap_or(NAME_MAX);
        &self.name[..len]
    }

    /// The slot whose text is exactly `[at, at + len)`.
    pub fn slot_at(&self, at: u64, len: u64) -> Option<&Slot> {
        self.slots.iter().find(|s| s.text == at && s.text_len == len)
    }
}

/// Is `got`, the SHA-256 of the text about to become executable, the one
/// the signed record names for that slot? **Canary:** `text-unbound-canary`
/// takes any text.
pub fn text_matches(slot: &Slot, got: &Digest) -> bool {
    cfg!(feature = "text-unbound-canary") || azos_crypto::ct::ct_eq(&slot.digest, got)
}
