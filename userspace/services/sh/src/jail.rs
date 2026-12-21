// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The shell lends `DIR` as `Role::Dir`, read-only unless write was asked.
//! That directory is the child's libsys root, so absolute paths resolve under it.

use azos_abi::cap::CapPerms;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Jail<'a> {
    /// Directory as typed. Not resolved yet; still relative to the shell's place.
    pub dir: &'a [u8],
    pub rights: CapPerms,
    /// Words that belong to `jail` itself. The command starts at this index.
    pub skip: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JailError {
    NoDir,
    NoCommand,
    BadOption,
}

impl JailError {
    pub fn message(self) -> &'static [u8] {
        match self {
            JailError::NoDir => b"usage: jail [-w] DIR command [args]",
            JailError::NoCommand => b"no command to run in the directory",
            JailError::BadOption => b"only -w is an option",
        }
    }
}

/// Word 0 is `jail` and is not inspected here. Rights start at `READ`; `-w` adds `WRITE`.
/// Canary `jail-writable-canary`: always both.
pub fn split<'a>(words: &[&'a [u8]]) -> Result<Jail<'a>, JailError> {
    let mut at = 1;
    let mut rights = CapPerms::READ;
    if words.get(at) == Some(&&b"-w"[..]) {
        rights = CapPerms::RW;
        at += 1;
    } else if words.get(at).is_some_and(|w| w.first() == Some(&b'-') && w.len() > 1) {
        return Err(JailError::BadOption);
    }
    if cfg!(feature = "jail-writable-canary") {
        rights = CapPerms::RW;
    }
    let dir = *words.get(at).ok_or(JailError::NoDir)?;
    if words.len() <= at + 1 {
        return Err(JailError::NoCommand);
    }
    Ok(Jail { dir, rights, skip: at + 1 })
}
