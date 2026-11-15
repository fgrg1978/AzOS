// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `jail [-w] DIR command args...`: run a command with only the subdirectory
//! `DIR` as its root. The shell mints a `Cap<Dir>` for `DIR` with the rights
//! the command needs (`READ`, and `WRITE` with `-w`) and lends it as
//! `Role::Dir`; the command's libsys root is that directory, so its absolute
//! names are beneath it and nothing above is reachable.
//!
//! Pure: [`split`] reads the words of the stage. The mint and the lend are the
//! shell's.

use azos_abi::cap::CapPerms;

/// What the words of a `jail` stage ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Jail<'a> {
    /// The directory, as typed (resolved against the shell's place).
    pub dir: &'a [u8],
    /// The rights of the minted handle.
    pub rights: CapPerms,
    /// How many leading words are `jail`'s own: the command is the next.
    pub skip: usize,
}

/// Why a `jail` stage is refused before anything is minted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JailError {
    /// No directory named.
    NoDir,
    /// No command after the directory.
    NoCommand,
    /// An option `jail` does not have.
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

/// The words of a stage whose first word is `jail`. The default is `READ`
/// alone: the least the command can be given, and `-w` adds `WRITE`.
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
