// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `limit --mem SIZE command [args]`: the shell holds the command's Domain to SIZE of memory through the handle its
//! spawn gave (`DOMAIN_NARROW`). The kernel refuses a limit above the one the command's row already has.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    /// The page limit, in pages of the running kernel's size: SIZE rounded up to whole pages.
    pub pages: u32,
    /// Words that belong to `limit` itself. The command starts at this index.
    pub skip: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitError {
    Usage,
    BadSize,
    NoCommand,
}

impl LimitError {
    pub fn message(self) -> &'static [u8] {
        match self {
            LimitError::Usage => b"usage: limit --mem SIZE command [args]",
            LimitError::BadSize => b"SIZE is a number of bytes with K, M or G, more than 0",
            LimitError::NoCommand => b"no command to hold to the limit",
        }
    }
}

/// Word 0 is `limit` and is not inspected here. `page_size` is the running kernel's.
pub fn split(words: &[&[u8]], page_size: usize) -> Result<Limit, LimitError> {
    if words.get(1) != Some(&&b"--mem"[..]) {
        return Err(LimitError::Usage);
    }
    let size = *words.get(2).ok_or(LimitError::Usage)?;
    let bytes = azos_coreutils::util::size_bytes(size).ok_or(LimitError::BadSize)?;
    let pages = u32::try_from(bytes.div_ceil(page_size as u64)).map_err(|_| LimitError::BadSize)?;
    if words.len() <= 3 {
        return Err(LimitError::NoCommand);
    }
    Ok(Limit { pages, skip: 3 })
}
