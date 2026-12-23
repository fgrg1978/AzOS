// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Earlier faults a crash entry names, so a later panic is read with them (Linux taint flags).

use core::fmt::{self, Write};

struct Cursor<'a> {
    out: &'a mut [u8],
    len: usize,
}

impl Write for Cursor<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        self.out.get_mut(self.len..end).ok_or(fmt::Error)?.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// ` taint=pmm-bad-free:<count>[@<offset>]` from the refused-free count and, when the build lets a crash entry name it, the offset of
/// the last one in managed RAM, or nothing when no free was refused. Returns the bytes written to `out`: 0 when the whole field does not fit.
pub fn pmm_bad_free(out: &mut [u8], (refused, offset): (usize, Option<u64>)) -> usize {
    if refused == 0 {
        return 0;
    }
    let mut c = Cursor { out, len: 0 };
    let written = match offset {
        Some(at) => write!(c, " taint=pmm-bad-free:{refused}@{at:#x}"),
        None => write!(c, " taint=pmm-bad-free:{refused}"),
    };
    match written {
        Ok(()) => c.len,
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::pmm_bad_free;

    fn field(bad: (usize, Option<u64>), room: usize) -> Vec<u8> {
        let mut out = vec![0u8; room];
        let n = pmm_bad_free(&mut out, bad);
        out.truncate(n);
        out
    }

    #[test]
    fn no_refused_free_adds_nothing() {
        assert!(field((0, None), 64).is_empty());
        assert!(field((0, Some(0x20_0000)), 64).is_empty());
    }

    #[test]
    fn a_refused_free_is_counted() {
        assert_eq!(field((1, Some(0x20_0000)), 64), b" taint=pmm-bad-free:1@0x200000");
        assert_eq!(field((37, Some(0xf000)), 64), b" taint=pmm-bad-free:37@0xf000");
        assert_eq!(
            field((usize::MAX, Some(u64::MAX)), 64),
            format!(" taint=pmm-bad-free:{}@{:#x}", usize::MAX, u64::MAX).into_bytes()
        );
    }

    #[test]
    fn a_withheld_offset_names_none() {
        assert_eq!(field((3, None), 64), b" taint=pmm-bad-free:3");
    }

    #[test]
    fn no_room_drops_the_field() {
        let whole = b" taint=pmm-bad-free:1@0x200000";
        assert_eq!(field((1, Some(0x20_0000)), whole.len()), whole);
        assert!(field((1, Some(0x20_0000)), whole.len() - 1).is_empty());
        assert!(field((1, Some(0x20_0000)), 0).is_empty());
        assert!(field((1, None), " taint=pmm-bad-free:1".len() - 1).is_empty());
    }
}
