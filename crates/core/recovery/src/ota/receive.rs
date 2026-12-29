// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_fs::vfs::{vfs_close, vfs_open, vfs_read, vfs_write, ScratchFds, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY};

use super::update::{IoErr, Source};
use super::Crc32State;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ReceiveError {
    Timeout,
    Disconnected,
}

/// Fill `remaining` from `recv` before `deadline`.
pub(super) fn receive_all(
    mut remaining: &mut [u8],
    deadline: u64,
    now: impl Fn() -> u64,
    mut recv: impl FnMut(&mut [u8]) -> i32,
    mut sleep: impl FnMut(),
) -> Result<(), ReceiveError> {
    while !remaining.is_empty() {
        if now() >= deadline {
            return Err(ReceiveError::Timeout);
        }
        let n = recv(remaining);
        if n < 0 {
            return Err(ReceiveError::Disconnected);
        }
        remaining = &mut remaining[n as usize..];
        if !remaining.is_empty() {
            sleep();
        }
    }
    Ok(())
}

/// A signed set while it comes in: its first bytes, already here, then each later one once and in order. `recv` fills what it is given.
pub(super) struct Arriving<'a, R> {
    len: u64,
    head: &'a [u8],
    at: u64,
    recv: R,
}

impl<'a, R: FnMut(&mut [u8]) -> Result<(), ReceiveError>> Arriving<'a, R> {
    pub(super) fn new(len: u64, head: &'a [u8], recv: R) -> Self {
        Arriving { len, head, at: head.len() as u64, recv }
    }
}

impl<R: FnMut(&mut [u8]) -> Result<(), ReceiveError>> Source for Arriving<'_, R> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, IoErr> {
        if let Some(here) = usize::try_from(off).ok().and_then(|off| self.head.get(off..)).filter(|here| !here.is_empty()) {
            let n = here.len().min(buf.len());
            buf[..n].copy_from_slice(&here[..n]);
            return Ok(n);
        }
        if off != self.at {
            return Err(IoErr::Io);
        }
        let n = (self.len.saturating_sub(off)).min(buf.len() as u64) as usize;
        (self.recv)(&mut buf[..n]).map_err(|_| IoErr::Io)?;
        self.at += n as u64;
        Ok(n)
    }
}

/// Copy `source` to `tmp_path` and return its size and CRC-32. `None`: it cannot be read, is empty or longer than `max`, `fits` says no
/// to its first bytes, or the copy failed; what is there of it is the caller's to remove.
pub(super) fn stage(source: &[u8], tmp_path: &[u8], max: usize, buf: &mut [u8], fits: impl FnOnce(&[u8]) -> bool) -> Option<(u32, u32)> {
    let mut src = ScratchFds::new();
    let src_fd = vfs_open(&mut src, source, O_RDONLY);
    if src_fd < 0 {
        return None;
    }
    let mut dst = ScratchFds::new();
    let dst_fd = vfs_open(&mut dst, tmp_path, O_WRONLY | O_CREAT | O_TRUNC);
    if dst_fd < 0 {
        vfs_close(&mut src, src_fd);
        return None;
    }
    let (mut crc, mut size, mut fits) = (Crc32State::new(), 0usize, Some(fits));
    let whole = loop {
        let got = vfs_read(&mut src, src_fd, buf.as_mut_ptr(), buf.len());
        if got <= 0 {
            break got == 0 && size != 0;
        }
        if fits.take().is_some_and(|fits| !fits(&buf[..got as usize])) {
            break false;
        }
        size += got as usize;
        if size > max || vfs_write(&mut dst, dst_fd, buf.as_ptr(), got as usize) != got {
            break false;
        }
        crc.update(&buf[..got as usize]);
    };
    vfs_close(&mut src, src_fd);
    let closed = vfs_close(&mut dst, dst_fd);
    if !whole || closed != 0 {
        return None;
    }
    Some((u32::try_from(size).ok()?, crc.finalize()))
}

/// FAT32 has no atomic rename: `O_TRUNC` frees the BIN's clusters before the copy ends. A failed copy leaves the TMP.
pub(super) fn promote(
    tmp_path: &[u8],
    bin_path: &[u8],
    expected_size: u32,
    expected_crc: u32,
    buf: &mut [u8],
    sync: impl FnOnce() -> bool,
) -> bool {
    let mut src = ScratchFds::new();
    let src_fd = vfs_open(&mut src, tmp_path, O_RDONLY);
    if src_fd < 0 {
        return false;
    }

    let mut dst = ScratchFds::new();
    let dst_fd = vfs_open(&mut dst, bin_path, O_WRONLY | O_CREAT | O_TRUNC);
    if dst_fd < 0 {
        vfs_close(&mut src, src_fd);
        return false;
    }

    let copied = loop {
        let got = vfs_read(&mut src, src_fd, buf.as_mut_ptr(), buf.len());
        if got <= 0 {
            break got == 0;
        }
        if vfs_write(&mut dst, dst_fd, buf.as_ptr(), got as usize) != got {
            break false;
        }
    };
    vfs_close(&mut src, src_fd);
    let closed = vfs_close(&mut dst, dst_fd);
    copied && closed == 0 && sync() && verify(bin_path, expected_size, expected_crc, buf)
}

fn verify(path: &[u8], size: u32, expected_crc: u32, buf: &mut [u8]) -> bool {
    let mut fds = ScratchFds::new();
    let fd = vfs_open(&mut fds, path, O_RDONLY);
    if fd < 0 {
        return false;
    }

    let mut crc = Crc32State::new();
    let mut remaining = size as usize;
    let valid = loop {
        let got = vfs_read(&mut fds, fd, buf.as_mut_ptr(), buf.len());
        if got <= 0 {
            break got == 0 && remaining == 0 && crc.finalize() == expected_crc;
        }
        let got = got as usize;
        if got > remaining {
            break false;
        }
        remaining -= got;
        crc.update(&buf[..got]);
    };
    vfs_close(&mut fds, fd);
    valid
}
