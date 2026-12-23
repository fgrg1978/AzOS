// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The log store's volume over the directory the program's row grants. `audref` includes this file.

use azos_libsys as sys;
use azos_logstore::store::Vol;
use sys::targets::Dir;
use sys::CapRef;

/// Opens stay under `root`, the tree the row may write.
pub struct SysVol {
    pub root: CapRef<'static, Dir>,
}

impl SysVol {
    fn path(name: &[u8]) -> ([u8; 32], usize) {
        let mut p = [0u8; 32];
        p[..name.len()].copy_from_slice(name);
        (p, name.len())
    }
}

impl Vol for SysVol {
    fn read_file(&mut self, name: &[u8], f: &mut dyn FnMut(&[u8])) -> Result<bool, ()> {
        let (p, n) = Self::path(name);
        let file = match sys::fs::open_at(self.root, &p[..n], sys::OpenFlags::READ) {
            Ok(file) => file,
            Err(sys::call_error::FsError::NotFound) => return Ok(false),
            Err(_) => return Err(()),
        };
        let (mut at, mut buf) = (0, [0u8; 512]);
        loop {
            match sys::fs::read_next(file.as_ref(), &mut at, &mut buf).map_err(|_| ())? {
                0 => return Ok(true),
                r => f(&buf[..r]),
            }
        }
    }

    fn append(&mut self, name: &[u8], truncate: bool, data: &[u8]) -> bool {
        let (p, n) = Self::path(name);
        let adds = sys::OpenFlags::WRITE | sys::OpenFlags::CREATE | sys::OpenFlags::APPEND;
        let flags = if truncate { adds | sys::OpenFlags::TRUNCATE } else { adds };
        let Ok(file) = sys::fs::open_at(self.root, &p[..n], flags) else {
            return false;
        };
        let mut done = 0;
        while done < data.len() {
            match sys::fs::append(file.as_ref(), &data[done..]) {
                Ok(r @ 1..) => done += r,
                _ => return false,
            }
        }
        sys::fs::fsync(file.as_ref()).is_ok()
    }
}
