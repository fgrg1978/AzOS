// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kconfig SHARED_SYSIMAGE: read SYSIMG.ELF from the running set, hash it,
//! and admit it only as the image this build sealed (`azos_sched::sysimage`).
//! A missing or refused file leaves no image: every client is refused then,
//! by name, and the static programs run.

use azos_arch::PAGE_SIZE;
use azos_sched::sysimage::SysImageFileRefusal;
use crate::*;

const PATH: &[u8] = b"/fat/SYSIMG.ELF";
/// The window ends where the program's first 2 MiB leaf span does: no file
/// past that and its header page is an image.
const MAX_FILE: usize = 0x20_0000 + PAGE_SIZE;

pub(crate) fn install_sysimage() {
    let Some(expected) = azos_caps::seccomp::sysimage_digest() else { return };
    match load(expected) {
        Ok(len) => kprintln!(
            "[SYSIMG] {} sealed: {} KiB, sha256 {:02x}{:02x}{:02x}{:02x}",
            core::str::from_utf8(PATH).unwrap_or("?"), len / 1024, expected[0], expected[1], expected[2], expected[3],
        ),
        Err(r) => azos_records::kwarn!("[SYSIMG] REFUSED: {}; its clients are refused", r),
    }
}

fn load(expected: [u8; 32]) -> Result<usize, SysImageFileRefusal> {
    let size = azos_fs::vfs_stat(PATH).map(|s| s.size as usize).ok_or(SysImageFileRefusal::Missing)?;
    if size == 0 || size > MAX_FILE {
        return Err(SysImageFileRefusal::Layout);
    }
    let pages = size.div_ceil(PAGE_SIZE);
    let pa = azos_mm::pmm::alloc_contiguous(pages).map_err(|_| SysImageFileRefusal::Missing)?;
    // SAFETY: a run of `pages` frames just allocated, reached through the
    // kernel's map of RAM and freed below before anything else sees it.
    let buf = unsafe { core::slice::from_raw_parts_mut(azos_mm::addr::phys_to_virt(pa.as_usize()) as *mut u8, size) };
    let res = match super::topology::read_whole(PATH, buf) {
        super::topology::FileRead::Read(n) if n == size => {
            let digest = azos_caps::seccomp::image_digest(buf);
            azos_sched::sysimage::admit(buf, &digest, Some(expected)).map(|f| f.len)
        }
        _ => Err(SysImageFileRefusal::Missing),
    };
    let _ = azos_mm::pmm::free_run(pa, pages);
    res
}
