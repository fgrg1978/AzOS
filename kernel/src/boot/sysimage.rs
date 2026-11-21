// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kconfig SHARED_SYSIMAGE: read SYSIMG.ELF from the running set, hash it,
//! and admit it only as the image this build sealed (`azos_sched::sysimage`).
//! A missing or refused file leaves no image: every client is refused then,
//! by name, and the static programs run (the component manager is always
//! one of them).
//!
//! # The record
//!
//! Every outcome is a `Rule::BootChain` record, subject [`STAGE`] (the sealed
//! system image): the first 8 bytes of the file's SHA-256 (0 when it did not
//! read), the first 8 bytes of the one the build sealed, and the refusal
//! ([`reason`]; 0 when admitted). A refusal is `Refuse`, so it reaches the
//! durable sink.

use azos_arch::PAGE_SIZE;
use azos_decision::{Rule, Verdict};
use azos_sched::sysimage::SysImageFileRefusal;
use crate::*;

const PATH: &[u8] = b"/fat/SYSIMG.ELF";
/// The window ends where the program's first 2 MiB leaf span does: no file
/// past that and its header page is an image.
const MAX_FILE: usize = 0x20_0000 + PAGE_SIZE;
/// The boot-chain stage a system-image record names (CPU microcode is 6).
pub(crate) const STAGE: u32 = 7;

fn reason(r: SysImageFileRefusal) -> u64 {
    match r {
        SysImageFileRefusal::NotBuilt => 1,
        SysImageFileRefusal::Missing => 2,
        SysImageFileRefusal::Digest => 3,
        SysImageFileRefusal::Layout => 4,
    }
}

fn head(d: &[u8; 32]) -> u64 {
    u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

pub(crate) fn install_sysimage() {
    let Some(expected) = azos_caps::seccomp::sysimage_digest() else { return };
    let (res, got) = load(expected);
    match res {
        Ok(len) => {
            azos_decision::record(Rule::BootChain, Verdict::Admit, STAGE, [head(&got), head(&expected), 0]);
            kprintln!(
                "[SYSIMG] {} sealed: {} KiB, sha256 {:02x}{:02x}{:02x}{:02x}",
                core::str::from_utf8(PATH).unwrap_or("?"), len / 1024, expected[0], expected[1], expected[2], expected[3],
            );
        }
        Err(r) => {
            azos_records::kwarn!("[SYSIMG] REFUSED: {}; its clients are refused", r);
            // Runtime canary `sysimage-unrecorded`: the refusal leaves no record.
            let receipt = if canary!("sysimage-unrecorded") {
                0
            } else {
                azos_decision::record_receipt(Rule::BootChain, Verdict::Refuse, STAGE, [head(&got), head(&expected), reason(r)])
            };
            if receipt != 0 {
                kprintln!("[SYSIMG] refusal recorded (BootChain stage {}, receipt {})", STAGE, receipt);
            } else {
                azos_records::kerr!("[SYSIMG] refusal NOT recorded: this line is the only record");
            }
        }
    }
}

/// The outcome and the file's SHA-256 (zeros when it did not read).
fn load(expected: [u8; 32]) -> (Result<usize, SysImageFileRefusal>, [u8; 32]) {
    let Some(size) = azos_fs::vfs_stat(PATH).map(|s| s.size as usize) else {
        return (Err(SysImageFileRefusal::Missing), [0; 32]);
    };
    if size == 0 || size > MAX_FILE {
        return (Err(SysImageFileRefusal::Layout), [0; 32]);
    }
    let pages = size.div_ceil(PAGE_SIZE);
    let Ok(pa) = azos_mm::pmm::alloc_contiguous(pages) else { return (Err(SysImageFileRefusal::Missing), [0; 32]) };
    // SAFETY: a run of `pages` frames just allocated, reached through the
    // kernel's map of RAM and freed below before anything else sees it.
    let buf = unsafe { core::slice::from_raw_parts_mut(azos_mm::addr::phys_to_virt(pa.as_usize()) as *mut u8, size) };
    let mut digest = [0u8; 32];
    let res = match super::topology::read_whole(PATH, buf) {
        super::topology::FileRead::Read(n) if n == size => {
            digest = azos_caps::seccomp::image_digest(buf);
            azos_sched::sysimage::admit(buf, &digest, Some(expected)).map(|f| f.len)
        }
        _ => Err(SysImageFileRefusal::Missing),
    };
    let _ = azos_mm::pmm::free_run(pa, pages);
    (res, digest)
}
