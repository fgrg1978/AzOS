// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Read `SYSIMG.ELF` and `STDIMG.ELF`, hash each, and admit it only as the image this build sealed. A missing or refused file leaves that image out: its clients are refused by name and every other program runs.
//! Every outcome is a `Rule::BootChain` record, subject [`STAGE`]: the first 8 bytes of the file's SHA-256 (0 if it did not read), the first 8 of the sealed digest, and [`reason`] (0 when admitted). A refusal is `Refuse`, so it reaches the durable sink.

use azos_arch::PAGE_SIZE;
use azos_decision::numbers::BootStage;
use azos_decision::Verdict;
use azos_sched::sysimage::{SysImageFileRefusal, SYSIMAGES};
use crate::*;

/// In the order of `azos_caps::seccomp::sysimage_digests`.
const PATHS: [&str; SYSIMAGES] = ["/fat/SYSIMG.ELF", "/fat/STDIMG.ELF"];
/// A window is under 2 MiB, after a header page. Its relocation table names at most each of its words, 63 to an entry.
const MAX_FILE: usize = 0x20_0000 + PAGE_SIZE + 0x20_0000 / 63 + 16;
/// The boot-chain stage a system-image record names (CPU microcode is 6).
pub(crate) const STAGE: u32 = BootStage::SystemImage as u32;

fn reason(r: SysImageFileRefusal) -> u64 {
    match r {
        SysImageFileRefusal::NotBuilt => 1,
        SysImageFileRefusal::Missing => 2,
        SysImageFileRefusal::Digest => 3,
        SysImageFileRefusal::Layout => 4,
        SysImageFileRefusal::Reloc => 5,
        SysImageFileRefusal::Place => 6,
    }
}

fn head(d: &[u8; 32]) -> u64 {
    u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

pub(crate) fn install_sysimage() {
    if canary!("sysimage-place-fixed") {
        azos_sched::aslr_draw::CANARY_SYSIMAGE_PLACE_FIXED.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    if canary!("sysimage-calls-writable") {
        azos_sched::sysimage::CANARY_CALLS_WRITABLE.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    let sealed: [Option<[u8; 32]>; SYSIMAGES] = azos_caps::seccomp::sysimage_digests();
    for (which, expected) in sealed.into_iter().enumerate() {
        if let Some(expected) = expected {
            install(which, expected);
        }
    }
}

fn install(which: usize, expected: [u8; 32]) {
    let path = PATHS[which];
    let (res, got) = load(which, expected);
    match res {
        Ok((len, at)) => {
            azos_decision::numbers::record_boot_stage(Verdict::Admit, BootStage::SystemImage, [head(&got), head(&expected), 0]);
            kprintln!(
                "[SYSIMG] {} sealed: {} KiB, sha256 {:02x}{:02x}{:02x}{:02x}",
                path, len / 1024, expected[0], expected[1], expected[2], expected[3],
            );
            if azos_limits::KASLR_PRINT_SLIDE {
                kprintln!("[SYSIMG] {} placed at {:#x}", path, at);
            }
        }
        Err(r) => {
            azos_records::kwarn!("[SYSIMG] {} REFUSED: {}; its clients are refused", path, r);
            // Runtime canary `sysimage-unrecorded`: the refusal leaves no record.
            let receipt = if canary!("sysimage-unrecorded") {
                0
            } else {
                azos_decision::numbers::record_boot_stage(Verdict::Refuse, BootStage::SystemImage, [head(&got), head(&expected), reason(r)])
            };
            if receipt != 0 {
                kprintln!("[SYSIMG] refusal recorded (BootChain stage {}, receipt {})", STAGE, receipt);
            } else {
                azos_records::kerr!("[SYSIMG] refusal NOT recorded: this line is the only record");
            }
        }
    }
}

/// The window's length and place, or the refusal, and the file's SHA-256 (zeros when it did not read).
fn load(which: usize, expected: [u8; 32]) -> (Result<(usize, usize), SysImageFileRefusal>, [u8; 32]) {
    let path = PATHS[which].as_bytes();
    let Some(size) = azos_fs::vfs_stat(path).map(|s| s.size as usize) else {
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
    let res = match azos_fs::vfs_read_whole(path, buf, usize::MAX, &mut |_| {}) {
        super::topology::FileRead::Read(n) if n == size => {
            digest = azos_caps::seccomp::image_digest(buf);
            azos_sched::sysimage::admit(which, buf, &digest, Some(expected))
        }
        _ => Err(SysImageFileRefusal::Missing),
    };
    azos_mm::pmm::free_run(pa, pages);
    (res, digest)
}
