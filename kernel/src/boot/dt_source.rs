// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whose device tree this boot runs on (Kconfig `DTB_SOURCE`): the firmware's, or the image's with the firmware's bounded facts.

use azos_records::{kprintln, kwarn};
use azos_topology::parser::DtbSource;
use core::sync::atomic::{AtomicU8, Ordering};

const NONE: u8 = 0;
const FIRMWARE: u8 = 1;
const IMAGE: u8 = 2;
static SOURCE: AtomicU8 = AtomicU8::new(NONE);

/// Where the tree of this boot came from, `None` without one.
pub(crate) fn in_use() -> Option<DtbSource> {
    match SOURCE.load(Ordering::Relaxed) {
        FIRMWARE => Some(DtbSource::Firmware),
        IMAGE => Some(DtbSource::Image),
        _ => None,
    }
}

#[cfg(feature = "dtb-from-image")]
mod image {
    use azos_dtb::dt_image::{merge, MergeFault, Merged, MERGE_ROOM};
    use core::cell::UnsafeCell;

    static TREE: &[u8] = include_bytes!(env!("AZOS_IMAGE_DTB"));

    #[repr(C, align(8))]
    struct Joined(UnsafeCell<[u8; include_bytes!(env!("AZOS_IMAGE_DTB")).len() + MERGE_ROOM]>);
    // SAFETY: written once by `join`, on the boot CPU before any other runs, and only read after it.
    unsafe impl Sync for Joined {}
    static JOINED: Joined = Joined(UnsafeCell::new([0; include_bytes!(env!("AZOS_IMAGE_DTB")).len() + MERGE_ROOM]));

    /// Where the image's own tree is.
    pub(super) fn alone() -> usize {
        azos_mm::addr::virt_to_phys(TREE.as_ptr() as usize)
    }

    /// The physical address of the joined tree.
    pub(super) fn join(fw_table: usize) -> Result<(usize, Merged), MergeFault> {
        // SAFETY: the firmware's pointer, which nothing else reads or writes this early; the header bounds the rest.
        let firmware = unsafe { azos_dtb::dtb_blob_mut(fw_table as *mut u8) }.ok_or(MergeFault::Firmware)?;
        // SAFETY: called once, by the boot CPU.
        let out = unsafe { &mut *JOINED.0.get() };
        let done = merge(TREE, firmware, azos_arch::PAGE_SIZE as u64, out)?;
        Ok((azos_mm::addr::virt_to_phys(JOINED.0.get() as usize), done))
    }
}

#[cfg(feature = "dtb-from-image")]
static OUTCOME: azos_sync::SpinLock<Option<Result<azos_dtb::dt_image::Merged, azos_dtb::dt_image::MergeFault>>> = azos_sync::SpinLock::new(None);

/// The table the boot reads from here on. First thing of the boot CPU, before the console: [`report`] says what happened.
/// When the firmware's facts do not go with the image's tree, that tree alone: enough to find the console, on which [`report`]
/// stops the boot.
pub(super) fn select(fw_table: usize) -> usize {
    if !cfg!(feature = "fw-device-tree") {
        return fw_table;
    }
    #[cfg(feature = "dtb-from-image")]
    {
        let joined = image::join(fw_table);
        *OUTCOME.lock() = Some(joined.map(|(_, done)| done));
        SOURCE.store(IMAGE, Ordering::Relaxed);
        joined.map_or_else(|_| image::alone(), |(pa, _)| pa)
    }
    #[cfg(not(feature = "dtb-from-image"))]
    {
        // SAFETY: a null or foreign table is refused by its magic.
        if unsafe { azos_dtb::dtb_probe(fw_table as *const u8) }.is_some() {
            SOURCE.store(FIRMWARE, Ordering::Relaxed);
        }
        fw_table
    }
}

/// Once the console and the records are up: the source, the digest of the hardware the tree describes, and a warning when the
/// firmware is trusted above the General posture. A firmware whose facts do not go with the image's tree stops the boot here.
pub(super) fn report(fw_table: usize) {
    use azos_crypto::measure::{digest_prefix, DEVICE_TREE_RECORD};
    use azos_decision::{record, Rule, Verdict};
    #[cfg(feature = "dtb-from-image")]
    match *OUTCOME.lock() {
        Some(Ok(done)) => kprintln!(
            "[DTB] the image's tree ({} bytes): {} CPU(s) absent, {} not in it, {} MAC(s) from the firmware",
            done.len, done.absent_cpus, done.unknown_cpus, done.macs),
        Some(Err(why)) => {
            record(Rule::MeasuredBoot, Verdict::Refuse, 0, [DEVICE_TREE_RECORD, 0, why as u64]);
            azos_records::kerr!("[DTB] FAILED: what the firmware says of RAM or CPUs does not go with the image's tree: {:?}", why);
            super::early::halt();
        }
        None => {}
    }
    let Some(source) = in_use() else { return };
    let mut hash = azos_crypto::sha256::Sha256::new();
    // SAFETY: the tree `select` chose, whose header it read.
    let tree = unsafe { azos_dtb::dtb_blob(fw_table as *const u8) };
    if tree.and_then(|t| azos_dtb::dt_image::identity(t, &mut |piece| hash.update(piece))).is_none() {
        kwarn!("[DTB] the {} tree is damaged: no digest of it", source.word());
        return;
    }
    let digest = digest_prefix(&hash.finalize());
    kprintln!("[DTB] source {}, hardware {:016x}", source.word(), digest);
    record(Rule::MeasuredBoot, Verdict::Admit, 0, [DEVICE_TREE_RECORD, digest, u64::from(source == DtbSource::Image)]);
    if source == DtbSource::Firmware && azos_limits::DTB_FIRMWARE_TRUST_TOLD {
        kwarn!("[DTB] this security posture runs on the firmware's device tree: it decides the devices, their lines and their \
                voltage limits (Kconfig DTB_FROM_IMAGE with DTB_IMAGE_FILE)");
    }
}
