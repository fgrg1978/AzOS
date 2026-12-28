// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whose device tree this boot runs on (Kconfig `DTB_SOURCE`): the firmware's, or the image's with the firmware's bounded facts.

use azos_arch_api::BootPartition;
use azos_dtb::{Damage, Dtb};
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
    use super::{BootPartition, Damage, Dtb};
    use azos_common::cell::TryCell;
    use azos_dtb::dt_image::{boot_disk, merge, MergeFault, Merged, MERGE_ROOM};

    static TREE: &[u8] = include_bytes!(env!("AZOS_IMAGE_DTB"));

    #[repr(C, align(8))]
    struct Joined([u8; include_bytes!(env!("AZOS_IMAGE_DTB")).len() + MERGE_ROOM]);
    /// Held for good once a merge fills it: the boot reads the joined tree by its address from then on.
    static JOINED: TryCell<Joined> = TryCell::new(Joined([0; include_bytes!(env!("AZOS_IMAGE_DTB")).len() + MERGE_ROOM]));

    pub(super) fn image() -> Result<Dtb<'static>, Damage> {
        azos_dtb::check(TREE)
    }

    pub(super) fn join(image: Dtb<'_>, firmware: &mut azos_dtb::DtbMut<'_>) -> Result<(Dtb<'static>, Merged, Option<BootPartition>), MergeFault> {
        let disk = boot_disk(firmware.tree()).and_then(BootPartition::handed);
        let mut out = JOINED.try_lock().ok_or(MergeFault::Room)?;
        let done = merge(image, firmware, azos_arch::PAGE_SIZE as u64, &mut out.0)?;
        // SAFETY: keep permanently holds this static buffer, so it remains immutable.
        let kept = unsafe { out.keep().as_ref() };
        let joined = azos_dtb::check(&kept.0[..done.len]).map_err(|_| MergeFault::Image)?;
        Ok((joined, done, disk))
    }
}

#[cfg(feature = "dtb-from-image")]
static OUTCOME: azos_sync::SpinLock<Option<Result<azos_dtb::dt_image::Merged, azos_dtb::dt_image::MergeFault>>> = azos_sync::SpinLock::new(None);

/// The table the boot reads from here on, and the disk the loader was read from, if the firmware's table names one. First thing of the boot CPU, before the console: [`report`] says what happened.
/// When the firmware's facts do not go with the image's tree, that tree alone: enough to find the console, on which [`report`]
/// stops the boot.
/// # Safety
/// The boot CPU owns the firmware mapping described by `dt_handoff::firmware`.
/// Image merging additionally requires exclusive writable firmware storage.
/// Early handles must retire before the mapping is released or its seed erased.
pub(super) unsafe fn select(fw_table: usize) -> (usize, Result<Dtb<'static>, Damage>, Option<BootPartition>) {
    if !cfg!(feature = "fw-device-tree") {
        return (fw_table, Err(Damage::Magic), None);
    }
    let prechecked = super::dt_handoff::take_prechecked(fw_table);
    let bytes = || {
        let available = crate::entry::this::firmware_tree_window(fw_table);
        let pa = |va| azos_mm::addr::virt_to_phys(va) as u64;
        // SAFETY: the entry ABI supplies the readable tree outside the image.
        unsafe { super::dt_handoff::firmware(fw_table, available,
            pa(&raw const crate::_text_start as usize), pa(&raw const crate::_kernel_end as usize)) }
    };
    #[cfg(feature = "dtb-from-image")]
    {
        let image = image::image();
        let joined = image.map_err(|_| azos_dtb::dt_image::MergeFault::Image).and_then(|image| {
            let mut firmware = prechecked.unwrap_or_else(|| bytes().and_then(|at| {
                // SAFETY: the boot CPU owns the writable firmware tree for this merge.
                azos_dtb::DtbMut::check(unsafe { &mut *at })
            })).map_err(|_| azos_dtb::dt_image::MergeFault::Firmware)?;
            image::join(image, &mut firmware)
        });
        *OUTCOME.lock() = Some(joined.map(|(_, done, _)| done));
        SOURCE.store(IMAGE, Ordering::Relaxed);
        let (tree, disk) = joined.map_or((image, None), |(tree, _, disk)| (Ok(tree), disk));
        let pa = tree.map_or(0, |t| azos_mm::addr::virt_to_phys(t.blob().as_ptr() as usize));
        (pa, tree, disk)
    }
    #[cfg(not(feature = "dtb-from-image"))]
    {
        // SAFETY: the entry ABI keeps this extent readable throughout the early boot phase.
        let tree = prechecked.map_or_else(|| bytes().and_then(|at| azos_dtb::check(unsafe { &*at })),
            |checked| checked.map(azos_dtb::DtbMut::into_tree));
        if tree.is_ok() {
            SOURCE.store(FIRMWARE, Ordering::Relaxed);
        }
        let disk = tree.ok().and_then(azos_dtb::dt_image::boot_disk);
        (fw_table, tree, disk.and_then(BootPartition::handed))
    }
}

/// Once the console and the records are up: the source, the digest of the hardware the tree describes, and a warning when the
/// firmware is trusted above the General posture. A firmware whose facts do not go with the image's tree stops the boot here, and
/// so does its tree where the image must carry one.
pub(super) fn report(tree: Result<Dtb<'_>, Damage>, fw_table: usize) {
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
    if let Some(why) = super::dt_handoff::failure(tree, cfg!(feature = "fw-device-tree") && fw_table != 0) {
        azos_records::kerr!("[DTB] FAILED: refused firmware device tree: {:?}", why);
        super::early::halt();
    }
    let Some(source) = in_use() else { return };
    if !source.boots(azos_limits::DTB_IMAGE_REQUIRED) {
        record(Rule::MeasuredBoot, Verdict::Refuse, 0, [DEVICE_TREE_RECORD, 0, 0]);
        azos_records::kerr!("[DTB] FAILED: this security posture does not boot on the {}'s device tree: give DTB_IMAGE_FILE the \
                             board's (Kconfig DTB_IMAGE_REQUIRED)", source.word());
        super::early::halt();
    }
    let mut hash = azos_crypto::sha256::Sha256::new();
    if tree.ok().and_then(|t| azos_dtb::dt_image::identity(t, &mut |piece| hash.update(piece))).is_none() {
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
