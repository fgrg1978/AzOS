// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The signed allowances of the topology (`[device_allow.NAME]`). The topology is read from a volume, after the PCI bring-up blocked
//! what nothing confines, so they are judged once, when it is installed and before any task runs. A function a row covers that was
//! held only for want of a unit or of a domain of its own reaches memory unconfined, and its driver is asked again. If the driver
//! does not take it, it is held again.

use alloc::boxed::Box;

use azos_pci::allow::{is_disk, judge, late, Late, Left, Verdict};
use azos_pci::{BarWindow, FunctionInfo};
use azos_records::{kerr, kprintln, kwarn};
use azos_sync::SpinLock;

use super::hwbus::{pci_state, probe_pci_again, PciFn};
use super::pci::KernelConfigSpace;
use azos_drv_bus::hwbus::{Handle, State};

/// What the bring-up probed with.
struct BringUp {
    funcs: Box<[Option<FunctionInfo>]>,
    window: BarWindow,
    dma_mask: u64,
    #[cfg(any(feature = "nvme", feature = "igc"))]
    cpus: usize,
}

/// Taken by [`judge_rows`].
static BRING_UP: SpinLock<Option<BringUp>> = SpinLock::new(None);

/// The bring-up is over: keep what a second probe needs.
#[cfg_attr(not(any(feature = "nvme", feature = "igc")), expect(unused_variables, reason = "only NVMe and igc size their queues by the CPU count"))]
pub(super) fn keep(funcs: &[Option<FunctionInfo>], window: BarWindow, dma_mask: u64, cpus: usize) {
    if !azos_limits::TOPOLOGY_DEVICE_ALLOW {
        return;
    }
    let kept = BringUp {
        funcs: funcs.into(),
        window,
        dma_mask,
        #[cfg(any(feature = "nvme", feature = "igc"))]
        cpus,
    };
    *BRING_UP.lock() = Some(kept);
}

/// Apply the rows of the installed topology.
///
/// Runtime canary `device-allow-any`: every function counts as named.
pub(super) fn judge_rows() {
    let Some(mut kept) = BRING_UP.lock().take() else { return };
    let Some(topo) = azos_topology::get() else { return };
    if topo.device_allows().is_empty() {
        return;
    }
    let funcs = core::mem::take(&mut kept.funcs);
    super::pci::with_config(|cfg| {
        let named = |f: &FunctionInfo, route: &[(u8, u8)]| {
            canary!("device-allow-any") || topo.device_allowed(f.vendor, f.device, route).is_some()
        };
        let mut verdicts = [Verdict::Unlisted; azos_pci::MAX_GROUPED];
        judge(cfg, &funcs, false, &named, &mut verdicts);
        for (f, verdict) in funcs.iter().zip(verdicts) {
            let Some(f) = f else { continue };
            let Some((h, state)) = pci_state(f.bdf) else { continue };
            let left = Left {
                unconfinable: state == State::ProbeFailed && super::unconfinable(f.bdf.requester_id()),
                taken: state == State::Bound,
                topology_disk: is_disk(f) && azos_drv_block::blkdev::capacity_sectors() == 0,
            };
            match late(verdict, left) {
                Late::Unlisted => {}
                Late::Refused(why) => kerr!("[IOMMU] {}: signed allowance does not cover it: {:?}", f.bdf, why),
                Late::Taken => kprintln!("[IOMMU] {}: signed allowance changes nothing: a driver has it", f.bdf),
                Late::OtherReason => kwarn!("[IOMMU] {}: signed allowance does not answer why it is held: it stays so", f.bdf),
                Late::TopologyDisk => kwarn!("[IOMMU] {}: signed allowance not served: this start found no disk, and the controller of \
                    the volume the topology is read from cannot wait for the topology", f.bdf),
                Late::Open => open(cfg, h, f, &mut kept),
            }
        }
    });
    #[cfg(feature = "net")]
    if super::network_allowed() {
        super::net::join_late_nics();
    }
}

/// Let `f` through and ask its driver again.
fn open(cfg: &mut KernelConfigSpace, h: Handle, f: &FunctionInfo, kept: &mut BringUp) {
    let rid = f.bdf.requester_id();
    if !super::let_through(rid, true) {
        kerr!("[IOMMU] {}: signed allowance: its unit did not let it through: it stays held", f.bdf);
        return;
    }
    azos_decision::record_dma_gate(rid, azos_decision::DmaGate::Allowed, 0, 0);
    kwarn!("[IOMMU] {}: signed allowance: let through, nothing confines its DMA", f.bdf);
    let lent = PciFn {
        cfg: &mut *cfg,
        f,
        window: &mut kept.window,
        #[cfg(any(feature = "nvme", feature = "igc"))]
        cpus: kept.cpus,
    };
    match probe_pci_again(h, lent, kept.dma_mask) {
        // It holds one disk, which the block layer asks for only while it looks for the boot disk.
        Some(driver) if driver.as_str() == "virtio-blk-pci" => {
            azos_drv_block::blkdev::data_disk_back(azos_drv_block::queue::Bound::VirtioBlk);
        }
        Some(_) => {}
        None => {
            azos_pci::stop_master(cfg, f);
            let held = super::let_through(rid, false);
            kwarn!("[IOMMU] {}: its driver did not take it: {}", f.bdf, if held { "held again" } else { "its bus master is off" });
        }
    }
}
