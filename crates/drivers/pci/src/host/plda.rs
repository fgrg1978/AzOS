// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! StarFive JH7110 PCIe, PLDA XpressRICH3-AXI root port (VisionFive 2).
//! The bridge (DT `reg` "apb") holds identity, interrupt and ATR registers.
//! Root-port mode and link status sit in the STG syscon.
//!
//! ATR entry 0 maps the "cfg" window onto PCI address 0 as config cycles.
//! Later AXI-slave entries are outbound. PCIe-master entries are inbound.
//! Inbound stride and the translation-parameter value are still `[verify]`.
//! VisionFive 2 uses the STG block for controller 0 or 1.

use super::*;

/// STG syscon block for PCIe controller 0. [`STG_PCIE1_BASE`] is controller 1. The PCI domain picks one.
pub const STG_PCIE0_BASE: u32 = 0x48;
pub const STG_PCIE1_BASE: u32 = 0x1f8;

/// Linux waits 900 ms for the link: 10 polls, 90 ms apart.
pub const DEFAULT_LINK_TIMEOUT_US: u32 = 900_000;
const LINK_STEP_US: u32 = 90_000;

/// ATR entries per table. `[verify]` against the JH7110 TRM: Linux does not bound the loop, and the JH7110 DT only needs 3.
pub const MAX_ATR: usize = 8;

#[derive(Clone, Copy, Debug)]
pub struct PldaConfig<'a> {
    /// [`STG_PCIE0_BASE`] or [`STG_PCIE1_BASE`].
    pub stg_base: u32,
    /// CPU address of the ECAM window (DT `reg` "cfg").
    pub cfg_base: u64,
    pub cfg_size: u64,
    pub outbound: &'a [OutboundWindow],
    /// DT `dma-ranges`. Empty leaves the reset translation in place, which is what Linux does on this SoC.
    pub inbound: &'a [InboundWindow],
    /// PCI bus address of the bridge APB block, where endpoints write MSIs.
    /// Reached through an inbound window in `inbound`, or one left from reset.
    /// `IMSI_ADDR` stores only the low 32 bits, so the address has to sit below 4 GiB and be dword-aligned.
    pub msi_doorbell: u64,
    pub link_timeout_us: u32,
}

const STG_AR: u32 = 0x78;
const STG_AR_MASK: u32 = 0x007f_ff00; // GENMASK(22, 8)
const STG_AR_PHY_SHIFT: u32 = 17; // GENMASK(20, 17)
const STG_AW: u32 = 0x7c;
const STG_AW_MASK: u32 = 0x7fff; // GENMASK(14, 0)
const STG_AW_PHY_SHIFT: u32 = 9; // GENMASK(12, 9)
const STG_CLKREQ: u32 = 1 << 22;
const STG_CKREF_SRC_MASK: u32 = 0x000c_0000; // GENMASK(19, 18)
const STG_CKREF_SRC_VAL: u32 = 2 << 18;
const STG_RP_NEP: u32 = 0xe8;
const STG_K_RP_NEP: u32 = 1 << 8;
const STG_LNKSTA: u32 = 0x170;
const STG_DATA_LINK_ACTIVE: u32 = 1 << 5;
/// Physical functions on the core. All but function 0 are disabled.
const FUNC_NUM: u32 = 4;

const GEN_SETTINGS: u32 = 0x80;
const RP_ENABLE: u32 = 1;
const PCIE_PCI_IDS_DW1: u32 = 0x9c;
const IDS_CLASS_CODE_SHIFT: u32 = 16;
const IDS_CLASS_MASK: u32 = 0xffff_ff00;
const CLASS_BRIDGE_PCI: u32 = 0x0604;
const PCI_MISC: u32 = 0xb4;
const PHY_FUNCTION_DIS: u32 = 1 << 15;
const PCIE_WINROM: u32 = 0xfc;
const PREF_MEM_WIN_64_SUPPORT: u32 = 1 << 3;
const PMSG_SUPPORT_RX: u32 = 0x3f0;
const PMSG_LTR_SUPPORT: u32 = 1 << 2;
/// The bridge's own root-port config space. BAR0 and BAR1 sit at +0x10 and +0x14.
const CONFIG_SPACE_ADDR_OFFSET: u32 = 0x1000;
const ISTATUS_LOCAL: u32 = 0x184;
const IMSI_ADDR: u32 = 0x190;
const ISTATUS_MSI: u32 = 0x194;
const PM_MSI_INT_MSI_MASK: u32 = 0x1000_0000;
const MSI_VECTORS: u32 = 32;

/// PCIe-master ATR (PCI to AXI), inbound. Entry stride is `[verify]`.
const ATR_PCIE_WIN0: u32 = 0x600;
/// AXI-slave ATR (AXI to PCI): outbound windows and the config window.
const ATR_AXI4_SLV0: u32 = 0x800;
const ATR_ENTRY_SIZE: u32 = 0x20;
const ATR_SRC_PARAM: u32 = 0x00;
const ATR_SRC_ADDR: u32 = 0x04;
const ATR_TRSL_ADDR_LSB: u32 = 0x08;
const ATR_TRSL_ADDR_UDW: u32 = 0x0c;
const ATR_TRSL_PARAM: u32 = 0x10;
const ATR_SIZE_SHIFT: u32 = 1;
const ATR_IMPL_ENABLE: u32 = 1;
const PCIE_TX_RX_INTERFACE: u32 = 0;
const PCIE_CONFIG_INTERFACE: u32 = 1;
/// Inbound translations target AXI4 master port 0. `[verify]`
const TRSL_ID_AXI4_MASTER_0: u32 = 4;

fn pow2_window(base_a: u64, base_b: u64, size: u64) -> bool {
    matches!(log2_exact(size), Some(12..=62)) && base_a % size == 0 && base_b % size == 0 && base_a.checked_add(size).is_some() && base_b.checked_add(size).is_some()
}

fn validate(cfg: &PldaConfig) -> Result<(), HostError> {
    if !pow2_window(cfg.cfg_base, 0, cfg.cfg_size) {
        return Err(HostError::BadConfigWindow);
    }
    if cfg.msi_doorbell > u32::MAX as u64 || cfg.msi_doorbell & 3 != 0 {
        return Err(HostError::BadMsiDoorbell);
    }
    // Outbound entry 0 is the config window, so DT windows start at 1.
    if cfg.outbound.len() + 1 > MAX_ATR {
        return Err(HostError::TooManyOutbound);
    }
    if cfg.inbound.len() > MAX_ATR {
        return Err(HostError::TooManyInbound);
    }
    for (i, w) in cfg.outbound.iter().enumerate() {
        if !pow2_window(w.window.cpu_base, w.window.bus_base, w.window.size) {
            return Err(HostError::BadOutbound(i));
        }
    }
    for (i, w) in cfg.inbound.iter().enumerate() {
        if !pow2_window(w.bus_base, w.cpu_base, w.size) {
            return Err(HostError::BadInbound(i));
        }
    }
    Ok(())
}

/// `[src, src + size)` maps onto `[trsl, trsl + size)`. `validate` has already checked `size`.
fn set_atr_entry<B: Bus>(bus: &B, table: u32, index: u32, src: u64, trsl: u64, size: u64, trsl_param: u32) {
    let e = table + index * ATR_ENTRY_SIZE;
    let atr_size = log2_exact(size).unwrap_or(12) - 1;
    bus.write32(Region::Apb, e + ATR_TRSL_PARAM, trsl_param);
    bus.write32(Region::Apb, e + ATR_SRC_PARAM, (src as u32 & !0xfff) | (atr_size << ATR_SIZE_SHIFT) | ATR_IMPL_ENABLE);
    bus.write32(Region::Apb, e + ATR_SRC_ADDR, (src >> 32) as u32);
    bus.write32(Region::Apb, e + ATR_TRSL_ADDR_LSB, trsl as u32);
    bus.write32(Region::Apb, e + ATR_TRSL_ADDR_UDW, (trsl >> 32) as u32);
}

/// Same order as Linux `starfive_pcie_host_init`, then `plda_pcie_host_init`.
/// On [`HostError::LinkDown`], PERST# is asserted again and no ATR entry has been written.
pub fn init<B: Bus + Perst>(bus: &B, cfg: &PldaConfig) -> Result<HostReport, HostError> {
    validate(cfg)?;
    let stg = cfg.stg_base;

    update_bits(bus, Region::Stg, stg + STG_RP_NEP, STG_K_RP_NEP, STG_K_RP_NEP);
    update_bits(bus, Region::Stg, stg + STG_AW, STG_CKREF_SRC_MASK, STG_CKREF_SRC_VAL);
    update_bits(bus, Region::Stg, stg + STG_AW, STG_CLKREQ, STG_CLKREQ);

    bus.set_perst(true);

    // Functions 1..3: select the function in the STG block, then set its disable bit.
    for f in 1..FUNC_NUM {
        update_bits(bus, Region::Stg, stg + STG_AR, STG_AR_MASK, f << STG_AR_PHY_SHIFT);
        update_bits(bus, Region::Stg, stg + STG_AW, STG_AW_MASK, f << STG_AW_PHY_SHIFT);
        update_bits(bus, Region::Apb, PCI_MISC, PHY_FUNCTION_DIS, PHY_FUNCTION_DIS);
    }
    update_bits(bus, Region::Stg, stg + STG_AR, STG_AR_MASK, 0);
    update_bits(bus, Region::Stg, stg + STG_AW, STG_AW_MASK, 0);

    update_bits(bus, Region::Apb, GEN_SETTINGS, RP_ENABLE, RP_ENABLE);
    bus.write32(Region::Apb, CONFIG_SPACE_ADDR_OFFSET + crate::OFF_BAR0 as u32, 0);
    bus.write32(Region::Apb, CONFIG_SPACE_ADDR_OFFSET + crate::OFF_BAR0 as u32 + 4, 0);
    update_bits(bus, Region::Apb, PCIE_PCI_IDS_DW1, IDS_CLASS_MASK, CLASS_BRIDGE_PCI << IDS_CLASS_CODE_SHIFT);
    update_bits(bus, Region::Apb, PMSG_SUPPORT_RX, PMSG_LTR_SUPPORT, 0);
    update_bits(bus, Region::Apb, PCIE_WINROM, PREF_MEM_WIN_64_SUPPORT, PREF_MEM_WIN_64_SUPPORT);

    bus.delay_us(PERST_HOLD_US);
    bus.set_perst(false);
    bus.delay_us(RESET_CONFIG_WAIT_US);
    let link_wait_us = match wait_link(bus, checks_for(cfg.link_timeout_us, LINK_STEP_US), LINK_STEP_US, || {
        bus.read32(Region::Stg, stg + STG_LNKSTA) & STG_DATA_LINK_ACTIVE != 0
    }) {
        Ok(w) => w,
        Err(waited_us) => {
            bus.set_perst(true);
            return Err(HostError::LinkDown { waited_us });
        }
    };

    // Entry 0: config cycles, ECAM window translated to PCI address 0.
    set_atr_entry(bus, ATR_AXI4_SLV0, 0, cfg.cfg_base, 0, cfg.cfg_size, PCIE_CONFIG_INTERFACE);
    for (i, w) in cfg.outbound.iter().enumerate() {
        let HostWindow { cpu_base, bus_base, size } = w.window;
        set_atr_entry(bus, ATR_AXI4_SLV0, i as u32 + 1, cpu_base, bus_base, size, PCIE_TX_RX_INTERFACE);
    }
    for (i, w) in cfg.inbound.iter().enumerate() {
        set_atr_entry(bus, ATR_PCIE_WIN0, i as u32, w.bus_base, w.cpu_base, w.size, TRSL_ID_AXI4_MASTER_0);
    }
    // `IMSI_ADDR` takes the PCI bus address endpoints write.
    bus.write32(Region::Apb, IMSI_ADDR, cfg.msi_doorbell as u32);

    Ok(HostReport {
        config: ConfigAccess::Ecam { size: cfg.cfg_size },
        windows: firmware_windows(cfg.outbound),
        // Vector `n` writes data `n`.
        // Unmasking `IMASK_LOCAL` belongs to the irqchip. [verify]
        msi: Some(MsiHookup {
            doorbell: cfg.msi_doorbell,
            data_base: 0,
            vectors: MSI_VECTORS,
            status_off: ISTATUS_MSI,
            ack_off: ISTATUS_MSI,
            summary: Some((ISTATUS_LOCAL, PM_MSI_INT_MSI_MASK)),
        }),
        link_wait_us,
    })
}
