// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! No unit enables ATS for a device. Every bit a device entry carries lies in a field the encoder sets on purpose; the
//! ATS controls (VT-d `TT` = 01b, AMD-Vi `IOTLB` and `IoCtl`, SMMUv3 `EATS`, RISC-V `tc.EN_ATS`) lie outside them.

use azos_iommu::riscv::DeviceContext;
use azos_iommu::{amdvi, smmuv3, vtd, DomainMode};

const MODES: [DomainMode; 3] = [DomainMode::Block, DomainMode::Bypass, DomainMode::Translate { root_pa: 0x8020_0000 }];

#[test]
fn vtd_translates_untranslated_only() {
    for m in MODES {
        let [lo, hi] = vtd::context_entry(m, 2, 7);
        assert_ne!((lo >> 2) & 3, 1, "{m:?}: TT 01b lets translated requests through");
        assert_eq!(lo & !(0xffff_ffff_ffff_f000 | 0b1101), 0, "{m:?}: a bit outside P, TT and SLPTPTR: {lo:#x}");
        assert_eq!(hi & !(0x7 | 0xffff << 8), 0, "{m:?}: a bit outside AW and DID: {hi:#x}");
    }
}

#[test]
fn amd_entries_have_no_iotlb() {
    for m in MODES {
        let d = amdvi::encode_dte(m, 4, 7, 0x8000_0000);
        assert_eq!(d[1] >> 16, 0, "{m:?}: dword 1 holds only the domain id: {:#x}", d[1]);
        assert_eq!(d[3], 0, "{m:?}");
    }
}

#[test]
fn smmu_ste_sets_eats_zero() {
    for m in MODES {
        let ste = smmuv3::encode_ste(m, 0x8010_0000);
        assert_eq!((ste[1] >> 28) & 3, 0, "{m:?}: STE.EATS: {:#x}", ste[1]);
        assert!(ste[2..].iter().all(|w| *w == 0), "{m:?}");
    }
}

#[test]
fn riscv_context_leaves_ats_clear() {
    for m in MODES {
        let dc = DeviceContext::encode(m, 3, 5);
        assert_eq!(dc.tc & !1, 0, "{m:?}: tc holds V only: {:#x}", dc.tc);
        assert_eq!(dc.iohgatp, 0, "{m:?}");
    }
}
