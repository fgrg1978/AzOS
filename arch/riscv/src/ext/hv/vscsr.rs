// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `scounteren` and `senvcfg` have no `vs` copy. A guest write would change the host's values.
//! `vsip` is not saved. The bit software can write aliases `hvip.VSSIP`.

use core::mem::{offset_of, size_of};

use super::csr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CsrSlot {
    pub name: &'static str,
    pub addr: u16,
    pub word: usize,
    pub needs: Needs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Needs {
    Always,
    Sstc,
    Aia,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caps {
    pub sstc: bool,
    pub smstateen: bool,
    pub aia: bool,
    pub guest_file: bool,
}

impl Caps {
    pub const fn has(&self, n: Needs) -> bool {
        match n {
            Needs::Always => true,
            Needs::Sstc => self.sstc,
            Needs::Aia => self.aia,
        }
    }

    /// `senvcfg` always, plus the AIA bits when this vCPU has a guest file. Every other bit stays denied.
    pub const fn hstateen0(&self) -> Option<u64> {
        if !self.smstateen {
            return None;
        }
        let aia = if self.guest_file {
            csr::HSTATEEN0_IMSIC | csr::HSTATEEN0_AIA | csr::HSTATEEN0_ISEL
        } else {
            0
        };
        Some(csr::HSTATEEN0_ENVCFG | aia)
    }
}

macro_rules! vs_csrs {
    ($($field:ident = $addr:path, $needs:expr;)*) => {
        #[repr(C)]
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct VsCsrs {
            $(pub $field: u64,)*
        }

        pub const VS_CSR_LIST: &[CsrSlot] = &[
            $(CsrSlot {
                name: stringify!($field),
                addr: $addr,
                word: offset_of!(VsCsrs, $field) / size_of::<u64>(),
                needs: $needs,
            },)*
        ];

        #[cfg(target_arch = "riscv64")]
        impl VsCsrs {
            /// A slot the hart, or this vCPU, does not have is left unread. The field stays 0.
            ///
            /// # Safety
            /// H must be [`super::probe::available`], and the CSRs must
            /// belong to the guest being stopped (nothing else owns them).
            pub unsafe fn save(&mut self, caps: Caps) {
                $(if caps.has($needs) {
                    let v: u64;
                    // SAFETY: a CSR read; the caller guarantees H and the extension of the slot.
                    unsafe { core::arch::asm!("csrr {v}, {a}", v = out(reg) v, a = const $addr,
                        options(nomem, nostack)) };
                    self.$field = v;
                })*
            }

            /// # Safety
            /// As [`VsCsrs::save`]; the next VS-mode entry on this hart runs
            /// with these values.
            pub unsafe fn restore(&self, caps: Caps) {
                $(if caps.has($needs) {
                    // SAFETY: a CSR write; the caller guarantees H and the extension of the slot.
                    unsafe { core::arch::asm!("csrw {a}, {v}", v = in(reg) self.$field,
                        a = const $addr, options(nomem, nostack)) };
                })*
            }
        }
    };
}

vs_csrs! {
    vsstatus = csr::VSSTATUS, Needs::Always;
    vsie = csr::VSIE, Needs::Always;
    vstvec = csr::VSTVEC, Needs::Always;
    vsscratch = csr::VSSCRATCH, Needs::Always;
    vsepc = csr::VSEPC, Needs::Always;
    vscause = csr::VSCAUSE, Needs::Always;
    vstval = csr::VSTVAL, Needs::Always;
    vsatp = csr::VSATP, Needs::Always;
    scounteren = csr::SCOUNTEREN, Needs::Always;
    senvcfg = csr::SENVCFG, Needs::Always;
    hvip = csr::HVIP, Needs::Always;
    vstimecmp = csr::VSTIMECMP, Needs::Sstc;
    vsiselect = csr::VSISELECT, Needs::Aia;
}

impl VsCsrs {
    /// A zero `vstimecmp` would already be due the moment Sstc is turned on.
    pub fn reset() -> VsCsrs {
        VsCsrs { vstimecmp: u64::MAX, ..VsCsrs::default() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmCtl {
    pub hgatp: u64,
    pub hedeleg: u64,
    pub hideleg: u64,
    /// Guest `time` is host `time` plus this. The sum wraps.
    pub htimedelta: u64,
    pub hcounteren: u64,
    pub henvcfg: u64,
    pub hstateen0: Option<u64>,
}

impl VmCtl {
    pub const fn new(hgatp: u64, htimedelta: u64, caps: Caps) -> VmCtl {
        VmCtl {
            hgatp,
            hedeleg: csr::HEDELEG_GUEST,
            hideleg: csr::HIDELEG_GUEST,
            htimedelta,
            hcounteren: csr::HCOUNTEREN_TM,
            henvcfg: if caps.sstc { csr::HENVCFG_STCE } else { 0 },
            hstateen0: caps.hstateen0(),
        }
    }
}

#[cfg(target_arch = "riscv64")]
impl VmCtl {
    /// Does not fence. The caller issues `hfence.gvma` when this VMID's tables changed.
    ///
    /// # Safety
    /// H must be [`super::probe::available`]; `hgatp` must name a live
    /// G-stage root, which must stay alive while the VM runs here.
    pub unsafe fn load(&self) {
        macro_rules! w {
            ($a:expr, $v:expr) => {
                // SAFETY: a CSR write; the caller guarantees H.
                unsafe { core::arch::asm!("csrw {a}, {v}", v = in(reg) $v, a = const $a,
                    options(nomem, nostack)) }
            };
        }
        w!(csr::HEDELEG, self.hedeleg);
        w!(csr::HIDELEG, self.hideleg);
        w!(csr::HTIMEDELTA, self.htimedelta);
        w!(csr::HCOUNTEREN, self.hcounteren);
        w!(csr::HENVCFG, self.henvcfg);
        if let Some(v) = self.hstateen0 {
            w!(csr::HSTATEEN0, v);
        }
        w!(csr::HGATP, self.hgatp);
    }
}
