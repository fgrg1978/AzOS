// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One event in `EVENT_INJ` (AMD APM vol. 2, 15.20). Hardware clears the valid bit once the guest takes it.
//! An interrupt waits for `RFLAGS.IF`, no `sti`/`mov ss` shadow, and an empty queue. Otherwise `V_IRQ` plus the `VINTR` intercept opens a window.
//! An exit mid-delivery leaves the event in `EXIT_INT_INFO`. It goes back into `EVENT_INJ` or the guest loses it.

use super::svm::{ctl, icpt, off, Vmcb};

pub const RFLAGS_IF: u64 = 1 << 9;
/// Bit 31: the event field is valid.
pub const EXITINTINFO_VALID: u32 = 1 << 31;
/// Bits 19:16, all ones, so the window interrupt sits above any `TPR`.
const V_INTR_PRIO_MAX: u32 = 0xF << 16;

pub mod vector {
    pub const DB: u8 = 1;
    pub const UD: u8 = 6;
    /// Error code 0.
    pub const GP: u8 = 13;
    /// Error code 0.
    pub const AC: u8 = 17;
    pub const MC: u8 = 18;
}

impl Vmcb {
    pub fn event_queued(&self) -> bool {
        self.rd32(off::EVENT_INJ) & ctl::EVENT_VALID != 0
    }

    pub fn can_take_interrupt(&self) -> bool {
        self.rd64(off::RFLAGS) & RFLAGS_IF != 0 && self.rd32(off::INT_STATE) & ctl::INT_SHADOW == 0 && !self.event_queued()
    }

    pub fn inject_interrupt(&mut self, vector: u8) {
        self.wr32(off::EVENT_INJ, ctl::EVENT_VALID | ctl::EVENT_INTR | vector as u32);
    }

    pub fn inject_nmi(&mut self) {
        self.wr32(off::EVENT_INJ, ctl::EVENT_VALID | ctl::EVENT_NMI | 2);
    }

    pub fn in_shadow(&self) -> bool {
        self.rd32(off::INT_STATE) & ctl::INT_SHADOW != 0
    }

    /// SVM has no "NMIs are blocked" bit. Blocking ends at the `IRET` this intercept stops before.
    pub fn set_iret_intercept(&mut self, on: bool) {
        let w = self.rd32(off::INTERCEPT_W3);
        self.wr32(off::INTERCEPT_W3, if on { w | icpt::IRET } else { w & !icpt::IRET });
    }

    pub fn inject_exception(&mut self, vector: u8, error: Option<u32>) {
        let mut w = ctl::EVENT_VALID | ctl::EVENT_EXCEPTION | vector as u32;
        if let Some(e) = error {
            w |= ctl::EVENT_ERR;
            self.wr32(off::EVENT_INJ_ERR, e);
        }
        self.wr32(off::EVENT_INJ, w);
    }

    /// An intercepted exception back to the guest. A queued interrupt or NMI whose delivery raised it stays queued: delivered again, it raises it again.
    pub fn reflect_exception(&mut self, vector: u8, error: Option<u32>) {
        let t = self.rd32(off::EVENT_INJ) & ctl::EVENT_TYPE;
        if self.event_queued() && (t == ctl::EVENT_INTR || t == ctl::EVENT_NMI) {
            return;
        }
        self.inject_exception(vector, error);
    }

    pub fn request_window(&mut self) {
        self.or32(off::INT_CTL, ctl::V_IRQ | ctl::V_IGN_TPR | V_INTR_PRIO_MAX);
        self.or32(off::INTERCEPT_W3, icpt::VINTR);
    }

    pub fn clear_window(&mut self) {
        let c = self.rd32(off::INT_CTL) & !(ctl::V_IRQ | ctl::V_IGN_TPR | V_INTR_PRIO_MAX);
        self.wr32(off::INT_CTL, c);
        self.wr32(off::INTERCEPT_W3, self.rd32(off::INTERCEPT_W3) & !icpt::VINTR);
    }

    pub fn window_requested(&self) -> bool {
        self.rd32(off::INT_CTL) & ctl::V_IRQ != 0
    }

    /// Puts a half-delivered event back into `EVENT_INJ` and clears the exit record, so the next exit does not repeat it.
    pub fn requeue_exit_event(&mut self) -> bool {
        let info = self.rd32(off::EXIT_INT_INFO);
        if info & EXITINTINFO_VALID == 0 {
            return false;
        }
        let err = self.rd32(off::EXIT_INT_INFO_ERR);
        self.wr32(off::EXIT_INT_INFO, 0);
        self.wr32(off::EVENT_INJ, info);
        self.wr32(off::EVENT_INJ_ERR, err);
        true
    }
}
