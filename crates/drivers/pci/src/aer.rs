// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a PCI Express function says went wrong (PCIe Base 6.x, Advanced Error Reporting extended capability).

use crate::{walk_capabilities, walk_ext_capabilities, Bdf, ConfigSpace, CAP_ID_PCI_EXPRESS};

const EXT_CAP_AER: u16 = 0x0001;
const UNCORRECTABLE_STATUS: u16 = 0x04;
const UNCORRECTABLE_MASK: u16 = 0x08;
const UNCORRECTABLE_SEVERITY: u16 = 0x0c;
const CORRECTABLE_STATUS: u16 = 0x10;
const CORRECTABLE_MASK: u16 = 0x14;
/// Bytes of the capability every function has.
const SPAN: u16 = 0x2c;
/// Device Control: report correctable, non-fatal and fatal errors and unsupported requests.
const DEVCTL_REPORT: u32 = 0xf;
const EXP_DEVCTL: u16 = 8;

/// The worst of what a function reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Severity {
    /// The link or the function mended it.
    Corrected = 0,
    /// A transaction was lost; the link stands.
    NonFatal = 1,
    /// The link or the function is not to be trusted.
    Fatal = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub severity: Severity,
    /// The bits of the Uncorrectable Error Status register that are not masked.
    pub uncorrectable: u32,
    /// Those of the Correctable Error Status register.
    pub corrected: u32,
}

/// Judge the registers. An uncorrectable error is fatal when its severity bit says so. `None`: nothing that is not masked.
pub fn judge((uncorrectable, mask, severity): (u32, u32, u32), (corrected, corrected_mask): (u32, u32)) -> Option<Report> {
    let (bad, mended) = (uncorrectable & !mask, corrected & !corrected_mask);
    let severity = match (bad & severity != 0, bad != 0, mended != 0) {
        (true, ..) => Severity::Fatal,
        (_, true, _) => Severity::NonFatal,
        (_, _, true) => Severity::Corrected,
        _ => return None,
    };
    Some(Report { severity, uncorrectable: bad, corrected: mended })
}

/// Where the capability of `bdf` is. `None`: it reports nothing.
pub fn find<C: ConfigSpace>(cfg: &C, bdf: Bdf) -> Option<u16> {
    walk_ext_capabilities(cfg, bdf).find(|c| c.id == EXT_CAP_AER && c.offset <= 0x1000 - SPAN).map(|c| c.offset)
}

/// Forget what `bdf` reported before the kernel looked (the firmware's probing leaves unsupported requests) and have it report from now on.
pub fn arm<C: ConfigSpace>(cfg: &mut C, bdf: Bdf, at: u16) {
    for status in [UNCORRECTABLE_STATUS, CORRECTABLE_STATUS] {
        cfg.write32(bdf, at + status, u32::MAX);
    }
    if let Some(exp) = walk_capabilities(cfg, bdf).find(CAP_ID_PCI_EXPRESS) {
        // The status half clears where 1 is written.
        let control = cfg.read32(bdf, exp.offset + EXP_DEVCTL) & 0xffff;
        cfg.write32(bdf, exp.offset + EXP_DEVCTL, control | DEVCTL_REPORT);
    }
}

/// Take what `bdf` reported since the last look, and clear just that: an error that comes meanwhile stays for the next one. A function
/// that left the bus reads as all ones and reports nothing.
pub fn take<C: ConfigSpace>(cfg: &mut C, bdf: Bdf, at: u16) -> Option<Report> {
    let uncorrectable = cfg.read32(bdf, at + UNCORRECTABLE_STATUS);
    let corrected = cfg.read32(bdf, at + CORRECTABLE_STATUS);
    if uncorrectable == u32::MAX || (uncorrectable == 0 && corrected == 0) {
        return None;
    }
    let report = judge(
        (uncorrectable, cfg.read32(bdf, at + UNCORRECTABLE_MASK), cfg.read32(bdf, at + UNCORRECTABLE_SEVERITY)),
        (corrected, cfg.read32(bdf, at + CORRECTABLE_MASK)),
    );
    cfg.write32(bdf, at + UNCORRECTABLE_STATUS, uncorrectable);
    cfg.write32(bdf, at + CORRECTABLE_STATUS, corrected);
    report
}

/// Bytes of the capability of a root port, which has three registers more.
const ROOT_SPAN: u16 = 0x38;
const ROOT_COMMAND: u16 = 0x2c;
const ROOT_STATUS: u16 = 0x30;
const ERROR_SOURCE: u16 = 0x34;
/// Interrupt on a corrected, a non-fatal and a fatal error.
const ROOT_COMMAND_ALL: u32 = 0x7;
const CORRECTED_CAME: u32 = 1 << 0;
const UNCORRECTABLE_CAME: u32 = 1 << 2;
/// Another came before the first was taken: its sender is not kept.
const SEVERAL: u32 = 1 << 1 | 1 << 3;
const FATAL_CAME: u32 = 1 << 6;
const ROOT_STATUS_BITS: u32 = 0x7f;
const MESSAGE_SHIFT: u32 = 27;
/// Root Control, in the PCI Express capability: raise a system error, which the firmware or the board takes.
const EXP_ROOT_CONTROL: u16 = 0x1c;
const SYSTEM_ERRORS: u32 = 0x7;
/// The dword that ends in Bridge Control, and its bit that lets error messages from below pass.
const OFF_BRIDGE_CONTROL_DWORD: u16 = 0x3c;
const BRIDGE_SERR: u32 = 1 << 17;

/// Where the error capability of root port `bdf` is. `None`: it is no root port, or cannot say that an error came.
pub fn find_root<C: ConfigSpace>(cfg: &C, bdf: Bdf) -> Option<u16> {
    if !crate::groups::is_root_port(cfg, bdf) {
        return None;
    }
    find(cfg, bdf).filter(|&at| at <= 0x1000 - ROOT_SPAN)
}

/// Does the platform hear of the errors below root port `bdf`? Then the port, and the functions below it, are the firmware's to read and
/// clear, and one that reports more than before would raise system errors.
pub fn platform_hears<C: ConfigSpace>(cfg: &C, bdf: Bdf) -> bool {
    crate::groups::is_root_port(cfg, bdf)
        && walk_capabilities(cfg, bdf).find(CAP_ID_PCI_EXPRESS)
            .is_some_and(|c| cfg.read32(bdf, c.offset + EXP_ROOT_CONTROL) & SYSTEM_ERRORS != 0)
}

/// The firmware gave the errors below root port `bdf` to the kernel: they raise no system error any more.
pub fn quiet_platform<C: ConfigSpace>(cfg: &mut C, bdf: Bdf) {
    if let Some(c) = walk_capabilities(cfg, bdf).find(CAP_ID_PCI_EXPRESS) {
        let v = cfg.read32(bdf, c.offset + EXP_ROOT_CONTROL);
        cfg.write32(bdf, c.offset + EXP_ROOT_CONTROL, v & !SYSTEM_ERRORS);
    }
}

/// What the firmware says of the errors below one root bridge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Answer {
    /// Nobody asked, or nobody answered.
    #[default]
    None,
    Given,
    Kept,
}

/// Are the errors of a root port, and so of what is below it, the kernel's to take? `first`: the firmware takes the port's errors before anyone
/// (HEST), which no answer changes. `hears`: [`platform_hears`], all there is to go by without an answer.
pub fn is_ours(answer: Answer, first: bool, hears: bool) -> bool {
    !first && match answer {
        Answer::Given => true,
        Answer::Kept => false,
        Answer::None => !hears,
    }
}

/// The kind of error source function `bdf` is to the firmware's table.
pub fn source_kind<C: ConfigSpace>(cfg: &C, bdf: Bdf) -> crate::hest::Kind {
    if crate::groups::is_root_port(cfg, bdf) {
        crate::hest::Kind::RootPort
    } else if crate::groups::is_conventional_bridge(cfg, bdf) {
        crate::hest::Kind::Bridge
    } else {
        crate::hest::Kind::Endpoint
    }
}

/// Let the errors of what is below bridge `bdf` reach the root port.
pub fn pass_errors_up<C: ConfigSpace>(cfg: &mut C, bdf: Bdf) {
    let v = cfg.read32(bdf, OFF_BRIDGE_CONTROL_DWORD);
    cfg.write32(bdf, OFF_BRIDGE_CONTROL_DWORD, v | BRIDGE_SERR);
}

/// Have root port `bdf`, whose message is programmed, interrupt on every error from below it.
/// `false`, and nothing armed: it would send another message than the first, the only one the kernel gave it.
pub fn arm_root<C: ConfigSpace>(cfg: &mut C, bdf: Bdf, at: u16) -> bool {
    if cfg.read32(bdf, at + ROOT_STATUS) >> MESSAGE_SHIFT != 0 {
        return false;
    }
    cfg.write32(bdf, at + ROOT_STATUS, ROOT_STATUS_BITS);
    cfg.write32(bdf, at + ROOT_COMMAND, ROOT_COMMAND_ALL);
    true
}

/// Who told a root port of an error, by requester id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Raised {
    pub corrected: Option<u16>,
    pub uncorrectable: Option<(u16, Severity)>,
    /// Others did too, and the port does not say who.
    pub several: bool,
}

impl Raised {
    /// Is function `rid` to be asked what it found?
    pub fn asks(&self, rid: u16) -> bool {
        self.several || self.corrected == Some(rid) || self.uncorrectable.is_some_and(|u| u.0 == rid)
    }
}

/// Take what root port `bdf` was told. `None`: nothing. An error that comes between the read and the clear raises no message of its own,
/// so ask again until it says nothing.
pub fn take_root<C: ConfigSpace>(cfg: &mut C, bdf: Bdf, at: u16) -> Option<Raised> {
    let status = cfg.read32(bdf, at + ROOT_STATUS);
    if status == u32::MAX || status & ROOT_STATUS_BITS == 0 {
        return None;
    }
    let source = cfg.read32(bdf, at + ERROR_SOURCE);
    cfg.write32(bdf, at + ROOT_STATUS, status & ROOT_STATUS_BITS);
    let severity = if status & FATAL_CAME != 0 { Severity::Fatal } else { Severity::NonFatal };
    Some(Raised {
        corrected: (status & CORRECTED_CAME != 0).then_some(source as u16),
        uncorrectable: (status & UNCORRECTABLE_CAME != 0).then_some(((source >> 16) as u16, severity)),
        several: status & SEVERAL != 0,
    })
}
