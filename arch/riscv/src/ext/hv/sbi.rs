// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SBI calls a VS-mode guest can make (spec 2.0). Nothing is forwarded to host firmware. A hart id is the vCPU index.
//! Guest `time` is host `time` plus `htimedelta` (`GuestCtx::time_skip`, shared, taken at the first entry). With `henvcfg.STCE` clear, every deadline goes through `set_timer`. No DBCN: the console is MMIO.

use azos_arch_api::{HypercallHost, HypercallOutcome, RemoteFence, VcpuStartError};

use super::csr::{VSSIP, VSTIP};
use super::enter::GuestFrame;

pub mod eid {
    pub const BASE: u64 = 0x10;
    pub const TIME: u64 = 0x5449_4D45;
    pub const IPI: u64 = 0x73_5049;
    pub const RFENCE: u64 = 0x5246_4E43;
    pub const HSM: u64 = 0x48_534D;
    pub const SRST: u64 = 0x5352_5354;
}

pub mod fid {
    pub const BASE_SPEC_VERSION: u64 = 0;
    pub const BASE_IMPL_ID: u64 = 1;
    pub const BASE_IMPL_VERSION: u64 = 2;
    pub const BASE_PROBE: u64 = 3;
    pub const BASE_MVENDORID: u64 = 4;
    pub const BASE_MARCHID: u64 = 5;
    pub const BASE_MIMPID: u64 = 6;
    pub const TIME_SET_TIMER: u64 = 0;
    pub const IPI_SEND: u64 = 0;
    pub const RFENCE_FENCE_I: u64 = 0;
    pub const RFENCE_SFENCE_VMA: u64 = 1;
    pub const RFENCE_SFENCE_VMA_ASID: u64 = 2;
    pub const HSM_START: u64 = 0;
    pub const HSM_STOP: u64 = 1;
    pub const HSM_STATUS: u64 = 2;
    pub const SRST_RESET: u64 = 0;
}

/// Signed error the guest reads from `a0`.
pub mod err {
    pub const SUCCESS: i64 = 0;
    pub const FAILED: i64 = -1;
    pub const NOT_SUPPORTED: i64 = -2;
    pub const INVALID_PARAM: i64 = -3;
    pub const DENIED: i64 = -4;
    pub const INVALID_ADDRESS: i64 = -5;
    pub const ALREADY_AVAILABLE: i64 = -6;
}


pub mod hart_state {
    pub const STARTED: u64 = 0;
    pub const STOPPED: u64 = 1;
}


pub mod reset {
    pub const SHUTDOWN: u64 = 0;
    pub const COLD_REBOOT: u64 = 1;
    pub const WARM_REBOOT: u64 = 2;
}

/// SBI spec 2.0, packed as `major << 24 | minor`.
pub const SPEC_VERSION: u64 = 2 << 24;
/// Private implementation id, the bytes of "AzOS". The spec only numbers implementations it names.
pub const IMPL_ID: u64 = 0x417A_4F53;
pub const IMPL_VERSION: u64 = 1;

/// Irq line number of `VSSIP`.
pub const LINE_SOFTWARE: u32 = VSSIP.trailing_zeros();
/// Irq line number of `VSTIP`.
pub const LINE_TIMER: u32 = VSTIP.trailing_zeros();


const SERVED: [u64; 6] = [eid::BASE, eid::TIME, eid::IPI, eid::RFENCE, eid::HSM, eid::SRST];


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbiCall {
    pub eid: u64,
    pub fid: u64,
    pub args: [u64; 6],
}

impl SbiCall {
    pub fn from_frame(f: &GuestFrame) -> SbiCall {
        let g = &f.gpr;
        SbiCall { eid: g[17], fid: g[16], args: [g[10], g[11], g[12], g[13], g[14], g[15]] }
    }
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbiRet {
    pub error: i64,
    pub value: u64,
}

impl SbiRet {
    const fn ok(value: u64) -> SbiRet {
        SbiRet { error: err::SUCCESS, value }
    }
    const fn err(error: i64) -> SbiRet {
        SbiRet { error, value: 0 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    None,
    /// This vCPU stops. The call does not return.
    StopVcpu,
    /// The guest ends. The call does not return.
    EndGuest { kind: u32, reason: u32 },
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handled {
    pub ret: SbiRet,
    pub effect: Effect,
}

const fn done(ret: SbiRet) -> Handled {
    Handled { ret, effect: Effect::None }
}

/// `base == u64::MAX` names every vCPU and the mask is ignored. One hart the VM does not have makes the whole pair `None`.
pub fn targets(mask: u64, base: u64, vcpus: usize) -> Option<u64> {
    let n = vcpus.min(64);
    if base == u64::MAX {
        return Some(if n == 64 { u64::MAX } else { (1u64 << n) - 1 });
    }
    let mut out = 0u64;
    for i in 0..64u64 {
        if mask >> i & 1 == 0 {
            continue;
        }
        let hart = base.checked_add(i)?;
        if hart >= n as u64 {
            return None;
        }
        out |= 1 << hart;
    }
    Some(out)
}

fn each(set: u64, mut f: impl FnMut(usize)) {
    let mut m = set;
    while m != 0 {
        f(m.trailing_zeros() as usize);
        m &= m - 1;
    }
}

/// Work the vCPU loop still has to do, besides the answer, comes back as an [`Effect`].
pub fn handle(call: &SbiCall, caller: usize, host: &mut dyn HypercallHost) -> Handled {
    let a = &call.args;
    match call.eid {
        eid::BASE => done(base(call.fid, a[0])),
        eid::TIME if call.fid == fid::TIME_SET_TIMER => set_timer(a[0], caller, host),
        eid::IPI if call.fid == fid::IPI_SEND => done(send_ipi(a[0], a[1], host)),
        eid::RFENCE => done(rfence(call, host)),
        eid::HSM => hsm(call.fid, a[0], a[1], a[2], host),
        eid::SRST if call.fid == fid::SRST_RESET => system_reset(a[0], a[1]),
        _ => done(SbiRet::err(err::NOT_SUPPORTED)),
    }
}

fn base(function: u64, arg: u64) -> SbiRet {
    match function {
        fid::BASE_SPEC_VERSION => SbiRet::ok(SPEC_VERSION),
        fid::BASE_IMPL_ID => SbiRet::ok(IMPL_ID),
        fid::BASE_IMPL_VERSION => SbiRet::ok(IMPL_VERSION),
        fid::BASE_PROBE => SbiRet::ok(SERVED.contains(&arg) as u64),
        // A virtual hart has no vendor, architecture, or implementation id.
        fid::BASE_MVENDORID | fid::BASE_MARCHID | fid::BASE_MIMPID => SbiRet::ok(0),
        _ => SbiRet::err(err::NOT_SUPPORTED),
    }
}

/// The guest names a value of its `time` CSR; the monitor's clock counts ticks. A later deadline drops a timer interrupt that was already pending.
fn set_timer(deadline: u64, caller: usize, host: &mut dyn HypercallHost) -> Handled {
    host.arm_timer(caller, azos_arch_api::clock_scale::COUNTER.ticks_ceil(deadline), LINE_TIMER);
    done(SbiRet::ok(0))
}

fn send_ipi(mask: u64, base: u64, host: &mut dyn HypercallHost) -> SbiRet {
    let Some(set) = targets(mask, base, host.vcpus()) else { return SbiRet::err(err::INVALID_PARAM) };
    each(set, |v| host.raise_irq(v, LINE_SOFTWARE));
    SbiRet::ok(0)
}

fn rfence(call: &SbiCall, host: &mut dyn HypercallHost) -> SbiRet {
    let a = &call.args;
    let fence = match call.fid {
        fid::RFENCE_FENCE_I => RemoteFence::Insn,
        fid::RFENCE_SFENCE_VMA => match tlb_range(a[2], a[3]) {
            Some((start, size)) => RemoteFence::Tlb { start, size, asid: None },
            None => return validate_only(a[0], a[1], host),
        },
        fid::RFENCE_SFENCE_VMA_ASID => match tlb_range(a[2], a[3]) {
            Some((start, size)) => RemoteFence::Tlb { start, size, asid: Some(a[4]) },
            None => return validate_only(a[0], a[1], host),
        },
        _ => return SbiRet::err(err::NOT_SUPPORTED),
    };
    let Some(set) = targets(a[0], a[1], host.vcpus()) else { return SbiRet::err(err::INVALID_PARAM) };
    each(set, |v| host.fence(v, fence));
    SbiRet::ok(0)
}

/// The range is empty, so there is nothing to fence, but the named harts are still checked.
fn validate_only(mask: u64, base: u64, host: &dyn HypercallHost) -> SbiRet {
    match targets(mask, base, host.vcpus()) {
        Some(_) => SbiRet::ok(0),
        None => SbiRet::err(err::INVALID_PARAM),
    }
}

/// `start == 0, size == 0` and any `size == u64::MAX` cover the whole space. Any other zero size is empty (`None`).
fn tlb_range(start: u64, size: u64) -> Option<(u64, u64)> {
    match (start, size) {
        (0, 0) => Some((0, u64::MAX)),
        (_, 0) => None,
        _ => Some((start, size)),
    }
}

fn hsm(function: u64, hartid: u64, addr: u64, opaque: u64, host: &mut dyn HypercallHost) -> Handled {
    match function {
        fid::HSM_START => done(hart_start(hartid, addr, opaque, host)),
        fid::HSM_STOP => Handled { ret: SbiRet::ok(0), effect: Effect::StopVcpu },
        fid::HSM_STATUS => {
            if hartid >= host.vcpus() as u64 {
                return done(SbiRet::err(err::INVALID_PARAM));
            }
            let st = if host.vcpu_running(hartid as usize) { hart_state::STARTED } else { hart_state::STOPPED };
            done(SbiRet::ok(st))
        }
        _ => done(SbiRet::err(err::NOT_SUPPORTED)),
    }
}

fn hart_start(hartid: u64, addr: u64, opaque: u64, host: &mut dyn HypercallHost) -> SbiRet {
    if hartid >= host.vcpus() as u64 {
        return SbiRet::err(err::INVALID_PARAM);
    }
    let v = hartid as usize;
    if host.vcpu_running(v) {
        return SbiRet::err(err::ALREADY_AVAILABLE);
    }
    match host.start_vcpu(v, addr, opaque) {
        Ok(()) => SbiRet::ok(0),
        Err(VcpuStartError::BadAddress) => SbiRet::err(err::INVALID_ADDRESS),
        Err(VcpuStartError::AlreadyRunning) => SbiRet::err(err::ALREADY_AVAILABLE),
        Err(VcpuStartError::Failed) => SbiRet::err(err::FAILED),
    }
}

fn system_reset(kind: u64, reason: u64) -> Handled {
    if kind > reset::WARM_REBOOT {
        return done(SbiRet::err(err::INVALID_PARAM));
    }
    Handled { ret: SbiRet::ok(0), effect: Effect::EndGuest { kind: kind as u32, reason: reason as u32 } }
}


const ECALL_LEN: u8 = 4;

/// `hart_stop` and `system_reset` return before the frame is updated.
pub fn serve(frame: &mut GuestFrame, caller: usize, host: &mut dyn HypercallHost) -> HypercallOutcome {
    let h = handle(&SbiCall::from_frame(frame), caller, host);
    match h.effect {
        Effect::StopVcpu => return HypercallOutcome::StopVcpu,
        Effect::EndGuest { kind, reason } => return HypercallOutcome::EndGuest { kind, reason },
        Effect::None => {}
    }
    frame.gpr[10] = h.ret.error as u64;
    frame.gpr[11] = h.ret.value;
    frame.skip_insn(ECALL_LEN);
    HypercallOutcome::Served
}

/// Past this many pages, one flush of the whole TLB is cheaper.
pub const RANGE_PAGES_MAX: u64 = 64;
const PAGE: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vvma {
    /// Whole VS-stage TLB: `hfence.vvma x0, x0`.
    All,
    /// One ASID: `hfence.vvma x0, asid`.
    Asid(u64),
    /// `count` pages from `first`. `asid == None` means rs2 is x0.
    Pages { first: u64, count: u64, asid: Option<u64> },
}

/// `None` when the range is empty. A wrap, or more than [`RANGE_PAGES_MAX`] pages, is flushed whole. `size == u64::MAX` is everything.
pub fn vvma_plan(start: u64, size: u64, asid: Option<u64>) -> Option<Vvma> {
    if size == 0 {
        return None;
    }
    let whole = match asid {
        Some(a) => Vvma::Asid(a),
        None => Vvma::All,
    };
    if size == u64::MAX {
        return Some(whole);
    }
    let first = start & !(PAGE - 1);
    let Some(end) = start.checked_add(size) else { return Some(whole) };
    let count = (end - first).div_ceil(PAGE);
    if count > RANGE_PAGES_MAX {
        return Some(whole);
    }
    Some(Vvma::Pages { first, count, asid })
}

/// funct7 is 0010001. [`super::gstage::HFENCE_VVMA`] is the `x0, x0` encoding.
pub const fn hfence_vvma_word(rs1: u32, rs2: u32) -> u32 {
    super::gstage::HFENCE_VVMA | (rs2 << 20) | (rs1 << 15)
}

/// `hfence.vvma` applies to the guest in `hgatp.VMID`. `None` is x0.
pub trait Hart {
    fn select_guest(&mut self, hgatp: u64);
    fn fence_i(&mut self);
    fn hfence_vvma(&mut self, va: Option<u64>, asid: Option<u64>);
}


pub fn execute_on(hart: &mut dyn Hart, hgatp: u64, fence: &RemoteFence) {
    match *fence {
        RemoteFence::Insn => hart.fence_i(),
        RemoteFence::Tlb { start, size, asid } => {
            let Some(plan) = vvma_plan(start, size, asid) else { return };
            // `hfence.vvma` follows the `hgatp` loaded here, not whichever guest this hart ran last.
            hart.select_guest(hgatp);
            match plan {
                Vvma::All => hart.hfence_vvma(None, None),
                Vvma::Asid(a) => hart.hfence_vvma(None, Some(a)),
                Vvma::Pages { first, count, asid } => {
                    for i in 0..count {
                        hart.hfence_vvma(Some(first + i * PAGE), asid);
                    }
                }
            }
        }
    }
}


pub fn execute(hgatp: u64, fence: &RemoteFence) {
    execute_on(&mut Real, hgatp, fence)
}

/// Off riscv64 the fence instructions are absent, so these methods do nothing.
pub struct Real;

#[cfg(target_arch = "riscv64")]
const A0: u32 = 10;
#[cfg(target_arch = "riscv64")]
const A1: u32 = 11;

#[cfg(target_arch = "riscv64")]
impl Hart for Real {
    fn select_guest(&mut self, hgatp: u64) {
        // SAFETY: H is usable when a guest runs, and the guest's own entry loads both again.
        super::vscsr::select_guest(hgatp, |a, v| unsafe { super::vscsr::write_ctl(a, v) });
    }

    fn fence_i(&mut self) {
        // SAFETY: an instruction fence; no operand.
        unsafe { core::arch::asm!("fence.i", options(nostack)) };
    }

    fn hfence_vvma(&mut self, va: Option<u64>, asid: Option<u64>) {
        // SAFETY: a fence on a0 = guest virtual address, a1 = ASID; x0 is
        // "all". H is usable when a guest runs.
        unsafe {
            match (va, asid) {
                (None, None) => {
                    core::arch::asm!(".word {w}", w = const super::gstage::HFENCE_VVMA, options(nostack))
                }
                (None, Some(a)) => core::arch::asm!(".word {w}", w = const hfence_vvma_word(0, A1),
                    in("a1") a, options(nostack)),
                (Some(v), None) => core::arch::asm!(".word {w}", w = const hfence_vvma_word(A0, 0),
                    in("a0") v, options(nostack)),
                (Some(v), Some(a)) => core::arch::asm!(".word {w}", w = const hfence_vvma_word(A0, A1),
                    in("a0") v, in("a1") a, options(nostack)),
            }
        }
    }
}

#[cfg(not(target_arch = "riscv64"))]
impl Hart for Real {
    fn select_guest(&mut self, _hgatp: u64) {}
    fn fence_i(&mut self) {}
    fn hfence_vvma(&mut self, _va: Option<u64>, _asid: Option<u64>) {}
}
