// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! vCPU loop: enter the guest, serve the exit, enter again.
//!
//! One thread per vCPU, on a hart with no deadline reservation. The kernel
//! supplies [`RunHost`]. MMIO in the interrupt-controller window is served in
//! place ([`RunHost::intc_mmio`]). A store the envelope forbids is dropped and
//! recorded (`Rule::GuestEgress`). Other decoded device MMIO is a [`Trap`];
//! the vCPU waits for its [`Completion`]. MMIO nowhere registered reads as 0
//! and drops stores. `Wait` sleeps until a virtual interrupt or a stop.
//! `HostInterrupt` yields the hart. A hypercall goes through
//! [`Hypervisor::hypercall`]; fences it asked of other vCPUs finish before the
//! guest runs on. Anything else (CPUID, system registers, port I/O, an
//! undecoded fault, an unserved hypercall) faults the vCPU ([`fault_code`]).
//! A hypercall that ends the machine is [`shutdown_code`].
//!
//! `stop` and `pause` are read before every entry and while waiting, and a
//! host interrupt ends an entry, so a guest that never exits is out within a
//! timer tick. Pause leaves the context and the not-yet-completed access
//! where the exit put them. The VM has one clock: time every running vCPU was
//! held together ([`RunHost::lost`]) is applied as [`GuestCtx::time_skip`]
//! (`htimedelta`, `CNTVOFF_EL2`, or the VMCB TSC offset). The first entry
//! carries all of it, so a vCPU started later reads the same clock.

use azos_arch_api::{Exit, GuestCtx, HypercallHost, HypercallOutcome, Hypervisor, MmioAccess, MmioDone, RemoteFence};
use azos_decision::{Rule, Verdict};
use azos_topology::Envelope;

use crate::backend::{self, Backend};
use crate::trapwire::{cpl, Completion, Trap};
use crate::vm::{Space, Window, MAX_WINDOWS};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostError {
    /// The ring holds as many traps as it can: try again after waiting.
    Full,
    /// Nobody will answer: the monitor's event port or page is gone.
    Gone,
}

/// What the loop needs of the kernel.
pub trait RunHost {
    fn stop_requested(&mut self) -> bool;
    /// Has `Vcpu::pause` been asked (and `Vcpu::resume` not)?
    fn pause_requested(&mut self) -> bool {
        false
    }
    /// The loop holds the guest. The guest clock stops only while every running
    /// vCPU of the VM holds.
    fn freeze(&mut self) {}
    fn thaw(&mut self) {}
    /// Host ticks the guest clock lags: time the VM was held. It only grows,
    /// and only while no vCPU runs.
    fn lost(&mut self) -> u64 {
        0
    }
    /// Virtual interrupt lines raised since the last call. This call takes them.
    fn take_irqs(&mut self) -> u64;
    /// Next trap sequence for vCPU `vcpu`. It does not repeat within the VM's
    /// life ([`crate::ring::Mailbox::next_seq`]).
    fn next_seq(&mut self, vcpu: u8) -> u32;
    /// Post `t`, remember that this vCPU waits for it, and wake the device models.
    fn post(&mut self, t: &Trap) -> Result<(), PostError>;
    /// The posted trap's answer, or `None` after a bounded wait. The loop then
    /// checks [`RunHost::stop_requested`] and asks again.
    fn answer(&mut self) -> Option<Completion>;
    /// Sleep until a virtual interrupt, a stop, or a bounded time.
    fn park(&mut self);
    fn yield_now(&mut self);
    /// Serve `a` if it falls in the VM interrupt controller (the PLIC). A load's
    /// value, or 0 for a store. `None`: not that window. `value` is the store
    /// data. The controller is shared, so a raised line is the host's to kick.
    fn intc_mmio(&mut self, a: &MmioAccess, value: u64) -> Option<u64> {
        let _ = (a, value);
        None
    }
    /// The VM as a hypercall sees it. `None`: a hypercall faults the vCPU.
    fn hypercall_host(&mut self) -> Option<&mut dyn HypercallHost> {
        None
    }
    /// Next fence other vCPUs asked of this one. The loop runs it before entry.
    fn take_fence(&mut self) -> Option<RemoteFence> {
        None
    }
    /// A fence from the last hypercall is still outstanding. The guest stays
    /// stopped until none is.
    fn fences_outstanding(&mut self) -> bool {
        false
    }
}

/// What the loop reads of a VM, copied when the vCPU starts: the windows and
/// backends cannot change while it runs.
#[derive(Clone, Copy, Debug)]
pub struct RunView {
    /// The VM's index (its decisions' subject is `index + 1`, the badge).
    pub index: u8,
    pub envelope: Envelope,
    kinds: u64,
    devices: u8,
    windows: [Option<Window>; MAX_WINDOWS],
}

impl RunView {
    pub fn new(vm: &crate::vm::Vm) -> RunView {
        RunView {
            index: vm.index,
            envelope: vm.envelope,
            kinds: vm.kinds,
            devices: vm.devices_len() as u8,
            windows: vm.windows(),
        }
    }

    fn window_at(&self, space: Space, addr: u64) -> Option<Window> {
        self.windows.iter().flatten().copied().find(|w| w.space == space && addr >= w.base && addr - w.base < w.len)
    }

    fn backend(&self, device: u8) -> Option<Backend> {
        if device >= self.devices {
            return None;
        }
        backend::kind_at(self.kinds, device as usize)
    }
}

/// What to do with a decoded MMIO access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Routed {
    /// Post this trap and wait for the answer.
    Post(Trap),
    /// No device: a load reads this value.
    NoDevice(u64),
    /// The envelope forbids it: dropped, and the refusal is to be recorded.
    Refused { backend: Backend, gpa: u64 },
}

/// Where vCPU `vcpu`'s decoded MMIO goes. `value` is the store data; `seq`
/// is what a trap carries.
pub fn route_mmio(view: &RunView, vcpu: u8, a: &MmioAccess, value: u64, seq: u32) -> Routed {
    let Some(w) = view.window_at(Space::Mmio, a.gpa) else { return Routed::NoDevice(0) };
    let Some(b) = view.backend(w.device) else { return Routed::NoDevice(0) };
    if a.write && !backend::allows(view.envelope, b.reach()) {
        return Routed::Refused { backend: b, gpa: a.gpa };
    }
    let mask = if a.size >= 8 { u64::MAX } else { (1u64 << (a.size as u32 * 8)) - 1 };
    Routed::Post(Trap { seq, vcpu, write: a.write, len: a.size, gpa: a.gpa, data: if a.write { value & mask } else { 0 } })
}

/// Record a refused egress: VM `index` was asked for an effect of `backend`
/// past `envelope`. Subject is the VM badge. Numbers are the kind code, the
/// guest-physical address (0 for an attach), and the envelope level.
pub fn record_refusal(index: u8, envelope: Envelope, backend: Backend, gpa: u64) {
    azos_decision::record(
        Rule::GuestEgress,
        Verdict::Refuse,
        crate::vm::vm_badge(index),
        [backend as u64, gpa, envelope as u64],
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// `Vcpu::stop`, or the guest stopped its own vCPU (SBI `hart_stop`).
    Requested,
    /// An exit the loop does not serve; the code is [`fault_code`]'s.
    Fault(u64),
}

/// `fault_code` kinds (the top byte).
pub mod fault {
    pub const STAGE2: u64 = 1;
    pub const PIO: u64 = 2;
    pub const HYPERCALL: u64 = 3;
    pub const CPUID: u64 = 4;
    pub const SYSREG: u64 = 5;
    pub const SHUTDOWN: u64 = 6;
    pub const INVALID_STATE: u64 = 7;
    pub const OTHER: u64 = 8;
    /// The monitor's trap page or event port is gone.
    pub const MONITOR_GONE: u64 = 9;
}

/// An unserved exit as a word: kind in the top byte ([`fault`]), the exit's
/// address, raw code, or port in the rest.
pub fn fault_code(e: &Exit) -> u64 {
    let (k, d) = match *e {
        Exit::Fault { gpa, .. } => (fault::STAGE2, gpa),
        Exit::Pio(p) => (fault::PIO, p.port as u64),
        Exit::Hypercall => (fault::HYPERCALL, 0),
        Exit::Cpuid => (fault::CPUID, 0),
        Exit::SysReg { write } => (fault::SYSREG, write as u64),
        Exit::Shutdown => (fault::SHUTDOWN, 0),
        Exit::InvalidState => (fault::INVALID_STATE, 0),
        Exit::Other(c) => (fault::OTHER, c),
        // Never faults: served.
        Exit::Mmio(a) => (fault::STAGE2, a.gpa),
        Exit::Wait | Exit::HostInterrupt => (fault::OTHER, 0),
    };
    k << 56 | (d & ((1 << 56) - 1))
}

/// [`Stop::Fault`] for a guest that ended the machine: [`fault::SHUTDOWN`] in
/// the top byte, reset kind (0 shutdown, 1 cold, 2 warm) in bits 32.., reason
/// in the low 32.
pub const fn shutdown_code(kind: u32, reason: u32) -> u64 {
    fault::SHUTDOWN << 56 | (kind as u64) << 32 | reason as u64
}

/// Run `ctx` until it stops. `view` is the VM as of the start.
pub fn run(hv: &dyn Hypervisor, ctx: &mut GuestCtx, view: &RunView, host: &mut dyn RunHost) -> Stop {
    // Lost time already applied to this vCPU's clock. The first entry applies all of it.
    let mut applied = 0;
    ctx.time_skip = host.lost();
    loop {
        if host.stop_requested() {
            return Stop::Requested;
        }
        if host.pause_requested() {
            if !hold(hv, ctx, host) {
                return Stop::Requested;
            }
            ctx.time_skip = host.lost().wrapping_sub(applied);
        }
        serve_fences(hv, ctx, host);
        ctx.irqs = host.take_irqs();
        let exit = hv.enter(ctx);
        ctx.started = true;
        ctx.irqs = 0;
        applied = applied.wrapping_add(core::mem::take(&mut ctx.time_skip));
        match exit {
            Exit::HostInterrupt => host.yield_now(),
            Exit::Wait => host.park(),
            Exit::Mmio(a) => {
                if let Some(v) = host.intc_mmio(&a, ctx.mmio_value) {
                    complete(ctx, a, v);
                    continue;
                }
                match route_mmio(view, ctx.vcpu, &a, ctx.mmio_value, 0) {
                    Routed::NoDevice(v) => complete(ctx, a, v),
                    Routed::Refused { backend, gpa } => {
                        record_refusal(view.index, view.envelope, backend, gpa);
                        complete(ctx, a, 0);
                    }
                    Routed::Post(mut t) => {
                        t.seq = host.next_seq(ctx.vcpu);
                        match wait_for(host, &t) {
                            Ok(cpl) => {
                                let v = if cpl.status == cpl::OK && !a.write { cpl.data } else { 0 };
                                complete(ctx, a, v);
                            }
                            Err(stop) => return stop,
                        }
                    }
                }
            }
            Exit::Hypercall => {
                let served = match host.hypercall_host() {
                    Some(h) => hv.hypercall(ctx, h),
                    None => HypercallOutcome::Unserved,
                };
                match served {
                    HypercallOutcome::Served => {
                        // The guest does not run until fences it asked of others are done.
                        // While waiting it serves fences asked of it, so two vCPUs cannot deadlock.
                        while host.fences_outstanding() {
                            serve_fences(hv, ctx, host);
                            if host.stop_requested() {
                                return Stop::Requested;
                            }
                            host.yield_now();
                        }
                    }
                    HypercallOutcome::StopVcpu => return Stop::Requested,
                    HypercallOutcome::EndGuest { kind, reason } => return Stop::Fault(shutdown_code(kind, reason)),
                    HypercallOutcome::Unserved => return Stop::Fault(fault_code(&Exit::Hypercall)),
                }
            }
            other => return Stop::Fault(fault_code(&other)),
        }
    }
}

/// Hold until `Vcpu::resume`. `false` if a stop ended it. The context, including
/// an access the exit has not completed, stays as the exit left it.
fn hold(hv: &dyn Hypervisor, ctx: &mut GuestCtx, host: &mut dyn RunHost) -> bool {
    host.freeze();
    while host.pause_requested() {
        // A vCPU that asked this one for a fence waits for it.
        serve_fences(hv, ctx, host);
        if host.stop_requested() {
            host.thaw();
            return false;
        }
        host.park();
    }
    host.thaw();
    true
}

/// Fences other vCPUs asked of this one, on the hart about to run it.
fn serve_fences(hv: &dyn Hypervisor, ctx: &GuestCtx, host: &mut dyn RunHost) {
    while let Some(f) = host.take_fence() {
        hv.remote_fence(ctx, &f);
    }
}

/// The access is done as far as the guest can tell: the ISA writes a load's
/// value and steps past the instruction on the next entry.
fn complete(ctx: &mut GuestCtx, access: MmioAccess, value: u64) {
    let mask = if access.size >= 8 { u64::MAX } else { (1u64 << (access.size as u32 * 8)) - 1 };
    ctx.completed = Some(MmioDone { access, value: value & mask });
}

/// Post `t` and wait for its answer. A stop between waits ends the vCPU.
fn wait_for(host: &mut dyn RunHost, t: &Trap) -> Result<Completion, Stop> {
    loop {
        match host.post(t) {
            Ok(()) => break,
            Err(PostError::Gone) => return Err(Stop::Fault(fault::MONITOR_GONE << 56)),
            Err(PostError::Full) => {
                if host.stop_requested() {
                    return Err(Stop::Requested);
                }
                host.yield_now();
            }
        }
    }
    loop {
        if let Some(c) = host.answer() {
            return Ok(c);
        }
        if host.stop_requested() {
            return Err(Stop::Requested);
        }
    }
}
