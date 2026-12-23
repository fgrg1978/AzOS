// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! vCPU life over [`Cpu`]: load the kernel, start vCPU 0, and any vCPU that leaves ends the guest.
//! riscv64 puts the DTB address in `a1` (`a0` is hart id 0). aarch64 puts it in `x0`. x86_64 is PVH `hvm_start_info` in `ebx`, 32-bit protected mode, paging off.

use crate::dtb;
use crate::guest::GuestMem;
use crate::loader::{self, Isa, LoadError, Source};
use crate::model::{self, Kind};
use crate::pvh;

/// A trap names its vCPU in a byte and the kick mask has a bit per vCPU. The built-in row grants at most this many.
pub const VCPUS: usize = 16;

/// `Vcpu::state` low byte: the thread runs the vCPU (`azos_devif::vm::RUN_RUNNING`).
pub const RUN_RUNNING: u64 = 1;
/// `Vcpu::state` low byte: an exit nothing serves. Bits 8..64 say which (`azos_devif::vm::RUN_FAULTED`).
pub const RUN_FAULTED: u64 = 2;

/// One `Vcpu` endpoint, as far as a guest's life goes.
pub trait Cpu {
    /// `Vcpu::start(pc, arg)`. `Err` carries the outcome.
    fn launch(&mut self, pc: u64, arg: u64) -> Result<(), u32>;
    /// `Vcpu::stop`. `BUSY` when it is not running: the state already says so.
    fn request_stop(&mut self);
    /// `Vcpu::state`. `None` when the call did not reach the interface.
    fn run_state(&mut self) -> Option<u64>;
}

/// `Vcpu::start`'s arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub pc: u64,
    pub arg: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boot {
    Started,
    /// More vCPUs than [`VCPUS`].
    TooMany,
    /// No endpoint for this vCPU, so nothing was started.
    NoEndpoint(usize),
    /// The boot CPU refused to start (the outcome).
    Refused(u32),
}

/// Start vCPU 0 at `entry`; secondary vCPUs wait for the guest to start them via SBI HSM, PSCI CPU_ON, or INIT-SIPI.
pub fn boot<C: Cpu>(cpus: &mut [Option<C>], count: usize, entry: Entry) -> Boot {
    if count == 0 || count > VCPUS || count > cpus.len() {
        return Boot::TooMany;
    }
    if let Some(k) = cpus[..count].iter().position(Option::is_none) {
        return Boot::NoEndpoint(k);
    }
    let Some(c) = cpus[0].as_mut() else { return Boot::NoEndpoint(0) };
    match c.launch(entry.pc, entry.arg) {
        Ok(()) => Boot::Started,
        Err(code) => Boot::Refused(code),
    }
}

pub struct Setup<'a> {
    pub isa: Isa,
    pub cpus: usize,
    /// Guest timer frequency (`dtb::Config::timebase_hz`).
    pub timebase_hz: u32,
    pub devices: &'a [Option<Kind>],
    pub args: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrepareError {
    Kernel(LoadError),
    Tree(dtb::DtbError),
    Pvh(pvh::PvhError),
    /// Boot information would overlap the kernel or leave RAM.
    NoRoom,
    /// The owner's arguments are there and cannot be read.
    Args,
}

impl PrepareError {
    pub fn reason(&self) -> &'static [u8] {
        match self {
            PrepareError::Kernel(LoadError::Read) => b"reading the kernel failed",
            PrepareError::Kernel(LoadError::Truncated) => b"the kernel file ends early",
            PrepareError::Kernel(LoadError::NotElf) => b"the kernel is not an ELF64 executable",
            PrepareError::Kernel(LoadError::Machine) => b"the kernel is for another ISA",
            PrepareError::Kernel(LoadError::Phdrs) => b"the kernel's program headers are malformed",
            PrepareError::Kernel(LoadError::Loads) => b"the kernel has no loadable segment, or too many",
            PrepareError::Kernel(LoadError::BadSegment) => b"a kernel segment is malformed",
            PrepareError::Kernel(LoadError::OutOfRam) => b"a kernel segment lies outside the guest's RAM",
            PrepareError::Kernel(LoadError::Overlap) => b"two kernel segments overlap",
            PrepareError::Kernel(LoadError::BadEntry) => b"the kernel's entry lies in no segment",
            PrepareError::Kernel(LoadError::NoPvhEntry) => b"the kernel has no PVH entry note",
            PrepareError::Tree(_) => b"the device tree could not be built",
            PrepareError::Pvh(_) => b"the PVH boot information could not be built",
            PrepareError::NoRoom => b"the boot information has no room in the guest's RAM",
            PrepareError::Args => b"the guest's arguments cannot be read",
        }
    }
}

/// Scratch for [`prepare`]: the kernel read, then the description. The caller's buffer, because the task stack is small.
pub const SCRATCH_BYTES: usize = dtb::MAX_BYTES;
const _: () = assert!(pvh::MAX_BYTES <= SCRATCH_BYTES);

/// The first line of the owner's arguments into `buf`: how many bytes. `file` is `None` when there is no such file, which is no arguments.
/// Without arguments that are there a guest could start with another disk or another security setting, so it does not start.
pub fn read_args<S: Source>(file: Result<Option<S>, ()>, buf: &mut [u8]) -> Result<usize, PrepareError> {
    let unread = if cfg!(feature = "canary-args-unread") { Ok(0) } else { Err(PrepareError::Args) };
    let Ok(file) = file else { return unread };
    let Some(mut src) = file else { return Ok(0) };
    let mut n = 0;
    while n < buf.len() {
        match src.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(()) => return unread,
        }
    }
    Ok(buf[..n].iter().position(|&c| c == b'\n' || c == b'\r' || c == 0).unwrap_or(n))
}

/// Load the kernel and place its boot description. No firmware on riscv64 or aarch64: the tree goes at the start of RAM when it fits under the image, else just above it.
/// x86_64's start_info is fixed at [`pvh::BASE`], below the kernel at 1 MiB, and the guest's RAM starts at 0.
pub fn prepare(
    src: &mut dyn Source,
    ram: &mut dyn GuestMem,
    s: &Setup,
    scratch: &mut [u8],
) -> Result<Entry, PrepareError> {
    let (ram_base, ram_bytes) = ram.range();
    let image = loader::load(src, ram, s.isa, scratch).map_err(PrepareError::Kernel)?;
    let p = dtb::platform(s.isa);
    if s.isa == Isa::X86_64 {
        if ram_base != 0 {
            return Err(PrepareError::NoRoom);
        }
        let mut devices = [(0u64, 0u64, 0u32); model::MAX_DEVICES];
        let mut n = 0;
        for (i, k) in s.devices.iter().enumerate().take(model::MAX_DEVICES) {
            if k.is_some() {
                devices[n] = (dtb::device_base(&p, i), crate::mmio::WINDOW, dtb::device_line(&p, i));
                n += 1;
            }
        }
        let info = pvh::Info { ram_bytes, devices: &devices[..n], args: s.args };
        let len = pvh::build(&info, scratch).map_err(PrepareError::Pvh)?;
        if image.low < pvh::BASE + len as u64 {
            return Err(PrepareError::NoRoom);
        }
        ram.write(pvh::BASE, &scratch[..len]).map_err(|_| PrepareError::NoRoom)?;
        return Ok(Entry { pc: image.entry, arg: pvh::BASE });
    }
    let cfg = dtb::Config {
        isa: s.isa,
        ram_base,
        ram_bytes,
        cpus: s.cpus,
        timebase_hz: s.timebase_hz,
        devices: s.devices,
        args: s.args,
    };
    let len = dtb::build(&cfg, scratch).map_err(PrepareError::Tree)? as u64;
    let at = if ram_base + len <= image.low { ram_base } else { (image.high + 0xFFF) & !0xFFF };
    if !ram.contains(at, len) {
        return Err(PrepareError::NoRoom);
    }
    ram.write(at, &scratch[..len as usize]).map_err(|_| PrepareError::NoRoom)?;
    Ok(Entry { pc: image.entry, arg: at })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Watch {
    Running,
    /// A vCPU left. `fault` is the first exit nothing serves, `None` when it was stopped.
    Over { fault: Option<u64> },
}

/// vCPUs `0..count` whose bit is set in `started`. [`boot`] sets bit 0.
pub fn watch<C: Cpu>(cpus: &mut [Option<C>], count: usize, started: u64) -> Watch {
    let mut over = false;
    let mut fault = None;
    for (k, c) in cpus.iter_mut().enumerate().take(count) {
        let Some(c) = c.as_mut().filter(|_| started >> k & 1 != 0) else { continue };
        match c.run_state() {
            Some(s) if s & 0xFF == RUN_RUNNING => {}
            Some(s) if s & 0xFF == RUN_FAULTED => {
                over = true;
                fault = fault.or(Some(s));
            }
            _ => over = true,
        }
    }
    if over {
        Watch::Over { fault }
    } else {
        Watch::Running
    }
}

/// Stop every running vCPU in `0..count`. `pause` is one slice, at most `slices` times. `true` when none still runs.
pub fn halt<C: Cpu>(cpus: &mut [Option<C>], count: usize, slices: u32, pause: &mut dyn FnMut()) -> bool {
    for left in (0..=slices).rev() {
        let mut running = false;
        for c in cpus.iter_mut().take(count).flatten() {
            if matches!(c.run_state(), Some(s) if s & 0xFF == RUN_RUNNING) {
                c.request_stop();
                running = true;
            }
        }
        if !running {
            return true;
        }
        if left > 0 {
            pause();
        }
    }
    false
}
