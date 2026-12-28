// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One hart. A task that cannot continue is a saved [`Frame`], never a kernel stack held across the wait.
//! A handler writes the caller's frame now, or leaves it for whoever finishes the exchange.
//! No fork and no exec. A task exists because a row declares it. Any other syscall number answers -1.

use core::fmt::Write;

use azos_abi::cap::{launch_name, ty, CapHandle, CapKind, CapPerms, CapType};
use azos_abi::error::Status;
use azos_abi::invoke::{is_domain_self, op_kind, op_of, split_words, unused_words_zero, DOMAIN_UPTIME, LOG_CONSOLE_WRITE, INVOKE_FLAGS_KNOWN, INVOKE_OP_MASK, INVOKE_REGS};
use azos_abi::syscall_nr::*;
use azos_abi::time::{ns_to_ticks_ceil, ticks_to_ns};
use azos_topology::types::{CapSpec, TaskSpec};
use azos_topology::{RowSched, Topology};

use crate::captable::{CapError, CapSlot, CapTable};
use crate::ceiling;
use crate::chip;
use crate::config::*;
use crate::domain::{contig_size, round_up, Domain, DomainError, Kind, Pool, Region};
use crate::grant::Grants;
use crate::pi_attr::PiAttr;
use crate::pmp_core::{self, PmpEntry, R, W, X};
use crate::rt_core::{us_to_ticks, Cbs};
use crate::sc::{classify, Class};
use crate::sched::{self, Entity};

/// Registers of a trapped task. `x0` is unused (it stays zero), then the program counter.
/// `trap.rs` saves and restores this layout, so the field order is fixed.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Frame {
    /// `x0` through `x31`. The `x0` slot is never read.
    pub x: [usize; 32],
    /// `mepc` to resume at.
    pub pc: usize,
}

const _: () = assert!(core::mem::offset_of!(Frame, pc) == 32 * core::mem::size_of::<usize>());

impl Frame {
    /// Cleared. Nothing has run in it yet.
    pub const ZERO: Self = Self { x: [0; 32], pc: 0 };
}

/// Argument registers are `x10` through `x17`.
const A0: usize = 10;
const A7: usize = 17;
const SP: usize = 2;
const GP: usize = 3;
/// Register-form reply once the exchange is already gone.
const OVER: isize = -(Status::Over as isize);
const REFUSED: isize = -(Status::Refused as isize);

/// One region, as the task is told about it.
/// Address and length are one machine word each. The task that reads the block is on this same machine. The other fields are bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct RegionRec {
    /// First byte of the region.
    pub base: usize,
    /// Length, in bytes.
    pub size: usize,
    /// `pmp_core::{R, W, X}` bits.
    pub perm: u8,
    /// [`REGION_ANON`], [`REGION_PHYS`] or [`REGION_CONTIG`].
    pub kind: u8,
    /// Phys: the `mmio.N` index. Contig: the pipeline's index in the topology. Anon: 0.
    pub index: u8,
    /// Kept zero.
    pub _pad: u8,
}

/// [`RegionRec::kind`] for the task's own memory.
pub const REGION_ANON: u8 = 0;
/// [`RegionRec::kind`] for a device window.
pub const REGION_PHYS: u8 = 1;
/// [`RegionRec::kind`] for a contiguous block.
pub const REGION_CONTIG: u8 = 2;

/// Regions a start block lists: the task's own part, and what its capabilities map.
/// Eight regions at one PMP entry each fill a domain.
pub const START_REGIONS: usize = 8;

/// Block the kernel writes at the top of a task's own memory. The second argument register points at it.
/// There is no MMU, so nothing is mapped. This stands in for `mmap` and `DEVICE_MMIO_MAP`: the task is told where the memory it was granted lives.
/// The stack starts below the block.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct StartInfo {
    /// How many regions are listed, from 1 up to `START_REGIONS`. The first is always the Anon one.
    pub n: u32,
    /// Kept zero.
    pub _pad: u32,
    /// The listed regions.
    pub regions: [RegionRec; START_REGIONS],
}

// Two words and four bytes, padded out to a word. 12 bytes on rv32.
const REGION_REC: usize = (2 * core::mem::size_of::<usize>() + 4).next_multiple_of(core::mem::size_of::<usize>());
const _: () = assert!(core::mem::size_of::<RegionRec>() == REGION_REC);
const _: () = assert!(core::mem::size_of::<StartInfo>() == 8 + START_REGIONS * REGION_REC);

/// Operations the kernel asks of the machine.
pub trait Hw {
    /// `mtime`, counted in timebase ticks.
    fn now(&self) -> u64;
    /// Write these bytes to the console.
    fn console(&mut self, bytes: &[u8]);
    /// Install the whole PMP table, all `PMP_ENTRIES` of them.
    fn program_pmp(&mut self, table: &[PmpEntry; PMP_ENTRIES]);
    /// Copy `out.len()` bytes from `addr`.
    /// Called only for a range the task's domain already admitted.
    fn read_user(&self, addr: usize, out: &mut [u8]);
}

struct Out<'a, H: Hw>(&'a mut H);

impl<H: Hw> Write for Out<'_, H> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.console(s.as_bytes());
        Ok(())
    }
}

macro_rules! say {
    ($hw:expr, $($arg:tt)*) => {{ let _ = writeln!(Out(&mut *$hw), $($arg)*); }};
}

/// An image this kernel can start. The name is what a topology row carries, and `entry` is where the task begins.
#[derive(Clone, Copy)]
pub struct Image {
    /// `NAME.ELF`, spelled the way the row spells it.
    pub name: &'static str,
    /// Entry. Arguments are the base of the task's own region and its start block, which the kernel writes before the task runs.
    pub entry: extern "C" fn(usize, &'static StartInfo) -> !,
}

/// Where the linker placed the kernel's regions.
#[derive(Clone, Copy)]
pub struct BootInfo {
    /// Kernel text and read-only data. Tasks may read it and execute it.
    pub code: (usize, usize),
    /// Pool the Anon regions are carved from.
    pub pool: (usize, usize),
    /// Pool the contiguous regions are carved from.
    pub contig: (usize, usize),
    /// Global pointer the image was linked for.
    /// Task code is compiled against it, so a task starts with this value.
    pub gp: usize,
}

/// Why this topology cannot be run.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BootError {
    /// A row names an image this build does not have.
    UnknownImage(usize),
    /// More slots than `MICRO_MAX_TASKS`. Each instance of a row takes one.
    TooManyTasks,
    /// A row declares no memory. `mem_pages` is zero.
    NoMemBudget(usize),
    /// The anon pool cannot hold every row's region.
    PoolExhausted,
    /// The contiguous pool runs out before every pipeline is placed.
    ContigExhausted,
    /// A row's capabilities, plus the console, exceed `MICRO_CAPS_PER_TASK`.
    TooManyCaps(usize),
    /// The row's memory cannot cover its stack and its grants.
    NoRoomForGrants(usize),
    /// A capability kind this kernel does not mint.
    UnsupportedCap(usize),
    /// A capability target that names nothing in this kernel.
    BadTarget(usize),
    /// A row's domain does not fit in the PMP entries one task is given.
    Domain(usize, DomainError),
    /// More named endpoints than `MICRO_MAX_ENDPOINTS` allows.
    TooManyEndpoints,
    /// Two rows both ask to serve the same endpoint.
    TwoServers(usize),
    /// The server is idle-class and a client is not.
    /// That server would wait behind every runnable real-time task. No ceiling can run a task that is never picked, so it never reaches accept.
    ServerBelowClient(usize),
    /// A deadline row the CBS numbers cannot admit.
    BadProfile(usize),
    /// No started idle-class row that holds no endpoint capability.
    /// With nothing else runnable, the hart would have nothing to run. See [`Kernel`]'s floor.
    NoIdle,
    /// A capability could not be installed. The table was full.
    NoCapSlot(usize),
    /// A capability carries an op mask (`CapSpec::ops`).
    /// The mask narrows a kernel-hosted interface, and this kernel hosts none. The row would run with a wider reach than it declares, so it is refused.
    OpMask(usize),
    /// The kernel's code window is not a multiple of the PMP granule.
    /// The linker script aligns it. An image linked some other way is refused here, before the first switch.
    CodeWindow,
}

/// Where one task slot stands: waiting to start, running, blocked, or finished.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// Reserved, not started. `SYS_SPAWN_EX` may start it.
    Unborn,
    /// Runnable, or running right now.
    Ready,
    /// Asleep until `wake_at`.
    Sleeping,
    /// Waiting on a reply from `ep`. `accepted` means a server has taken the call.
    Calling { ep: u8, gen: u16, accepted: bool },
    /// Server, waiting for a request.
    Accepting,
    /// Ended, by a fault or `SYS_EXIT`. `SYS_SPAWN_EX` may start it again.
    Dead,
}

/// One slot in the task table.
pub struct Task {
    state: State,
    frame: Frame,
    domain: Domain,
    info: StartInfo,
    grants: Grants,
    caps_at: usize,
    row: usize,
    image: usize,
    wake_at: u64,
    call_gen: u16,
    exit_code: isize,
}

impl Task {
    const EMPTY: Self = Self {
        state: State::Unborn,
        frame: Frame::ZERO,
        domain: Domain::new(TASK_PMP_ENTRIES, GRAIN_LOG2),
        info: StartInfo { n: 0, _pad: 0, regions: [RegionRec { base: 0, size: 0, perm: 0, kind: 0, index: 0, _pad: 0 }; START_REGIONS] },
        grants: Grants::EMPTY,
        caps_at: 0,
        row: 0,
        image: 0,
        wake_at: 0,
        call_gen: 0,
        exit_code: 0,
    };
}

/// Request queue of an endpoint, kept in the grant of the task that serves it.
/// A ring of client slot indices.
#[repr(C)]
struct EpQueue {
    head: u8,
    len: u8,
    slots: [u8; MAX_TASKS],
}

impl EpQueue {
    const EMPTY: Self = Self { head: 0, len: 0, slots: [0; MAX_TASKS] };

    fn push(&mut self, c: usize) -> bool {
        if self.len as usize >= MAX_TASKS {
            return false;
        }
        self.slots[(self.head as usize + self.len as usize) % MAX_TASKS] = c as u8;
        self.len += 1;
        true
    }

    fn pop(&mut self) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        let c = self.slots[self.head as usize];
        self.head = ((self.head as usize + 1) % MAX_TASKS) as u8;
        self.len -= 1;
        Some(c as usize)
    }

    fn remove(&mut self, c: usize) {
        let n = self.len as usize;
        let mut kept = 0;
        for k in 0..n {
            let v = self.slots[(self.head as usize + k) % MAX_TASKS];
            if v as usize != c {
                self.slots[(self.head as usize + kept) % MAX_TASKS] = v;
                kept += 1;
            }
        }
        self.len = kept as u8;
    }
}

#[derive(Clone, Copy)]
struct Endpoint<'t> {
    name: &'t [u8],
    /// Slot that serves it: the first instance of the row holding `READ`.
    server: Option<u8>,
    /// The server's request queue, stored in its grant.
    queue_at: usize,
    ceiling: PiAttr,
    /// The server closed its `READ` capability.
    /// Calls are refused and accept finds nothing, until the row starts again and is given the capability once more.
    revoked: bool,
}

/// One `[pipeline.NAME]` contiguous region.
#[derive(Clone, Copy)]
struct Pipe<'t> {
    name: &'t [u8],
    region: Region,
}

enum Target {
    Endpoint(usize),
    Mmio(usize),
    Pipe(usize),
    Launch(usize),
}

/// Kernel state for the one hart.
pub struct Kernel<'t> {
    topo: Option<&'t Topology<'t>>,
    images: &'t [Image],
    info: BootInfo,
    tasks: [Task; MAX_TASKS],
    ents: [Entity; MAX_TASKS],
    n_tasks: usize,
    eps: [Endpoint<'t>; MAX_ENDPOINTS],
    n_eps: usize,
    pipes: [Pipe<'t>; azos_topology::types::MAX_PIPELINES],
    n_pipes: usize,
    cur: usize,
    seq: u64,
    last_acct: u64,
    /// Idle-class task that runs when nothing else can.
    /// Started at boot, with no endpoint capability, so it can neither call nor accept.
    /// `SYS_SLEEP_UNTIL` returns at once. An exit or a fault restarts it, so the scheduler always has a task.
    floor: usize,
}

fn zero(base: usize, len: usize) {
    // SAFETY: the kernel zeroes memory it carved from its own pools (the
    // pool and the contiguous pool) at boot, before any task runs.
    unsafe { core::ptr::write_bytes(base as *mut u8, 0, len) };
}

impl<'t> Kernel<'t> {
    /// An empty kernel. `const`, so the static can live in `.bss`.
    pub const fn new() -> Self {
        Self {
            topo: None,
            images: &[],
            info: BootInfo { code: (0, 0), pool: (0, 0), contig: (0, 0), gp: 0 },
            tasks: [const { Task::EMPTY }; MAX_TASKS],
            ents: [const { Entity::unborn() }; MAX_TASKS],
            n_tasks: 0,
            eps: [const { Endpoint { name: &[], server: None, queue_at: 0, ceiling: PiAttr::Idle, revoked: false } }; MAX_ENDPOINTS],
            n_eps: 0,
            pipes: [const { Pipe { name: &[], region: Region { base: 0, size: 0, perm: 0, kind: Kind::Contig } } };
                azos_topology::types::MAX_PIPELINES],
            n_pipes: 0,
            cur: 0,
            seq: 1,
            last_acct: 0,
            floor: 0,
        }
    }

    fn topo(&self) -> &'t Topology<'t> {
        self.topo.expect("booted")
    }

    /// Build the task table from `topo` (already verified and admitted) and start every row marked `start`.
    /// Nothing runs yet.
    pub fn boot<H: Hw>(
        &mut self,
        hw: &mut H,
        topo: &'t Topology<'t>,
        images: &'t [Image],
        info: BootInfo,
    ) -> Result<(), BootError> {
        if info.code.1.checked_sub(info.code.0).and_then(|len| pmp_core::region(info.code.0, len, R | X, GRAIN_LOG2)).is_none() {
            return Err(BootError::CodeWindow);
        }
        self.topo = Some(topo);
        self.images = images;
        self.info = info;
        self.last_acct = hw.now();

        // Contiguous regions first. Any task that names a pipeline needs the region already carved.
        let mut contig = Pool::new(info.contig.0, info.contig.1);
        for p in topo.pipelines() {
            let size = contig_size(p.dma_pages as usize * 4, GRAIN_LOG2);
            let base = contig.alloc(size, size).ok_or(BootError::ContigExhausted)?;
            zero(base, size);
            self.pipes[self.n_pipes] = Pipe {
                name: p.name.as_bytes(),
                region: Region { base, size, perm: R | W, kind: Kind::Contig },
            };
            self.n_pipes += 1;
        }

        // Every `endpoint.NAME` target, one server each.
        // An op mask names a kernel-hosted interface. This kernel hosts none, so that grant is refused.
        for (r, row) in topo.tasks().iter().enumerate() {
            for c in topo.caps_of(row) {
                if c.ops != 0 {
                    return Err(BootError::OpMask(r));
                }
                if c.kind != CapKind::Endpoint {
                    continue;
                }
                let name = azos_topology::types::endpoint_target(c).ok_or(BootError::BadTarget(r))?;
                self.intern_endpoint(name)?;
            }
        }

        // One slot per instance: region, grants, and domain.
        // Reserved now, so a topology that does not fit is refused while booting, before any spawn.
        let mut pool = Pool::new(info.pool.0, info.pool.1);
        let mut slot = 0;
        for (r, row) in topo.tasks().iter().enumerate() {
            let image = images
                .iter()
                .position(|i| i.name.as_bytes() == row.name.as_bytes())
                .ok_or(BootError::UnknownImage(r))?;
            for inst in 0..row.instance_count() {
                if slot >= MAX_TASKS {
                    return Err(BootError::TooManyTasks);
                }
                self.reserve(slot, r, image, inst == 0, &mut pool)?;
                slot += 1;
            }
        }
        self.n_tasks = slot;

        // Ceilings from the server and its clients. An idle server under a real-time client is refused.
        for e in 0..self.n_eps {
            let Some(server) = self.eps[e].server else { continue };
            let name = self.eps[e].name;
            let attr = |s: usize| ceiling::base_attr(self.ents[s].sc.class(), self.prio_of(s));
            let clients = (0..self.n_tasks)
                .filter(|&s| self.row_holds(self.tasks[s].row, name, CapPerms::WRITE))
                .map(attr);
            let ceil = ceiling::endpoint_ceiling(attr(server as usize), clients);
            if self.ents[server as usize].sc.class() == Class::Idle && matches!(ceil, PiAttr::Rt { .. }) {
                return Err(BootError::ServerBelowClient(self.tasks[server as usize].row));
            }
            self.eps[e].ceiling = ceil;
        }

        for s in 0..self.n_tasks {
            if topo.tasks()[self.tasks[s].row].start {
                self.start(s)?;
            }
        }
        let floor = (0..self.n_tasks).find(|&s| {
            self.ents[s].runnable
                && self.ents[s].sc.class() == Class::Idle
                && !topo.caps_of(&topo.tasks()[self.tasks[s].row]).iter().any(|c| c.kind == CapKind::Endpoint)
        });
        self.floor = floor.ok_or(BootError::NoIdle)?;
        say!(hw, "[MICRO] {} tasks, {} endpoints, {} pipelines; pool {} B left", self.n_tasks, self.n_eps, self.n_pipes, pool.left());
        Ok(())
    }

    fn prio_of(&self, s: usize) -> u8 {
        self.ents[s].sc.prio_or_weight.load(core::sync::atomic::Ordering::Relaxed).min(255) as u8
    }

    fn intern_endpoint(&mut self, name: &'t [u8]) -> Result<usize, BootError> {
        if let Some(e) = self.eps[..self.n_eps].iter().position(|e| e.name == name) {
            return Ok(e);
        }
        if self.n_eps >= MAX_ENDPOINTS {
            return Err(BootError::TooManyEndpoints);
        }
        self.eps[self.n_eps].name = name;
        self.n_eps += 1;
        Ok(self.n_eps - 1)
    }

    /// Row `r` holds `perm` on the endpoint `name`.
    fn row_holds(&self, r: usize, name: &[u8], perm: CapPerms) -> bool {
        let topo = self.topo();
        topo.caps_of(&topo.tasks()[r]).iter().any(|c| {
            c.kind == CapKind::Endpoint
                && azos_topology::types::endpoint_target(c) == Some(name)
                && c.perms.contains(perm)
        })
    }

    /// What `c` points at in this kernel, or why it points at nothing.
    fn target(&self, r: usize, c: &CapSpec<'t>) -> Result<Target, BootError> {
        let t = c.target.as_str();
        match c.kind {
            CapKind::Endpoint => {
                let name = azos_topology::types::endpoint_target(c).ok_or(BootError::BadTarget(r))?;
                self.eps[..self.n_eps].iter().position(|e| e.name == name).map(Target::Endpoint).ok_or(BootError::BadTarget(r))
            }
            CapKind::Device => {
                let i: usize = t.strip_prefix("mmio.").and_then(|s| s.parse().ok()).ok_or(BootError::BadTarget(r))?;
                let region = chip::MMIO.get(i).ok_or(BootError::BadTarget(r))?;
                let want = perm_bits(c.perms);
                if want & !region.perm != 0 {
                    return Err(BootError::BadTarget(r));
                }
                Ok(Target::Mmio(i))
            }
            CapKind::MemObj => {
                let name = t.strip_prefix("pipeline.").ok_or(BootError::BadTarget(r))?;
                self.pipes[..self.n_pipes].iter().position(|p| p.name == name.as_bytes()).map(Target::Pipe).ok_or(BootError::BadTarget(r))
            }
            CapKind::Node => {
                let row = self.topo().tasks().iter().position(|k| k.name.as_str() == t).ok_or(BootError::BadTarget(r))?;
                Ok(Target::Launch(row))
            }
            _ => Err(BootError::UnsupportedCap(r)),
        }
    }

    /// Reserve slot `s` for row `r`.
    /// The Anon region comes from the pool. Grants are carved from the top: the capability table, and a request queue for every endpoint the row serves.
    /// Then the domain and the scheduling parameters.
    fn reserve(&mut self, s: usize, r: usize, image: usize, first: bool, pool: &mut Pool) -> Result<(), BootError> {
        let topo = self.topo();
        let row: &TaskSpec<'t> = &topo.tasks()[r];
        let caps = topo.caps_of(row);
        // The row's own capabilities, plus the console every task is started with.
        if caps.len() + 1 > CAPS_PER_TASK {
            return Err(BootError::TooManyCaps(r));
        }
        if row.mem_pages == 0 {
            return Err(BootError::NoMemBudget(r));
        }
        let size = round_up(row.mem_pages as usize * 4096, GRAIN_LOG2);
        // A power-of-two region, aligned to its own size, costs one PMP entry.
        let align = if size.is_power_of_two() { size } else { 1 << GRAIN_LOG2 };
        let base = pool.alloc(size, align).ok_or(BootError::PoolExhausted)?;
        zero(base, size);

        // Grants, in order: the capability table, then one queue per endpoint this slot serves.
        let serves = |c: &&CapSpec<'t>| c.kind == CapKind::Endpoint && c.perms.contains(CapPerms::READ);
        let n_serves = if first { caps.iter().filter(serves).count() } else { 0 };
        if n_serves > MAX_ENDPOINTS {
            return Err(BootError::TooManyEndpoints);
        }
        let mut items = [(0usize, 1usize); 1 + MAX_ENDPOINTS];
        items[0] = (CAPS_PER_TASK * core::mem::size_of::<CapSlot>(), core::mem::align_of::<CapSlot>());
        for it in items.iter_mut().skip(1).take(n_serves) {
            *it = (core::mem::size_of::<EpQueue>(), core::mem::align_of::<EpQueue>());
        }
        let reserve = Grants::need(&items[..1 + n_serves]);
        let mut grants = Grants::split(base, size, reserve, MIN_STACK + core::mem::size_of::<StartInfo>(), GRAIN_LOG2).ok_or(BootError::NoRoomForGrants(r))?;
        let caps_at = grants.alloc(items[0].0, items[0].1).ok_or(BootError::NoRoomForGrants(r))?;
        for c in caps.iter().filter(serves) {
            if !first {
                break;
            }
            let Target::Endpoint(e) = self.target(r, c)? else { return Err(BootError::BadTarget(r)) };
            if self.eps[e].server.is_some() {
                return Err(BootError::TwoServers(r));
            }
            let q = grants.alloc(core::mem::size_of::<EpQueue>(), core::mem::align_of::<EpQueue>()).ok_or(BootError::NoRoomForGrants(r))?;
            self.eps[e].server = Some(s as u8);
            self.eps[e].queue_at = q;
        }

        // Domain: the task's own part, then each region its capabilities map.
        let mut domain = Domain::new(TASK_PMP_ENTRIES, GRAIN_LOG2);
        let (abase, alen) = grants.app();
        let mut info = StartInfo { n: 0, _pad: 0, regions: [RegionRec { base: 0, size: 0, perm: 0, kind: 0, index: 0, _pad: 0 }; START_REGIONS] };
        let mut add = |domain: &mut Domain, reg: Region, index: u8| -> Result<(), BootError> {
            domain.add(reg).map_err(|e| BootError::Domain(r, e))?;
            let k = info.n as usize;
            if k >= START_REGIONS {
                return Err(BootError::Domain(r, DomainError::TooMany));
            }
            let kind = match reg.kind {
                Kind::Anon => REGION_ANON,
                Kind::Phys => REGION_PHYS,
                Kind::Contig => REGION_CONTIG,
            };
            info.regions[k] = RegionRec { base: reg.base, size: reg.size, perm: reg.perm, kind, index, _pad: 0 };
            info.n += 1;
            Ok(())
        };
        add(&mut domain, Region { base: abase, size: alen, perm: R | W, kind: Kind::Anon }, 0)?;
        for c in caps {
            match self.target(r, c)? {
                Target::Mmio(i) => {
                    let m = chip::MMIO[i];
                    add(&mut domain, Region { base: m.base, size: m.size, perm: perm_bits(c.perms) & m.perm, kind: Kind::Phys }, i as u8)?;
                }
                Target::Pipe(i) => {
                    let mut reg = self.pipes[i].region;
                    reg.perm = perm_bits(c.perms) & (R | W);
                    add(&mut domain, reg, i as u8)?;
                }
                Target::Endpoint(_) | Target::Launch(_) => {}
            }
        }

        // Class and level are the topology's own reading of the row.
        let prio = match topo.row_sched(row.name.as_bytes()) {
            RowSched::Apply { priority, .. } => priority,
            _ => return Err(BootError::BadProfile(r)),
        };
        let reserved = row.profile.is_declared();
        let class = classify(prio as u32, reserved, false, IDLE_PRIO, IDLE_PRIO);
        let e = &mut self.ents[s];
        *e = Entity::unborn();
        e.sc.set_class(class, prio as u32);
        if class == Class::Dl {
            let p = row.profile;
            let d = if p.deadline_us == 0 { p.period_us } else { p.deadline_us };
            e.sc.set_times(p.runtime_us as u64, p.period_us as u64, d as u64);
            let q = us_to_ticks(p.runtime_us as u64, TIMEBASE_HZ as u64);
            let t = us_to_ticks(p.period_us as u64, TIMEBASE_HZ as u64);
            let dd = us_to_ticks(d as u64, TIMEBASE_HZ as u64);
            if q == 0 || q > dd || dd > t {
                return Err(BootError::BadProfile(r));
            }
            e.cbs = Cbs::admitted(q, t, dd, 0, 0);
        }

        self.tasks[s] = Task {
            state: State::Unborn,
            frame: Frame::ZERO,
            domain,
            info,
            grants,
            caps_at,
            row: r,
            image,
            wake_at: 0,
            call_gen: 0,
            exit_code: 0,
        };
        Ok(())
    }

    /// Capability table of slot `s`. It lives in the slot's grant.
    fn caps(&mut self, s: usize) -> CapTable<'_> {
        // SAFETY: `caps_at` is the address of `CAPS_PER_TASK` slots carved
        // from the slot's grant at boot, 8-aligned and zeroed; the kernel is
        // the only code that touches a grant, one hart, never re-entered, and
        // the table borrows the kernel, so no two are live at once.
        CapTable::new(unsafe { core::slice::from_raw_parts_mut(self.tasks[s].caps_at as *mut CapSlot, CAPS_PER_TASK) })
    }

    fn queue(&mut self, e: usize) -> &mut EpQueue {
        // SAFETY: `queue_at` is a zeroed `EpQueue` in the server's grant
        // (see `caps`).
        unsafe { &mut *(self.eps[e].queue_at as *mut EpQueue) }
    }

    /// Start slot `s`. Clear its memory, mint the row's capabilities, and make it runnable at the image's entry.
    fn start(&mut self, s: usize) -> Result<(), BootError> {
        let topo = self.topo();
        let r = self.tasks[s].row;
        let row = &topo.tasks()[r];
        // Clear the task's own part. Grants are rebuilt in place, so the capability table keeps its generations.
        // A handle from an earlier life of this slot never resolves again.
        let (abase, alen) = self.tasks[s].grants.app();
        zero(abase, alen);
        for e in 0..self.n_eps {
            if self.eps[e].server == Some(s as u8) {
                *self.queue(e) = EpQueue::EMPTY;
                // The capability that serves it is minted again with the row's capabilities.
                self.eps[e].revoked = false;
            }
        }
        self.caps(s).clear_all();
        // Every task starts with the console. Same job as the main kernel's `seed_console`.
        self.caps(s).install(ty::CONSOLE, CapPerms::RW, 0).ok_or(BootError::NoCapSlot(r))?;
        for c in topo.caps_of(row) {
            let (kind, res) = match self.target(r, c)? {
                Target::Endpoint(e) => {
                    if c.perms.contains(CapPerms::READ) && self.eps[e].server != Some(s as u8) {
                        continue; // some other slot already serves it; one server each
                    }
                    (ty::ENDPOINT, e)
                }
                Target::Mmio(i) => (ty::MMIO, i),
                Target::Pipe(i) => (ty::SHM, i),
                Target::Launch(i) => (ty::LAUNCH, i),
            };
            self.caps(s).install(kind, c.perms, res as u32).ok_or(BootError::NoCapSlot(r))?;
        }
        let t = &mut self.tasks[s];
        // Start block sits at the top of the task's part. The stack grows down from there.
        let info_at = (abase + alen - core::mem::size_of::<StartInfo>()) & !15;
        // SAFETY: inside the task's own Anon part, which `Grants::split`
        // sized for it and the pool aligned; the task has not run yet.
        unsafe { core::ptr::write(info_at as *mut StartInfo, t.info) };
        t.frame = Frame::ZERO;
        t.frame.pc = self.images[t.image].entry as *const () as usize;
        t.frame.x[GP] = self.info.gp;
        t.frame.x[SP] = info_at;
        t.frame.x[A0] = abase;
        t.frame.x[A0 + 1] = info_at;
        t.state = State::Ready;
        t.call_gen = t.call_gen.wrapping_add(1);
        self.ents[s].wake();
        Ok(())
    }

    /// PMP table for slot `s`: the shared code window, then the task's domain. Every entry past that is off.
    fn load_domain<H: Hw>(&self, hw: &mut H, s: usize) {
        let mut table = [PmpEntry::OFF; PMP_ENTRIES];
        let code = pmp_core::region(self.info.code.0, self.info.code.1 - self.info.code.0, R | X, GRAIN_LOG2)
            .expect("the code window is aligned to the granularity");
        let mut n = 0;
        for e in code.entries() {
            table[n] = *e;
            n += 1;
        }
        n += self.tasks[s].domain.encode(&mut table[n..]);
        debug_assert!(n <= PMP_ENTRIES);
        hw.program_pmp(&table);
    }

    /// Task to run next. The scheduler picks, then its domain is loaded.
    /// Called at the end of every trap. Returns the slot. The glue restores that frame.
    pub fn schedule<H: Hw>(&mut self, hw: &mut H) -> usize {
        let now = hw.now();
        let next = sched::pick(&mut self.ents[..self.n_tasks], Some(self.cur), now).expect("an idle task is always runnable");
        if next != self.cur || self.ents[next].slice_left == 0 {
            self.seq += 1;
            self.ents[next].dispatched(self.seq, TIMESLICE_TICKS);
        }
        // Reload the domain on every return, even when the same task keeps running.
        // A task may have been started or killed since the last trap. Writing the table is cheap.
        self.cur = next;
        self.load_domain(hw, next);
        next
    }

    /// Saved registers of slot `s`, restored when it runs.
    pub fn frame(&mut self, s: usize) -> &mut Frame {
        &mut self.tasks[s].frame
    }

    /// Slot that is running now.
    pub fn current(&self) -> usize {
        self.cur
    }

    /// Scheduling state of slot `s`.
    pub fn state(&self, s: usize) -> State {
        self.tasks[s].state
    }

    /// How slot `s` ended. The status from `SYS_EXIT`, or -1 when a fault killed it.
    pub fn exit_code(&self, s: usize) -> isize {
        self.tasks[s].exit_code
    }

    /// First slot whose row is named `name`.
    pub fn slot_of(&self, name: &str) -> Option<usize> {
        (0..self.n_tasks).find(|&s| self.topo().tasks()[self.tasks[s].row].name.as_str() == name)
    }

    /// Charge the running task for the time since the previous trap.
    fn account(&mut self, now: u64) {
        let ran = now.saturating_sub(self.last_acct);
        self.last_acct = now;
        let cur = self.cur;
        if self.ents[cur].runnable {
            let e = &mut self.ents[cur];
            if e.cbs.active() && e.sc.class() == Class::Dl && e.cbs.charge(ran) {
                e.cbs.exhaust(now);
            }
        }
    }

    /// A timer tick. Wake sleepers whose time has come, and spend one slice tick on the running task.
    pub fn on_tick<H: Hw>(&mut self, hw: &mut H) {
        let now = hw.now();
        self.account(now);
        for s in 0..self.n_tasks {
            if self.tasks[s].state == State::Sleeping && self.tasks[s].wake_at <= now {
                self.tasks[s].state = State::Ready;
                self.ents[s].wake();
            }
        }
        let cur = self.cur;
        sched::slice_tick(&mut self.ents[cur], self.seq + 1);
        if self.ents[cur].slice_left == 0 {
            self.seq += 1;
        }
    }

    /// The task trapped for something other than a syscall: a PMP fault, a misaligned access, an illegal instruction.
    /// The task ends.
    pub fn fault<H: Hw>(&mut self, hw: &mut H, cause: usize, tval: usize) {
        let now = hw.now();
        self.account(now);
        let s = self.cur;
        let name = self.topo().tasks()[self.tasks[s].row].name.as_str();
        say!(hw, "[MICRO] {}: fault cause={} tval={:#x} pc={:#x}: killed", name, cause, tval, self.tasks[s].frame.pc);
        self.end(hw, s, -1);
    }

    fn complete(&mut self, c: usize, ret: isize) {
        self.tasks[c].frame.x[A0] = ret as usize;
        self.tasks[c].state = State::Ready;
        self.ents[c].wake();
    }

    /// Slot `s` ends with `code`.
    /// Its capabilities are freed, callers waiting on endpoints it served are told, and its own pending call is withdrawn.
    fn end<H: Hw>(&mut self, hw: &mut H, s: usize, code: isize) {
        let prev = self.tasks[s].state;
        self.tasks[s].state = State::Dead;
        self.tasks[s].exit_code = code;
        self.ents[s].runnable = false;
        self.ents[s].ceiling = None;
        self.caps(s).clear_all();
        // Callers still waiting on an endpoint this task served.
        for c in 0..self.n_tasks {
            if let State::Calling { ep, .. } = self.tasks[c].state {
                if self.eps[ep as usize].server == Some(s as u8) {
                    self.complete(c, -(Status::PeerDied as isize));
                }
            }
        }
        for e in 0..self.n_eps {
            if self.eps[e].server == Some(s as u8) {
                *self.queue(e) = EpQueue::EMPTY;
            }
        }
        // This task's own call, still queued or already in service.
        if let State::Calling { ep, accepted, .. } = prev {
            if !accepted {
                if let Some(srv) = self.eps[ep as usize].server {
                    if self.tasks[srv as usize].state != State::Dead {
                        self.queue(ep as usize).remove(s);
                    }
                }
            } else if let Some(srv) = self.eps[ep as usize].server {
                self.refresh_boost(srv as usize);
            }
        }
        let name = self.topo().tasks()[self.tasks[s].row].name.as_str();
        say!(hw, "[MICRO] {} (slot {}) ended: {}", name, s, code);
        if s == self.floor {
            say!(hw, "[MICRO] {} is the idle floor: started again", name);
            self.start(s).expect("the floor task started at boot with the same capabilities");
        }
    }

    /// Ceiling slot `srv` serves under: the most urgent endpoint among calls it has accepted and not yet answered.
    /// None when there is nothing to boost.
    fn refresh_boost(&mut self, srv: usize) {
        let mut boost: Option<PiAttr> = None;
        for c in 0..self.n_tasks {
            if let State::Calling { ep, accepted: true, .. } = self.tasks[c].state {
                if self.eps[ep as usize].server == Some(srv as u8) {
                    let a = self.eps[ep as usize].ceiling;
                    boost = Some(boost.map_or(a, |b| b.max_urgent(a)));
                }
            }
        }
        self.ents[srv].ceiling = boost;
    }

    /// The running task executed `ecall`.
    /// Decode it and run it. Write the result into its frame, or leave the frame for the task that finishes the exchange.
    pub fn syscall<H: Hw>(&mut self, hw: &mut H) {
        let now = hw.now();
        self.account(now);
        let s = self.cur;
        let f = &mut self.tasks[s].frame;
        f.pc += 4; // past the ecall
        let nr = f.x[A7] as u64;
        let a = [f.x[A0], f.x[A0 + 1], f.x[A0 + 2], f.x[A0 + 3], f.x[A0 + 4], f.x[A0 + 5]];
        let ret: Option<isize> = match nr {
            _ if !unused_args_zero(nr, &a.map(|r| r as u64), usize::BITS) => Some(-(Status::Invalid as isize)),
            SYS_EXIT => {
                self.end(hw, s, a[0] as isize);
                None
            }
            SYS_YIELD => {
                self.ents[s].slice_left = 0;
                self.seq += 1;
                self.ents[s].last_run = self.seq;
                Some(0)
            }
            SYS_SLEEP_UNTIL => {
                let (ns, flags) = sleep_words(&a.map(|r| r as u64), usize::BITS);
                let ticks = ns_to_ticks_ceil(ns, TIMEBASE_HZ as u64);
                let wake_at = if flags == SLEEP_RELATIVE { now.saturating_add(ticks) } else { ticks };
                if flags & !SLEEP_RELATIVE != 0 {
                    Some(-(Status::Invalid as isize))
                } else if wake_at <= now {
                    Some(1)
                // The floor never blocks. It is what runs when nothing else can.
                } else if s == self.floor {
                    Some(0)
                } else {
                    self.tasks[s].wake_at = wake_at;
                    self.tasks[s].state = State::Sleeping;
                    self.ents[s].runnable = false;
                    Some(0)
                }
            }
            SYS_INVOKE => Some(self.sys_invoke(hw, s, a, now)),
            SYS_CAP_INFO => Some(self.sys_cap_info(hw, s, a[0], a[1], a[2], a[3])),
            SYS_CAP_CLOSE => Some(self.sys_close_typed(s, a[0])),
            // Register form only (`a1 == 0`; for accept, `a0 == 0`).
            // This kernel has no descriptor form.
            SYS_IPC_CALL | SYS_IPC_REPLY if a[1] != 0 => Some(-(Status::Unsupported as isize)),
            SYS_IPC_ACCEPT if a[0] != 0 => Some(-(Status::Unsupported as isize)),
            SYS_IPC_CALL => self.ipc_call(s, a),
            SYS_IPC_ACCEPT => self.ipc_accept(s),
            SYS_IPC_REPLY => Some(self.ipc_reply(s, a[0], [a[2], a[3], a[4], a[5]]).map_or_else(|e| e, |()| 0)),
            SYS_IPC_REPLY_ACCEPT => match self.ipc_reply(s, a[0], [a[2], a[3], a[4], a[5]]) {
                Ok(()) => self.ipc_accept(s),
                // `Over` means the exchange is stale. Any other refusal is `NotOwner`. Nothing was accepted.
                Err(e) if e == OVER => Some(OVER),
                Err(_) => Some(-(Status::NotOwner as isize)),
            },
            SYS_SPAWN_EX => Some(self.sys_spawn_ex(s, a[0], a[1], a[2])),
            _ => Some(-(Status::Unsupported as isize)),
        };
        if let Some(v) = ret {
            self.tasks[s].frame.x[A0] = v as usize;
        }
    }

    /// Whether task `s` may read `[addr, addr + len)`.
    /// True for its domain, and for the shared code window: a string literal lives in `.rodata`.
    fn user_can_read(&self, s: usize, addr: usize, len: usize) -> bool {
        let (lo, hi) = self.info.code;
        self.tasks[s].domain.admits(addr, len, R)
            || addr.checked_add(len).is_some_and(|end| addr >= lo && end <= hi)
    }

    /// `SYS_INVOKE` (`azos_abi::invoke`), register form only.
    /// The console's one op is `WRITE`. The task's own domain has uptime.
    /// Any other handle type has no ops here. An op of this kind that is missing is `Unsupported`. An op of another kind is `Invalid`. Same split as the full kernel.
    fn sys_invoke<H: Hw>(&mut self, hw: &mut H, s: usize, a: [usize; 6], now: u64) -> isize {
        let opw = a[1] as u64;
        if opw & !(INVOKE_OP_MASK | INVOKE_FLAGS_KNOWN) != 0 || opw & INVOKE_REGS == 0 {
            return -(Status::Invalid as isize);
        }
        let Ok(h) = handle_of(a[0]) else { return -(Status::CapStale as isize) };
        if !unused_words_zero(op_of(opw), &core::array::from_fn(|i| a.get(i + 2).map_or(0, |&w| w as u64))) {
            return -(Status::Invalid as isize);
        }
        if is_domain_self(h.to_word()) {
            return match op_of(opw) {
                DOMAIN_UPTIME => {
                    let (lo, hi) = split_words(ticks_to_ns(now, TIMEBASE_HZ as u64), usize::BITS);
                    self.tasks[s].frame.x[A0 + 1] = lo as usize;
                    self.tasks[s].frame.x[A0 + 2] = hi as usize;
                    0
                }
                op => unknown_op(op, CapKind::Domain),
            };
        }
        match self.caps(s).resolve_any(h) {
            Ok((t, _, _)) if t == ty::CONSOLE => match op_of(opw) {
                LOG_CONSOLE_WRITE => {
                    if self.caps(s).resolve(h, ty::CONSOLE, CapPerms::WRITE).is_err() {
                        return -(Status::CapPerms as isize);
                    }
                    self.console_write(hw, s, a[2], a[3])
                }
                op => unknown_op(op, CapKind::Log),
            },
            Ok(_) => -(Status::CapKind as isize),
            Err(_) => -(Status::CapStale as isize),
        }
    }

    fn console_write<H: Hw>(&mut self, hw: &mut H, s: usize, ptr: usize, len: usize) -> isize {
        let len = len.min(256);
        if !self.user_can_read(s, ptr, len) {
            return REFUSED;
        }
        let mut buf = [0u8; 64];
        let mut done = 0;
        while done < len {
            let n = (len - done).min(buf.len());
            hw.read_user(ptr + done, &mut buf[..n]);
            hw.console(&buf[..n]);
            done += n;
        }
        len as isize
    }

    /// `SYS_CAP_INFO`, the lookup queries only.
    /// `CAP_INFO_LOOKUP`, and `CAP_INFO_LAUNCH`: a launch grant found by the image name (`a0` / `a2`).
    /// The other queries read fields these slots do not keep.
    fn sys_cap_info<H: Hw>(&mut self, hw: &mut H, s: usize, handle: usize, query: usize, kind: usize, resource: usize) -> isize {
        if query as u64 == CAP_INFO_LAUNCH {
            return self.launch_lookup(hw, s, handle, kind);
        }
        if query as u64 != CAP_INFO_LOOKUP {
            return -(Status::Unsupported as isize);
        }
        let Some(kind) = u8::try_from(kind).ok().and_then(CapType::from_raw) else {
            return -(Status::Invalid as isize);
        };
        match self.caps(s).lookup(kind, resource as u32) {
            Some(h) => h.to_ret() as isize,
            None => -(Status::NotFound as isize),
        }
    }

    fn sys_close_typed(&mut self, s: usize, raw: usize) -> isize {
        match handle_of(raw).and_then(|h| self.caps(s).close(h)) {
            Err(e) => cap_errno(e),
            Ok((ty::ENDPOINT, perms, ep)) if perms.contains(CapPerms::READ) => {
                // The server gave up its endpoint.
                // Callers waiting on it are told it is gone. New calls are refused, and accept finds nothing, until the row starts again.
                let ep = ep as usize;
                self.eps[ep].revoked = true;
                for c in 0..self.n_tasks {
                    if let State::Calling { ep: e, .. } = self.tasks[c].state {
                        if e as usize == ep {
                            self.complete(c, -(Status::Revoked as isize));
                        }
                    }
                }
                *self.queue(ep) = EpQueue::EMPTY;
                self.refresh_boost(s);
                0
            }
            Ok(_) => 0,
        }
    }

    fn server_alive(&self, e: usize) -> Option<usize> {
        if self.eps[e].revoked {
            return None;
        }
        let srv = self.eps[e].server? as usize;
        match self.tasks[srv].state {
            State::Unborn | State::Dead => None,
            _ => Some(srv),
        }
    }

    /// `SYS_IPC_CALL`, register form. `a0` is the endpoint capability (`WRITE`), `a1` is 0, `a2`..`a5` are four words.
    /// Blocks until the reply. `a0` is the status, 0 when answered, and `a1`..`a4` are the reply words.
    /// No capability moves with the call. That would be the descriptor form, which this kernel does not have.
    fn ipc_call(&mut self, s: usize, a: [usize; 6]) -> Option<isize> {
        let Ok(h) = handle_of(a[0]) else { return Some(-1) };
        let Ok(ep) = self.caps(s).resolve(h, ty::ENDPOINT, CapPerms::WRITE) else { return Some(-1) };
        let ep = ep as usize;
        let Some(srv) = self.server_alive(ep) else { return Some(-1) };
        // A row that holds both ends would queue the caller behind itself and block forever.
        if srv == s {
            return Some(-1);
        }
        self.tasks[s].call_gen = self.tasks[s].call_gen.wrapping_add(1);
        let gen = self.tasks[s].call_gen;
        self.tasks[s].state = State::Calling { ep: ep as u8, gen, accepted: false };
        self.ents[s].runnable = false;
        self.queue(ep).push(s);
        if self.tasks[srv].state == State::Accepting {
            self.deliver(srv);
        }
        None
    }

    /// Hand `srv` the oldest request queued on an endpoint it serves, and fill its registers.
    /// `a0` is the exchange handle, `a1` the endpoint's resource number plus one (`CAP_INFO_LOOKUP` finds its handle; 0 names none, and an endpoint is never reused here), `a2`..`a5` the four words, `a6` is 0. The register form moves no capability.
    /// Returns false when nothing was queued.
    fn deliver(&mut self, srv: usize) -> bool {
        loop {
            let mut found = None;
            for e in 0..self.n_eps {
                if self.eps[e].server == Some(srv as u8) {
                    if let Some(c) = self.queue(e).pop() {
                        found = Some((e, c));
                        break;
                    }
                }
            }
            let Some((e, c)) = found else { return false };
            debug_assert!(c != srv, "a call to an endpoint its own caller serves is refused");
            let State::Calling { gen, .. } = self.tasks[c].state else { continue };
            let words = [self.tasks[c].frame.x[A0 + 2], self.tasks[c].frame.x[A0 + 3], self.tasks[c].frame.x[A0 + 4], self.tasks[c].frame.x[A0 + 5]];
            self.tasks[c].state = State::Calling { ep: e as u8, gen, accepted: true };
            let f = &mut self.tasks[srv].frame;
            f.x[A0] = ((gen as usize) << 8) | c;
            f.x[A0 + 1] = e + 1;
            f.x[A0 + 2] = words[0];
            f.x[A0 + 3] = words[1];
            f.x[A0 + 4] = words[2];
            f.x[A0 + 5] = words[3];
            f.x[A0 + 6] = 0;
            self.tasks[srv].state = State::Ready;
            self.ents[srv].wake();
            self.refresh_boost(srv);
            return true;
        }
    }

    /// `SYS_IPC_ACCEPT`, register form. Take the next request, or wait for one.
    fn ipc_accept(&mut self, s: usize) -> Option<isize> {
        if !self.deliver(s) {
            // A task that serves no live endpoint, because it holds no `READ` or it closed it, would wait for a request nobody can send.
            let serves = (0..self.n_eps).any(|e| self.eps[e].server == Some(s as u8) && !self.eps[e].revoked);
            if !serves {
                return Some(-1);
            }
            self.tasks[s].state = State::Accepting;
            self.ents[s].runnable = false;
        }
        None
    }

    /// `SYS_IPC_REPLY`, register form. Answer the exchange `handle` names, with four words.
    /// `Err(OVER)` means the exchange is gone, a stale handle. `Err(REFUSED)` is any other refusal: not yours, or not yet accepted.
    fn ipc_reply(&mut self, s: usize, handle: usize, words: [usize; 4]) -> Result<(), isize> {
        let c = handle & 0xff;
        let gen = (handle >> 8) as u16;
        if c >= self.n_tasks {
            return Err(REFUSED);
        }
        let State::Calling { ep, gen: g, accepted } = self.tasks[c].state else { return Err(OVER) };
        if g != gen {
            return Err(OVER);
        }
        if !accepted || self.eps[ep as usize].server != Some(s as u8) {
            return Err(REFUSED);
        }
        let f = &mut self.tasks[c].frame;
        f.x[A0] = 0;
        f.x[A0 + 1..A0 + 5].copy_from_slice(&words);
        self.tasks[c].state = State::Ready;
        self.ents[c].wake();
        self.refresh_boost(s);
        Ok(())
    }

    /// `CAP_INFO_LAUNCH`. The caller's launch grant on the row named at `ptr` (`len` bytes, and `launch_name::is_valid`).
    /// `NotFound` when no row has that name, or the caller holds no grant on it. Also `Invalid` and `Fault`.
    fn launch_lookup<H: Hw>(&mut self, hw: &mut H, s: usize, ptr: usize, len: usize) -> isize {
        if len == 0 || len > launch_name::MAX {
            return -(Status::Invalid as isize);
        }
        if !self.user_can_read(s, ptr, len) {
            return -(Status::Fault as isize);
        }
        let mut name = [0u8; launch_name::MAX];
        hw.read_user(ptr, &mut name[..len]);
        let name = &name[..len];
        if !launch_name::is_valid(name) {
            return -(Status::Invalid as isize);
        }
        let row = self.topo().tasks().iter().position(|t| t.name.as_bytes() == name);
        match row.and_then(|r| self.caps(s).lookup(ty::LAUNCH, r as u32)) {
            Some(h) => h.to_ret() as isize,
            None => -(Status::NotFound as isize),
        }
    }

    /// `SYS_SPAWN_EX` with no `SpawnReq` and no path. `a1` and `a2` are both 0.
    /// `a0` is a launch capability with `EXEC`, and it names the row. The first slot of that row that is not running starts, carrying the row's capabilities.
    /// Returns its TID. `CapStale`, `CapKind`, or `CapPerms` when `a0` is not such a capability. `Again` when no slot of the row is free to start.
    fn sys_spawn_ex(&mut self, s: usize, launch: usize, req: usize, path: usize) -> isize {
        if req != 0 || path != 0 {
            return -(Status::Invalid as isize);
        }
        let Ok(h) = handle_of(launch) else { return -(Status::CapStale as isize) };
        // Canary `spawn-launch-unchecked-canary`: the word is not the authority;
        // the first launch grant the caller holds is taken.
        let h = if cfg!(feature = "spawn-launch-unchecked-canary") {
            let rows = self.topo().tasks().len() as u32;
            (0..rows).find_map(|r| self.caps(s).lookup(ty::LAUNCH, r)).unwrap_or(h)
        } else {
            h
        };
        let row = match self.caps(s).resolve(h, ty::LAUNCH, CapPerms::EXEC) {
            Ok(r) => r as usize,
            Err(e) => return cap_errno(e),
        };
        let Some(slot) = (0..self.n_tasks).find(|&k| {
            self.tasks[k].row == row && matches!(self.tasks[k].state, State::Unborn | State::Dead)
        }) else {
            return -(Status::Again as isize);
        };
        if self.start(slot).is_err() {
            return REFUSED;
        }
        slot as isize + 1
    }
}

/// The handle a register names. A word with a bit past the handle's width names none: on rv32 no such word exists, and a wider host register must not be cut down onto a handle the task holds.
fn handle_of(w: usize) -> Result<CapHandle, CapError> {
    CapHandle::from_wire(w as u64).ok_or(CapError::Stale)
}

/// `CapPerms` bits as PMP `R`, `W`, and `X`.
fn perm_bits(p: CapPerms) -> u8 {
    (if p.contains(CapPerms::READ) { R } else { 0 })
        | (if p.contains(CapPerms::WRITE) { W } else { 0 })
        | (if p.contains(CapPerms::EXEC) { X } else { 0 })
}

/// Errno a capability refusal answers with. Same mapping as the main kernel.
fn cap_errno(e: CapError) -> isize {
    -(match e {
        CapError::Stale => Status::CapStale,
        CapError::WrongKind => Status::CapKind,
        CapError::MissingPerms => Status::CapPerms,
    } as isize)
}

// A handle's kind field has to stay below the sign bit, or a 32-bit result looks negative.
const _: () = assert!(
    ty::ENDPOINT.raw() < 32 && ty::MMIO.raw() < 32 && ty::SHM.raw() < 32 && ty::LAUNCH.raw() < 32,
    "a handle would read as a negative syscall result on rv32"
);

/// An op this kernel does not serve on a handle of `kind`.
/// `Unsupported` when the op belongs to that kind, a newer minor or none at all. `Invalid` when it belongs to another kind.
fn unknown_op(op: u16, kind: CapKind) -> isize {
    if op_kind(op) == kind as u8 {
        -(Status::Unsupported as isize)
    } else {
        -(Status::Invalid as isize)
    }
}
