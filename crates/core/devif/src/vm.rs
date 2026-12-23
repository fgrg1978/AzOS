// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Request handles stay in the caller's table. They must name caller-created objects or ports with the required rights.
//! The kernel retains attachments until `destroy`. The monitor must kick a waiting vCPU after posting a completion.

use crate::outcome::Out;
use azos_idl::{azos_interface, Cap};

/// The `Vm` interface id (ASCII "VM", then 0001).
pub const VM_ID: u32 = 0x564D_0001;
/// The `Vcpu` interface id (ASCII "VM", then 0002).
pub const VCPU_ID: u32 = 0x564D_0002;

/// A caller-created read-write memory object not shared with a clone.
pub struct GuestRam;
/// A shared page with [`TRAP_PAGE_BYTES`] laid out as `azos_hv::trapwire`.
pub struct TrapPage;
/// A `WRITE` port notified when a trap is posted.
pub struct EventPort;
/// What a `Cap<NicRing>` names: the region of the guest NIC's ring pair.
pub struct NicRing;

/// Bytes of the trap page the interface expects (`azos_hv::trapwire::PAGE_BYTES`).
pub const TRAP_PAGE_BYTES: usize = 0x40 + 64 * 32 + 64 * 16;

/// [`Vcpu::state`]: not running (never started, stopped).
pub const RUN_STOPPED: u64 = 0;
/// [`Vcpu::state`]: a thread runs it.
pub const RUN_RUNNING: u64 = 1;
/// [`Vcpu::state`]: the thread ended on an exit nothing serves; bits 8..64 say
/// which (`azos_hv::run::fault_code`).
pub const RUN_FAULTED: u64 = 2;

/// With [`RUN_RUNNING`], set only after the vCPU thread has taken the requested pause.
/// Pausing preserves the vCPU's state.
pub const RUN_PAUSED: u64 = 1 << 8;

/// [`Vm::window`]'s `space`: guest-physical addresses.
pub const SPACE_MMIO: u32 = 0;
/// [`Vm::window`]'s `space`: x86 I/O ports.
pub const SPACE_PIO: u32 = 1;

/// VMs the interface can name (the topology's table size ceiling).
pub const VMS: u32 = 16;
/// vCPUs per VM the interface can name.
pub const VCPUS: u32 = 256;

/// The badge of `vm.<n>`.
pub const fn vm_badge(n: u32) -> u32 {
    n + 1
}

/// The badge of `vcpu.<n>.<k>`.
pub const fn vcpu_badge(n: u32, k: u32) -> u32 {
    (n + 1) << 8 | k
}

/// `vm.<n>` names signed-topology guest row `n` with badge `n + 1`.
/// `READ` observes, `WRITE` acts on a running guest, and `EXEC` controls life and layout.
#[azos_interface(id = 0x564D_0001, level = 1)]
pub trait Vm {
    /// The VM's life: 0 admitted, 1 created. Needs `READ`.
    #[idempotent]
    fn state(&self) -> Out<u32>;
    /// What the row declares: `[cpus, mem_mib, envelope | devices << 8 | vmid
    /// << 16, backends, ram_base]` with the envelope as 0 full, 1 cautious, 2
    /// slow, 3 contained; `backends` the kind of each device of the row, 4
    /// bits each from the lowest (1 virtio-blk, 2 virtio-net, 3
    /// virtio-console, 4 virtio-rng, 5 virtio-input, 6 gpio); `ram_base` the
    /// guest-physical address its RAM starts at. Needs `READ`.
    #[idempotent]
    fn config(&self) -> Out<[u64; 5]>;
    /// Build the stage-2 tables. The guest's RAM is [`Vm::ram`]'s. `BUSY`
    /// unless the VM is admitted; `UNSUPPORTED` where the CPU gives no
    /// virtualization extension; `FAULT` when memory ran out (nothing is left
    /// allocated). Needs `EXEC`.
    fn create(&mut self) -> Out<()>;
    /// Give the tables, the RAM and every attachment back. `BUSY` unless the
    /// VM is created, and while a vCPU runs (stop it first). Needs `EXEC`.
    fn destroy(&mut self) -> Out<()>;
    /// Give backend `device` (an index in the row's `devices`) the range
    /// `[base, base + len)` of `space` ([`SPACE_MMIO`] or [`SPACE_PIO`]): the
    /// guest's accesses there are served by its device model. `BAD_ARGUMENT`
    /// for an empty or overlapping range, a memory range inside RAM or a
    /// device the row does not list; `BUSY` while a vCPU runs. Needs `EXEC`.
    fn window(&mut self, space: u32, base: u64, len: u64, device: u32) -> Out<()>;
    /// Attach the memory object `mem` as guest RAM at guest-physical `gpa`
    /// (page-aligned, inside `[ram_base, ram_base + mem_mib MiB)`, overlapping
    /// no RAM attached before). The object must be a read-write memory object
    /// the caller holds with `READ | WRITE`, of the kernel's page size, not
    /// swappable and not shared with a clone; the kernel pins it and keeps its
    /// own reference until `destroy`. `BAD_ARGUMENT` for a handle that is not
    /// such an object or a range outside the window; `BUSY` unless the VM is
    /// created, or while a vCPU runs; `FAULT` when the tables ran out of
    /// memory (nothing of this call stays mapped). Needs `EXEC`.
    /// RAM may take several calls: an object holds at most `MM_MEMOBJ_MAX_PAGES` pages (Kconfig).
    fn ram(&mut self, mem: Cap<GuestRam>, gpa: u64) -> Out<()>;
    /// Attach the trap page and the event port `events` (a port with `WRITE`):
    /// a guest access to a window is posted on the page's trap ring and
    /// `events` gets an event carrying `key`. The page is a read-write
    /// memory object of [`TRAP_PAGE_BYTES`] or more, held with `READ |
    /// WRITE`. Once per VM. `BAD_ARGUMENT` for handles of another kind;
    /// `BUSY` unless the VM is created, if already attached, or while a vCPU
    /// runs. Needs `EXEC`.
    fn traps(&mut self, page: Cap<TrapPage>, events: Cap<EventPort>, key: u64) -> Out<()>;
    /// Attach the ring region of the guest's NIC: the guest may then reach
    /// the network through it. Refused with `REFUSED` (recorded as a
    /// guest-egress refusal) when the VM's envelope allows no network. Once
    /// per VM. `BAD_ARGUMENT` for a handle that is not a read-write memory
    /// object held with `READ | WRITE`; `BUSY` unless the VM is created or if
    /// already attached. Needs `EXEC`.
    fn net(&mut self, ring: Cap<NicRing>) -> Out<()>;
}

/// `vcpu.<n>.<k>` uses the VM badge in the high byte and CPU index `k` in the low byte.
/// A vCPU runs as a kernel thread on a hart with no deadline reservation.
#[azos_interface(id = 0x564D_0002, level = 1)]
pub trait Vcpu {
    /// The virtual interrupt lines raised and not yet taken, bit `n` for line
    /// `n`. Needs `READ`.
    #[idempotent]
    fn pending(&self) -> Out<u64>;
    /// Raise virtual interrupt line `irq` (0..64, else `BAD_ARGUMENT`).
    /// `BUSY` unless the VM is created (an admitted VM has no tables to raise
    /// it in). Needs `WRITE`.
    fn inject(&mut self, irq: u32) -> Out<()>;
    /// Run only on the harts of `mask` (bit `n` is hart `n`), less the
    /// harts that hold a deadline reservation and the ones that are not
    /// online: answers the mask in effect. `BAD_ARGUMENT` when none is left,
    /// `REFUSED` for a vCPU the topology pinned (a static partition). Takes
    /// effect at the next `start`. Needs `EXEC`.
    fn set_affinity(&mut self, mask: u64) -> Out<u64>;
    /// Start the vCPU at guest-physical `pc`, with `arg` in its first argument
    /// register: a kernel thread on a hart that holds no deadline
    /// reservation. `BUSY` unless the VM is created with all its RAM and the
    /// trap page attached, or if the vCPU already runs; `UNSUPPORTED` where
    /// the ISA cannot enter a guest yet; `REFUSED` when every hart the vCPU
    /// may use holds a deadline reservation; `NO_RESOURCE` when no thread
    /// could be made (nothing is left running). Needs `EXEC`.
    fn start(&mut self, pc: u64, arg: u64) -> Out<()>;
    /// Ask the vCPU to stop: its thread ends at the next exit. `BUSY` when it
    /// does not run. Needs `EXEC`.
    fn stop(&mut self) -> Out<()>;
    /// Wake the vCPU if it waits for a device model's answer on the
    /// completion ring: the one call a model owes after it answered. Needs
    /// `WRITE`.
    fn kick(&mut self) -> Out<()>;
    /// Whether the thread runs: [`RUN_STOPPED`], [`RUN_RUNNING`] or
    /// [`RUN_FAULTED`] in the low 8 bits, for a fault the exit that
    /// ended it in the rest, and for a running vCPU [`RUN_PAUSED`] once the
    /// thread holds the guest. Needs `READ`.
    #[idempotent]
    fn state(&self) -> Out<u64>;
    /// Hold the guest: the thread stops entering it at its next look (a
    /// timer tick at most for a guest that never exits), keeping every
    /// register and the interrupt lines raised meanwhile, and the guest's
    /// clock does not count the time held. [`Vcpu::state`] says when the hold
    /// is taken. `BUSY` when the vCPU does not run or a pause is already
    /// asked. Needs `EXEC`.
    fn pause(&mut self) -> Out<()>;
    /// Let a held (or being held) guest run on. `BUSY` when the vCPU does not
    /// run or no pause is asked. Needs `EXEC`.
    fn resume(&mut self) -> Out<()>;
    /// Raise message-signalled interrupt `id` in the guest's interrupt file
    /// (riscv64, the AIA's IMSIC guest files): the identity becomes pending in
    /// the file the vCPU holds, which it is given if it has none, and the
    /// guest takes it when it enabled it. This is how a monitor that holds a
    /// device's interrupt line gives it to the guest. `UNSUPPORTED` where the
    /// ISA or the machine gives guests no such file; `BAD_ARGUMENT` for an `id`
    /// the monitor cannot raise (the file's identities are `1..=48` here, and
    /// not past what the machine's IMSIC implements); `BUSY` unless the VM is
    /// created. Needs `WRITE`.
    fn inject_msi(&mut self, id: u32) -> Out<()>;
}
