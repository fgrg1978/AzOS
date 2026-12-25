// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 monitor for `vm.0`. The guest holds no warrant. The backends do, and the kernel checks the envelope before a store is seen here.
//! The loop owns the machine and runs on a thread of its own. The thread the program started as accepts `VmCtl`: the kernel stamps the row's endpoint with it and delivers the calls to no other.
//! Past `USER_WINDOW_RANGES` mappings the RAM stays partial and the models see none of it. A device line goes to vCPU 0 until the guest routes it.
//! Disk calls have no offset, so `store` meters a pass. Firmware calls and the guest interrupt controller are not served here.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod blk;
mod console;
mod ctl;
mod dtb;
mod guest;
mod life;
mod loader;
mod mmio;
mod model;
mod net;
mod pvh;
mod ringlink;
mod store;
mod trap;
mod virtq;
/// Kernel trap-wire layout, included so the two ends cannot drift. The kernel encodes, vmmd decodes.
#[expect(dead_code, reason = "The VMM decodes the shared trap records while the kernel writes them")]
#[path = "../../../../crates/core/hv/src/trapwire.rs"]
mod wire;

use azos_libsys as sys;
use azos_rings::region::{SharedMap, SpscStream};
use blk::{Blk, IoError};
use console::{Console, Guarded, Term};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering};
use ctl::{Answerer, Caller, Control, Fail, Host, Limited, Mailbox, Retired, Row, Sink, Wake};
use guest::{GuestMem, SegRam};
use life::{Boot, Cpu, Entry, Setup, Watch, VCPUS};
use model::{Kind, Machine};
use net::Net;
use ringlink::RingLink;
use store::{Edge, SeqFile, SeqStore};
use azos_devif::vmctl::{self, cause};
use azos_devif::{MsgDesc, VmCtlIdl};
use sys::dev::{Cap, Ep, VcpuCall, VcpuClient, VmCall, VmClient};
use trap::Rings;

/// Disk image under `/fat/VM`. A request names a file beneath that directory.
const DISK: &[u8] = b"DISK.IMG\0";
const CMDLINE: &[u8] = b"CMDLINE\0";
/// Loader scratch and the machine description. In the image, not on the 16 KiB stack.
static SCRATCH: Single<[u8; life::SCRATCH_BYTES]> = Single::new([0; life::SCRATCH_BYTES]);
const CMDLINE_MAX: usize = 256;
/// Any event on this port means the trap ring has an entry.
const EVENT_KEY: u64 = 0x564D_4D44;
/// Wakes the loop for a control call.
const CTL_KEY: u64 = 0x564D_4354;
/// Pages of a guest-RAM object every kernel makes. A larger one is asked for first.
const CHUNK_PAGES: usize = 64;
/// Locally administered, unicast.
const MAC: [u8; 6] = [0x02, 0x41, 0x7A, 0x4F, 0x53, 0x01];
/// Device host side, once RAM is reachable. A trap wakes the wait sooner.
const POLL_MS: u64 = 10;
/// Nothing is in flight. A control call wakes the wait.
const IDLE_MS: u64 = 1000;
/// A request is waiting for its next share of the store's budget.
const BUSY_MS: u64 = 1;
const WATCH_MS: u64 = 100;
/// One wait for a vCPU thread to end. A thread ends at its next exit.
const STOP_SLICE_MS: u64 = 10;
const STOP_SLICES: u32 = 100;
/// RAM objects, the trap page and the NIC ring.
const HELD_MAX: usize = guest::MAX_SEGS + 2;
/// As large as the stack a program starts with (`tools/lint/user_stacks.py` checks the chain).
const LOOP_STACK_BYTES: usize = 16384;

// The state words `life` tests against are the interface's.
const _: () = assert!(life::RUN_RUNNING == sys::dev::vm::RUN_RUNNING && life::RUN_FAULTED == sys::dev::vm::RUN_FAULTED);
// The console ring's region holds the ring the lease promises, on the smallest page of any kernel.
const _: () = assert!(
    SpscStream::bytes(vmctl::CONSOLE_RING_CAP) <= vmctl::CONSOLE_RING_PAGES as usize * azos_abi::vdso::VDSO_PAGE_SIZE_MIN
);

/// Loop-thread state, in the image because it does not fit the task stack.
struct Single<T>(UnsafeCell<T>);

// SAFETY: every use is on the loop's thread, or before that thread exists (see `Single::get`). The accepting thread then touches only `MAILBOX` and `PORT`.
unsafe impl<T: Send> Sync for Single<T> {}

impl<T> Single<T> {
    const fn new(v: T) -> Single<T> {
        Single(UnsafeCell::new(v))
    }

    /// # Safety
    /// The caller is the monitor's loop thread, or `main` before it starts that thread, and holds no other reference to the value.
    #[expect(clippy::mut_from_ref, reason = "The monitor loop thread exclusively owns the cell contents")]
    unsafe fn get(&self) -> &mut T {
        unsafe { &mut *self.0.get() }
    }
}

struct Out;

impl Term for Out {
    fn write(&mut self, bytes: &[u8]) {
        let _ = sys::console_write(sys::STDOUT, bytes);
    }

    fn read(&mut self, _buf: &mut [u8]) -> usize {
        0
    }
}

struct DiskFile {
    file: sys::Cap<sys::targets::File>,
    at: u64,
    ro: bool,
}

fn disk_error(code: u16) -> IoError {
    IoError::from_status(-(code as isize))
}

impl SeqFile for DiskFile {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
        let n = sys::fs::read_at(self.file.as_ref(), self.at, buf).map_err(|e| disk_error(e.code()))?;
        self.at += n as u64;
        Ok(n)
    }

    fn write(&mut self, data: &[u8]) -> Result<usize, IoError> {
        let n = sys::fs::write_at(self.file.as_ref(), self.at, data).map_err(|e| disk_error(e.code()))?;
        self.at += n as u64;
        Ok(n)
    }

    fn seek_edge(&mut self, edge: Edge) -> Result<u64, IoError> {
        self.at = match edge {
            Edge::Start => 0,
            Edge::End => sys::fs::stat(self.file.as_ref()).map_err(|e| disk_error(e.code()))?.size,
        };
        Ok(self.at)
    }

    fn sync(&mut self) -> Result<(), IoError> {
        if self.ro {
            return Ok(());
        }
        sys::fs::fsync(self.file.as_ref()).map_err(|e| disk_error(e.code()))
    }
}

/// Read-write, else read-only. `None` when there is no image.
fn open_disk() -> Option<SeqStore<DiskFile>> {
    let (root, disk) = (sys::fs::own_dir().ok()?, DISK);
    let (file, ro) = match sys::fs::open_at(root, disk, sys::OpenFlags::READ_WRITE) {
        Ok(f) => (f, false),
        Err(_) => (sys::fs::open_at(root, disk, sys::OpenFlags::READ).ok()?, true),
    };
    SeqStore::open(DiskFile { file, at: 0, ro }, ro).ok()
}

impl ctl::Holder for VcpuClient<Ep> {
    fn state(&mut self) -> Option<u64> {
        sys::dev::value(VcpuCall::state(self)).ok()
    }

    fn pause(&mut self) -> Result<(), u32> {
        sys::dev::value(VcpuCall::pause(self))
    }

    fn resume(&mut self) -> Result<(), u32> {
        sys::dev::value(VcpuCall::resume(self))
    }
}

impl Cpu for VcpuClient<Ep> {
    fn launch(&mut self, pc: u64, arg: u64) -> Result<(), u32> {
        sys::dev::value(VcpuCall::start(self, pc, arg))
    }

    fn request_stop(&mut self) {
        let _ = VcpuCall::stop(self);
    }

    fn run_state(&mut self) -> Option<u64> {
        sys::dev::value(VcpuCall::state(self)).ok()
    }
}

/// `false` when a vCPU thread did not end in time or the VM refused.
fn teardown(vm: &mut VmClient<Ep>, vcpus: &mut [Option<VcpuClient<Ep>>], count: usize, port: azos_abi::cap::HandleWord) -> bool {
    // The only sleep this program has. A trap wakes it early, and the wait runs out its slice anyway.
    let mut pause = || {
        let until = sys::vdso_now_ns() + STOP_SLICE_MS * 1_000_000;
        while sys::vdso_now_ns() < until {
            let _ = sys::port::wait(port_of(port), until);
        }
    };
    life::halt(vcpus, count, STOP_SLICES, &mut pause) && sys::dev::succeeded(vm.destroy())
}

struct Held {
    caps: [azos_abi::cap::HandleWord; HELD_MAX],
    n: usize,
}

static HELD: Single<Held> = Single::new(Held { caps: [0; HELD_MAX], n: 0 });

/// Revoke the holder's copy before release, or a tool that keeps it charges this Domain forever.
fn revoke_lent(cap: azos_abi::cap::HandleWord) {
    if let Some(mut c) = sys::Cap::<sys::targets::Shm>::from_raw(cap) {
        let _ = sys::caps::revoke(&mut c);
        let _ = sys::mem::release(c);
    }
}

/// Capability for the kernel, address for this task. The caller records it.
fn make_region(bytes: usize) -> Option<(azos_abi::cap::HandleWord, *mut u8)> {
    let (cap, va) = sys::mem::create_mapped(bytes.div_ceil(sys::page_size()) as u64, sys::SHM_RW).ok()?;
    Some((cap.into_raw(), va.as_ptr()))
}

fn region(held: &mut Held, bytes: usize) -> Option<(azos_abi::cap::HandleWord, *mut u8)> {
    if held.n == HELD_MAX {
        return None;
    }
    let (cap, va) = make_region(bytes)?;
    held.caps[held.n] = cap;
    held.n += 1;
    Some((cap, va))
}

fn release_held(held: &mut Held) {
    for cap in &held.caps[..held.n] {
        if let Some(shm) = sys::Cap::from_raw(*cap) {
            let _ = sys::mem::release(shm);
        }
    }
    held.n = 0;
}

/// One object as large as the RAM where the kernel makes it, else half as large, down to [`CHUNK_PAGES`]. Stops at the first object of that size
/// that cannot be made or attached. Partial RAM is invisible to the models.
fn attach_ram(vm: &mut VmClient<Ep>, ram: &mut SegRam, held: &mut Held, base: u64, bytes: u64) {
    let floor = (CHUNK_PAGES * sys::page_size()) as u64;
    let mut chunk = bytes.next_multiple_of(floor);
    let r = loop {
        let mut no_object = false;
        // SAFETY: each pointer is `len` bytes this task owns and uses for nothing else, mapped until the guest is given back. `Monitor::undo` resets `ram` first.
        let r = unsafe {
            guest::attach_all(ram, base, bytes, chunk, |gpa, len| {
                let Some((cap, va)) = region(held, len as usize) else {
                    no_object = true;
                    return None;
                };
                if !sys::dev::succeeded(vm.ram(Cap::from_raw(cap), gpa)) {
                    log(b"[vmmd] guest RAM: the VM refused a range\n");
                    return None;
                }
                Some(va)
            })
        };
        // No object of this size, and nothing attached: a smaller one.
        if !no_object || chunk <= floor || !matches!(r, Err(guest::AttachStop::Make { at }) if at == base) {
            if no_object {
                log(b"[vmmd] guest RAM: no memory object (this task's frame budget?)\n");
            }
            break r;
        }
        chunk = (chunk / 2).next_multiple_of(floor);
    };
    if r.is_err() {
        log(b"[vmmd] guest RAM is partial: no device can work\n");
    }
}

struct FileSource {
    file: sys::Cap<sys::targets::File>,
    at: u64,
}

impl loader::Source for FileSource {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, ()> {
        sys::fs::read_next(self.file.as_ref(), &mut self.at, buf).map_err(|_| ())
    }
}

/// The owner's file of guest arguments, `None` when there is none.
fn open_cmdline() -> Result<Option<FileSource>, ()> {
    match sys::fs::open_own(CMDLINE, sys::OpenFlags::READ) {
        Ok(file) => Ok(Some(FileSource { file, at: 0 })),
        Err(sys::call_error::FsError::NotFound) => Ok(None),
        Err(_) => Err(()),
    }
}

fn refuse_guest(e: &life::PrepareError) -> Fail {
    log(b"[vmmd] guest refused: ");
    log(e.reason());
    log(b"\n");
    Fail::new(cause::IMAGE_REFUSED, ctl::refusal_code(e))
}

/// What the guest's `rdtime` counts at: the machine's counter, not the kernel's clock. Only riscv64 names it in the guest's tree.
fn guest_timebase() -> Result<u32, Fail> {
    match sys::vdso_counter_hz() {
        0 if loader::HOST == loader::Isa::Riscv64 => Err(Fail::new(cause::BUILD, 5)),
        hz => Ok(hz.min(u32::MAX as u64) as u32),
    }
}

fn log(msg: &[u8]) {
    let _ = sys::console_write(sys::STDOUT, msg);
}

/// Close the ring so the holder can drain it. The region stays mapped until the caller releases it.
fn retire(r: Retired) {
    vmctl::ConsoleRing::close(r.ring.head());
    if r.lost == 0 {
        return;
    }
    let mut digits = [0u8; 20];
    let (mut n, mut i) = (r.lost, digits.len());
    while n > 0 {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    log(b"[vmmd] the console ring's holder did not drain it: ");
    log(&digits[i..]);
    log(b" bytes of guest output dropped\n");
}

type Devices = Machine<SeqStore<DiskFile>, RingLink, Guarded<Sink<Out>>>;

struct Guest {
    machine: Devices,
    /// The devices with a window: what the guest is told of.
    devices: [Option<Kind>; model::MAX_DEVICES],
    rings: Option<Rings>,
    /// The vCPUs the guest is told of (at most the row's).
    cpus: usize,
    /// Bit `k` for vCPU `k` once it was started.
    started: u64,
    /// Where the boot CPU starts, once the kernel is loaded.
    entry: Option<Entry>,
    /// The region of the console ring a tool holds, if one does.
    console: Option<azos_abi::cap::HandleWord>,
    /// What the models see of the row's RAM. The loader uses the same bound.
    mem_bytes: u64,
}

/// Models' view of guest RAM, and the guest (`None` while the row is free). Off the task stack. `main` lends the one reference.
static RAM: Single<SegRam> = Single::new(SegRam::new());
static GUEST: Single<Option<Guest>> = Single::new(None);

/// The loop and the accepting thread meet here.
static MAILBOX: Mailbox = Mailbox::new();
/// The event port, for the accepting thread to wake the loop.
static PORT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// View of the port `main` keeps. The view never closes it.
fn port_of(w: azos_abi::cap::HandleWord) -> sys::CapRef<'static, sys::targets::Port> {
    // SAFETY: `w` is the word of the port `main` keeps for the program's life, never 0.
    unsafe { sys::CapRef::from_raw_unchecked(w) }
}

struct Doorbell;

impl Wake for Doorbell {
    fn wake_monitor(&self) {
        // An event that is due now: the loop's wait on the trap port returns.
        let w = PORT.load(Ordering::Acquire);
        if w != 0 {
            let _ = sys::port::bind(port_of(w), sys::port::Source::Timer { deadline_ns: sys::vdso_now_ns() }, CTL_KEY);
        }
    }

    fn park(&self, word: &AtomicU32, seen: u32) {
        let _ = sys::futex::wait(word, seen, 1_000_000_000);
    }

    fn unpark(&self, word: &AtomicU32) {
        let _ = sys::futex::wake(word, 1);
    }
}

static LOOP_STACK: sys::Claim<sys::thread::Stack<LOOP_STACK_BYTES>> = sys::Claim::new(sys::thread::Stack::new());

/// What `main` hands to the loop's thread.
struct Start {
    vm: VmClient<Ep>,
    vcpus: [Option<VcpuClient<Ep>>; VCPUS],
    port: azos_abi::cap::HandleWord,
    cpus: usize,
    mem_mib: u64,
    ram_base: u64,
    kinds: [Option<Kind>; model::MAX_DEVICES],
    calls: Answerer<'static>,
}

static START: Single<Option<Start>> = Single::new(None);

/// Accept on `endpoint.vmctl`, hand the call to the loop, reply with its answer.
fn serve(mut calls: Caller<'_>) -> ! {
    loop {
        let mut req = MsgDesc::default();
        let Ok(Some(call)) = sys::ipc::accept_msg(&mut req) else {
            // A spurious wake, or no `endpoint.vmctl`: wait rather than spin.
            sys::sleep(10);
            continue;
        };
        let mut rep = calls.call(&Doorbell, &req);
        let _ = sys::ipc::reply_msg(call, &mut rep);
    }
}

/// Acts on the machine. The decisions stay in `ctl`.
struct Monitor<'a> {
    vm: VmClient<Ep>,
    vcpus: [Option<VcpuClient<Ep>>; VCPUS],
    port: azos_abi::cap::HandleWord,
    /// The row's vCPUs: the endpoints to stop and watch.
    row_cpus: usize,
    kinds: [Option<Kind>; model::MAX_DEVICES],
    /// Where the row's RAM starts, and how many MiB it has.
    ram_base: u64,
    row_mem_mib: u64,
    /// The kernel `open` found, until `load` reads it.
    image: Option<FileSource>,
    cpus: usize,
    mem_mib: u64,
    /// Guest RAM, the guest, its regions, and the kernel-read scratch: the loop's alone.
    ram: &'a mut SegRam,
    guest: &'a mut Option<Guest>,
    held: &'a mut Held,
    scratch: &'a mut [u8; life::SCRATCH_BYTES],
}

impl Monitor<'_> {
    fn guest(&mut self) -> Option<&mut Guest> {
        self.guest.as_mut()
    }

    fn close_image(&mut self) {
        self.image = None;
    }

    /// Give back whatever a half-built guest holds: the VM, then the regions.
    fn undo(&mut self) {
        *self.guest = None;
        self.ram.set_window(0, 0);
        self.close_image();
        let _ = teardown(&mut self.vm, &mut self.vcpus, self.row_cpus, self.port);
        release_held(self.held);
    }
}

impl Host for Monitor<'_> {
    fn open(&mut self, image: &[u8]) -> Result<(), Fail> {
        // `ctl::image_ok` has accepted the name: a plain relative path.
        let mut path = [0u8; vmctl::IMAGE_MAX + 1];
        path[..image.len()].copy_from_slice(image);
        match sys::fs::open_own(&path[..image.len() + 1], sys::OpenFlags::READ) {
            Ok(f) => {
                self.image = Some(FileSource { file: f, at: 0 });
                Ok(())
            }
            Err(e) => Err(Fail::new(cause::IMAGE_OPEN, -(e.code() as isize) as u64)),
        }
    }

    fn build(&mut self, cpus: u32, mem_mib: u32) -> Result<(), Fail> {
        self.cpus = cpus as usize;
        self.mem_mib = mem_mib as u64;
        fn fail(m: &mut Monitor<'_>, step: u64) -> Result<(), Fail> {
            m.undo();
            Err(Fail::new(cause::BUILD, step))
        }
        if !sys::dev::succeeded(self.vm.create()) {
            log(b"[vmmd] vm.0 could not be created\n");
            self.close_image();
            return Err(Fail::new(cause::BUILD, 1));
        }
        attach_ram(&mut self.vm, self.ram, self.held, self.ram_base, self.row_mem_mib << 20);
        if !self.ram.complete() {
            return fail(self, 2);
        }
        // The trap page, which `port` says has an entry.
        let rings = match region(self.held, trap::PAGE_BYTES) {
            Some((cap, page)) if sys::dev::succeeded(self.vm.traps(Cap::from_raw(cap), Cap::from_raw(self.port), EVENT_KEY)) => {
                // SAFETY: the page is `PAGE_BYTES` long, and ours until the guest, which holds the rings, is given back.
                unsafe { SharedMap::from_mapping(page as usize, trap::PAGE_BYTES) }.and_then(Rings::new)
            }
            _ => None,
        };
        let Some(rings) = rings else {
            log(b"[vmmd] the trap page could not be attached: no guest access can be served\n");
            return fail(self, 3);
        };
        // This end of a ring pair. The envelope may refuse the network.
        let wants_net = self.kinds.contains(&Some(Kind::Net));
        let link = wants_net
            .then(|| region(self.held, ringlink::REGION_BYTES))
            .flatten()
            .filter(|(cap, _)| {
                let ok = sys::dev::succeeded(self.vm.net(Cap::from_raw(*cap)));
                if !ok {
                    log(b"[vmmd] the VM's envelope allows no network: the guest has no NIC\n");
                }
                ok
            })
            // SAFETY: the region is `REGION_BYTES` long, page-aligned and ours until the guest is given back.
            .map(|(_, p)| unsafe { RingLink::new(p) });
        // Install the empty device slots in their final home, then initialize each
        // transport there. No assembled Machine or Guest crosses the loop stack.
        let guest = self.guest.insert(Guest {
            machine: Machine::new(self.kinds, None, None, None),
            devices: [None; model::MAX_DEVICES],
            rings: Some(rings),
            cpus: self.cpus,
            started: 0,
            entry: None,
            console: None,
            mem_bytes: self.mem_mib << 20,
        });
        guest.machine.console = Some(mmio::Transport::new(Console::new(Guarded::new(Sink::new(Out)))));
        guest.machine.blk = open_disk().map(Blk::new).map(mmio::Transport::new);
        guest.machine.net = link.map(|l| mmio::Transport::new(Net::new(l, MAC)));
        let Some(devices) = guest.machine.register_windows(|base, len, dev| {
            sys::dev::succeeded(self.vm.window(sys::dev::vm::SPACE_MMIO, base, len, dev as u32))
        }) else {
            log(b"[vmmd] a device window was refused\n");
            return fail(self, 4);
        };
        guest.devices = devices;
        Ok(())
    }

    fn load(&mut self) -> Result<(), Fail> {
        let Some(mut kernel) = self.image.take() else { return Err(Fail::new(cause::IMAGE_OPEN, 0)) };
        let Some(devices) = self.guest.as_ref().map(|g| g.devices) else { return Err(Fail::new(cause::NOT_CREATED, 0)) };
        let mut args = [0u8; CMDLINE_MAX];
        let nargs = match life::read_args(open_cmdline(), &mut args) {
            Ok(n) => n,
            Err(e) => return Err(refuse_guest(&e)),
        };
        let setup = Setup {
            isa: loader::HOST,
            cpus: self.cpus,
            timebase_hz: guest_timebase()?,
            devices: &devices,
            args: &args[..nargs],
        };
        let mut view = Limited::new(&mut *self.ram, self.mem_mib << 20);
        let prepared = life::prepare(&mut kernel, &mut view, &setup, &mut *self.scratch);
        drop(kernel);
        match prepared {
            Ok(entry) => {
                if let Some(g) = self.guest() {
                    g.entry = Some(entry);
                }
                Ok(())
            }
            Err(e) => Err(refuse_guest(&e)),
        }
    }

    fn boot(&mut self) -> Result<(), Fail> {
        let Some((cpus, entry)) = self.guest().and_then(|g| g.entry.map(|e| (g.cpus, e))) else {
            return Err(Fail::new(cause::NOT_CREATED, 0));
        };
        match life::boot(&mut self.vcpus, cpus, entry) {
            Boot::Started => {
                if let Some(g) = self.guest() {
                    g.started = 1;
                }
                log(b"[vmmd] guest kernel loaded; vCPU 0 started\n");
                Ok(())
            }
            Boot::TooMany => {
                log(b"[vmmd] guest kernel loaded; more vCPUs than this monitor serves: not started\n");
                Err(Fail::new(cause::START_REFUSED, u64::MAX))
            }
            Boot::NoEndpoint(k) => {
                log(b"[vmmd] guest kernel loaded; the row grants no endpoint for one of its vCPUs: not started\n");
                Err(Fail::new(cause::START_REFUSED, k as u64))
            }
            Boot::Refused(code) => {
                log(b"[vmmd] guest kernel loaded; vCPU 0 was not started (no guest entry on this ISA, or refused)\n");
                Err(Fail::new(cause::START_REFUSED, code as u64))
            }
        }
    }

    fn pause(&mut self) -> Result<(), Fail> {
        ctl::pause_all(&mut self.vcpus, self.row_cpus)
    }

    fn resume(&mut self) -> Result<(), Fail> {
        ctl::resume_all(&mut self.vcpus, self.row_cpus)
    }

    fn paused(&mut self) -> bool {
        ctl::all_held(&mut self.vcpus, self.row_cpus)
    }

    fn halt(&mut self) -> bool {
        self.close_image();
        // Detach the ring before unmapping: a failed give-back can leave the guest running.
        if let Some(g) = self.guest() {
            if let Some(r) = g.machine.console.as_mut().and_then(|t| t.dev.term.inner.detach()) {
                retire(r);
            }
            if let Some(c) = g.console.take() {
                revoke_lent(c);
            }
        }
        let freed = teardown(&mut self.vm, &mut self.vcpus, self.row_cpus, self.port);
        if freed {
            *self.guest = None;
            self.ram.set_window(0, 0);
            release_held(self.held);
        }
        freed
    }

    fn console(&mut self) -> Result<azos_abi::cap::HandleWord, Fail> {
        let Some((cap, va)) = make_region(vmctl::CONSOLE_RING_PAGES as usize * sys::page_size()) else {
            return Err(Fail::new(cause::NO_CONSOLE, 0));
        };
        // SAFETY: the whole pages just mapped. The sink gives the ring back before its handle is released.
        let map = unsafe { SharedMap::from_mapping(va as usize, vmctl::CONSOLE_RING_PAGES as usize * sys::page_size()) };
        let Some(ring) = map.and_then(|m| SpscStream::new(m, vmctl::CONSOLE_RING_CAP)) else {
            if let Some(shm) = sys::Cap::from_raw(cap) {
                let _ = sys::mem::release(shm);
            }
            return Err(Fail::new(cause::NO_CONSOLE, 0));
        };
        ring.init();
        let Some(g) = self.guest() else {
            if let Some(shm) = sys::Cap::from_raw(cap) {
                let _ = sys::mem::release(shm);
            }
            return Err(Fail::new(cause::NOT_CREATED, 0));
        };
        if let Some(old) = g.machine.console.as_mut().and_then(|t| t.dev.term.inner.attach(ring)) {
            retire(old);
        }
        // The previous tool's ring is closed and given back.
        if let Some(old) = g.console.replace(cap) {
            revoke_lent(old);
        }
        Ok(cap)
    }

    fn log(&mut self, line: &[u8]) {
        log(line);
    }
}

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    log(b"[vmmd] AzOS virtual-machine monitor (device models for vm.0)\n");
    let Some(vm_ep) = sys::dev::lookup(sys::dev::key::VM, sys::dev::vm::vm_badge(0)) else {
        log(b"[vmmd] no vm.0 endpoint in this row: nothing to serve\n");
        sys::exit(0);
    };
    let mut vm = VmClient::new(Ep(vm_ep));

    // No `[guest.NAME]` row: the endpoint is granted, nothing stands behind it.
    let state = sys::dev::value(vm.state());
    if state == Err(sys::dev::outcome::NO_RESOURCE) {
        log(b"[vmmd] no guest is declared: nothing to serve\n");
        sys::exit(0);
    }
    // No monitor this boot: a restart finds the same, so this is a clean end.
    if state == Err(sys::dev::outcome::NOT_READY) {
        log(b"[vmmd] the kernel hosts no guest on this boot: nothing to serve\n");
        sys::exit(0);
    }
    // [cpus, mem_mib, envelope | devices << 8 | vmid << 16, backends, ram_base]
    let Ok(cfg) = sys::dev::value(vm.config()) else {
        log(b"[vmmd] vm.0 has no configuration\n");
        sys::exit(1);
    };
    let cpus = cfg[0] as usize;
    let kinds = model::kinds_of(cfg[3], ((cfg[2] >> 8) & 0xFF) as usize);

    // One endpoint each, `vcpu.0.k`, k below the guest's CPUs.
    let mut vcpus: [Option<VcpuClient<Ep>>; VCPUS] = [const { None }; VCPUS];
    for (k, slot) in vcpus.iter_mut().enumerate().take(cpus) {
        *slot = sys::dev::lookup(sys::dev::key::VCPU, sys::dev::vm::vcpu_badge(0, k as u32))
            .map(|h| VcpuClient::new(Ep(h)));
    }

    // The only thing to sleep on. Without it the kernel cannot wake this monitor.
    let Ok(port) = sys::port::create() else {
        log(b"[vmmd] no event port: the kernel cannot tell this monitor of a guest access\n");
        sys::exit(1);
    };
    // Kept for the program's life: the threads name it by its word.
    let port = port.into_raw();
    PORT.store(port, Ordering::Release);

    // Left created by a monitor that ended. Its vCPUs end once its port is gone. Give it back before making another.
    if state == Ok(1) {
        log(b"[vmmd] vm.0 was left created by an earlier monitor: giving it back\n");
        if !teardown(&mut vm, &mut vcpus, cpus, port) {
            log(b"[vmmd] vm.0 could not be given back\n");
            sys::exit(1);
        }
    }

    let Some((caller, calls)) = MAILBOX.ends() else { sys::exit(1) };
    // SAFETY: the loop's thread does not exist yet.
    unsafe { *START.get() = Some(Start { vm, vcpus, port, cpus, mem_mib: cfg[1], ram_base: cfg[4], kinds, calls }) };
    if LOOP_STACK.take().is_none_or(|s| sys::thread::create(machine_thread, s, 0).is_err()) {
        log(b"[vmmd] no thread for the machine: nothing can be served\n");
        sys::exit(1);
    }
    serve(caller)
}

/// Owns the machine. `sys::exit` here ends the whole program.
extern "C" fn machine_thread(_: u64, _: u64, _: u64) -> ! {
    // One reference each, the loop's alone, lent to the monitor.
    // SAFETY: this is the loop's thread, `main` is done with `START`, and these are the only references ever made to the other four.
    let (start, ram, guest, held, scratch) = unsafe { (START.get(), RAM.get(), GUEST.get(), HELD.get(), SCRATCH.get()) };
    let Some(Start { vm, vcpus, port, cpus, mem_mib, ram_base, kinds, mut calls }) = start.take() else { sys::exit(1) };
    let mut mon = Monitor {
        vm,
        vcpus,
        port,
        row_cpus: cpus,
        kinds,
        ram_base,
        row_mem_mib: mem_mib,
        image: None,
        cpus,
        mem_mib,
        ram,
        guest,
        held,
        scratch,
    };
    let mut ctl = Control::new(Row { cpus: cpus as u32, mem_mib: mem_mib.min(u32::MAX as u64) as u32 });

    // The kernel the volume carries starts through the calls a tool makes.
    if ctl.autostart(&mut mon) {
        log(b"[vmmd] autostart: the volume's guest runs\n");
    }

    log(b"[vmmd] serving\n");
    let mut next_watch = sys::vdso_now_ns() + WATCH_MS * 1_000_000;
    loop {
        // A call waiting: run it between two passes, answer on the mailbox.
        calls.serve(&Doorbell, |req| {
            let mut rep = MsgDesc::default();
            let mut bound = ctl::Bound { ctl: &mut ctl, host: &mut mon, ring_rights: CONSOLE_RIGHTS };
            let _ = VmCtlIdl::dispatch(&mut bound, req, &mut rep);
            rep
        });
        // A pause asked becomes taken once every vCPU holds the guest.
        ctl.settle(&mut mon);

        let mut ms = IDLE_MS;
        let Monitor { ram, guest, vcpus, row_cpus, .. } = &mut mon;
        if let Some(g) = guest.as_mut() {
            g.machine.tick(sys::vdso_now_ns());
            let mut view = Limited::new(&mut **ram, g.mem_bytes);
            let served = match g.rings.as_mut() {
                Some(r) => g.machine.serve(r, &mut view),
                None => model::Served { raised: g.machine.poll(&mut view), answered: 0 },
            };
            // The vCPUs that were answered are waiting for it: wake them. Any of the row's: a guest told of fewer can start the rest.
            for k in 0..(*row_cpus).min(VCPUS) {
                if served.answered & (1 << k) != 0 {
                    if let Some(c) = vcpus[k].as_mut() {
                        let _ = c.kick();
                    }
                }
            }
            for i in 0..model::MAX_DEVICES {
                if served.raised & (1 << i) != 0 {
                    if let Some(c) = vcpus[0].as_mut() {
                        let _ = c.inject(model::irq_line(i));
                    }
                }
            }
            // A parked request resumes soon. Otherwise sleep until a trap or the next device look.
            ms = if g.machine.busy() {
                BUSY_MS
            } else if ram.range().1 == 0 {
                IDLE_MS
            } else {
                POLL_MS
            };
            // One vCPU leaving ends the guest: stop the others and give the VM back.
            if g.started != 0 && sys::vdso_now_ns() >= next_watch {
                next_watch = sys::vdso_now_ns() + WATCH_MS * 1_000_000;
                if let Watch::Over { fault } = life::watch(&mut vcpus[..], g.cpus, g.started) {
                    log(if fault.is_some() {
                        b"[vmmd] a vCPU ended on an exit nothing serves: the guest is over\n"
                    } else {
                        b"[vmmd] a vCPU stopped: the guest is over\n"
                    });
                    let freed = mon.halt();
                    log(if freed { b"[vmmd] vm.0 given back\n" } else { b"[vmmd] vm.0 could not be given back\n" });
                    if !freed {
                        sys::exit(1);
                    }
                    ctl.finished(fault.is_some());
                    continue;
                }
            }
        }
        let _ = sys::port::wait(port_of(port), sys::vdso_now_ns() + ms * 1_000_000);
    }
}

/// Read and write (the holder moves the tail) and map.
const CONSOLE_RIGHTS: u16 = (azos_abi::cap::CapPerms::RW.bits() | azos_abi::cap::CapPerms::MAP.bits()) as u16;
