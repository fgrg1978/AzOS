// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `PKGD.ELF`: the AzOS package installer. A ring-3 program whose topology row is its whole authority: `READ` on `endpoint.packages` (it serves it), a read-write tree on `/fat/PKG` (the slot directories of a whole-system update; the directory is provisioned with the volume, as a tree cannot create its own root) and, where the topology declares a native volume for it, a read-write tree on that volume's mount (`stage::STAGE_MOUNT`), where it stages packages and keeps its journal.
//! It answers the `Packages` object (`userspace/lib/packages`) to whoever holds a call capability on that endpoint, copying the package out of the memory object the request carries. A package is staged on that native volume only: the kernel applies it at the next boot, from there (`crates/core/ota/src/pkg_apply.rs`).
//! Everything it decides is `azos_pkg`'s and the library's. This file is the ring-3 half of the volume (libsys calls, the shared memory of a request, the OTA endpoint) and the loop. `stage.rs` is where the staged files live and the order they are written in (a staged package and its journal record become durable together or not at all). The kernel verifies again at the next boot (its verdict is not a trust anchor: whoever can write the staging volume can stage a file without it). `snap.rs` keeps the restore points that apply leaves, to the retention.
//! `Packages::update` streams a signed manifest and the kernel, userspace images, topology and configuration it covers out of the client's memory object into the inactive slot's directory under `/fat/PKG` (on the boot volume, where the kernel-side switch reads it) and reads them back before the stage is reported. The switch of the boot record is not here: this program holds no authority over it, and the kernel-side switch verifies the staged set again.
//! The installer fetches from a pinned HTTPS source when the operator asks (`pkg fetch`, `Packages::fetch`). TLS (`userspace/lib/tls`: rustls with the rustls-rustcrypto provider) needs the std port, so `pkgd` is built like `rpcquic` is: `-Zbuild-std` for `<isa>-unknown-azos`, the crates.io tree `third_party/vendor` (`tools/build/sdk_cargo.py --vendored`). Its loop and its files are still the native calls of `azos_libsys`. `std` is what the dial and the handshake run on (`std::net`, the clock, the heap). A fetched package is verified, admitted and staged exactly as one a client handed over. Its row adds `READ` on `entropy` (the handshake's keys, the allocator's seed) and its seccomp profile the TCP socket ops. The file authority is unchanged.
//! Each request is served under a system power assertion (`WRITE` on `powerassert`, [`Awake`]): the machine does not suspend in the middle of one. In a development build (`PKG_FETCH_TFTP`) `SOURCE.CFG` may name a TFTP server on the development host instead (`tftp.rs`): the same fetch, the same verification, a different transport, over the UDP ops the profile already has. Nothing about the package is trusted for having come from there.

#![cfg_attr(target_os = "azos", feature(random))]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

mod snap;
mod stage;
mod tftp;

use azos_idl::Cap;
use azos_inspect_lib::{Inspector, Value};
use azos_libsys as sys;
use azos_packages::update::{FileHandle, IoErr, Source, NAME_BUF};
use azos_packages::{PackagesIdl, PkgMem, Service, VolErr, Work};
use azos_tls::remote::HttpsRemote;
use stage::{Files, Paths, Platform, Stage, Unlinked, PATH_MAX};
use tftp::Sources;
use sys::dev::{OtaCall, PowerAssertCall};
use azos_pkg::Device;

#[cfg(target_os = "azos")]
mod azos_random {
    use std::random::{DefaultRandomSource, RandomSource};

    /// getrandom 0.2's custom backend (rand_core 0.6, the TLS provider's keys): the std port's random source, the kernel pool behind the `entropy` capability.
    fn kernel_pool(buf: &mut [u8]) -> Result<(), getrandom02::Error> {
        DefaultRandomSource.fill_bytes(buf);
        Ok(())
    }
    getrandom02::register_custom_getrandom!(kernel_pool);
}

/// The key the signed topology is checked with, as one 32-byte object in the image. Passed straight to `Service::new` the constant is split by the compiler into the immediates of the code that builds the argument, and `tools/sign/check_board_keys.py elf` (a board image embeds its own key and not the test one) cannot find the key's 32 bytes in the ELF. A read through `black_box` of this `#[used]` static cannot be folded away.
#[used]
static TRUSTED_PUBKEY: [u8; 32] = azos_topology::TRUSTED_PUBKEY;

/// A development build may fetch from the development host over TFTP (Kconfig `PKG_FETCH_TFTP`, which depends on `BUILD_TYPE_DEV`). The Kconfig dependency keeps a release `.config` from setting it. This keeps a hand-edited one from compiling it in.
const FETCH_TFTP: bool = azos_limits::PKG_FETCH_TFTP;
const _: () = assert!(!FETCH_TFTP || azos_limits::BUILD_TYPE_DEV, "PKG_FETCH_TFTP is for development builds only");

static mut WORK: Work = Work::new();
static mut TOPOLOGY: azos_topology::Topology<'static> = azos_topology::Topology::empty();
/// The table and the requests the restore points are read into (`.bss`).
static mut SNAP_BUF: [u8; snap::BUF] = [0; snap::BUF];

/// The levels the shared table (`azos_pkg::api`) restates for the interfaces this program's own libraries serve: a drift between the restatement and the libraries is a build error here, and the kernel's boot-time apply reads the same table.
const _: () = {
    let u = azos_pkg::api::USER_SERVED;
    assert!(u.decisions == azos_decisions::DecisionsIdl::LEVEL as u32);
    assert!(u.names == azos_names::NamesIdl::LEVEL as u32);
    assert!(u.packages == PackagesIdl::LEVEL as u32);
    assert!(u.terminal == azos_term::TerminalIdl::LEVEL as u32);
};

/// Map the memory object `cap` names, lent or given by a client, and check it holds at least `len` bytes.
/// The client can take it back at any moment: the bytes then read as zeros, and fail their checks like any other wrong bytes.
fn map_region(cap: sys::HandleWord, len: usize) -> Result<sys::mem::Loan, VolErr> {
    let loan = sys::CapRef::from_raw(cap).and_then(|c| sys::mem::borrow(c).ok()).ok_or(VolErr::Io)?;
    if loan.bytes() < len {
        return Err(VolErr::Io);
    }
    Ok(loan)
}

/// The first `len` bytes of the memory object `cap` names, into `buf`. The client keeps its own mapping and can change it under us, so the bytes are copied once, here, and everything after works on the copy.
fn copy_region(cap: sys::HandleWord, len: usize, buf: &mut [u8]) -> Result<usize, VolErr> {
    if len > buf.len() {
        return Err(VolErr::TooLarge);
    }
    let loan = map_region(cap, len)?;
    // SAFETY: the object is mapped for at least `len` readable bytes (`map_region`) until `loan` drops, after the slice.
    let src = unsafe { core::slice::from_raw_parts(loan.base() as *const u8, len) };
    buf[..len].copy_from_slice(src);
    Ok(len)
}

/// An update bundle: the client's memory object, mapped, read in place. The installer owns the capability and releases it (which unmaps it) when this is dropped.
struct Mapped {
    cap: sys::HandleWord,
    loan: sys::mem::Loan,
    len: usize,
}

impl Source for Mapped {
    fn len(&self) -> u64 {
        self.len as u64
    }

    fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, IoErr> {
        let off = usize::try_from(off).map_err(|_| IoErr::Io)?;
        if off > self.len {
            return Err(IoErr::Io);
        }
        let n = buf.len().min(self.len - off);
        // SAFETY: the loan's first `len` bytes are mapped readable for as long as `self` lives (`map_region`). The client can write the same pages while we read, so the bytes are copied through raw pointers, never viewed as a slice, and the stager hashes the copy, not the object.
        unsafe { core::ptr::copy_nonoverlapping((self.loan.base() + off) as *const u8, buf.as_mut_ptr(), n) };
        Ok(n)
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        let _ = sys::caps::close(self.cap);
    }
}

/// The volume's tree, the row's own directory. The installer library names its files by absolute path. An open is `NODE_OPENAT` beneath the root `Cap<Dir>` this holds, on the name without its leading `/`, and a change to the tree is authorised by the write trees its row grants.
/// The installer names an open file by the handle's word. The word is the `Cap<File>` the open minted, given back and closed at `close`.
const OWN: &[u8] = b"/fat";

#[derive(Clone, Copy)]
struct SysFiles {
    /// The row's own directory ([`OWN`]), read-only. The staging tree in it is the write authority.
    root: sys::CapRef<'static, sys::targets::Dir>,
}

/// The open file the installer names by `h`, borrowed.
fn file(h: FileHandle) -> Result<sys::CapRef<'static, sys::targets::File>, ()> {
    sys::Cap::<sys::targets::File>::from_raw(h).map(sys::Cap::leak).ok_or(())
}

/// Where the next call on an open file begins. The stores share `SysFiles` by copy, so this is the process's; it has one thread.
struct Place {
    /// The handle, 0 for a free slot.
    file: AtomicUsize,
    at: AtomicU64,
}

/// The place of a file opened to append.
const AT_END: u64 = u64::MAX;

/// A step of the installer holds two files open at most.
static PLACES: [Place; 8] = [const { Place { file: AtomicUsize::new(0), at: AtomicU64::new(0) } }; 8];

fn place(h: FileHandle) -> Result<&'static AtomicU64, ()> {
    PLACES.iter().find(|p| h != 0 && p.file.load(Relaxed) == h).map(|p| &p.at).ok_or(())
}

impl SysFiles {
    /// The files of the row's own directory; `None` when its row grants none.
    fn new() -> Option<SysFiles> {
        Some(SysFiles { root: sys::fs::own_dir().ok()? })
    }

    /// `path`'s name beneath [`OWN`], with the NUL the kernel scans for.
    fn cstr(path: &[u8]) -> Option<([u8; PATH_MAX], usize)> {
        if path.len() >= PATH_MAX {
            return None;
        }
        let mut abs = [0u8; PATH_MAX];
        abs[..path.len()].copy_from_slice(path);
        let name = sys::name_beneath(OWN, &abs[..path.len() + 1])?;
        let mut out = [0u8; PATH_MAX];
        out[..name.len()].copy_from_slice(name);
        Some((out, name.len()))
    }
}

impl Files for SysFiles {
    fn open(&mut self, path: &[u8], flags: stage::OpenFlags) -> Option<FileHandle> {
        let (p, n) = Self::cstr(path)?;
        let slot = PLACES.iter().find(|p| p.file.load(Relaxed) == 0)?;
        let file = sys::fs::open_at(self.root, &p[..n], flags).ok()?.into_raw();
        slot.at.store(if flags.contains(stage::OpenFlags::APPEND) { AT_END } else { 0 }, Relaxed);
        slot.file.store(file, Relaxed);
        Some(file)
    }

    fn read(&mut self, h: FileHandle, buf: &mut [u8]) -> Result<usize, ()> {
        let place = place(h)?;
        let mut at = place.load(Relaxed);
        let n = sys::fs::read_next(file(h)?, &mut at, buf).map_err(|_| ())?;
        place.store(at, Relaxed);
        Ok(n)
    }

    fn write(&mut self, h: FileHandle, data: &[u8]) -> Result<usize, ()> {
        let place = place(h)?;
        let mut at = place.load(Relaxed);
        let wrote = if at == AT_END { sys::fs::append(file(h)?, data) } else { sys::fs::write_next(file(h)?, &mut at, data) };
        match wrote {
            Ok(0) | Err(_) => Err(()),
            Ok(n) => {
                place.store(at, Relaxed);
                Ok(n)
            }
        }
    }

    fn sync(&mut self, h: FileHandle) -> Result<(), ()> {
        sys::fs::fsync(file(h)?).map_err(|_| ())
    }

    fn close(&mut self, h: FileHandle) -> Result<(), ()> {
        if let Some(p) = PLACES.iter().find(|p| p.file.load(Relaxed) == h) {
            p.file.store(0, Relaxed);
        }
        sys::caps::close(sys::Cap::<sys::targets::File>::from_raw(h).ok_or(())?).map_err(|_| ())
    }

    fn unlink(&mut self, path: &[u8]) -> Unlinked {
        let Some((p, n)) = Self::cstr(path) else { return Unlinked::Failed };
        if sys::fs::unlink_at(self.root, &p[..n]).is_ok() {
            return Unlinked::Done;
        }
        // Say "missing" only when the file is not there.
        if self.exists(path) == Ok(false) { Unlinked::Missing } else { Unlinked::Failed }
    }

    fn exists(&mut self, path: &[u8]) -> Result<bool, ()> {
        let Some((p, n)) = Self::cstr(path) else { return Ok(false) };
        match sys::fs::stat_at(self.root, &p[..n]) {
            Ok(_) => Ok(true),
            Err(sys::call_error::FsError::NotFound | sys::call_error::FsError::NotDir) => Ok(false),
            Err(_) => Err(()),
        }
    }

    fn mkdir(&mut self, path: &[u8]) -> bool {
        let Some((p, n)) = Self::cstr(path) else { return false };
        sys::fs::mkdir_at(self.root, &p[..n]).is_ok()
    }

    fn entry(&mut self, dir: &[u8], index: usize, name: &mut [u8; NAME_BUF]) -> Result<Option<usize>, ()> {
        const _: () = assert!(NAME_BUF == sys::READDIR_NAME_BYTES);
        let (p, n) = Self::cstr(dir).ok_or(())?;
        let mut list = sys::fs::list::<1024>(self.root, &p[..n]).map_err(|_| ())?;
        for _ in 0..index {
            if list.next().map_err(|_| ())?.is_none() {
                return Ok(None);
            }
        }
        let Some(e) = list.next().map_err(|_| ())? else { return Ok(None) };
        name[..e.name.len()].copy_from_slice(e.name);
        Ok(Some(e.name.len()))
    }
}

/// The machine kept out of system suspend while one request is served: a package staged with its journal record, or an update streamed into the boot slot, must not be cut in two by a suspend.
/// One system power assertion per request (`powerassert`, reason `REASON_PACKAGE`, for the longest the kernel grants, Kconfig `POWER_ASSERTION_TTL_MAX_MS`), given back when the reply is sent. A request that outlasts it is released by the kernel, with a record. A row or a build without the endpoint (or without Kconfig `ENERGY`, which answers `UNSUPPORTED`) serves the request all the same.
struct Awake(Option<(sys::dev::PowerAssertClient<sys::dev::Ep>, u32)>);

impl Awake {
    fn hold() -> Awake {
        let Some(ep) = sys::dev::lookup(sys::dev::key::POWER_ASSERT, 0) else { return Awake(None) };
        let mut c = sys::dev::PowerAssertClient::new(sys::dev::Ep(ep));
        match c.hold(sys::dev::power_assert::REASON_PACKAGE, azos_limits::POWER_ASSERTION_TTL_MAX_MS as u32) {
            Ok(o) if o.is_ok() => Awake(Some((c, o.value))),
            _ => Awake(None),
        }
    }
}

impl Drop for Awake {
    fn drop(&mut self) {
        if let Some((c, id)) = &mut self.0 {
            let _ = c.release(*id);
        }
    }
}

/// The request's memory objects, the OTA endpoint and the clock.
struct SysPlatform;

impl Platform for SysPlatform {
    type Bundle = Mapped;

    fn read_package(&mut self, cap: Cap<PkgMem>, len: usize, buf: &mut [u8]) -> Result<usize, VolErr> {
        let r = copy_region(cap.raw(), len, buf);
        // The object is the installer's now: unmapped and released whatever happened, so a client cannot fill the capability table.
        let _ = sys::caps::close(cap.raw());
        r
    }

    fn open_bundle(&mut self, cap: Cap<PkgMem>, len: usize) -> Result<Mapped, VolErr> {
        match map_region(cap.raw(), len) {
            Ok(loan) => Ok(Mapped { cap: cap.raw(), loan, len }),
            Err(e) => {
                let _ = sys::caps::close(cap.raw());
                Err(e)
            }
        }
    }

    fn boot_slots(&mut self) -> Option<(u8, u8)> {
        // The kernel-hosted `ota` endpoint this program's row grants, if it does.
        let ep = sys::dev::lookup(sys::dev::key::OTA, 0)?;
        let c = sys::dev::OtaClient::new(sys::dev::Ep(ep));
        match c.status() {
            Ok(o) if o.is_ok() => {
                let (active, last_good, _, _) = sys::families::ota_status_unpack(o.value);
                Some((active, last_good))
            }
            _ => None,
        }
    }

    fn now_ns(&mut self) -> u64 {
        sys::clock_now(sys::ClockId::MONO).unwrap_or(0)
    }

    fn wall_secs(&mut self) -> u32 {
        sys::clock_now(sys::ClockId::REAL).map_or(0, |ns| (ns / 1_000_000_000).min(u64::from(u32::MAX)) as u32)
    }
}

/// The device the signed topology must name and the counter floor it must meet, from the kernel's device view (`MemObj inspect.device`).
/// A view that cannot be read leaves the id and the floor unknown, and every topology is then refused.
fn device_context() -> azos_topology::signed::DeviceContext {
    use azos_topology::device_record::FLOOR_UNKNOWN;
    let mut id = None;
    let mut floor = FLOOR_UNKNOWN;
    if let Ok(m) = sys::inspect_map(azos_abi::cap::SHM_INSPECT_DEVICE) {
        // SAFETY: the mapping lives as long as the task, read-only, and the kernel writes it only with aligned 64-bit stores.
        if let Ok(mut view) = unsafe { Inspector::from_mapped(m, None) } {
            if let Ok(Some((_, Value::Bytes(b)))) = view.read("device/id") {
                id = <[u8; azos_topology::device_record::DEVICE_ID_LEN]>::try_from(b.as_bytes()).ok();
            }
            floor = view.read_u64("device/topology_floor").ok().flatten().unwrap_or(FLOOR_UNKNOWN);
        }
    }
    azos_topology::signed::DeviceContext::bound(id, floor)
}

fn main() -> ExitCode {
    println!("[pkgd] AzOS package installer (Packages on endpoint.packages)");
    let table = azos_pkg::api::device_api();
    // SAFETY: the one reference to each, for the life of the program.
    let (work, topo) = unsafe { (&mut *core::ptr::addr_of_mut!(WORK), &mut *core::ptr::addr_of_mut!(TOPOLOGY)) };
    // Staged packages and the journal go to the native volume when the topology mounts one for them, else to the boot volume.
    let Some(files) = SysFiles::new() else {
        println!("[pkgd] no root directory granted");
        return ExitCode::from(1);
    };
    let paths = Paths::new(files);
    println!("[pkgd] staging on the {} volume", if paths.on_volume() { "native" } else { "boot" });
    // The restore points the kernel keeps for the staged packages: kept to the retention, the rest asked to be dropped at the next boot (`snap`).
    let mut snaps = paths.clone();
    let vol = Stage { paths, plat: SysPlatform, caller: 0 };
    let mut svc = Service::new(vol, Sources::<_, FETCH_TFTP>::new(HttpsRemote::device().tls13_only(azos_limits::PKG_TLS13_ONLY)), work, topo, *core::hint::black_box(&TRUSTED_PUBKEY), Device::this(&table));
    svc.ctx = device_context();

    // SAFETY: the one reference to it, for the life of the program.
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(SNAP_BUF) };
    match snap::list(&mut snaps, buf) {
        Ok(p) if p.kept != 0 || p.trial => {
            println!("[pkgd] restore points kept{}", if p.trial { ", a trial on probation" } else { "" });
        }
        _ => {}
    }
    let _ = snap::prune(&mut snaps, snap::KEPT, buf);

    loop {
        let mut req = sys::MsgDesc::default();
        let Ok(Some(call)) = sys::ipc::accept_msg_taking(&mut req, PackagesIdl::REQ_CAPS_MAX) else {
            // Nothing arrived (a spurious wake): wait again.
            sys::yield_now();
            continue;
        };
        let mut rep = sys::MsgDesc::default();
        svc.vol.caller = if req.flags & azos_abi::ipc_msg::MSG_BADGED != 0 { req.badge } else { 0 };
        let awake = Awake::hold();
        let _ = PackagesIdl::dispatch(&mut svc, &req, &mut rep);
        // A request that carried a memory object the installer did not read (a malformed one, a refused level) leaves it in the table: release what came in. The ones it did read are released already. Releasing a stale handle is harmless (`CapStale`).
        for c in &req.caps[..(req.n_caps as usize).min(req.caps.len())] {
            let _ = sys::caps::close(c.handle_word().unwrap_or(0));
        }
        let _ = sys::ipc::reply_msg(call, &mut rep);
        drop(awake);
        // An install or a removal changes what the next boot applies: keep the restore points to the retention.
        let _ = snap::prune(&mut snaps, snap::KEPT, buf);
    }
}
