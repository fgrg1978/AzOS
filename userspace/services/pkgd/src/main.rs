// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `PKGD.ELF`: the AzOS package installer.
//!
//! A ring-3 program whose topology row is its whole authority: `READ` on
//! `endpoint.packages` (it serves it), a read-write tree on `/fat/PKG` (the
//! slot directories of a whole-system update; the directory is provisioned
//! with the volume, as a tree cannot create its own root) and, where the
//! topology declares a native volume for it, a read-write tree on that
//! volume's mount (`stage::STAGE_MOUNT`), where it stages packages and keeps
//! its journal. It answers the `Packages` object (`userspace/lib/packages`) to
//! whoever holds a call capability on that endpoint, copying the package out
//! of the memory object the request carries. A package is staged on that native
//! volume only: it is the kernel that applies it, at the next boot, and it applies
//! from there (`kernel/src/boot/pkg_apply.rs`).
//!
//! Everything it decides is `azos_pkg`'s and the library's; this file is the
//! ring-3 half of the volume (libsys calls, the shared memory of a request, the
//! OTA endpoint) and the loop; `stage.rs` is where the staged files live and
//! the order they are written in (a staged package and its journal record
//! become durable together or not at all). What it stages is applied by the
//! kernel at the next boot, which verifies again (its verdict is not a trust
//! anchor: whoever can write the staging volume can stage a file without it);
//! `snap.rs` keeps the restore points that apply leaves to the retention.
//!
//! It also stages the whole-system update (`Packages::update`): a signed
//! manifest and the kernel, userspace images, topology and configuration it
//! covers, streamed out of the client's memory object into the inactive slot's
//! directory under `/fat/PKG` (on the boot volume, where the kernel-side switch
//! reads it) and read back before the stage is reported. The switch of the boot
//! record is not here: this program holds no authority over it, and the
//! kernel-side switch verifies the staged set again.
//!
//! **A std program.** The installer fetches a package from a pinned HTTPS
//! source when the operator asks (`pkg fetch`, `Packages::fetch`), and TLS
//! (`userspace/lib/tls`: rustls with the rustls-rustcrypto provider) needs the
//! std port, so `pkgd` is built like `rpcquic` is: `-Zbuild-std` for
//! `<isa>-unknown-azos`, the crates.io tree `third_party/vendor`
//! (`tools/build/sdk_cargo.py --vendored`). Its loop and its files are still the
//! native calls of `azos_libsys`; `std` is what the dial and the handshake run
//! on (`std::net`, the clock, the heap). The package source decides nothing: a
//! fetched package is verified, admitted and staged exactly as one a client
//! handed over. Its row adds `READ` on `entropy` (the handshake's keys, the
//! allocator's seed) and its seccomp profile the TCP socket ops; the file
//! authority is unchanged.
//!
//! Each request is served under a system power assertion (`WRITE` on
//! `powerassert`, [`Awake`]): the machine does not suspend in the middle of
//! one.
//!
//! In a development build (`PKG_FETCH_TFTP`) `SOURCE.CFG` may name a TFTP
//! server on the development host instead (`tftp.rs`): the same fetch, the same
//! verification, a different transport, over the UDP ops the profile already
//! has. Nothing about the package is trusted for having come from there.

#![cfg_attr(target_os = "azos", feature(random))]

use std::process::ExitCode;

mod snap;
mod stage;
mod tftp;

use azos_idl::Cap;
use azos_inspect_lib::{Inspector, Value};
use azos_libsys as sys;
use azos_packages::update::{IoErr, Source, NAME_BUF};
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

/// The one working set: a megabyte of package buffer (`.bss`) and, beside it,
/// the topology it is judged against.
/// The key the signed topology is checked with, as one 32-byte object in the
/// image. Passed straight to `Service::new` the constant is split by the
/// compiler into the immediates of the code that builds the argument, and
/// `tools/sign/check_board_keys.py elf` (a board image embeds its own key and not the
/// test one) cannot find the key's 32 bytes in the ELF; a read through
/// `black_box` of this `#[used]` static cannot be folded away.
#[used]
static TRUSTED_PUBKEY: [u8; 32] = azos_topology::TRUSTED_PUBKEY;

/// A development build may fetch from the development host over TFTP (Kconfig
/// `PKG_FETCH_TFTP`, which depends on `BUILD_TYPE_DEV`). The Kconfig dependency
/// keeps a release `.config` from setting it; this keeps a hand-edited one from
/// compiling it in.
const FETCH_TFTP: bool = azos_limits::PKG_FETCH_TFTP;
const _: () = assert!(!FETCH_TFTP || azos_limits::BUILD_TYPE_DEV, "PKG_FETCH_TFTP is for development builds only");

static mut WORK: Work = Work::new();
static mut TOPOLOGY: azos_topology::Topology<'static> = azos_topology::Topology::empty();
/// The table and the requests the restore points are read into (`.bss`).
static mut SNAP_BUF: [u8; snap::BUF] = [0; snap::BUF];

/// The levels the shared table (`azos_pkg::api`) restates for the interfaces
/// this program's own libraries serve: a drift between the restatement and the
/// libraries is a build error here, and the kernel's boot-time apply reads the
/// same table.
const _: () = {
    let u = azos_pkg::api::USER_SERVED;
    assert!(u.decisions == azos_decisions::DecisionsIdl::LEVEL as u32);
    assert!(u.names == azos_names::NamesIdl::LEVEL as u32);
    assert!(u.packages == PackagesIdl::LEVEL as u32);
    assert!(u.terminal == azos_term::TerminalIdl::LEVEL as u32);
};

/// Map the memory object `cap` names and check it holds at least `len` bytes:
/// the address it is mapped at. The mapping lasts until the capability is
/// released.
fn map_region(cap: u32, len: usize) -> Result<usize, VolErr> {
    let mut info = [0u8; sys::SHM_INFO_BYTES];
    if sys::shm_acquire_typed(cap, &mut info) < 0 {
        return Err(VolErr::Io);
    }
    // The geometry counts pages of at least 4 KiB: the object holds at least
    // this many bytes, and a client that asked for fewer than `len` is lying.
    let pages = u32::from_le_bytes([info[0], info[1], info[2], info[3]]) as usize;
    if pages.saturating_mul(4096) < len {
        return Err(VolErr::Io);
    }
    let va = sys::shm_map_typed(cap);
    if va <= 0 {
        return Err(VolErr::Io);
    }
    Ok(va as usize)
}

/// The first `len` bytes of the memory object `cap` names, into `buf`. The
/// client keeps its own mapping of the object and can change it under us, so the
/// bytes are copied once, here, and everything after works on the copy.
fn copy_region(cap: u32, len: usize, buf: &mut [u8]) -> Result<usize, VolErr> {
    if len > buf.len() {
        return Err(VolErr::TooLarge);
    }
    let va = map_region(cap, len)?;
    // SAFETY: the kernel mapped the object at `va` for at least `len` bytes,
    // readable (`map_region` checked the geometry); the mapping lasts until the
    // release that follows, and the slice is dropped before it.
    let src = unsafe { core::slice::from_raw_parts(va as *const u8, len) };
    buf[..len].copy_from_slice(src);
    Ok(len)
}

/// An update bundle: the client's memory object, mapped, read in place. The
/// installer owns the capability and releases it (which unmaps it) when this is
/// dropped.
struct Mapped {
    cap: u32,
    va: usize,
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
        // SAFETY: `va..va+len` is mapped readable for as long as `self` lives
        // (`map_region`). The client can write the same pages while we read, so
        // the bytes are copied through raw pointers, never viewed as a slice,
        // and the stager hashes the copy, not the object.
        unsafe { core::ptr::copy_nonoverlapping((self.va + off) as *const u8, buf.as_mut_ptr(), n) };
        Ok(n)
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        let _ = sys::shm_release_typed(self.cap);
    }
}

/// The file calls, over libsys. The installer library names its files by
/// absolute path; an open is `NODE_OPENAT` beneath the root `Cap<Dir>` this
/// holds, on the name without its leading `/`, and a change to the tree is
/// authorised by the write trees its row grants. The installer names an open
/// file by the handle's word; the word is the `Cap<File>` the open minted,
/// given back and closed at `close`.
/// The volume's tree, the row's own directory.
const OWN: &[u8] = b"/fat";

#[derive(Clone, Copy)]
struct SysFiles {
    /// The row's own directory ([`OWN`]), read-only; the staging tree in it
    /// is the write authority.
    root: sys::CapRef<'static, sys::targets::Dir>,
}

/// The open file the installer names by `h`, borrowed.
fn file(h: u32) -> Result<sys::CapRef<'static, sys::targets::File>, ()> {
    sys::Cap::<sys::targets::File>::from_raw(h).map(sys::Cap::leak).ok_or(())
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
    fn open(&mut self, path: &[u8], flags: stage::OpenFlags) -> Option<u32> {
        let (p, n) = Self::cstr(path)?;
        sys::fs::open_at(self.root, &p[..n], flags).ok().map(sys::Cap::into_raw)
    }

    fn read(&mut self, h: u32, buf: &mut [u8]) -> Result<usize, ()> {
        sys::fs::read(file(h)?, buf).map_err(|_| ())
    }

    fn write(&mut self, h: u32, data: &[u8]) -> Result<usize, ()> {
        match sys::fs::write(file(h)?, data) {
            Ok(0) | Err(_) => Err(()),
            Ok(n) => Ok(n),
        }
    }

    fn sync(&mut self, h: u32) -> Result<(), ()> {
        sys::fs::fsync(file(h)?).map_err(|_| ())
    }

    fn close(&mut self, h: u32) -> Result<(), ()> {
        sys::caps::close(sys::Cap::<sys::targets::File>::from_raw(h).ok_or(())?).map_err(|_| ())
    }

    fn unlink(&mut self, path: &[u8]) -> Unlinked {
        let Some((p, n)) = Self::cstr(path) else { return Unlinked::Failed };
        if sys::fs::unlink_at(self.root, &p[..n]).is_ok() {
            return Unlinked::Done;
        }
        // Say "missing" only when the file is not there.
        if self.exists(path) { Unlinked::Failed } else { Unlinked::Missing }
    }

    fn exists(&mut self, path: &[u8]) -> bool {
        let Some((p, n)) = Self::cstr(path) else { return false };
        sys::fs::stat_at(self.root, &p[..n]).is_ok()
    }

    fn mkdir(&mut self, path: &[u8]) -> bool {
        let Some((p, n)) = Self::cstr(path) else { return false };
        sys::fs::mkdir_at(self.root, &p[..n]).is_ok()
    }

    fn entry(&mut self, dir: &[u8], index: usize, name: &mut [u8; NAME_BUF]) -> Option<usize> {
        const _: () = assert!(NAME_BUF == sys::READDIR_NAME_BYTES);
        let (p, n) = Self::cstr(dir)?;
        sys::fs::readdir_at(self.root, &p[..n], u32::try_from(index).ok()?, name).ok()??;
        Some(name.iter().position(|&b| b == 0).unwrap_or(name.len()))
    }
}

/// The machine kept out of system suspend while one request is served: a
/// package staged with its journal record, or an update streamed into the
/// boot slot, must not be cut in two by a suspend. One system power
/// assertion per request (`powerassert`, reason `REASON_PACKAGE`, for the
/// longest the kernel grants, Kconfig `POWER_ASSERTION_TTL_MAX_MS`), given back
/// when the reply is sent; a request that outlasts it is released by the
/// kernel, with a record. A row or a build without the endpoint (or without
/// Kconfig `ENERGY`, which answers `UNSUPPORTED`) serves the request all the
/// same.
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
        // The object is the installer's now: unmapped and released whatever
        // happened, so a client cannot fill the capability table.
        let _ = sys::shm_release_typed(cap.raw());
        r
    }

    fn open_bundle(&mut self, cap: Cap<PkgMem>, len: usize) -> Result<Mapped, VolErr> {
        match map_region(cap.raw(), len) {
            Ok(va) => Ok(Mapped { cap: cap.raw(), va, len }),
            Err(e) => {
                let _ = sys::shm_release_typed(cap.raw());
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
}

/// The device the signed topology must name and the counter floor it must meet, from the
/// kernel's device view (`MemObj inspect.device`) and the build's policy
/// (`TOPOLOGY_BIND_DEVICE`, `TOPOLOGY_COUNTER_FLOOR`). A view that cannot be read leaves the id
/// and the floor unknown, and a topology that must be bound to a device is then refused.
fn device_context() -> azos_topology::signed::DeviceContext {
    let mut id = None;
    let mut floor = 0;
    if let Ok(m) = sys::inspect_map(azos_abi::cap::SHM_INSPECT_DEVICE) {
        // SAFETY: the mapping lives as long as the task, read-only, and the kernel writes it only
        // with aligned 64-bit stores.
        if let Ok(mut view) = unsafe { Inspector::from_mapped(m, None) } {
            if let Ok(Some((_, Value::Bytes(b)))) = view.read("device/id") {
                id = <[u8; azos_topology::device_record::DEVICE_ID_LEN]>::try_from(b.as_bytes()).ok();
            }
            floor = view.read_u64("device/topology_floor").ok().flatten().unwrap_or(0);
        }
    }
    azos_topology::signed::DeviceContext::kconfig(id, floor)
}

fn main() -> ExitCode {
    println!("[pkgd] AzOS package installer (Packages on endpoint.packages)");
    let table = azos_pkg::api::device_api();
    // SAFETY: the one reference to each, for the life of the program.
    let (work, topo) = unsafe { (&mut *core::ptr::addr_of_mut!(WORK), &mut *core::ptr::addr_of_mut!(TOPOLOGY)) };
    // Staged packages and the journal go to the native volume when the
    // topology mounts one for them, else to the boot volume.
    let Some(files) = SysFiles::new() else {
        println!("[pkgd] no root directory granted");
        return ExitCode::from(1);
    };
    let paths = Paths::new(files);
    println!("[pkgd] staging on the {} volume", if paths.on_volume() { "native" } else { "boot" });
    // The restore points the kernel keeps for the staged packages: kept to the
    // retention, the rest asked to be dropped at the next boot (`snap`).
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
        let Ok(Some(call)) = sys::ipc::accept_msg(&mut req) else {
            // Nothing arrived (a spurious wake): wait again.
            sys::yield_now();
            continue;
        };
        let mut rep = sys::MsgDesc::default();
        svc.vol.caller = if req.flags & azos_abi::ipc_msg::MSG_BADGED != 0 { req.badge } else { 0 };
        let awake = Awake::hold();
        let _ = PackagesIdl::dispatch(&mut svc, &req, &mut rep);
        // A request that carried a memory object the installer did not read (a
        // malformed one, a refused level) leaves it in the table: release what
        // came in. The ones it did read are released already; releasing a stale
        // handle is harmless (`CapStale`).
        for c in &req.caps[..(req.n_caps as usize).min(req.caps.len())] {
            let _ = sys::shm_release_typed(c.handle);
        }
        let _ = sys::ipc::reply_msg(call, &rep);
        drop(awake);
        // An install or a removal changes what the next boot applies: keep the
        // restore points to the retention.
        let _ = snap::prune(&mut snaps, snap::KEPT, buf);
    }
}
