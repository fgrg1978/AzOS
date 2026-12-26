// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a ring-3 service needs from the kernel's state, as introspection
//! trees: the system's identity and counters in the public region, and the
//! signed topology's wiring in **view regions**, one per service, each a
//! read-only MemObj only the rows that declare it are granted.
//!
//! The kernel keeps no text files. A service maps its view (`MemObj
//! inspect.<view>` in its row; `SYS_CAP_INFO(Shm, SHM_INSPECT_<VIEW>)`) and
//! reads it with loads. What it may do with what it reads is still its own
//! capabilities': a view lists the named endpoints the declaring rows hold,
//! with their pool index, and the reader checks its own table
//! (`SYS_CAP_INFO`) for the handle and the rights.
//!
//! Public tree (beside the scheduler's and memory's, `inspect.rs`): nothing
//! here names a task, a key or what the topology wires together.
//!
//! ```text
//! system/{version, platform}
//! fs/tmpfs/{files, used_bytes, max_bytes}             the /tmp mount
//! chaos/{seed, <point>/{rate, checked, fired}}         Kconfig CHAOS
//! ```
//!
//! View regions (the same layout, class public):
//!
//! ```text
//! inspect.names       NAMESD.ELF  endpoints/<name>/{index, server}, imports/<badge> = "name,..."
//! inspect.rpc         RPCSRV.ELF  endpoints/<name>/{index, server}, peers/<n>/{class, node, noise_pk},
//!                                 exports/<n>/{endpoint, class} (of the endpoints listed)
//! inspect.mcp         MCPD.ELF    endpoints/<name>/{index, server}
//! inspect.components  COMPMGR.ELF components/<n>/{image, restart, serves, needs, dir, start, lazy, row}, scratch/<n>/{image, path}, scratch/rows, components/rows
//! inspect.logins      SSHD.ELF, LOGIND.ELF   logins/<n>/{user, key}, first/{user, key} (Kconfig CONSOLE_FIRST_USER)
//! inspect.clock       PTPD.ELF    clock/ptp_domain, clock/masters and clock/trusted = "<16 hex>,..." (when the row lists any)
//! inspect.device      PKGD.ELF, RPCSRV.ELF   device/{id, topology_floor, boot_count}
//! inspect.usb         TERMD.ELF, SSHD.ELF    usb/hcK/devN/{claim, standing, root_port, vendor, product, functions, maker, name}
//!                                 (Kconfig USB_APPROVE), rewritten at every refresh, the claim last
//! ```
//!
//! A view's `endpoints/` lists what the rows declaring it hold, as the old
//! per-reader files did: every named endpoint of those rows for the names
//! view (but the name server's own), the exported ones for the RPC view, the
//! ones held with the call and the lend right (`WRITE`, `transfer`) for the
//! MCP view. `index` is `u64::MAX` until the endpoint exists; `server` is the
//! image serving it, empty while none does. A view no row declares is not
//! created.
//!
//! Admin tree: `decisions/records/<n>`, the newest [`DECISION_ROWS`] stored
//! decisions as `ProvenanceRecord::to_bytes` records, in the slot
//! `azos_decision::view_slot` gives (empty until one is stored there: with
//! both kinds built, the durable records keep half the slots to themselves),
//! Kconfig DECISION_RECORDS_DEV or DECISION_REFUSALS_DURABLE: a record's
//! subject may be a task. With DECISION_OWN_IDS, `decisions/owned/<n>`: the
//! receipts handed to ring 3 (`azos_decision::Owned::to_bytes`), each with the
//! record it names, which ring 3 resolves only through this region.
//!
//! Shapes are built once, at `install_inspect`, from the topology installed by
//! then, and never rebuilt. What a reader acts on is written where it changes,
//! before the change's caller goes on: an endpoint's index and server from
//! the endpoint pool, under its lock (`azos_ipc::endpoint::set_view_hook`), a
//! component's `start` when the boot leaves its row out
//! ([`component_left_out`]), the SSH key of the user the device made, which
//! no signed row names ([`list_ssh_key`]), a decision record where it is recorded
//! (`azos_decision::set_view_sink`). A reader never waits for a refresh. The
//! counters (the file system's, the registry's, chaos's) are rewritten at
//! every refresh. `components/rows` is written last and only when every
//! component fit.

use core::sync::atomic::{AtomicPtr, Ordering};

use azos_inspect::components::RowStart;
use azos_inspect::{Builder, Class, Error, NodeId, Region, Writer};
use azos_ipc::inspect_region::ViewKind;
use azos_ipc::memobj::{self, MemPerms, MemSpec};
use azos_sync::kmutex::Mutex;

use super::inspect_metrics::Num;

/// A named endpoint's `index` before the endpoint exists.
const NO_INDEX: u64 = u64::MAX;
/// Named endpoints a view lists, at most.
const ENDPOINTS: usize = 64;
/// Components the view lists, at most (`compmgr`'s `MAX_COMPONENTS`).
const COMPONENTS: usize = azos_limits::COMPMGR_MAX_COMPONENTS;
/// Pages a view region may take, at most.
const VIEW_PAGES_MAX: usize = azos_topology::builder::INSPECT_VIEW_PAGES_MAX;
/// The same for the USB view, which grows with the controllers that run.
const USB_VIEW_PAGES_MAX: usize = 64;
/// Decision records the admin view holds (`decisd`'s table): Kconfig
/// `DECISION_VIEW_ROWS`.
#[cfg(any(feature = "decisions", feature = "decisions-durable"))]
pub(crate) const DECISION_ROWS: usize = azos_decision::VIEW_ROWS;

type EpName = [u8; azos_ipc::endpoint::ENDPOINT_NAME_MAX];

struct Endpoint {
    name: EpName,
    len: usize,
    index: NodeId,
    server: NodeId,
}


/// The public nodes the refresh writes.
struct Ids {
    tmpfs: [NodeId; 3],
    #[cfg(feature = "chaos")]
    chaos: [(NodeId, NodeId, NodeId); azos_chaos::POINTS.len()],
}

/// Set by `build` at boot; read by the refresh (task context).
static IDS: Mutex<Option<Ids>> = Mutex::new(None);

/// A view's nodes its writers write. On the heap: at their limits the lists
/// are 4 KiB a view, and a frame that held every view's (the boxed [`Views`]
/// is built on the stack first) took 47 KiB of the boot stack.
#[derive(Default)]
struct ViewIds {
    /// At most [`ENDPOINTS`].
    endpoints: alloc::vec::Vec<Endpoint>,
    /// Each component's `start` and its topology row number, at most
    /// [`COMPONENTS`].
    starts: alloc::vec::Vec<(NodeId, usize)>,
    /// `user` and `key` of the user the device made.
    first: Option<(NodeId, NodeId)>,
}

/// Every view built, by [`ViewKind`].
struct Views([Option<(Writer<'static>, ViewIds)>; ViewKind::ALL.len()]);

/// The views, published once at boot by [`install_views`] and never changed:
/// the endpoint hook reads them under the pool's lock, with no lock of its own.
static VIEWS: AtomicPtr<Views> = AtomicPtr::new(core::ptr::null_mut());

fn views() -> Option<&'static Views> {
    // SAFETY: set once, to a leaked allocation that lives for good.
    unsafe { VIEWS.load(Ordering::Acquire).as_ref() }
}

/// A string node sized to `s` (at least one byte).
fn text(b: &mut Builder<'_, '_>, parent: NodeId, name: &str, s: &str) -> Result<NodeId, Error> {
    b.string(parent, name, s.len().max(1), s)
}

/// An identity as 16 lower-case hex digits.
fn hex8(id: &[u8; 8]) -> [u8; 16] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 16];
    for (k, byte) in id.iter().enumerate() {
        out[2 * k] = DIGITS[(byte >> 4) as usize];
        out[2 * k + 1] = DIGITS[(byte & 15) as usize];
    }
    out
}

/// A NUL-padded name as text.
fn padded(n: &[u8]) -> &str {
    let l = n.iter().position(|&c| c == 0).unwrap_or(n.len());
    core::str::from_utf8(&n[..l]).unwrap_or("?")
}

// ── The public subtrees ──────────────────────────────────────────────────────

/// Build the public subtrees under `root`.
pub(crate) fn build(b: &mut Builder<'_, '_>, root: NodeId) -> Result<(), Error> {
    let sys = b.dir(root, "system")?;
    text(b, sys, "version", env!("CARGO_PKG_VERSION"))?;
    text(b, sys, "platform", super::platform_name())?;

    let fs = b.dir(root, "fs")?;
    let t = b.dir(fs, "tmpfs")?;
    let tmpfs = [b.u64(t, "files", 0)?, b.u64(t, "used_bytes", 0)?, b.u64(t, "max_bytes", 0)?];
    #[cfg_attr(not(feature = "chaos"), expect(unused_mut, reason = "the chaos build fills extra inspection IDs after initialization"))]
    let mut ids = Ids {
        tmpfs,
        #[cfg(feature = "chaos")]
        chaos: [(NodeId::ROOT, NodeId::ROOT, NodeId::ROOT); azos_chaos::POINTS.len()],
    };
    #[cfg(feature = "chaos")]
    let r = build_chaos(b, root, &mut ids);
    #[cfg(not(feature = "chaos"))]
    let r = Ok(());
    // What was built is refreshed even when a later subtree did not fit.
    *IDS.lock() = Some(ids);
    r
}

#[cfg(feature = "chaos")]
fn build_chaos(b: &mut Builder<'_, '_>, root: NodeId, ids: &mut Ids) -> Result<(), Error> {
    let c = b.dir(root, "chaos")?;
    b.u64(c, "seed", azos_chaos::seed())?;
    for (slot, p) in ids.chaos.iter_mut().zip(azos_chaos::POINTS) {
        let d = b.dir(c, p.name())?;
        *slot = (b.u64(d, "rate", 0)?, b.u64(d, "checked", 0)?, b.u64(d, "fired", 0)?);
    }
    Ok(())
}

/// Rewrite the public counters; the number not published.
pub(crate) fn refresh(w: &Writer<'_>) -> u32 {
    let mut bad = 0u32;
    {
        let g = IDS.lock();
        if let Some(ids) = g.as_ref() {
            let mut ok = |r: Result<(), Error>| bad += r.is_err() as u32;
            if let Ok(sf) = azos_fs::vfs_statfs(b"/tmp") {
                let v = [sf.files - sf.files_free, sf.blocks - sf.blocks_free, sf.blocks];
                for (id, v) in ids.tmpfs.iter().zip(v) {
                    ok(w.set_u64(*id, v));
                }
            }
            #[cfg(feature = "chaos")]
            for ((rate, checked, fired), p) in ids.chaos.iter().zip(azos_chaos::POINTS) {
                let (r, c, f) = azos_chaos::stats(p);
                ok(w.set_u64(*rate, r as u64));
                ok(w.set_u64(*checked, c));
                ok(w.set_u64(*fired, f));
            }
        }
    }
    bad
}

// ── The view regions ─────────────────────────────────────────────────────────

/// Does any row of `topo` declare the view `v` (`MemObj inspect.<view>`)?
fn declared(topo: &azos_topology::Topology<'_>, v: ViewKind) -> bool {
    topo.tasks().iter().any(|r| declares(topo, r, v))
}

fn declares(topo: &azos_topology::Topology<'_>, row: &azos_topology::TaskSpec<'_>, v: ViewKind) -> bool {
    topo.caps_of(row)
        .iter()
        .any(|c| c.kind == azos_abi::cap::CapKind::MemObj && c.target.as_bytes() == v.target().as_bytes())
}

/// The named endpoints the rows declaring `v` hold that the view lists, each
/// once, appended to `out`, at most [`ENDPOINTS`].
fn view_endpoints(topo: &azos_topology::Topology<'_>, v: ViewKind, out: &mut alloc::vec::Vec<(EpName, usize)>) {
    let mut add = |name: &[u8]| {
        if name.is_empty() || name.len() > azos_ipc::endpoint::ENDPOINT_NAME_MAX || out.len() == ENDPOINTS {
            return;
        }
        if out.iter().any(|(e, l)| &e[..*l] == name) {
            return;
        }
        let mut e = [0; azos_ipc::endpoint::ENDPOINT_NAME_MAX];
        e[..name.len()].copy_from_slice(name);
        out.push((e, name.len()));
    };
    for row in topo.tasks().iter().filter(|r| declares(topo, r, v)) {
        for c in topo.caps_of(row) {
            if c.kind != azos_abi::cap::CapKind::Endpoint {
                continue;
            }
            let Some(name) = azos_topology::types::endpoint_target(c) else { continue };
            let listed = match v {
                ViewKind::Names => name != azos_ipc::cap_seed::NAMES_ENDPOINT,
                ViewKind::Rpc => topo
                    .tasks()
                    .iter()
                    .any(|t| topo.exports_of(t).iter().any(|e| e.endpoint.as_bytes() == name)),
                ViewKind::Mcp => c.perms.contains(azos_abi::cap::CapPerms::WRITE) && c.transfer,
                _ => false,
            };
            if listed {
                add(name);
            }
        }
    }
}

/// Build the view `v` of `topo` under the root of `b`.
fn build_view(
    b: &mut Builder<'_, '_>,
    topo: &azos_topology::Topology<'_>,
    v: ViewKind,
    ids: &mut ViewIds,
) -> Result<(), Error> {
    ids.endpoints.clear();
    ids.starts.clear();
    ids.first = None;
    let root = NodeId::ROOT;
    if matches!(v, ViewKind::Names | ViewKind::Rpc | ViewKind::Mcp) {
        let mut eps = alloc::vec::Vec::new();
        view_endpoints(topo, v, &mut eps);
        let dir = b.dir(root, "endpoints")?;
        for (name, len) in eps {
            let d = b.dir(dir, core::str::from_utf8(&name[..len]).map_err(|_| Error::BadName)?)?;
            ids.endpoints.push(Endpoint {
                name,
                len,
                index: b.u64(d, "index", NO_INDEX)?,
                server: b.string(d, "server", 16, "")?,
            });
        }
    }
    match v {
        ViewKind::Names => build_imports(b, root, topo),
        ViewKind::Rpc => build_peers(b, root, topo, ids),
        ViewKind::Mcp => Ok(()),
        ViewKind::Components => build_components(b, root, topo, ids),
        ViewKind::Logins => {
            let l = b.dir(root, "logins")?;
            let mut n = 0u64;
            for login in topo.logins() {
                for key in login.keys() {
                    let d = b.dir(l, &Num::name("", n))?;
                    text(b, d, "user", login.name.as_str())?;
                    b.bytes(d, "key", 32, key)?;
                    n += 1;
                }
            }
            if azos_limits::CONSOLE_FIRST_USER {
                let d = b.dir(root, "first")?;
                ids.first = Some((b.string(d, "user", azos_topology::types::LOGIN_NAME_MAX, "")?, b.bytes(d, "key", 32, &[])?));
            }
            Ok(())
        }
        ViewKind::Device => {
            let d = b.dir(root, "device")?;
            if let Some(rec) = super::config_auth::read_device_record() {
                b.bytes(d, "id", azos_topology::device_record::DEVICE_ID_LEN, &rec.device_id)?;
            }
            b.u64(d, "topology_floor", super::topology::read_topo_floor())?;
            b.u64(d, "boot_count", super::config_auth::boot_count())?;
            Ok(())
        }
        ViewKind::Usb => usb_names(b, root),
        ViewKind::Clock => {
            let c = b.dir(root, "clock")?;
            if let Some(domain) = topo.clock().ptp_domain {
                b.u64(c, "ptp_domain", domain as u64)?;
            }
            for (name, ids) in [("masters", topo.clock().masters()), ("trusted", topo.clock().trusted())] {
                if ids.is_empty() {
                    continue;
                }
                let mut list = Line::new();
                for (i, id) in ids.iter().enumerate() {
                    if i > 0 {
                        list.put(",")?;
                    }
                    list.put(core::str::from_utf8(&hex8(id)).unwrap_or(""))?;
                }
                text(b, c, name, list.as_str())?;
            }
            Ok(())
        }
    }
}

#[cfg(feature = "usb-host")]
fn usb_names(b: &mut Builder<'_, '_>, root: NodeId) -> Result<(), Error> {
    super::usb::names_build(b, root)
}

#[cfg(not(feature = "usb-host"))]
fn usb_names(_: &mut Builder<'_, '_>, _: NodeId) -> Result<(), Error> {
    Ok(())
}

/// The writer of the USB view, once published.
#[cfg(feature = "usb-host")]
pub(crate) fn usb_writer() -> Option<&'static Writer<'static>> {
    views()?.0[ViewKind::Usb as usize].as_ref().map(|(w, _)| w)
}

/// One node per importing row, by its badge
/// (`azos_syscall::spawn::names_badge`): the names it imports, comma
/// separated. A name holds no comma (`azos_topology::types::import_name_ok`).
fn build_imports(b: &mut Builder<'_, '_>, top: NodeId, topo: &azos_topology::Topology<'_>) -> Result<(), Error> {
    let dir = b.dir(top, "imports")?;
    for (ti, task) in topo.tasks().iter().enumerate() {
        let names = topo.imports_of(task);
        if names.is_empty() {
            continue;
        }
        let mut list = Line::new();
        for (i, name) in names.iter().enumerate() {
            if i > 0 {
                list.put(",")?;
            }
            list.put(name.as_str())?;
        }
        text(b, dir, &Num::name("", azos_syscall::spawn::names_badge(ti) as u64), list.as_str())?;
    }
    Ok(())
}

/// One node per peer node whose `[peer.NAME]` row pins a Noise key, and one per
/// `export = ["NAME@CLASS"]` entry whose endpoint the view lists (one the
/// rows declaring it hold).
fn build_peers(
    b: &mut Builder<'_, '_>,
    top: NodeId,
    topo: &azos_topology::Topology<'_>,
    ids: &ViewIds,
) -> Result<(), Error> {
    let dir = b.dir(top, "peers")?;
    let mut n = 0u64;
    for p in topo.peers() {
        for node in p.nodes() {
            let Some(pk) = p.noise_pk_of(*node) else { continue };
            let d = b.dir(dir, &Num::name("", n))?;
            text(b, d, "class", p.name.as_str())?;
            b.u64(d, "node", *node as u64)?;
            b.bytes(d, "noise_pk", 32, pk)?;
            n += 1;
        }
    }
    let dir = b.dir(top, "exports")?;
    let mut n = 0u64;
    for task in topo.tasks() {
        for e in topo.exports_of(task) {
            let held = ids.endpoints.iter().any(|x| &x.name[..x.len] == e.endpoint.as_bytes());
            if !held {
                continue;
            }
            let d = b.dir(dir, &Num::name("", n))?;
            text(b, d, "endpoint", e.endpoint.as_str())?;
            text(b, d, "class", e.peer.as_str())?;
            n += 1;
        }
    }
    Ok(())
}

/// The rows the component manager starts (`for_each_launch_row`: the rows with
/// `start = true`, not the manager's own row, in the order to start them),
/// each with the endpoints it serves and needs
/// (`azos_topology::builder::manager_view_endpoints`), its directory when a
/// package brought it, and `start`: 0 for a row whose image the boot launcher
/// found missing from the volume.
fn build_components(
    b: &mut Builder<'_, '_>,
    top: NodeId,
    topo: &azos_topology::Topology<'_>,
    ids: &mut ViewIds,
) -> Result<(), Error> {
    let dir = b.dir(top, "components")?;
    let mut n = 0usize;
    let mut r = Ok(());
    super::for_each_launch_row(topo, &mut |i, row| {
        if r.is_err() || !azos_topology::builder::manager_starts(row) {
            return;
        }
        if n == COMPONENTS {
            r = Err(Error::NoSpace);
            return;
        }
        r = (|| {
            let d = b.dir(dir, &Num::name("", n as u64))?;
            text(b, d, "image", row.name.as_str())?;
            text(b, d, "restart", view_restart(row))?;
            text(b, d, "install", row.install.as_str())?;
            let mut eps = Line::new();
            azos_topology::builder::manager_view_endpoints(topo, row, &mut eps).map_err(|_| Error::BadSize)?;
            let (serves, needs) = eps.as_str().split_once(' ').ok_or(Error::Corrupt)?;
            text(b, d, "serves", serves)?;
            text(b, d, "needs", needs)?;
            #[cfg(feature = "pkg-boot-apply")]
            let mut dbuf = [0u8; 16];
            #[cfg(feature = "pkg-boot-apply")]
            let dir_s = crate::boot::pkg_boot::image_dir(row.name.as_bytes(), &mut dbuf)
                .and_then(|d| core::str::from_utf8(d).ok())
                .unwrap_or("");
            #[cfg(not(feature = "pkg-boot-apply"))]
            let dir_s = "";
            text(b, d, "dir", dir_s)?;
            text(b, d, "path", if dir_s.is_empty() { row.image.as_str() } else { "" })?;
            ids.starts.push((b.u64(d, "start", row_start(i).word())?, i));
            b.u64(d, "lazy", row.lazy as u64)?;
            b.u64(d, "row", i as u64)?;
            n += 1;
            Ok(())
        })();
    });
    r?;
    build_scratch(b, top, topo)?;
    b.u64(dir, "rows", n as u64)?;
    Ok(())
}

/// Every row's private scratch (`scratch/<n>/{image, path}`,
/// `azos_topology::builder::scratch_of`), whoever starts the row: the manager
/// makes each directory and empties it, at boot and before it starts the row.
/// Written before `components/rows`, so a whole plan has the whole list.
fn build_scratch(b: &mut Builder<'_, '_>, top: NodeId, topo: &azos_topology::Topology<'_>) -> Result<(), Error> {
    let dir = b.dir(top, "scratch")?;
    let mut n = 0u64;
    for row in topo.tasks() {
        let Some(path) = azos_topology::builder::scratch_of(topo, row) else { continue };
        let d = b.dir(dir, &Num::name("", n))?;
        text(b, d, "image", row.name.as_str())?;
        text(b, d, "path", core::str::from_utf8(path).map_err(|_| Error::Corrupt)?)?;
        n += 1;
    }
    b.u64(dir, "rows", n)?;
    Ok(())
}

/// The `restart` word of `row` in the view. **Gate canaries only:**
/// `restart-canary` (every row restarts on failure only, as before the key
/// existed) and `supall-canary` (no row is restarted) make the manager act on
/// a policy the signed topology does not state, so the `restart` and `supall`
/// rows must fail on the buzzer they restart, or do not.
fn view_restart(row: &azos_topology::TaskSpec<'_>) -> &'static str {
    if cfg!(feature = "supall-canary") {
        "no"
    } else if cfg!(feature = "restart-canary") {
        "on-failure"
    } else {
        row.restart.as_str()
    }
}

/// Build `v` into `pages` pages of scratch memory: whether it fits.
fn fits(topo: &azos_topology::Topology<'_>, v: ViewKind, pages: usize) -> bool {
    let words: alloc::vec::Vec<core::sync::atomic::AtomicU64> =
        (0..pages * azos_arch::PAGE_SIZE / 8).map(|_| core::sync::atomic::AtomicU64::new(0)).collect();
    let Ok(w) = Writer::init(Region::from_atomics(&words), Class::Public) else { return false };
    let mut ids = ViewIds::default();
    w.rebuild(|b| build_view(b, topo, v, &mut ids)).is_ok()
}

/// Create, build and publish every view a row declares, then fill the
/// endpoints in them from the pool and keep them so ([`endpoint_changed`]).
/// Boot, before any task is seeded; after the public region (the reader check
/// is the same).
pub(crate) fn install_views() {
    let Some(topo) = azos_topology::get() else { return };
    let mut all = alloc::boxed::Box::new(Views([const { None }; ViewKind::ALL.len()]));
    let wanted = ViewKind::ALL.iter().filter(|&&v| declared(topo, v)).count();
    for v in ViewKind::ALL {
        if !declared(topo, v) {
            continue;
        }
        let most = if v == ViewKind::Usb { USB_VIEW_PAGES_MAX } else { VIEW_PAGES_MAX };
        let Some(pages) = (0..=most.trailing_zeros()).map(|s| 1usize << s).find(|&p| fits(topo, v, p)) else {
            azos_records::kwarn!("[INSPECT] the {} view does not fit {} pages: not published", v.target(), most);
            continue;
        };
        let Some((obj, phys)) = memobj::memobj_create_kernel(pages, &MemSpec::contig(MemPerms::ReadOnly, false)) else {
            azos_records::kwarn!("[INSPECT] no memory object for the {} view: not published", v.target());
            continue;
        };
        let base = azos_mm::addr::phys_to_virt(phys) as *const u8;
        // SAFETY: the object's frames are the kernel's for good (it is never
        // freed) and mapped in the direct map; every access to them is an
        // atomic word (this writer, and the readers' loads).
        let Ok(region) = (unsafe { Region::from_raw(base, pages * azos_arch::PAGE_SIZE) }) else { continue };
        let Ok(w) = Writer::init(region, Class::Public) else { continue };
        let mut ids = ViewIds::default();
        if w.rebuild(|b| build_view(b, topo, v, &mut ids)).is_err()
            || azos_inspect::Reader::open(region, Class::Public).is_err()
        {
            azos_records::kwarn!("[INSPECT] the {} view does not build: not published", v.target());
            continue;
        }
        all.0[v as usize] = Some((w, ids));
        azos_ipc::inspect_region::publish_view(v, obj);
        let (nodes, _, words, _) = w.usage();
        azos_records::kprintln!("[INSPECT] view {} published: {} KiB, {} nodes, {} value words",
            v.target(), pages * azos_arch::PAGE_SIZE / 1024, nodes, words);
    }
    let made = all.0.iter().flatten().count();
    azos_records::kprintln!("[INSPECT] views: {} of {} declared published", made, wanted);
    if made == 0 {
        return;
    }
    VIEWS.store(alloc::boxed::Box::leak(all), Ordering::Release);
    // The hook first, then the pool as it stands: an endpoint made between
    // the two is written twice, never missed.
    azos_ipc::endpoint::set_view_hook(endpoint_changed);
    for i in 0..azos_ipc::endpoint::MAX_ENDPOINTS {
        if let Some((name, len, owner)) = azos_ipc::endpoint::endpoint_name_owner(i) {
            endpoint_changed(&name[..len], Some(i as u32), owner);
        }
    }
    azos_syscall::first_user::install_ssh_show(list_ssh_key);
}

/// The named endpoint `name` was made, claimed, left unserved, handed over or
/// freed (`index` `None`): write its index and server into every view that
/// lists it. Under the endpoint pool's lock, interrupts off: atomic stores
/// only, a fixed walk (the views by their listed endpoints, at most
/// `ENDPOINTS` each), and every node it writes has this one writer.
fn endpoint_changed(name: &[u8], index: Option<u32>, owner: u32) {
    let Some(all) = views() else { return };
    let served = index.is_some() && owner != 0 && owner != azos_ipc::endpoint::UNCLAIMED;
    let row = served.then(|| azos_sched::task_row(owner)).flatten();
    let server = row.as_ref().map_or("", |r| padded(&r.name));
    for (w, ids) in all.0.iter().flatten() {
        for e in ids.endpoints.iter().filter(|e| &e.name[..e.len] == name) {
            let _ = w.set_u64(e.index, index.map_or(NO_INDEX, u64::from));
            let _ = w.set_str(e.server, server);
        }
    }
}

/// The `start` word of topology row `row`.
fn row_start(row: usize) -> RowStart {
    if !super::row_startable(row) {
        RowStart::No
    } else if super::row_unneeded(row) {
        RowStart::Unneeded
    } else {
        RowStart::Yes
    }
}

/// The boot left topology row `row` out: the component manager's plan says so from now on.
pub(crate) fn component_left_out(row: usize) {
    let Some(all) = views() else { return };
    let Some((w, ids)) = &all.0[ViewKind::Components as usize] else { return };
    for (id, _) in ids.starts.iter().filter(|(_, r)| *r == row) {
        let _ = w.set_u64(*id, row_start(row).word());
    }
}

/// The SSH key of the user the device made; an empty name and zeros for none. The key goes first and comes last, so no reader
/// finds one under another's name.
fn list_ssh_key(user: &str, key: &[u8; 32]) {
    let Some((w, ids)) = views().and_then(|all| all.0[ViewKind::Logins as usize].as_ref()) else { return };
    let Some((name, bytes)) = ids.first else { return };
    let _ = w.set_bytes(bytes, &[]);
    let _ = w.set_str(name, user);
    if !user.is_empty() {
        let _ = w.set_bytes(bytes, key);
    }
}

// ── The admin region ─────────────────────────────────────────────────────────

/// The admin region's decision records: [`DECISION_ROWS`] slots, empty, under
/// `decisions/records/`, into `out`. Built with the admin tree, once.
// A record node holds a whole provenance record: a larger record needs a larger STR_MAX.
#[cfg(any(feature = "decisions", feature = "decisions-durable"))]
const _: () = assert!(azos_decision::PROVENANCE_SIZE <= azos_inspect::STR_MAX);

#[cfg(any(feature = "decisions", feature = "decisions-durable"))]
pub(crate) fn build_admin(b: &mut Builder<'_, '_>, out: &mut AdminDecisions) -> Result<(), Error> {
    let dec = b.dir(NodeId::ROOT, "decisions")?;
    let dir = b.dir(dec, "records")?;
    for (k, id) in out.records.iter_mut().enumerate() {
        *id = b.bytes(dir, &Num::name("", k as u64), azos_decision::PROVENANCE_SIZE, &[])?;
    }
    if azos_decision::OWN_IDS {
        let dir = b.dir(dec, "owned")?;
        for (k, id) in out.owned.iter_mut().enumerate() {
            *id = b.bytes(dir, &Num::name("", k as u64), azos_decision::OWNED_SIZE, &[])?;
        }
    }
    let dir = b.dir(dec, "export")?;
    for (k, id) in out.export.iter_mut().enumerate() {
        *id = b.bytes(dir, &Num::name("", k as u64), azos_decision::PROVENANCE_SIZE, &[])?;
    }
    Ok(())
}

/// Slots of `decisions/export/<n>`: the newest records of the Domains whose
/// rows say `export_decisions = true`, all the gateways' right reads.
#[cfg(any(feature = "decisions", feature = "decisions-durable"))]
pub(crate) const EXPORT_ROWS: usize = DECISION_ROWS / 2;

/// The admin region's decision nodes: the records (`decisions/records/<n>`)
/// and, with Kconfig `DECISION_OWN_IDS`, the ids handed to ring 3 for them
/// (`decisions/owned/<n>`, `azos_decision::owned`), which only a reader of
/// the region turns back into a record.
#[cfg(any(feature = "decisions", feature = "decisions-durable"))]
pub(crate) struct AdminDecisions {
    pub(crate) records: [NodeId; DECISION_ROWS],
    pub(crate) owned: [NodeId; azos_decision::OWNED_ROWS],
    pub(crate) export: [NodeId; EXPORT_ROWS],
}

#[cfg(any(feature = "decisions", feature = "decisions-durable"))]
impl AdminDecisions {
    pub(crate) const EMPTY: Self =
        Self {
            records: [NodeId::ROOT; DECISION_ROWS],
            owned: [NodeId::ROOT; azos_decision::OWNED_ROWS],
            export: [NodeId::ROOT; EXPORT_ROWS],
        };
}

/// The admin region's record slots and their writers' state.
#[cfg(any(feature = "decisions", feature = "decisions-durable"))]
struct Records {
    w: Writer<'static>,
    rows: [NodeId; DECISION_ROWS],
    owned: [NodeId; azos_decision::OWNED_ROWS],
    export: [NodeId; EXPORT_ROWS],
    /// Exported records written so far: the next one's export slot.
    exported: core::sync::atomic::AtomicU64,
    export_busy: [core::sync::atomic::AtomicU8; EXPORT_ROWS],
    /// Per slot: the newest id stored for it.
    seq: [core::sync::atomic::AtomicU64; DECISION_ROWS],
    /// Per slot: `azos_inspect::tasks::coalesce`'s flag.
    busy: [core::sync::atomic::AtomicU8; DECISION_ROWS],
    /// Durable records written so far (`azos_decision::view_slot`'s count).
    durable: core::sync::atomic::AtomicU64,
}

#[cfg(any(feature = "decisions", feature = "decisions-durable"))]
static RECORDS: AtomicPtr<Records> = AtomicPtr::new(core::ptr::null_mut());

/// Keep the admin region's records (`rows`, built by [`build_admin`] in `w`)
/// written where each decision is recorded; write those stored already. Boot,
/// once the admin region is published.
#[cfg(any(feature = "decisions", feature = "decisions-durable"))]
pub(crate) fn install_records(w: Writer<'static>, nodes: AdminDecisions) {
    let r = alloc::boxed::Box::new(Records {
        w,
        rows: nodes.records,
        owned: nodes.owned,
        export: nodes.export,
        exported: core::sync::atomic::AtomicU64::new(0),
        export_busy: [const { core::sync::atomic::AtomicU8::new(0) }; EXPORT_ROWS],
        seq: [const { core::sync::atomic::AtomicU64::new(0) }; DECISION_ROWS],
        busy: [const { core::sync::atomic::AtomicU8::new(0) }; DECISION_ROWS],
        durable: core::sync::atomic::AtomicU64::new(0),
    });
    RECORDS.store(alloc::boxed::Box::leak(r), Ordering::Release);
    azos_decision::set_view_sink(decision_stored);
    if azos_decision::OWN_IDS {
        azos_decision::owned::set_owned_sink(owned_stored);
        for k in 0..azos_decision::OWNED_ROWS {
            owned_stored(k);
        }
    }
    // Every record still held, oldest first: the durable half takes the
    // journal's, which may be older than the ring's newest.
    let mut ids = [0u64; DECISION_ROWS];
    let mut f = azos_decision::Filter::ANY;
    loop {
        let n = azos_decision::query(&f, &mut ids);
        if n == 0 {
            break;
        }
        for &id in &ids[..n] {
            decision_stored(id, azos_decision::durable_held(id), None);
        }
        f.after = ids[n - 1];
    }
}

/// The records installed by [`install_records`]; `None` before.
#[cfg(any(feature = "decisions", feature = "decisions-durable"))]
fn records() -> Option<&'static Records> {
    // SAFETY: set once, to a leaked allocation that lives for good.
    unsafe { RECORDS.load(Ordering::Acquire).as_ref() }
}

/// Decision `seq` is stored: write it into its slot. Where it was recorded,
/// any context (the wake path among them): no lock; a slot being written by
/// another caller is written once more by it ([`azos_inspect::tasks::coalesce`]),
/// with the newest id for the slot.
#[cfg(any(feature = "decisions", feature = "decisions-durable"))]
fn decision_stored(seq: u64, durable: bool, words: Option<&[u64; azos_decision::PROVENANCE_WORDS]>) {
    let Some(r) = records() else { return };
    let nth = durable.then(|| r.durable.fetch_add(1, Ordering::Relaxed));
    let k = azos_decision::view_slot(DECISION_ROWS, azos_decision::ON && azos_decision::DURABLE, seq, nth);
    r.seq[k].fetch_max(seq, Ordering::AcqRel);
    azos_inspect::tasks::coalesce(&r.busy[k], || {
        let newest = r.seq[k].load(Ordering::Acquire);
        match words {
            Some(w) if newest == seq => {
                let _ = r.w.set_bytes_words(r.rows[k], w);
            }
            _ => {
                if let Some(p) = azos_decision::lookup(newest) {
                    let _ = r.w.set_bytes_words(r.rows[k], &p.to_words());
                }
            }
        }
    });
    if let Some(p) = azos_decision::lookup(seq).filter(exportable) {
        let e = (r.exported.fetch_add(1, Ordering::Relaxed) % EXPORT_ROWS as u64) as usize;
        azos_inspect::tasks::coalesce(&r.export_busy[e], || {
            let _ = r.w.set_bytes(r.export[e], &p.to_bytes());
        });
    }
}

/// May record `p` leave the machine? Only when its subject is a task or a
/// Domain whose row says `export_decisions = true`
/// (`azos_sched::domain::exports_decisions`); a record of no Domain (a
/// device, a CPU, a row) never does.
#[cfg(any(feature = "decisions", feature = "decisions-durable"))]
fn exportable(p: &azos_decision::ProvenanceRecord) -> bool {
    azos_decision::owned::domain_of(p.rule, p.subject, azos_sched::tid_domain).is_some_and(azos_sched::domain::exports_decisions)
}

/// Slot `k` of the ids handed to ring 3 changed: write it. The table's own
/// stamp keeps a torn read out; a write racing another leaves the newer one,
/// as the records do.
#[cfg(any(feature = "decisions", feature = "decisions-durable"))]
fn owned_stored(k: usize) {
    // SAFETY: set once, to a leaked allocation that lives for good.
    let Some(r) = (unsafe { RECORDS.load(Ordering::Acquire).as_ref() }) else { return };
    if let (Some(node), Some(o)) = (r.owned.get(k), azos_decision::owned::owned_at(k)) {
        let _ = r.w.set_bytes(*node, &o.to_bytes());
    }
}

/// ktest: the bytes the admin region shows in the row decision `seq` took
/// (a decision only the ring holds), read back as ring 3 reads it; with
/// `scribble`, the row is overwritten first with zeros, as a view that fell
/// behind would show.
#[cfg(all(feature = "ktest", any(feature = "decisions", feature = "decisions-durable")))]
pub(crate) fn decision_row_bytes(seq: u64, scribble: bool) -> Option<alloc::vec::Vec<u8>> {
    use azos_inspect::{Class, Reader, Value};
    let r = records()?;
    let k = azos_decision::view_slot(DECISION_ROWS, azos_decision::ON && azos_decision::DURABLE, seq, None);
    if scribble {
        r.w.set_bytes(r.rows[k], &[0u8; azos_decision::PROVENANCE_SIZE]).ok()?;
    }
    match Reader::open(r.w.region(), Class::Admin).ok()?.read(r.rows[k]).ok()? {
        Value::Bytes(b) => Some(b.as_bytes().to_vec()),
        _ => None,
    }
}

/// A short line built in place: a list of names, the two endpoint columns.
struct Line {
    b: [u8; azos_inspect::STR_MAX * 2],
    n: usize,
}

impl Line {
    fn new() -> Line {
        Line { b: [0; azos_inspect::STR_MAX * 2], n: 0 }
    }

    fn put(&mut self, s: &str) -> Result<(), Error> {
        let s = s.as_bytes();
        if self.n + s.len() > self.b.len() {
            return Err(Error::BadSize);
        }
        self.b[self.n..self.n + s.len()].copy_from_slice(s);
        self.n += s.len();
        Ok(())
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.b[..self.n]).unwrap_or("")
    }
}

impl core::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.put(s).map_err(|_| core::fmt::Error)
    }
}
