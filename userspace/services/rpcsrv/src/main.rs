// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RPC server with an authenticated datagram link and local proxy calls.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_abi::invoke::ENDPOINT_DERIVE_CAVEATS_MAX;
use azos_decisions::{DecisionsIdl, DECISIONS_ID};
use azos_inspect_lib::{str_in, u64_in, Inspector, Source};
use azos_libsys as sys;
use azos_rpc::keys::{dh_words, NodeDh, Oracle, StaticDh};
use azos_rpc::stream::ipv4;
use azos_rpc::wire::{Asm, Caveat, FRAME_MAX};
use azos_rpc::{Config, Host, Link, MsgDesc, NodeId, Policy, Rpc, Service, Started};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

/// Interfaces this server carries.
static CATALOG: [Service; 1] = [Service { name: b"decisions", id: DECISIONS_ID, ops: &DecisionsIdl::OPS }];

/// The word of `endpoint.rpc-<service>`, the proxy of `service`; 0 when the row does not serve it.
fn proxy_endpoint(service: &[u8]) -> u64 {
    const PREFIX: &[u8] = b"rpc-";
    let mut name = [0u8; PREFIX.len() + azos_rpc::policy::NAME_MAX];
    let n = PREFIX.len() + service.len();
    if n > name.len() {
        return 0;
    }
    name[..PREFIX.len()].copy_from_slice(PREFIX);
    name[PREFIX.len()..n].copy_from_slice(service);
    sys::served_endpoint(&name[..n]).unwrap_or(0)
}

/// `LinkKey::node_dh` on the endpoint `.0`: the node key stays in the kernel.
#[derive(Clone)]
struct KernelDh(azos_abi::cap::HandleWord);

impl Oracle for KernelDh {
    fn dh(&self, peer: &[u8; 32]) -> Result<[u8; 32], u32> {
        use sys::dev::LinkKeyCall;
        dh_words(peer, |w| sys::dev::value(sys::dev::LinkKeyClient::new(sys::dev::Ep(self.0)).node_dh(w)))
    }
}

/// Kernel resources used by the engine.
struct Kernel {
    entropy_ep: azos_abi::cap::HandleWord,
    node: Option<NodeDh<KernelDh>>,
}

fn put(line: &[u8]) {
    let _ = sys::console_write(sys::STDOUT, line);
}

/// Write bytes as lowercase hex.
fn put_hex(bytes: &[u8]) {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, b) in bytes.iter().take(32).enumerate() {
        out[2 * i] = D[(b >> 4) as usize];
        out[2 * i + 1] = D[(b & 15) as usize];
    }
    put(&out[..2 * bytes.len().min(32)]);
}

impl Host for Kernel {
    type Dh = NodeDh<KernelDh>;

    fn now_ns(&mut self) -> u64 {
        sys::vdso_now_ns()
    }

    fn log(&mut self, line: &[u8]) {
        put(line);
    }

    fn endpoint(&mut self, index: u32) -> Option<azos_abi::cap::HandleWord> {
        sys::caps::find::<sys::targets::Endpoint>(index).ok().map(|h| h.raw())
    }

    fn derive(&mut self, ep: azos_abi::cap::HandleWord, rights: u16, badge: u32, expiry_ns: u64, caveats: &[Caveat]) -> Result<azos_abi::cap::HandleWord, i64> {
        if caveats.len() > ENDPOINT_DERIVE_CAVEATS_MAX {
            return Err(sys::E_INVAL as i64);
        }
        let mut list = [(0u8, 0u64); ENDPOINT_DERIVE_CAVEATS_MAX];
        for (slot, c) in list.iter_mut().zip(caveats) {
            *slot = (c.kind, c.arg);
        }
        let rights = azos_abi::cap::CapPerms::from_bits_truncate(rights as u8);
        sys::caps::derive_with(ep, rights, badge, expiry_ns, &list[..caveats.len()]).map(sys::Cap::into_raw).map_err(|e| e.word() as i64)
    }

    fn close(&mut self, h: azos_abi::cap::HandleWord) {
        let _ = sys::caps::close(h);
    }

    fn call(&mut self, ep: azos_abi::cap::HandleWord, msg: &mut MsgDesc) -> i64 {
        if !azos_limits::IPC_LABELS { msg.label = 0; }
        // The caller is on the peer node; what the service returns is copied over and closed (`encode_reply`).
        msg.reply_caps = azos_limits::IPC_MSG_MAX_CAPS as u8;
        sys::ipc::call_word(ep, msg).map_or_else(|e| e.word() as i64, |()| 0)
    }

    fn mo_size(&mut self, h: azos_abi::cap::HandleWord) -> Option<usize> {
        sys::mem::acquire(h).ok().map(|region| region.pages * sys::PAGE_SIZE)
    }

    fn mo_read(&mut self, h: azos_abi::cap::HandleWord, out: &mut [u8]) -> Option<usize> {
        // The caller of the node can take the object back during the copy: zeros travel, and this server lives.
        let loan = sys::CapRef::from_raw(h).and_then(|c| sys::mem::borrow(c).ok())?;
        let n = out.len().min(loan.bytes());
        // SAFETY: the whole region is mapped until `loan` drops, and `n` is within it.
        unsafe { core::ptr::copy_nonoverlapping(loan.base() as *const u8, out.as_mut_ptr(), n) };
        Some(n)
    }

    fn mo_create(&mut self, data: &[u8]) -> Result<azos_abi::cap::HandleWord, i64> {
        let pages = data.len().div_ceil(sys::PAGE_SIZE).max(1);
        let (h, va) = sys::mem::create_mapped(pages as u64, sys::SHM_RW).map_err(|e| e.word() as i64)?;
        // SAFETY: a fresh region of `pages` pages, mapped read-write at `va`;
        // `data` fits in it. The rest of it is zero from the kernel.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), va.as_ptr(), data.len()) };
        Ok(h.into_raw())
    }

    fn static_dh(&mut self) -> Option<NodeDh<KernelDh>> {
        self.node.clone()
    }

    fn entropy(&mut self, out: &mut [u8; 32]) -> bool {
        sys::dev::entropy_read(self.entropy_ep, out).is_ok()
    }
}

/// The datagram socket and the one peer it talks to.
struct Udp {
    sock: core::sync::atomic::AtomicUsize,
    peer_node: NodeId,
    peer: sys::SockAddr,
}

impl Link for Udp {
    fn send(&mut self, peer: NodeId, frame: &[u8]) -> bool {
        peer == self.peer_node && sys::net::send_to(self.sock.load(Ordering::Relaxed), frame, &self.peer).is_ok()
    }
}

type Server = Rpc<Kernel, Udp>;

/// The engine shared by the local and link threads. All zeros until `_start`
/// configures it, so the image holds no bytes for it.
struct Shared {
    locked: AtomicBool,
    rpc: UnsafeCell<Server>,
}

// SAFETY: every access to `rpc` is inside `with`, which holds `locked`.
unsafe impl Sync for Shared {}

/// RPC settings for this boot.
fn config(epoch: u32) -> Config {
    Config {
        node: azos_limits::RPC_NODE_ID as NodeId,
        epoch,
        warrant_ttl_ns: azos_limits::RPC_WARRANT_TTL_MS as u64 * 1_000_000,
        dedupe_window: azos_limits::RPC_DEDUPE_WINDOW as usize,
        retries: azos_limits::RPC_RETRIES as u8,
        rto_ns: azos_limits::RPC_RTO_MS as u64 * 1_000_000,
        ping_ns: azos_limits::RPC_PING_MS as u64 * 1_000_000,
        miss_limit: azos_limits::RPC_MISS_LIMIT as u8,
        mac1: azos_limits::RPC_HELLO_MAC1,
        cookie: azos_limits::RPC_COOKIE,
        cookie_rotate_ns: azos_limits::RPC_COOKIE_ROTATE_S as u64 * 1_000_000_000,
        cookie_load: azos_limits::RPC_COOKIE_LOAD as u8,
    }
}

static SHARED: Shared = Shared {
    locked: AtomicBool::new(false),
    rpc: UnsafeCell::new(Rpc::empty(
        Kernel { entropy_ep: 0, node: None },
        Udp { sock: core::sync::atomic::AtomicUsize::new(0), peer_node: 0, peer: sys::SockAddr { family: 0, pad: 0, port: [0; 2], scope_id: [0; 4], addr: [0; 16] } },
    )),
};

/// Run `f` while holding the engine lock.
fn with<R>(f: impl FnOnce(&mut Server) -> R) -> R {
    while SHARED.locked.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        sys::yield_now();
    }
    // SAFETY: `locked` is held; no other reference to the engine exists.
    let r = f(unsafe { &mut *SHARED.rpc.get() });
    SHARED.locked.store(false, Ordering::Release);
    r
}

/// Reassembly state owned by the link thread.
struct AsmCell(UnsafeCell<Asm>);
// SAFETY: only the link thread touches it.
unsafe impl Sync for AsmCell {}
static ASM: AsmCell = AsmCell(UnsafeCell::new(Asm::new()));

#[repr(align(16))]
struct Stack(UnsafeCell<[u8; 16 * 1024]>);
// SAFETY: handed to the one thread that runs on it.
unsafe impl Sync for Stack {}
static LINK_STACK: Stack = Stack(UnsafeCell::new([0; 16 * 1024]));

/// Read this device's boot count when available.
fn boot_count() -> Option<u32> {
    let m = sys::inspect_map(azos_abi::cap::SHM_INSPECT_DEVICE).ok()?;
    // SAFETY: the mapping lives as long as the task, read-only, and the kernel
    // writes it only with aligned 64-bit stores.
    let mut view = unsafe { Inspector::from_mapped(m, None) }.ok()?;
    let n = view.read_u64("device/boot_count").ok()??;
    u32::try_from(n).ok().filter(|&n| n != 0)
}

/// Read peers and exports from the signed topology view.
fn read_policy() -> Policy {
    let mut p = Policy::NONE;
    let Ok(m) = sys::inspect_map(azos_abi::cap::SHM_INSPECT_RPC) else { return p };
    // SAFETY: the mapping lives as long as the task, read-only, and the kernel
    // writes it only with aligned 64-bit stores.
    let Ok(mut view) = (unsafe { Inspector::from_mapped(m, None) }) else { return p };
    let _ = view.with(Source::Public, |r| {
        p = Policy::NONE;
        if let Some(d) = r.lookup("peers")? {
            r.children(d, &mut |info, _| {
                let (Ok(Some(class)), Ok(Some(node)), Ok(Some(pk))) =
                    (str_in(r, info.id, "class"), u64_in(r, info.id, "node"), str_in(r, info.id, "noise_pk"))
                else {
                    return;
                };
                if let (Ok(node), Ok(pk)) = (NodeId::try_from(node), <[u8; 32]>::try_from(pk.as_bytes())) {
                    p.add_peer(class.as_bytes(), node, &pk);
                }
            })?;
        }
        let eps = r.lookup("endpoints")?;
        if let (Some(d), Some(eps)) = (r.lookup("exports")?, eps) {
            r.children(d, &mut |info, _| {
                let (Ok(Some(ep)), Ok(Some(class))) = (str_in(r, info.id, "endpoint"), str_in(r, info.id, "class"))
                else {
                    return;
                };
                let Ok(Some(dir)) = r.lookup_in(eps, ep.as_str()) else { return };
                let Ok(Some(index)) = u64_in(r, dir, "index") else { return };
                let Ok(index) = u32::try_from(index) else { return };
                if sys::caps::find::<sys::targets::Endpoint>(index).is_ok() {
                    p.add_export(ep.as_bytes(), index, class.as_bytes());
                }
            })?;
        }
        Ok(())
    });
    p
}

extern "C" fn link_thread(_a0: u64, _stack: u64, _arg: u64) -> ! {
    let (sock, peer) = with(|r| (r.link.sock.load(Ordering::Relaxed), r.link.peer));
    let mut buf = [0u8; FRAME_MAX];
    let tick_ns = azos_limits::RPC_RTO_MS as u64 * 1_000_000 / 2;
    let mut last = sys::vdso_now_ns();
    loop {
        let mut from = sys::SockAddr::v4([0; 4], 0);
        let got = sys::net::recv_from(sock, &mut buf, Some(&mut from));
        // Keep housekeeping live under sustained traffic.
        let now = sys::vdso_now_ns();
        if now.saturating_sub(last) >= tick_ns {
            last = now;
            with(|r| r.tick());
        }
        if let Ok(n @ 1..) = got {
            // Anything from another source is not the peer's, whatever node id it states.
            if (from.ipv4(), from.port()) == (peer.ipv4(), peer.port()) {
                // SAFETY: only this thread uses `ASM`.
                let asm = unsafe { &mut *ASM.0.get() };
                with(|r| r.on_frame(asm, &from.to_bytes(), &buf[..n]));
            }
            continue;
        }
        sys::sleep(1);
    }
}

#[no_mangle]
pub extern "C" fn _start(_a0: usize, a1: usize) -> ! {
    sys::startup_init(a1);
    put(b"[rpcsrv] AzOS RPC server\n");
    let Some(entropy_ep) = sys::dev::lookup(sys::dev::key::ENTROPY, 0) else {
        put(b"[rpcsrv] no entropy endpoint in the row: no handshake can run\n");
        sys::exit(2);
    };
    let mut rnd = [0u8; 4];
    if sys::dev::entropy_read(entropy_ep, &mut rnd).is_err() {
        put(b"[rpcsrv] the entropy endpoint gives nothing: no boot epoch, no handshake\n");
        sys::exit(2);
    }
    // The boot count only goes up: a peer refuses a Hello of an older counted boot. A device
    // that keeps none draws an epoch from entropy, which tells boots apart and claims no order.
    let epoch = boot_count().and_then(azos_rpc::ordered_epoch).unwrap_or_else(|| azos_rpc::boot_epoch(rnd));
    let Some(key_ep) = sys::dev::lookup(sys::dev::key::LINK_KEY, 0) else {
        put(b"[rpcsrv] no linkkey endpoint in the row: no node identity, refusing to run\n");
        sys::exit(2);
    };
    let Ok(node) = NodeDh::acquire(KernelDh(key_ep)) else {
        put(b"[rpcsrv] the kernel issues no node key (no board seed, or this image was not measured): no node identity, refusing to run\n");
        sys::exit(2);
    };
    put(b"[rpcsrv] node public key ");
    put_hex(&node.public());
    put(b"\n");
    let policy = read_policy();
    if azos_limits::RPC_PEER_NODE != 0 && policy.noise_pk(azos_limits::RPC_PEER_NODE as NodeId).is_none() {
        put(b"[rpcsrv] the topology pins no Noise key for the peer node: no session can be authenticated, refusing to run\n");
        sys::exit(2);
    }
    if sys::net::authority().is_none() {
        put(b"[rpcsrv] this row grants no network\n");
        sys::exit(2);
    };
    let local = loop {
        let ip = sys::net::address().unwrap_or(0);
        if ip != 0 {
            break ip.to_be_bytes();
        }
        sys::sleep(100);
    };
    let (link_ip, link_port) = if azos_limits::RPC_QUIC {
        (local, azos_limits::RPC_QUIC_RELAY_PORT as u16)
    } else {
        let Some(peer_ip) = ipv4(azos_limits::RPC_PEER_ADDR) else {
            put(b"[rpcsrv] RPC_PEER_ADDR is not a dotted quad\n");
            sys::exit(2);
        };
        (peer_ip, azos_limits::RPC_UDP_PORT as u16)
    };
    let Ok(sock) = sys::net::datagram(&sys::SockAddr::v4(local, azos_limits::RPC_UDP_PORT as u16)) else {
        put(b"[rpcsrv] cannot bind the link port\n");
        sys::exit(2);
    };
    let sock = sock.into_raw();
    with(|r| {
        r.set_catalog(&CATALOG);
        r.configure(config(epoch));
        r.set_revoke_bound(azos_limits::RPC_REVOKE_BOUND_MS as u64 * 1_000_000);
        r.host.entropy_ep = entropy_ep;
        r.host.node = Some(node);
        r.link.peer_node = azos_limits::RPC_PEER_NODE as NodeId;
        r.set_policy(policy);
        r.link.sock.store(sock as azos_abi::cap::HandleWord, Ordering::Relaxed);
        r.link.peer = sys::SockAddr::v4(link_ip, link_port);
    });
    let top = LINK_STACK.0.get() as usize + 16 * 1024;
    if sys::thread::create(link_thread, top, 0, core::ptr::null_mut()).is_err() {
        put(b"[rpcsrv] cannot start the link thread\n");
        sys::exit(2);
    }
    let proxies: [u64; CATALOG.len()] = core::array::from_fn(|i| proxy_endpoint(CATALOG[i].name));
    loop {
        let mut req = MsgDesc::default();
        let Ok(Some(call)) = sys::ipc::accept_msg_taking(&mut req, azos_limits::IPC_MSG_MAX_CAPS as u8) else {
            sys::yield_now();
            continue;
        };
        let subject = if req.flags & azos_abi::ipc_msg::MSG_BADGED != 0 { req.badge as u32 } else { 0 };
        let mut rep = match with(|r| r.begin_through(&req, subject, &proxies)) {
            Started::Done(d) => d,
            Started::Pending(mut call) => loop {
                if let Some(d) = with(|r| r.poll(&mut call)) {
                    break d;
                }
                sys::sleep(1);
            },
        };
        if !azos_limits::IPC_LABELS { rep.label = 0; }
        if sys::ipc::reply_msg(call, &mut rep).is_err() && rep.n_caps != 0 {
            // The peer's answer brought more capabilities than the local caller takes: the call ends as a refusal.
            let mut no = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, n_words: 1, ..MsgDesc::default() };
            no.words[0] = azos_idl::IdlError::Refused.status();
            let _ = sys::ipc::reply_msg(call, &mut no);
        }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::exit(70);
}
