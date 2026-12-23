// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Zenoh gateway on the router link. Not the warrant transport between nodes (`rpcsrv`).

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

extern crate alloc;

mod gw;
mod route;

use alloc::format;
use alloc::vec::Vec;
use azos_abi::cap::CapPerms;
use azos_abi::invoke::{pledge_case, pledge_class, CLASS_CONNECT, CLASS_CTL, CLASS_NET, CLASS_READ, CLASS_WRITE};
use azos_abi::syscall_nr::{CASE_AUTHORITY, CASE_BLOCK_WAKE};
use azos_decisions::{DecisionsIdl, DECISIONS_ID};
use azos_libsys as sys;
use azos_rpc::endpoint::{call, Endpoints, Sys};
use azos_rpc::stream::{self, ipv4, socket::Peer};
use azos_ualloc::UserAlloc;
use azos_zenoh::Zid;
use gw::{Config, Gw, Host, Invoked, State, Warrant};
use route::Iface;

use azos_idl::MsgDesc;

static DECISIONS: Iface = Iface { id: DECISIONS_ID, level: DecisionsIdl::LEVEL, ops: &DecisionsIdl::OPS };

#[global_allocator]
static ALLOC: UserAlloc = UserAlloc::new();

/// The call right a warrant carries: `WRITE` only.
const CALL: CapPerms = CapPerms::WRITE;
/// Irreversible once identity exists: authority, block/wake, read, write, net, the dial, ctl.
/// Derive, call, close, heap map and unmap, the first lookup, and the data-path invoke ops. No file, endpoint or port of its own, driver, child-wait or Linux number.
const STEADY: u32 = pledge_case(CASE_AUTHORITY)
    | pledge_case(CASE_BLOCK_WAKE)
    | pledge_class(CLASS_READ)
    | pledge_class(CLASS_WRITE)
    | pledge_class(CLASS_NET)
    | pledge_class(CLASS_CONNECT)
    | pledge_class(CLASS_CTL);

fn put(line: &str) {
    let _ = sys::console_write(sys::STDOUT, line.as_bytes());
}

struct Kernel {
    endpoints: Endpoints<Sys>,
    decisions: azos_abi::cap::HandleWord,
}

impl Host for Kernel {
    fn now_ns(&mut self) -> u64 {
        sys::vdso_now_ns()
    }

    fn log(&mut self, line: &str) {
        put(line);
    }

    fn invoke(&mut self, endpoint: u32, req: &mut MsgDesc, w: &Warrant) -> Invoked {
        // Call right only, badged with the gateway's id of the query, lapsing with the query.
        // The kernel decides whether the row may derive it. The call decides whether the server is reached. Both leave their decision records.
        let derive = |ep: sys::HandleWord| match sys::caps::derive_with_ref(ep, CALL, w.badge, w.expiry_ns, &[]) {
            Ok((copy, warrant)) => (copy.into_raw() as isize, warrant),
            Err(e) => (e.word(), 0),
        };
        self.endpoints.call_derived(endpoint, req, w, derive)
    }

    fn decisions(&mut self, req: &mut MsgDesc) -> Result<(), i64> {
        call(self.decisions, req)
    }
}

/// Pool index of the one `endpoint.decisions` held with `WRITE` + `DUP`, the source of the per-query warrants.
/// Ring 3 has no by-name lookup, so the row is what names it.
fn lendable_endpoint() -> Result<u32, usize> {
    let lend = CapPerms::WRITE.union(CapPerms::DUP).bits() as u16;
    let held = (0..azos_limits::IPC_ENDPOINTS as u32).filter_map(|i| {
        sys::caps::info(sys::caps::find::<sys::targets::Endpoint>(i).ok()?).ok().map(|c| (i, CapPerms::from_bits_truncate(c.rights).bits() as u16))
    });
    route::sole_lendable(held, lend)
}

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    put("[zenohd] AzOS Zenoh gateway\n");
    let remote = Peer::from_topology(azos_limits::ZENOH_ROUTER_NODE as u32).unwrap_or_else(|why| {
        put(&format!("[zenohd] {why}, refusing to run\n"));
        sys::exit(2);
    });
    let dec_index = match lendable_endpoint() {
        Ok(i) => i,
        Err(0) => {
            put("[zenohd] the row holds no call and lend right on endpoint.decisions: no receipts, refusing to run\n");
            sys::exit(2);
        }
        Err(n) => {
            put(&format!("[zenohd] the row holds {n} lendable endpoints, not the one decisions endpoint: refusing to run\n"));
            sys::exit(2);
        }
    };
    let Ok(decisions) = sys::caps::find::<sys::targets::Endpoint>(dec_index).map(|h| h.raw()) else {
        put("[zenohd] cannot resolve the decisions endpoint\n");
        sys::exit(2);
    };
    let mut exports = Vec::new();
    let key = azos_limits::ZENOH_DECISIONS_KEY;
    if !key.is_empty() {
        let Some(e) = route::export(&DECISIONS, dec_index, key) else {
            put("[zenohd] ZENOH_DECISIONS_KEY is not a key expression\n");
            sys::exit(2);
        };
        exports.push(e);
    }
    let Some(router) = ipv4(azos_limits::ZENOH_ROUTER_ADDR) else {
        put("[zenohd] ZENOH_ROUTER_ADDR is not a dotted quad\n");
        sys::exit(2);
    };
    let port = azos_limits::ZENOH_ROUTER_PORT as u16;
    // A ZenohID of 16 random bytes, and the first frame number in the next four.
    let mut rnd = [0u8; 20];
    let seeded = sys::dev::lookup(sys::dev::key::ENTROPY, 0).is_some_and(|ep| sys::dev::entropy_read(ep, &mut rnd).is_ok());
    if !seeded {
        put("[zenohd] no entropy endpoint in the row: no ZenohID, refusing to run\n");
        sys::exit(2);
    }
    let Ok(zid) = Zid::new(&rnd[..16]) else { sys::exit(2) };
    let cfg = Config {
        zid,
        initial_sn: u32::from_le_bytes([rnd[16], rnd[17], rnd[18], rnd[19]]) as u64,
        lease_ms: azos_limits::ZENOH_LEASE_MS as u64,
        timeout_max_ms: azos_limits::ZENOH_QUERY_TIMEOUT_MS as u64,
        query_rate: azos_limits::ZENOH_QUERY_RATE as u32,
        topic: azos_limits::ZENOH_DECISION_TOPIC,
        // Decisions are written under the process id (one thread).
        me: sys::domain::task_id().map_or(0, |t| t.raw()),
    };
    // Setup is over. A failure leaves the call set as wide as it was.
    if sys::domain::pledge(STEADY).is_err() {
        put("[zenohd] cannot narrow to the steady state: running with the full call set\n");
    }
    let mut kernel = Kernel { endpoints: Endpoints::default(), decisions: decisions as azos_abi::cap::HandleWord };
    let mut gw = Gw::new(cfg, exports);
    remote.serve(router, port, stream::ZENOH, |link| {
        gw.reset();
        gw.start(&mut kernel, link);
        if gw.state() != State::Dead {
            link.pump(sys::sleep, |link, bytes| {
                if !bytes.is_empty() {
                    gw.on_bytes(&mut kernel, link, bytes);
                }
                gw.tick(&mut kernel, link);
                gw.state() != State::Dead
            });
        }
        let s = gw.stats;
        put(&format!(
            "[zenohd] link lost: {} queries ({} served, {} refused, {} bad, {} busy), {} topics\n",
            s.queries, s.served, s.refused, s.bad, s.busy, s.published
        ));
    })
}
