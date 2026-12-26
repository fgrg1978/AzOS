// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Dials the MCP peer and fronts the endpoints this row can call and lend.
//! Each bridge start derives its warrant root from the service's node key and a fresh nonce.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

extern crate alloc;

mod bridge;
mod catalog;
mod receipt;
mod turns;
mod warrant;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use azos_abi::cap::CapPerms;
use azos_decisions::{DecisionsIdl, DECISIONS_ID};
use azos_idl::MsgDesc;
use azos_inspect_lib::{u64_in, Inspector, Source};
use azos_libsys as sys;
use azos_rpc::endpoint::{call, Endpoints, Sys};
use azos_rpc::stream::{self, ipv4, socket::Peer};
use azos_rpc::wire::cav;
use azos_ualloc::UserAlloc;
use bridge::{Bridge, Config, Host, Invoked, Warrant};
use catalog::Iface;
use turns::Rates;
use warrant::{Room, Uses};

static CATALOG: [Iface; 1] =
    [Iface { name: "decisions", id: DECISIONS_ID, level: DecisionsIdl::LEVEL, ops: &DecisionsIdl::OPS }];

#[global_allocator]
static ALLOC: UserAlloc = UserAlloc::new();

/// The principal id the operator's warrant is issued to: the console.
const OPERATOR: u32 = 1;
/// A person's warrants need one count for each proposal that can wait, no more.
const USES: Uses = Uses {
    agents: Room { total: azos_limits::MCP_USES_AGENTS_MAX, each: azos_limits::MCP_USES_PER_AGENT },
    persons: Room { total: azos_limits::MCP_USES_PERSONS_MAX, each: azos_limits::MCP_PROPOSALS_MAX },
};
const RATES: Rates = Rates {
    agents: Room { total: azos_limits::MCP_CALL_RATE, each: azos_limits::MCP_CALL_RATE_PER_AGENT },
    humans: azos_limits::MCP_CALL_RATE_HUMANS,
    operator: azos_limits::MCP_CALL_RATE_OPERATOR,
    unproven: azos_limits::MCP_CALL_RATE_UNPROVEN,
};
/// The call right a warrant carries: `WRITE` only.
const CALL: CapPerms = CapPerms::WRITE;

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
        // Call right only, badged with the principal's Domain id, lapsing with the client's warrant.
        // `QUOTA` 1: the copy answers one call and the handle is closed after it.
        // No op mask: an endpoint call names no op, and a copy that carries one refuses every call. The bridge tested the mask already.
        // The kernel decides whether the row may derive it. The call decides whether the server is reached. Both leave their decision records.
        let derive = |ep: sys::HandleWord| match sys::caps::derive_with_ref(ep, CALL, w.badge, w.expiry_ns, &[(cav::QUOTA, 1)]) {
            Ok((copy, warrant)) => (copy.into_raw() as isize, warrant),
            Err(e) => (e.word(), 0),
        };
        self.endpoints.call_derived(endpoint, req, w, derive)
    }

    fn decisions(&mut self, req: &mut MsgDesc) -> Result<(), i64> {
        call(self.decisions, req)
    }
}

/// Endpoints in `inspect.mcp` (`endpoints/<name>/index`) held with `WRITE` + `DUP` + `TRANSFER`, matched to the catalog. Empty when the view cannot be read.
fn read_view() -> catalog::View {
    let Ok(m) = sys::inspect_map(azos_abi::cap::SHM_INSPECT_MCP) else { return catalog::View::default() };
    // The pool index of an endpoint this task's spawn created is already in the view. The kernel writes it where the endpoint is made.
    let Ok(mut tree) = Inspector::from_words(m, None) else { return catalog::View::default() };
    let lends = CapPerms::WRITE.union(CapPerms::DELEGATE);
    let held = tree
        .with(Source::Public, |r| {
            let mut held: Vec<(String, u32)> = Vec::new();
            let Some(dir) = r.lookup("endpoints")? else { return Ok(held) };
            r.children(dir, &mut |info, _| {
                let Ok(Some(index)) = u64_in(r, info.id, "index") else { return };
                let Ok(index) = u32::try_from(index) else { return };
                let ok = sys::caps::find::<sys::targets::Endpoint>(index).and_then(sys::caps::info).is_ok_and(|c| CapPerms::from_bits_truncate(c.rights).contains(lends));
                if ok {
                    held.push((String::from(info.name.as_str()), index));
                }
            })?;
            Ok(held)
        })
        .unwrap_or_default();
    catalog::view_of(held.iter().map(|(n, i)| (n.as_str(), *i)), &CATALOG)
}


#[sys::main(panic_exit = 70)]
fn main() -> ! {
    put("[mcpd] AzOS MCP bridge\n");
    let remote = Peer::from_topology(azos_limits::MCP_PEER_NODE as u32).unwrap_or_else(|why| {
        put(&format!("[mcpd] {why}, refusing to run\n"));
        sys::exit(2);
    });
    let view = read_view();
    if view.skipped != 0 {
        put(&format!("[mcpd] {} endpoint(s) skipped (no op table here)\n", view.skipped));
    }
    let Some(dec_index) = view.decisions else {
        put("[mcpd] the row holds no call capability on endpoint.decisions: no receipts, refusing to run\n");
        sys::exit(2);
    };
    let Ok(decisions) = sys::caps::find::<sys::targets::Endpoint>(dec_index).map(|h| h.raw()) else {
        put("[mcpd] cannot resolve the decisions endpoint\n");
        sys::exit(2);
    };
    let Some(peer) = ipv4(azos_limits::MCP_PEER_ADDR) else {
        put("[mcpd] MCP_PEER_ADDR is not a dotted quad\n");
        sys::exit(2);
    };
    let port = azos_limits::MCP_PORT as u16;
    // The wire epoch uses the first four bytes of the boot nonce.
    let mut rnd = [0u8; 32];
    let seeded = sys::dev::lookup(sys::dev::key::ENTROPY, 0).is_some_and(|ep| sys::dev::entropy_read(ep, &mut rnd).is_ok());
    if !seeded {
        put("[mcpd] no entropy endpoint in the row: no boot epoch, refusing to run\n");
        sys::exit(2);
    }
    let epoch = u32::from_le_bytes(*rnd.first_chunk().unwrap());
    let Some(key_ep) = sys::dev::lookup(sys::dev::key::LINK_KEY, 0) else {
        put("[mcpd] no linkkey endpoint in the row: no root for the warrants, refusing to run\n");
        sys::exit(2);
    };
    let node = azos_rpc::keys::NodeDh::acquire(|peer: &[u8; 32]| {
        use sys::dev::LinkKeyCall;
        azos_rpc::keys::dh_words(peer, |w| sys::dev::value(sys::dev::LinkKeyClient::new(sys::dev::Ep(key_ep)).node_dh(w)))
    });
    let Ok(node) = node else {
        put("[mcpd] the kernel issues no node key (no board seed, or this image was not measured): refusing to run\n");
        sys::exit(2);
    };
    let root = warrant::boot_root(&node, &rnd);
    azos_crypto::ct::secure_zero(&mut rnd);
    let Some(mut root) = root else { sys::exit(2) };
    let keys = warrant::Keys::new(root);
    azos_crypto::ct::secure_zero(&mut root);
    let Some(keys) = keys else { sys::exit(2) };
    let cfg = Config {
        epoch,
        rates: RATES,
        warrant_max_ns: azos_limits::MCP_WARRANT_MAX_MS as u64 * 1_000_000,
        proposal_ttl_ns: azos_limits::MCP_PROPOSAL_TTL_MS as u64 * 1_000_000,
        grant_max_ns: azos_limits::MCP_GRANT_MAX_MS as u64 * 1_000_000,
        uses: USES,
        proposals: Room { total: azos_limits::MCP_PROPOSALS_MAX, each: azos_limits::MCP_PROPOSALS_PER_AGENT },
        // Our decisions are written under the process id (one thread).
        me: sys::domain::task_id().map_or(0, |t| t.raw()),
    };
    put(&format!("[mcpd] {} interface(s) fronted, epoch {:#x}\n", view.exports.len(), cfg.epoch));
    let until = sys::vdso_now_ns() + azos_limits::MCP_ENROL_TTL_MS as u64 * 1_000_000;
    match warrant::console_enrolment(azos_limits::MCP_OPERATOR_WARRANT_CONSOLE, &keys, cfg.epoch, OPERATOR, until) {
        Some(hex) => put(&format!("[mcpd] operator warrant (principal {OPERATOR}, until {until} ns): {hex}\n")),
        None => put("[mcpd] no operator warrant is printed: grants are unavailable\n"),
    }
    let mut kernel = Kernel { endpoints: Endpoints::default(), decisions: decisions as azos_abi::cap::HandleWord };
    let mut bridge = Bridge::new(cfg, keys, view.exports);
    remote.serve(peer, port, stream::MCP, |link| {
        bridge.reset();
        link.pump(sys::sleep, |link, bytes| bytes.is_empty() || bridge.on_bytes(&mut kernel, link, bytes));
        let s = bridge.stats;
        put(&format!(
            "[mcpd] link lost: {} calls ({} served, {} refused, {} failed, {} busy), {} proposed, {} confirmed, {} committed\n",
            s.calls, s.served, s.refused, s.failed, s.busy, s.proposed, s.confirmed, s.committed
        ));
    })
}
