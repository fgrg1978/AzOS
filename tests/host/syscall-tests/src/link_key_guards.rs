// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// READ returns the link's static key, never the board key. No READ is refused before the hook. An absent or all-zero key is NOT_READY and no byte leaves. `node_dh` needs READ. The op mask is what keeps seed-only rows out.

use super::exec_grant_tests::{applied, NODE_OTHER, NODE_SVC, NODE_SVC_FOREIGN, NODE_SVC_V1, NODE_SVC_V2, OWNER_A};
use super::harness::serial;
use azos_abi::cap::CapPerms;
use azos_devif::{outcome, LinkKey, Out};
use crate::khost::Caller;
use azos_crypto::board_seed::Use;
use std::sync::atomic::{AtomicU32, Ordering};

/// TIDs no other file in this crate uses.
static NEXT_TID: AtomicU32 = AtomicU32::new(0x7e00_0001);
fn fresh_tid() -> u32 {
    NEXT_TID.fetch_add(1, Ordering::SeqCst)
}

/// How many times a hook ran.
static HOOK_CALLS: AtomicU32 = AtomicU32::new(0);

/// The known-good key `ok_hook` hands back.
const TEST_KEY: [u8; crate::link_key::LINK_KEY_BYTES] = [0x42; crate::link_key::LINK_KEY_BYTES];

fn ok_hook(out: &mut [u8; crate::link_key::LINK_KEY_BYTES]) -> bool {
    HOOK_CALLS.fetch_add(1, Ordering::SeqCst);
    *out = TEST_KEY;
    true
}

fn whole_chain(seed: &[u8; 32]) -> Option<azos_crypto::dice::Cdi> {
    azos_crypto::dice::chain_replay(&[], seed)
}

/// A readable seed and a complete measured chain: what `node_dh` needs besides the caller.
fn seed_ready() {
    crate::link_key::set_link_key_read_hook(ok_hook);
    crate::link_key::set_measured_chain(whole_chain);
}

/// The board seed's key for `u` under `TEST_KEY`: what the kernel must use, never `TEST_KEY` itself.
fn use_key(u: Use) -> [u8; 32] {
    azos_crypto::board_seed::derive(&TEST_KEY, u).unwrap()
}

/// Each use reads its own key and none is the seed.
/// **Canary.** Make `link_key::seed_key` return the raw seed: red.
#[test]
fn seed_key_is_per_use() {
    let _g = serial();
    seed_ready();
    let keys = Use::ALL.map(|u| crate::link_key::seed_key(u).unwrap());
    for (i, k) in keys.iter().enumerate() {
        assert_eq!(*k, use_key(Use::ALL[i]));
        assert_ne!(*k, TEST_KEY, "the raw seed");
        assert!(keys[..i].iter().all(|o| o != k), "two uses share a key");
    }
    crate::link_key::set_link_key_read_hook(absent_hook);
    assert_eq!(crate::link_key::seed_key(Use::Dice), None);
    crate::link_key::__link_key_read_hook_clear_for_tests();
}

fn absent_hook(_out: &mut [u8; crate::link_key::LINK_KEY_BYTES]) -> bool {
    HOOK_CALLS.fetch_add(1, Ordering::SeqCst);
    false
}

fn server(rights: CapPerms) -> crate::link_key::Server {
    crate::link_key::Server(Caller { tid: fresh_tid(), badge: 0, rights, ep: 0 })
}

/// The node key of `NODE_SVC` under its package's owner, as the kernel derives it.
fn node_key_of_svc() -> [u8; 32] {
    let label = crate::link_key::package_service_label(&OWNER_A, NODE_SVC);
    azos_crypto::dice::node_static_key(&use_key(Use::Dice), &label).unwrap()
}

/// The words of a key.
fn words(k: &[u8; 32]) -> [u64; 4] {
    core::array::from_fn(|i| u64::from_le_bytes(k[i * 8..i * 8 + 8].try_into().unwrap()))
}

/// (a) Pass: a holder of `READ`, with no op mask, gets the link's Diffie-Hellman
/// results, derived from the key the hook produced, and no op serves a static
/// private key, the board key or the node key: every answer of every op is held
/// against all of them.
///
/// **Canary.** `link-key-raw-canary` makes `link_dh` hand out the link's static
/// key: the equalities fail and the assertion that no secret crossed is red.
#[test]
fn read_gets_no_raw_static() {
    let _g = serial();
    HOOK_CALLS.store(0, Ordering::SeqCst);
    seed_ready();
    let (sk, peer_sk) = (use_key(Use::RobotStatic), [0x5c; 32]);
    let h = Holder::new(CapPerms::READ, 0);
    let shared = h.client().link_dh(peer_words()).unwrap();
    let public = h.client().link_dh(words(&BASEPOINT)).unwrap();
    assert_eq!(shared, Out::ok(words(&x25519(&peer_sk, &x25519_pubkey(&sk)))));
    assert_eq!(public, Out::ok(words(&x25519_pubkey(&sk))));
    let node = node_key_of_svc();
    let node_dh = h.client().node_dh(peer_words()).unwrap();
    let pinned = h.client().companion_pk().unwrap();
    let secrets = [sk, TEST_KEY, node, use_key(Use::Dice), use_key(Use::Keystore), use_key(Use::Azvol)];
    for got in [&shared, &public, &node_dh, &pinned] {
        for secret in &secrets {
            assert_ne!(got.value, words(secret), "a secret crossed");
        }
    }
    assert!(LinkKeyIdl::OPS.iter().all(|o| o.name != "kernel_static" && o.op != 1), "the retired op that returned the link key is back");
    assert!(LinkKeyIdl::OPS.iter().all(|o| o.name != "companion_static_pk" && o.op != 4), "the retired op of the Noise_XX identity is back");
    assert_eq!(HOOK_CALLS.load(Ordering::SeqCst), 3);
}

/// The endpoint serves four ops, each a public key or a Diffie-Hellman result. A getter for a secret would be a fifth.
///
/// **Canary.** Add an op to the interface: red.
#[test]
fn only_four_ops_remain() {
    let mut ops: Vec<_> = LinkKeyIdl::OPS.iter().map(|o| (o.op, o.name)).collect();
    ops.sort();
    assert_eq!(ops, [(3, "companion_pk"), (5, "node_dh"), (6, "link_dh"), (7, "peer_pk")]);
}

/// (b) Refused: no `READ` (none, `WRITE`, `EXEC`). The reserved sector is
/// never read, and nothing of the key is in the answer.
///
/// **Canary.** Skip the `allows` check in `Server::derived`: this reads the key.
#[test]
fn a_caller_without_read_is_refused_before_the_hook_runs() {
    let _g = serial();
    HOOK_CALLS.store(0, Ordering::SeqCst);
    seed_ready();
    for rights in [CapPerms::NONE, CapPerms::WRITE, CapPerms::EXEC] {
        assert_eq!(server(rights).link_dh(peer_words()), Out::err(outcome::DENIED), "{rights:?}");
        assert_eq!(server(rights).node_dh(peer_words()), Out::err(outcome::DENIED), "{rights:?}");
    }
    assert_eq!(HOOK_CALLS.load(Ordering::SeqCst), 0, "a refused caller reached the sector");
    crate::link_key::__link_key_read_hook_clear_for_tests();
}

/// (c) A holder of `READ` with no key behind it: `NOT_READY`, the zero words.
/// Also with no hook installed (fails closed, like an absent key).
///
/// **Canary.** Answer `OK` when the hook says no: this reads OK.
#[test]
fn an_absent_key_or_no_hook_is_not_ready() {
    let _g = serial();
    HOOK_CALLS.store(0, Ordering::SeqCst);
    crate::link_key::set_link_key_read_hook(absent_hook);
    assert_eq!(server(CapPerms::READ).link_dh(peer_words()), Out::err(outcome::NOT_READY));
    assert_eq!(HOOK_CALLS.load(Ordering::SeqCst), 1);
    crate::link_key::__link_key_read_hook_clear_for_tests();
    assert_eq!(server(CapPerms::READ).link_dh(peer_words()), Out::err(outcome::NOT_READY), "no hook installed");
}

// ── The node identity (DICE-ID): the Domains `Server::node_dh` tells apart ───

/// The Domains a test made, ended in reverse order (and no task left in one)
/// when it ends, so a failed assertion leaves no Domain slot behind.
#[derive(Default)]
struct Doms(Vec<azos_sched::domain::Key>);

impl Drop for Doms {
    fn drop(&mut self) {
        azos_sched::shim_unbind_domains();
        for &k in self.0.iter().rev() {
            azos_sched::domain::leave(k);
        }
    }
}

impl Doms {
    /// Put a task in a fresh Domain measured as `m` (all zeros: not measured);
    /// the task's tid.
    fn task_in_domain(&mut self, m: [u8; 32]) -> u32 {
        applied();
        let tid = fresh_tid();
        let key = azos_sched::domain::create().expect("a free Domain slot");
        self.0.push(key);
        azos_sched::domain::set_measurement(key, m);
        azos_sched::shim_bind_domain(tid, key);
        tid
    }
}

fn node_server(tid: u32, rights: CapPerms) -> crate::link_key::Server {
    crate::link_key::Server(Caller { tid, badge: 0, rights, ep: 0 })
}

// ── The companion's pinned key: `Server::companion_pk` ──────────────────────────────

/// A caller without `READ` is refused before the topology is consulted.
///
/// **Canary.** Skip the `allows` check in `Server::companion_pk`: this reads
/// `NO_RESOURCE` (or a key), not `DENIED`.
#[test]
fn companion_pk_without_read_is_refused() {
    let _g = serial();
    for rights in [CapPerms::NONE, CapPerms::WRITE, CapPerms::EXEC] {
        assert_eq!(server(rights).peer_pk(1), Out::err(outcome::DENIED));
        assert_eq!(server(rights).companion_pk(), Out::err(outcome::DENIED), "{rights:?}");
    }
}

/// With `READ` and no `[peer.companion]` row (no topology at all, or one without
/// the row: this crate's tests install none that has it) nothing is pinned:
/// `NO_RESOURCE`, which the client reads as "no link", never as a failure.
/// The row itself is read by `Topology::companion_noise_pk`, pinned in
/// `tests/host/topology-tests`.
///
/// **Canary.** Answer `NOT_READY`: the client would treat "nothing pinned" as
/// a failed call and never run the link.
#[test]
fn companion_pk_with_no_companion_row_is_no_resource() {
    let _g = serial();
    assert_eq!(server(CapPerms::READ).peer_pk(0), Out::err(outcome::NO_RESOURCE));
    assert_eq!(server(CapPerms::READ).companion_pk(), Out::err(outcome::NO_RESOURCE));
}

#[test]
fn masked_peer_pin_lookup() {
    let _g = serial();
    super::subtree_policy::topology();
    // The grant of a stream service (MCPD.ELF, ZENOHD.ELF): `node_dh` and `peer_pk`, never `link_dh`.
    let holder = Holder::new(CapPerms::READ, NODE_DH_OPS | (1 << 7));
    assert_eq!(holder.client().peer_pk(23).unwrap(), Out::ok(words(&[0x17; 32])));
    assert_eq!(holder.client().peer_pk(24).unwrap(), Out::err(outcome::NO_RESOURCE));
    assert!(holder.client().link_dh(peer_words()).is_err());
}

// ── The op mask: `READ` that reaches `node_dh` and nothing else ─────────────

use azos_crypto::x25519::{x25519, x25519_pubkey, BASEPOINT};
use azos_devif::linkkey::NODE_DH_OPS;
use azos_devif::{key, LinkKeyCall, LinkKeyClient, LinkKeyIdl};
use azos_idl::{IdlError, MsgDesc, Transport};
use std::sync::Mutex;

/// Cap-store pool slot for this file; no other file in this crate binds 57.
const SLOT: usize = 57;

/// `(kind code, reason code)` of every typed capability denial recorded.
static DENIALS: Mutex<Vec<(u8, u32)>> = Mutex::new(Vec::new());

fn typed_recorder(kind_code: u8, reason_code: u32) {
    DENIALS.lock().unwrap_or_else(|e| e.into_inner()).push((kind_code, reason_code));
}

fn denials() -> Vec<(u8, u32)> {
    DENIALS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

const ENDPOINT_CODE: u8 = azos_abi::cap::ty::ENDPOINT.denial_code();
const MISSING_PERMS: u32 = 3;

/// A task in a measured Domain holding one capability to the kernel-hosted
/// `linkkey`: what a topology row grants (`kernel_endpoint_cap_ops`, `ops` the
/// row's mask, 0 for none). Dropping it releases the task.
struct Holder {
    tid: u32,
    ep: azos_abi::cap::HandleWord,
    _doms: Doms,
}

impl Holder {
    fn new(perms: CapPerms, ops: u64) -> Holder {
        DENIALS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let mut doms = Doms::default();
        let tid = doms.task_in_domain(NODE_SVC_V1);
        ipc_task_pool::shim_bind(tid, SLOT);
        azos_caps::cap_store::reset(tid);
        azos_sched::set_current_task_tid(tid);
        set_cap_deny_typed_recorder(typed_recorder);
        let cap = azos_ipc::endpoint::kernel_endpoint_cap_ops(tid, perms, key::LINK_KEY, 0, ops).expect("grant");
        Holder { tid, ep: cap.raw().to_word(), _doms: doms }
    }

    fn client(&self) -> LinkKeyClient<&Holder> {
        LinkKeyClient::new(self)
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        azos_caps::cap::degraded_set(false);
        ipc_task_pool::shim_kill(self.tid);
        azos_sched::shim_unbind_domains();
        crate::link_key::__link_key_read_hook_clear_for_tests();
    }
}

/// The call as the syscall layer makes it: the endpoint resolves (any right,
/// containment aside), the call is admitted against the capability's op mask
/// from the request's header, the interface serves. A refusal at either step is
/// the syscall's own failure, which the client reads as a transport error.
impl Transport for &Holder {
    fn call(&self, msg: &mut MsgDesc) -> azos_idl::Result {
        azos_ipc::endpoint::endpoint_resolve(self.tid, self.ep).map_err(|_| IdlError::Transport(-1))?;
        let who = crate::khost::admit(azos_devif::key::LINK_KEY, self.tid, self.ep, msg.words[0]).map_err(|_| IdlError::Transport(-1))?;
        let req = *msg;
        crate::khost::serve(key::LINK_KEY, &who, &req, msg);
        Ok(())
    }
}

/// **The same right without the mask calls every op** (the positive control of
/// the test above): `link_dh` answers with
/// the link's DH, `node_dh` the identity, `companion_pk` answers.
///
/// **Canary.** Treat a capability with no mask as one with an empty mask: the
/// first assertion is red.
#[test]
fn a_read_without_a_mask_calls_every_op() {
    let _g = serial();
    seed_ready();
    let h = Holder::new(CapPerms::READ, 0);
    let sk = use_key(Use::RobotStatic);
    assert_eq!(h.client().link_dh(peer_words()).unwrap(), Out::ok(words(&x25519(&[0x5c; 32], &x25519_pubkey(&sk)))));
    assert!(h.client().node_dh(peer_words()).unwrap().is_ok());
    assert_eq!(h.client().companion_pk().unwrap(), Out::err(outcome::NO_RESOURCE));
    assert!(denials().is_empty());
}

/// **Containment does not stop the identity.** The system is contained
/// (`degraded`): the acting class is refused everywhere, and `node_dh` is an
/// observation, so a masked `READ` still gets its answer, as an unmasked one
/// does. The mask does not widen anything either: `link_dh` stays refused.
///
/// **Canary.** Gate `node_dh` on `WRITE`: the first assertion is red.
#[test]
fn containment_spares_node_dh() {
    let _g = serial();
    seed_ready();
    let h = Holder::new(CapPerms::READ, NODE_DH_OPS);
    azos_caps::cap::degraded_set(true);
    let id = h.client().node_dh(peer_words());
    let statics = h.client().link_dh(peer_words());
    azos_caps::cap::degraded_set(false);
    assert!(id.unwrap().is_ok(), "containment stopped the identity");
    assert!(statics.is_err());
}

/// **The link's grant calls the link's ops and not the node key.** The mask is
/// the one the built-in topology gives the `autorun` row (`companion_client`):
/// `link_dh` and `companion_pk` are served, `node_dh` is
/// refused before the sector is read, and the refusal is recorded.
///
/// **Canary.** Give the grant no mask (`ops: 0` in the builder): the mask
/// assertion is red. Add `node_dh` to the mask: the last assertions are red.
#[test]
fn the_links_grant_does_not_reach_node_dh() {
    let _g = serial();
    seed_ready();
    let topo = azos_topology::default_minimal();
    let row = topo.tasks().iter().find(|r| r.name.as_bytes() == b"autorun").expect("the autorun row");
    let ops = topo.caps_of(row).iter().find(|c| c.target.as_bytes() == b"linkkey").expect("the link's grant").ops;
    assert_ne!(ops, 0, "the link's grant is unmasked");
    let h = Holder::new(CapPerms::READ, ops);
    assert!(h.client().link_dh(peer_words()).unwrap().is_ok());
    assert_eq!(h.client().companion_pk().unwrap(), Out::err(outcome::NO_RESOURCE));
    assert!(denials().is_empty());
    let calls = HOOK_CALLS.load(Ordering::SeqCst);
    assert!(h.client().node_dh(peer_words()).is_err(), "the link reached node_dh");
    assert_eq!(HOOK_CALLS.load(Ordering::SeqCst), calls, "a refused op reached the sector");
    assert_eq!(denials(), vec![(ENDPOINT_CODE, MISSING_PERMS)]);
}

/// **`admit` turns away an op the mask omits, whatever the op.** A header for
/// op 0, for the last op of the interface and for op 70 against a capability
/// that lists only `node_dh`; the all-ones mask of an unmasked capability
/// admits them (the interface then answers `BadOp` for the unknown one).
///
/// **Canary.** Test `ops >> op & 1` with the op unbounded (`op >= 64` wraps):
/// op 70 reads as op 6 and, for a mask with that bit, is admitted.
#[test]
fn admit_refuses_ops_outside_mask() {
    let _g = serial();
    let masked = Holder::new(CapPerms::READ, NODE_DH_OPS | 1 << 6);
    let hdr = |op: u16| azos_idl::header(azos_devif::LINK_KEY_ID, 1, op);
    for op in [0u16, 1, 2, 3, 4, 7, 64, 70, u16::MAX] {
        assert!(crate::khost::admit(azos_devif::key::LINK_KEY, masked.tid, masked.ep, hdr(op)).is_err(), "op {op}");
    }
    for op in [5u16, 6] {
        assert!(crate::khost::admit(azos_devif::key::LINK_KEY, masked.tid, masked.ep, hdr(op)).is_ok(), "op {op}");
    }
    drop(masked);
    let open = Holder::new(CapPerms::READ, 0);
    for op in [0u16, 1, 3, 70] {
        assert!(crate::khost::admit(azos_devif::key::LINK_KEY, open.tid, open.ep, hdr(op)).is_ok(), "op {op}");
    }
}

// ── The node key behind an oracle: `Server::node_dh` ────────────────────────

fn peer_words() -> [u64; 4] {
    words(&x25519_pubkey(&[0x5c; 32]))
}

/// **`node_dh` answers the DH of the caller's own key, never the key.** A peer
/// computes the same shared secret from the public half, which the base point
/// gives. The mask of `node_dh` reaches no other op: not the link's statics,
/// and the sector is read for `node_dh` alone.
///
/// **Canary.** `linkkey-export-canary` returns the key: red. Skip the mask in
/// `khost::admit`: `link_dh` is served. Make `kernel_hosted` resolve with
/// `get_uncontained` again: even `node_dh` fails (the positive control).
#[test]
fn node_dh_never_returns_key() {
    let _g = serial();
    HOOK_CALLS.store(0, Ordering::SeqCst);
    seed_ready();
    let h = Holder::new(CapPerms::READ, NODE_DH_OPS);
    let sk = node_key_of_svc();
    let peer_sk = [0x5c; 32];
    let shared = h.client().node_dh(peer_words()).unwrap();
    assert_eq!(shared, Out::ok(words(&x25519(&peer_sk, &x25519_pubkey(&sk)))));
    assert_ne!(shared.value, words(&sk), "the node key crossed");
    assert_ne!(shared.value, words(&TEST_KEY), "the seed crossed");
    assert_eq!(h.client().node_dh(words(&BASEPOINT)).unwrap(), Out::ok(words(&x25519_pubkey(&sk))));
    assert_eq!(HOOK_CALLS.load(Ordering::SeqCst), 2);
    assert!(denials().is_empty());
    assert!(h.client().link_dh(peer_words()).is_err(), "a link key crossed a masked capability");
    assert!(h.client().companion_pk().is_err(), "an op outside the mask was served");
    assert_eq!(HOOK_CALLS.load(Ordering::SeqCst), 2, "a refused op reached the sector");
    assert_eq!(denials(), vec![(ENDPOINT_CODE, MISSING_PERMS); 2], "each refusal is recorded");
}

/// `node_dh`'s answer for the one service the harness runs, as the public half of its key, with `chain` as the boot's measured chain.
fn node_public(chain: crate::link_key::MeasuredChain) -> Out<[u64; 4]> {
    seed_ready();
    crate::link_key::set_measured_chain(chain);
    Holder::new(CapPerms::READ, NODE_DH_OPS).client().node_dh(words(&BASEPOINT)).unwrap()
}

fn kernel_event(byte: u8) -> azos_crypto::dice::MeasureEvent {
    azos_crypto::dice::MeasureEvent { stage: 1, digest: [byte; 32], how: 0 }
}

fn kernel_a(seed: &[u8; 32]) -> Option<azos_crypto::dice::Cdi> {
    azos_crypto::dice::chain_replay(&[kernel_event(0xa0)], seed)
}

fn kernel_b(seed: &[u8; 32]) -> Option<azos_crypto::dice::Cdi> {
    azos_crypto::dice::chain_replay(&[kernel_event(0xb0)], seed)
}

const CAPS_PINNING_X: &[u8] = b"[peer.companion]\nnoise_pk = \"x\"\n";
const CAPS_PINNING_Y: &[u8] = b"[peer.companion]\nnoise_pk = \"y\"\n";

fn topology_event(caps: &[u8]) -> azos_crypto::dice::MeasureEvent {
    azos_crypto::dice::MeasureEvent { stage: 3, digest: azos_crypto::sha256::sha256(caps), how: 0 }
}

fn caps_pinning_x(seed: &[u8; 32]) -> Option<azos_crypto::dice::Cdi> {
    azos_crypto::dice::chain_replay(&[kernel_event(0xa0), topology_event(CAPS_PINNING_X)], seed)
}

fn caps_pinning_y(seed: &[u8; 32]) -> Option<azos_crypto::dice::Cdi> {
    azos_crypto::dice::chain_replay(&[kernel_event(0xa0), topology_event(CAPS_PINNING_Y)], seed)
}

/// **The pinned key is the link identity, the same under any kernel measurement; the measured chain does move.**
/// Two boots of different kernels give the caller one `node_dh` key, the stage-free one, while the attestation
/// and sealing keys of their chains differ.
///
/// **Canary.** Derive the key in `Server::node_dh` from the chain's CDI again: the equalities are red.
#[test]
fn node_key_ignores_the_kernel() {
    use azos_crypto::dice::ChainRole::{Attestation, Sealing};
    let _g = serial();
    let (under_a, under_b) = (node_public(kernel_a), node_public(kernel_b));
    let label = crate::link_key::package_service_label(&OWNER_A, NODE_SVC);
    let pinned = azos_crypto::dice::node_static_key(&use_key(Use::Dice), &label).unwrap();
    assert_eq!(under_a, Out::ok(words(&x25519_pubkey(&pinned))), "the key is not the stage-free link identity");
    assert_eq!(under_a, under_b, "another kernel measurement re-keyed the node, so every pin breaks");
    let (a, b) = (kernel_a(&TEST_KEY).unwrap(), kernel_b(&TEST_KEY).unwrap());
    for role in [Attestation, Sealing] {
        assert_ne!(a.key_for(role, &label), b.key_for(role, &label), "{role:?} does not follow the measurement");
        assert_ne!(a.key_for(role, &label), Some(pinned), "{role:?} equals the link key");
    }
    assert_ne!(a.key_for(Attestation, &label), a.key_for(Sealing, &label), "two roles share a label");
}

/// **The pins in `CAPS.TOM` cannot key the node that holds them.** The topology stage hashes that file, so two
/// boots whose files differ only in a pin have different chains and the same node key: no hash cycle.
///
/// **Canary.** Feed the topology stage into the node key: the first assertion is red.
#[test]
fn pins_cannot_key_node() {
    let _g = serial();
    let (with_x, with_y) = (node_public(caps_pinning_x), node_public(caps_pinning_y));
    assert_eq!(with_x, with_y, "a pin changed the key that pins are made of");
    let label = crate::link_key::package_service_label(&OWNER_A, NODE_SVC);
    let (x, y) = (caps_pinning_x(&TEST_KEY).unwrap(), caps_pinning_y(&TEST_KEY).unwrap());
    assert_ne!(x.as_bytes(), y.as_bytes(), "the chain ignores the topology");
    assert_ne!(x.key_for(azos_crypto::dice::ChainRole::Attestation, &label), y.key_for(azos_crypto::dice::ChainRole::Attestation, &label));
}

/// **`node_dh` answers only while the boot's measured chain is complete.** No chain source and a source that lost a
/// stage are `NOT_READY`; the complete chain answers.
///
/// **Canary.** Ignore the chain in `Server::node_dh`: the first two assertions are red.
#[test]
fn node_dh_needs_a_chain() {
    fn lost_stage(_: &[u8; 32]) -> Option<azos_crypto::dice::Cdi> {
        None
    }
    let _g = serial();
    crate::link_key::set_link_key_read_hook(ok_hook);
    let h = Holder::new(CapPerms::READ, NODE_DH_OPS);
    assert_eq!(h.client().node_dh(peer_words()).unwrap(), Out::err(outcome::NOT_READY), "no chain source still gave a key");
    crate::link_key::set_measured_chain(lost_stage);
    assert_eq!(h.client().node_dh(peer_words()).unwrap(), Out::err(outcome::NOT_READY), "an incomplete chain still gave a key");
    crate::link_key::set_measured_chain(kernel_a);
    assert!(h.client().node_dh(peer_words()).unwrap().is_ok());
}

/// **No right, no identity or a low-order peer: nothing is computed.** No
/// `READ` is refused before the seed is read; no Domain, an unmeasured Domain,
/// no seed and no hook are `NOT_READY`; a low-order point is `BAD_ARGUMENT`, not
/// the all-zero secret.
///
/// **Canary.** Call `x25519` instead of `x25519_checked` in `Server::node_dh`:
/// the low-order point is answered. Skip the `allows` check, or check `WRITE`:
/// the first loop is red. Treat a zero measurement as one: the unmeasured
/// Domain is answered.
#[test]
fn node_dh_refusals() {
    let _g = serial();
    HOOK_CALLS.store(0, Ordering::SeqCst);
    let mut doms = Doms::default();
    seed_ready();
    let (t, unmeasured) = (doms.task_in_domain(NODE_SVC_V1), doms.task_in_domain([0; 32]));
    let peer = peer_words();
    for rights in [CapPerms::NONE, CapPerms::WRITE, CapPerms::EXEC, CapPerms::WRITE.union(CapPerms::EXEC)] {
        assert_eq!(node_server(t, rights).node_dh(peer), Out::err(outcome::DENIED), "{rights:?}");
    }
    assert_eq!(HOOK_CALLS.load(Ordering::SeqCst), 0);
    assert_eq!(node_server(fresh_tid(), CapPerms::READ).node_dh(peer), Out::err(outcome::NOT_READY), "no Domain");
    assert_eq!(node_server(unmeasured, CapPerms::READ).node_dh(peer), Out::err(outcome::NOT_READY), "unmeasured");
    let mut one = [0u8; 32];
    one[0] = 1;
    for low in [[0u8; 32], one] {
        assert_eq!(node_server(t, CapPerms::READ).node_dh(words(&low)), Out::err(outcome::BAD_ARGUMENT));
    }
    crate::link_key::set_link_key_read_hook(absent_hook);
    assert_eq!(node_server(t, CapPerms::READ).node_dh(peer), Out::err(outcome::NOT_READY), "no seed");
    crate::link_key::__link_key_read_hook_clear_for_tests();
    assert_eq!(node_server(t, CapPerms::READ).node_dh(peer), Out::err(outcome::NOT_READY), "no hook");
}

/// **Each service has its own oracle, the same one at every call.** Two
/// Domains of different services on one board get two DHs for the same peer: a
/// holder of `linkkey` reaches only its own service's key.
///
/// **Canary.** Derive from a constant label instead of the caller's service:
/// the two answers are equal.
#[test]
fn node_dh_per_service_key() {
    let _g = serial();
    let mut doms = Doms::default();
    seed_ready();
    let (ta, tb) = (doms.task_in_domain(NODE_SVC_V1), doms.task_in_domain(NODE_OTHER));
    let peer = peer_words();
    let (a, b) = (node_server(ta, CapPerms::READ).node_dh(peer), node_server(tb, CapPerms::READ).node_dh(peer));
    assert!(a.is_ok() && b.is_ok());
    assert_ne!(a.value, b.value, "two services shared a node key");
    assert_eq!(node_server(ta, CapPerms::READ).node_dh(peer), a, "not stable across calls");
    crate::link_key::__link_key_read_hook_clear_for_tests();
}

/// **A service keeps its node key when its image changes.** Two digests bound
/// to the row of one service answer the same DH, and it is the DH of the key of
/// the service's name.
///
/// **Canary.** `node-key-by-image-canary` derives from the image digest: the
/// two versions get two keys and the first assertion is red.
#[test]
fn node_key_stable_across_versions() {
    let _g = serial();
    let mut doms = Doms::default();
    seed_ready();
    let (v1, v2) = (doms.task_in_domain(NODE_SVC_V1), doms.task_in_domain(NODE_SVC_V2));
    let peer = peer_words();
    let (a, b) = (node_server(v1, CapPerms::READ).node_dh(peer), node_server(v2, CapPerms::READ).node_dh(peer));
    assert!(a.is_ok(), "{a:?}");
    assert_eq!(a, b, "a new version of a service got another node key");
    let sk = node_key_of_svc();
    assert_eq!(a, Out::ok(words(&x25519(&[0x5c; 32], &x25519_pubkey(&sk)))), "not the key of the service's name");
    crate::link_key::__link_key_read_hook_clear_for_tests();
}

/// **A shipped image keys by its row name**, the bytes of the name and not a hash of
/// it: the label every pinned `noise_pk` of a shipped service was computed from.
///
/// Mutations that turn it red: a shipped image labelled by its digest, or hashed
/// with an owner as a package's is.
#[test]
fn shipped_image_keyed_by_row() {
    let _g = serial();
    let mut doms = Doms::default();
    seed_ready();
    let name = "UHELLO.ELF";
    let digest = azos_caps::seccomp::digest_named(name.as_bytes()).expect("a shipped image in the table");
    let t = doms.task_in_domain(digest);
    let sk = azos_crypto::dice::node_static_key(&use_key(Use::Dice), name.as_bytes()).unwrap();
    assert_eq!(
        node_server(t, CapPerms::READ).node_dh(peer_words()),
        Out::ok(words(&x25519(&[0x5c; 32], &x25519_pubkey(&sk)))),
        "not the key of the row name"
    );
    crate::link_key::__link_key_read_hook_clear_for_tests();
}

/// **A row name a package gave up is another service under another owner.**
/// The same row name carried by a package of another signer or name gets
/// another node key, so it inherits no trusted pin.
///
/// **Canary.** Derive packaged labels from the row name alone: the keys are
/// equal and the assertion is red.
#[test]
fn package_row_under_other_owner() {
    let _g = serial();
    let mut doms = Doms::default();
    seed_ready();
    let (own, foreign) = (doms.task_in_domain(NODE_SVC_V1), doms.task_in_domain(NODE_SVC_FOREIGN));
    let peer = peer_words();
    let (a, b) = (node_server(own, CapPerms::READ).node_dh(peer), node_server(foreign, CapPerms::READ).node_dh(peer));
    assert!(a.is_ok() && b.is_ok());
    assert_ne!(a.value, b.value, "another owner inherited the node key of a row name");
    crate::link_key::__link_key_read_hook_clear_for_tests();
}

/// A digest neither the build's table nor the applied packages bind.
const UNBOUND: [u8; 32] = [0xD4; 32];

/// **An image no row is bound to is refused, and the seed is not read.** The
/// Domain is measured, but its digest is in neither the build's table nor an
/// applied package's.
///
/// **Canary.** Derive the key from the digest when no row is bound: the
/// refusal reads OK. Move the lookup after the seed read: the hook counts one.
#[test]
fn image_without_row_refused() {
    let _g = serial();
    HOOK_CALLS.store(0, Ordering::SeqCst);
    let mut doms = Doms::default();
    seed_ready();
    let t = doms.task_in_domain(UNBOUND);
    assert_eq!(node_server(t, CapPerms::READ).node_dh(peer_words()), Out::err(outcome::DENIED));
    assert_eq!(HOOK_CALLS.load(Ordering::SeqCst), 0, "the sector was read for an image no row names");
    crate::link_key::__link_key_read_hook_clear_for_tests();
}

/// **`NODE_DH_OPS` is the bit of `node_dh` and of no other op.**
#[test]
fn node_dh_ops_bit() {
    let bit = |name: &str| LinkKeyIdl::OPS.iter().find(|o| o.name == name).map(|o| 1u64 << o.op).expect("an op of that name");
    assert_eq!(NODE_DH_OPS, bit("node_dh"));
    assert_eq!(NODE_DH_OPS & (bit("link_dh") | bit("companion_pk")), 0);
    assert!(LinkKeyIdl::OPS.iter().all(|o| o.name != "node_key" && o.op != 2), "the retired op that returned the node key is back");
}

/// **A task made from an image has a node identity once its measurement is
/// recorded, and a different service has a different one.** A Domain that never
/// had a measurement recorded answers `NOT_READY`.
///
/// **Canary.** `spawn-measure-skip-canary` makes the record a no-op: the
/// `is_ok` assertion reads `NOT_READY`.
#[test]
fn measured_image_gets_node_key() {
    let _g = serial();
    let mut doms = Doms::default();
    seed_ready();
    let (ta, tb) = (doms.task_in_domain([0; 32]), doms.task_in_domain([0; 32]));
    let peer = peer_words();
    assert_eq!(node_server(ta, CapPerms::READ).node_dh(peer), Out::err(outcome::NOT_READY), "an unmeasured Domain");
    crate::link_key::record_image_measurement(ta, NODE_SVC_V1);
    crate::link_key::record_image_measurement(tb, NODE_OTHER);
    let (a, b) = (node_server(ta, CapPerms::READ).node_dh(peer), node_server(tb, CapPerms::READ).node_dh(peer));
    assert!(a.is_ok() && b.is_ok(), "a measured image gets no node key");
    assert_ne!(a.value, b.value, "two services shared a node key");
    crate::link_key::__link_key_read_hook_clear_for_tests();
}

/// **`spawn_path_ex` records the measurement before the child can run.** The
/// path is not hosted here, so this reads its text: the call must come
/// before the release of the child.
///
/// **Canary.** Delete the call from `spawn.rs`: red. What `install_image` records is `exec_marks_nodump_domain`'s.
#[test]
fn spawn_measures_before_release() {
    let src = include_str!("../../../../crates/core/syscall/src/spawn.rs");
    let call = src.find("crate::families::install_image(tid, plan.topology_key, &digest)").expect("spawn_path_ex records the measurement");
    let release = src.find("azos_sched::spawn::spawn_release(child)").expect("spawn_path_ex releases the child");
    assert!(call < release, "the measurement is recorded after the child is released");
}
