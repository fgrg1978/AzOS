// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The right is checked first, on the calling image. No installed [`FamilyOps`] answers `Unsupported` after that. This crate cannot name the shell.
//! [`creation_gate`] is the check before an endpoint, a port, or a memobj: the caller and up to `WALK_MAX` ancestors. A parent's limit holds. Refusal is `Denied`.

use azos_abi::cap::CapPerms;
use azos_abi::error::Status;
use azos_abi::families::*;
use azos_sched::domain::{self, Create, Limits};
use azos_devif::families::{BEHAVIOR_LAYERS, KEY_MAX, KEY_WORDS, VALUE_MAX, VALUE_WORDS};
use azos_devif::{outcome, Out, StopTaken};
use azos_sync::SpinLock;

use crate::khost::Caller;

/// The family operations, implemented by the kernel over the console's code.
/// Each answers as the syscall does: 0 or a value, or a negative `Status` code. The
/// capability has been checked before any of these runs.
pub trait FamilyOps: Sync {
    /// `FLIGHT_OP_ARM` / `FLIGHT_OP_DISARM`, whose answer is a `StopTaken`. `Unsupported` without the Robot domain, and to arm a robot that does not fly.
    fn flight(&self, op: u64) -> i64;
    /// `BEHAVIOR_OP_*` on a validated `layer` (0 for the status read).
    fn behavior(&self, op: u64, layer: u64) -> i64;
    /// `config get`: the value of `key` into `out`; its length.
    fn config_get(&self, key: &[u8], out: &mut [u8]) -> i64;
    /// `config set` + apply.
    fn config_set(&self, key: &[u8], val: &[u8]) -> i64;
    /// `OTA_OP_STATUS` (the packed word) / `OTA_OP_ROLLBACK` / `OTA_OP_SWITCH`.
    fn ota(&self, op: u64) -> i64;
}

static FAMILY_OPS: SpinLock<Option<&'static dyn FamilyOps>> = SpinLock::new(None);

/// Install the family operations (kernel boot, `boot/seams.rs`).
pub fn set_family_ops(ops: &'static dyn FamilyOps) {
    *FAMILY_OPS.lock() = Some(ops);
}

/// Back to "nothing installed". Host tests only.
#[cfg(test)]
pub fn __family_ops_clear_for_tests() {
    *FAMILY_OPS.lock() = None;
}

fn family_ops() -> Option<&'static dyn FamilyOps> {
    *FAMILY_OPS.lock()
}

fn refused(e: Status) -> i64 {
    e.to_syscall_ret()
}

/// The outcome an op's family answer means: 0 and positive values are served,
/// `Unsupported` is a build without the domain, `NotFound` an unset key, the rest
/// a failure of the operation.
fn outcome_of(r: i64) -> u32 {
    if r >= 0 {
        outcome::OK
    } else if r == refused(Status::Unsupported) {
        outcome::UNSUPPORTED
    } else if r == refused(Status::NotFound) {
        outcome::NO_RESOURCE
    } else if r == refused(Status::Invalid) {
        outcome::BAD_ARGUMENT
    } else if r == refused(Status::Denied) {
        outcome::REFUSED
    } else {
        outcome::FAULT
    }
}

/// The class check of every op: `Ok`, or the refusal answer (recorded, and
/// printed as the console prints it).
fn gate<T: Default>(who: &Caller, class: CapPerms, cmd: &'static str) -> Result<(), Out<T>> {
    if who.allows(class) {
        return Ok(());
    }
    who.deny_cmd(class, cmd);
    Err(Out::err(outcome::DENIED))
}

/// The check of every creation the subtree policy can limit: `Ok`, or the
/// answer of the syscall (`Denied`, recorded) when the calling task's Domain,
/// or an ancestor's `subtree` row, forbids `what`. Call it before the object is
/// made and with no spinlock held (a refusal is recorded durably).
pub fn creation_gate(what: Create) -> Result<(), i64> {
    if cfg!(feature = "subtree-gate-canary") {
        return Ok(());
    }
    let key = azos_sched::idx_for_tid(azos_sched::current_task_tid()).map_or(domain::NONE, azos_sched::task_domain);
    domain::check_create(key, what).map_err(|_| refused(Status::Denied))
}

/// Bind the topology's `[policy.NAME]` rows that name the task row `row` to
/// `key`, the Domain its task runs in: the `scope = "self"` row narrows that
/// Domain, the `scope = "subtree"` row it and every Domain beneath it. No
/// topology, or no row naming `row`, binds nothing (and drops what the Domain's
/// previous image bound).
pub fn install_policy(key: domain::Key, row: &str) {
    bind_rows(key, &[row]);
    take_share(key, row);
}

/// The CPU share of the row named `row`, for a Domain that starts with it.
fn take_share(key: domain::Key, row: &str) {
    share_cpu(row, |weight, max_us, period_us| {
        // A ceiling alone takes a share of the default weight.
        let weight = if weight == 0 && max_us != 0 { domain::cpu_share::DEFAULT_WEIGHT } else { weight };
        domain::set_cpu_weight(key, weight) && domain::set_cpu_max(key, max_us, period_us)
    });
}

/// The CPU share the Domain has, lowered to what the row named `row` declares.
fn keep_share(key: domain::Key, row: &str) {
    share_cpu(row, |weight, max_us, period_us| domain::narrow_share(key, weight, max_us, period_us));
}

/// `set` with the weight, ceiling and period of the row named `row`, 0 for what it does not declare.
fn share_cpu(row: &str, set: impl FnOnce(u32, u32, u32) -> bool) {
    let (weight, max_us, period_us) = task_row(row).map_or((0, 0, 0), |r| (u32::from(r.cpu_weight), r.cpu_max_us, r.cpu_period_us));
    if azos_limits::SCHED_DOMAIN_SHARE && !set(weight, max_us, period_us) {
        azos_records::kwarn!("[SCHED] {}: no CPU share left (Kconfig SCHED_DOMAIN_SHARE_MAX): no weight, no ceiling", row);
    }
}

fn task_row(row: &str) -> Option<&'static azos_topology::TaskSpec<'static>> {
    azos_topology::get()?.tasks().iter().find(|r| r.name.as_bytes() == row.as_bytes())
}

/// Task `tid`, which a spawn just made, is about to run the image that hashes to `digest`, of the row named `row`: its Domain
/// takes the image's measurement and what the row says of a Domain. Called before the image's first instruction, as
/// [`install_autorun`] and [`install_exec`] are.
pub fn install_image(tid: u32, row: &str, digest: &[u8; 32]) {
    install_policy(new_image(tid, digest), row);
}

/// [`install_image`] for the autorun loader. The image has the capabilities of the `autorun` row and the budget of `row`: what
/// either row says of a Domain binds it, and its CPU share is `row`'s, no more than `autorun`'s.
pub fn install_autorun(tid: u32, row: &str, digest: &[u8; 32]) {
    let key = new_image(tid, digest);
    bind_rows(key, &[row, "autorun"]);
    take_share(key, row);
    keep_share(key, "autorun");
}

/// [`install_image`] for a Linux `execve`, whose Domain lives on: it gets no more CPU than it had (`domain::narrow_share`).
pub fn install_exec(tid: u32, row: &str, digest: &[u8; 32]) {
    let key = new_image(tid, digest);
    bind_rows(key, &[row]);
    keep_share(key, row);
}

/// The Domain of `tid` with the measurement of its new image, and no login of the one before.
fn new_image(tid: u32, digest: &[u8; 32]) -> domain::Key {
    crate::keys::drop_in(tid, true);
    crate::link_key::record_image_measurement(tid, *digest);
    azos_sched::tid_domain(tid).unwrap_or(domain::NONE)
}

/// May the Domain `key` exec into the row named `row`? The predictor barrier runs between Domains and an exec keeps its
/// own, so under `PREDICTOR_BARRIER_TRUST` only a spawn starts a row of another trust class.
pub fn exec_keeps_trust(key: domain::Key, row: &str) -> bool {
    !azos_limits::PREDICTOR_BARRIER_TRUST || same_trust(key, row)
}

pub(crate) fn same_trust(key: domain::Key, row: &str) -> bool {
    task_row(row).is_none_or(|r| r.trust_class == domain::trust_of(key))
}

/// What the rows named `rows` say of a Domain, but its CPU share: the stricter answer where they differ, and the trust class of
/// the first.
fn bind_rows(key: domain::Key, rows: &[&str]) {
    let (mut own, mut down) = (Limits::NONE, Limits::NONE);
    if let Some(topo) = azos_topology::get() {
        for p in topo.policies().iter().filter(|p| rows.iter().any(|r| p.domain.as_bytes() == r.as_bytes())) {
            let l = Limits {
                create_endpoints: p.create_endpoints,
                create_ports: p.create_ports,
                memobj_max_pages: p.memobj_max_pages,
            };
            match p.scope {
                azos_topology::PolicyScope::This => own = own.narrow(l),
                azos_topology::PolicyScope::Subtree => down = down.narrow(l),
            }
        }
    }
    domain::set_policy(key, own, down);
    let any = |says: fn(&azos_topology::TaskSpec<'static>) -> bool| rows.iter().any(|r| task_row(r).is_some_and(says));
    // No row unmarks it.
    if any(|r| r.nodump) {
        domain::mark_no_dump(key);
    }
    domain::set_security_boundary(key, any(|r| r.security_boundary));
    domain::set_export_decisions(key, rows.iter().all(|r| task_row(r).is_some_and(|r| r.export_decisions)));
    domain::set_sees_origin(key, rows.iter().all(|r| task_row(r).is_some_and(|r| r.sees_origin)));
    if let Some(r) = rows.iter().find_map(|r| task_row(r)) {
        domain::set_trust(key, r.trust_class);
    }
    if azos_limits::TIME_PROTECTION || azos_limits::PREDICTOR_BARRIER_OPT_IN {
        domain::set_time_protection(key, any(|r| r.time_protection));
    }
}

/// The bytes of NUL-padded little-endian words, up to the first NUL.
fn unpack<'a>(words: &[u64], buf: &'a mut [u8]) -> &'a [u8] {
    for (i, w) in words.iter().enumerate() {
        buf[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    let n = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    &buf[..n]
}

/// The `Flight` interface served for one caller.
pub struct FlightServer(pub Caller);

impl FlightServer {
    fn run(&self, op: u64, cmd: &'static str) -> Result<i64, u32> {
        gate::<()>(&self.0, CapPerms::WRITE, cmd).map_err(|o| o.code)?;
        let ops = family_ops().ok_or(outcome::UNSUPPORTED)?;
        azos_records::kprintln!("[FLIGHT] {} by tid {} (ring 3)", cmd, self.0.tid);
        let r = ops.flight(op);
        if r < 0 { Err(outcome_of(r)) } else { Ok(r) }
    }
}

impl azos_devif::Flight for FlightServer {
    fn arm(&mut self) -> Out<()> {
        self.run(FLIGHT_OP_ARM, "flight arm").map_or_else(Out::err, |_| Out::ok(()))
    }
    fn disarm(&mut self) -> Out<StopTaken> {
        self.run(FLIGHT_OP_DISARM, "flight disarm").map_or_else(Out::err, |r| Out::ok(StopTaken::of(r == StopTaken::Landing as i64)))
    }
}

/// The `Behavior` interface served for one caller.
pub struct BehaviorServer(pub Caller);

impl BehaviorServer {
    fn switch(&self, op: u64, layer: u32, cmd: &'static str) -> Out<()> {
        if let Err(o) = gate(&self.0, CapPerms::WRITE, cmd) {
            return o;
        }
        if !(1..BEHAVIOR_LAYERS).contains(&layer) {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        match family_ops() {
            Some(ops) => Out::new(outcome_of(ops.behavior(op, layer as u64)), ()),
            None => Out::err(outcome::UNSUPPORTED),
        }
    }
}

impl azos_devif::Behavior for BehaviorServer {
    fn enable(&mut self, layer: u32) -> Out<()> {
        self.switch(BEHAVIOR_OP_ENABLE, layer, "behavior enable")
    }
    fn disable(&mut self, layer: u32) -> Out<()> {
        self.switch(BEHAVIOR_OP_DISABLE, layer, "behavior disable")
    }
    fn status(&self) -> Out<u64> {
        if let Err(o) = gate(&self.0, CapPerms::READ, "behavior status") {
            return o;
        }
        match family_ops() {
            Some(ops) => {
                let r = ops.behavior(BEHAVIOR_OP_STATUS, 0);
                if r < 0 { Out::err(outcome_of(r)) } else { Out::ok(r as u64) }
            }
            None => Out::err(outcome::UNSUPPORTED),
        }
    }
}

/// The `Config` interface served for one caller.
pub struct ConfigServer(pub Caller);

impl azos_devif::Config for ConfigServer {
    fn get(&self, key: [u64; KEY_WORDS]) -> Out<[u64; VALUE_WORDS]> {
        if let Err(o) = gate(&self.0, CapPerms::READ, "config get") {
            return o;
        }
        let mut kb = [0u8; KEY_MAX];
        let k = unpack(&key, &mut kb);
        if k.is_empty() {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let Some(ops) = family_ops() else { return Out::err(outcome::UNSUPPORTED) };
        let mut val = [0u8; CONFIG_VAL_MAX as usize];
        let n = ops.config_get(k, &mut val);
        if n < 0 {
            return Out::err(outcome_of(n));
        }
        let n = n as usize;
        if n > VALUE_MAX {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        // Bytes past the value are zero, so the NUL padding is the length.
        let mut bytes = [0u8; VALUE_MAX];
        bytes[..n].copy_from_slice(&val[..n]);
        let mut out = [0u64; VALUE_WORDS];
        for (o, c) in out.iter_mut().zip(bytes.chunks_exact(8)) {
            *o = u64::from_le_bytes(c.try_into().unwrap_or([0; 8]));
        }
        Out::ok(out)
    }

    fn set(&mut self, key: [u64; KEY_WORDS], value: [u64; VALUE_WORDS]) -> Out<()> {
        if let Err(o) = gate(&self.0, CapPerms::WRITE, "config set") {
            return o;
        }
        let mut kb = [0u8; KEY_MAX];
        let k = unpack(&key, &mut kb);
        let mut vb = [0u8; VALUE_MAX];
        let v = unpack(&value, &mut vb);
        if k.is_empty() || v.is_empty() {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let Some(ops) = family_ops() else { return Out::err(outcome::UNSUPPORTED) };
        let r = ops.config_set(k, v);
        if r == 0 {
            azos_records::kprintln!("[CFG] set by tid {} (ring 3)", self.0.tid);
        }
        Out::new(outcome_of(r), ())
    }
}

/// The `Ota` interface served for one caller.
pub struct OtaServer(pub Caller);

impl azos_devif::Ota for OtaServer {
    fn status(&self) -> Out<u64> {
        if let Err(o) = gate(&self.0, CapPerms::READ, "ota status") {
            return o;
        }
        match family_ops() {
            Some(ops) => {
                let r = ops.ota(OTA_OP_STATUS);
                if r < 0 { Out::err(outcome_of(r)) } else { Out::ok(r as u64) }
            }
            None => Out::err(outcome::UNSUPPORTED),
        }
    }

    fn rollback(&mut self) -> Out<u32> {
        if let Err(o) = gate(&self.0, CapPerms::WRITE, "ota rollback") {
            return o;
        }
        match family_ops() {
            Some(ops) => {
                let r = ops.ota(OTA_OP_ROLLBACK);
                if r < 0 { Out::err(outcome_of(r)) } else { Out::ok(r as u32) }
            }
            None => Out::err(outcome::UNSUPPORTED),
        }
    }

    fn switch(&mut self) -> Out<u32> {
        if let Err(o) = gate(&self.0, CapPerms::WRITE, "ota switch") {
            return o;
        }
        match family_ops() {
            Some(ops) => {
                let r = ops.ota(OTA_OP_SWITCH);
                if r >= 0 {
                    Out::ok(r as u32)
                } else if r == refused(Status::Busy) {
                    Out::err(outcome::BUSY)
                } else if r == refused(Status::Again) {
                    Out::err(outcome::NOT_READY)
                } else {
                    Out::err(outcome_of(r))
                }
            }
            None => Out::err(outcome::UNSUPPORTED),
        }
    }
}
