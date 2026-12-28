// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::{CapSpec, MaybeStr};
#[cfg(feature = "profile-actuation")]
use azos_topology::Topology;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::cap::{targets, Cap, CapError};
use crate::cap_store;

/// First TID this counter hands out. Below it are the TIDs of
/// `cap_seed.rs`'s own test counter (compiled in by the `#[path]` mount
/// above, 5..22, asserted there), so a bridge test and a `cap_seed` test
/// never share a slot's table.
const FIRST_TID: u32 = 22;

static NEXT_ID: AtomicU32 = AtomicU32::new(FIRST_TID);

/// Hand out a fresh, never-reused TID bound to its own task-pool slot in
/// the `azos_sched` shim — mirrors `tests/host/cap-tests`' `fresh_task`.
/// `pub(crate)` so `sensor_endpoint_tests` uses this ONE counter.
///
/// Sharing is the requirement, not a convenience: both suites mint into
/// the same shim task pool, keyed by `tid == slot`, so two counters would
/// hand out the same slot to two tests and make each one's table depend on
/// whether the other ran first. See [`FIRST_TID`] for the counter that
/// cannot share this one.
pub(crate) fn fresh_tid() -> u32 {
    let tid = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let slot = tid as usize;
    assert!(
        slot < azos_sched::task::MAX_TASKS,
        "cap-seed bridge suite has outgrown the task pool"
    );
    azos_sched::shim_bind(tid, slot);
    tid
}

#[cfg(feature = "ipc-endpoint-canary")]
#[test]
fn abichild_entropy_authority() {
    use crate::cap_seed::{seed_one_cap_ops, SeedOutcome};
    use crate::endpoint::{endpoint_dest_for, host_key};
    use azos_devif::{key::ENTROPY, EntropyIdl};

    let _guard = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let topo = azos_topology::default_minimal();
    let row = topo.find_task(&MaybeStr::from_bytes(b"ABICHILD.ELF"));
    if !azos_limits::USERSPACE_ABICHILD { assert!(row.is_none()); return; }
    let row = row.unwrap();
    let mut grants = topo.caps_of(row).iter().filter(|cap| cap.target.as_bytes() == b"entropy");
    let grant = grants.next().expect("ABICHILD needs an Entropy grant for rekey");
    assert!(grants.next().is_none());
    assert_eq!((grant.kind, grant.grant_perms()), (CapKind::Endpoint, CapPerms::READ));

    let child = fresh_tid();
    let SeedOutcome::Minted(handle) = seed_one_cap_ops(child, grant.kind, grant.grant_perms(), grant.target.as_str(), grant.ops)
        else { panic!("failed to mint the child's Entropy grant") };
    let owner = endpoint_dest_for(child, handle.to_word()).expect("read-only hosted endpoint accepts calls");
    assert_eq!(host_key(owner), Some(ENTROPY));
    cap_store::with_table(child, |t| {
        assert!(crate::endpoint::table_holds_host_badge_right(t, ENTROPY, 0, CapPerms::READ));
        assert_ne!(t.hosted_op_mask(handle) & (1 << EntropyIdl::OP_DRAW), 0, "draw must be allowed");
    }).unwrap();

    let other = topo.find_task(&MaybeStr::from_bytes(b"UHELLO.ELF")).unwrap();
    assert!(topo.caps_of(other).is_empty());
    assert!(endpoint_dest_for(fresh_tid(), handle.to_word()).is_err(),
            "the same handle must be refused in the ungranted child's table");
}

/// **The input server derives its warrants from its one grant.** The row's
/// grant (`READ|WRITE` + `transfer`) mints as one capability: it claims the
/// endpoint, and a badged copy with the call right and the right to be lent
/// can be derived from it (`ENDPOINT_DERIVE`); the copy carries the warrant
/// badge and can be revoked without losing the source. A grant that is only
/// the serving half cannot be derived from.
///
/// **Canary.** Make `CapSpec::grant_perms` ignore `transfer`: the grant has
/// no `DUP` and the derive is refused (red here; the row test pins
/// `INPUT_SERVE.transfer`).
#[test]
fn the_input_servers_grant_can_derive_warrants() {
    let tid = fresh_tid();
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let spec = CapSpec {
        kind: CapKind::Endpoint,
        perms: CapPerms::READ.union(CapPerms::WRITE),
        target: MaybeStr::from_bytes(b"endpoint.input"),
        transfer: true, actuator: false, ops: 0,
    };
    let src = crate::cap_seed::seed_one_cap(tid, CapKind::Endpoint, spec.grant_perms(), "endpoint.input")
        .expect("the server's grant mints");
    let lent = CapPerms::WRITE.union(CapPerms::DELEGATE);
    let badge = azos_devif::input::warrant_badge(1);
    let w = cap_store::mint_badged(tid, src, badge, lent).expect("a warrant derives from the grant");
    let (perms, got) = cap_store::with_table(tid, |t| (t.peek_raw(w).map(|p| p.1), t.ext_of(w).map(|e| e.badge))).unwrap();
    assert_eq!(perms, Some(lent), "the call right and the right to lend it, nothing else");
    assert_eq!(got, Some(badge));
    // Revoking what was lent through the warrant keeps the warrant's source.
    assert!(cap_store::revoke_derived(tid, w).is_ok());
    assert!(cap_store::mint_badged(tid, src, azos_devif::input::warrant_badge(2), lent).is_ok());
    // The serving half alone is no source.
    let tid2 = fresh_tid();
    crate::endpoint::__endpoint_reset_for_tests();
    let serve_only = crate::cap_seed::seed_one_cap(tid2, CapKind::Endpoint, CapPerms::READ, "endpoint.input").unwrap();
    assert!(cap_store::mint_badged(tid2, serve_only, badge, CapPerms::WRITE).is_err());
}

/// A decl with GPIO/I2C/PWM device endpoints and a Motor grant produces
/// exactly those minted caps -- the part A requirement, end to end:
/// `Topology` decl -> bridge -> `cap_store` sees the right badge under
/// each interface's own op classes.
// `motor` is a profile word; without `profile-actuation`
// the parser refuses it and no Motor cap mints -- this test is profile-only.
#[cfg(feature = "profile-actuation")]
#[test]
fn a_decl_with_gpio_i2c_pwm_motor_grants_produces_exactly_those_mints() {
    let mut topo = Topology::empty();
    topo.push_task(
        MaybeStr::from_bytes(b"probe"),
        MaybeStr::from_bytes(b"any"),
        0,
        &[
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::RW,
                target: MaybeStr::from_bytes(b"gpio.9"),
                transfer: false, actuator: false, ops: 0,
            },
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(b"i2c.1.0x76"),
                transfer: false, actuator: false, ops: 0,
            },
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::WRITE,
                target: MaybeStr::from_bytes(b"pwm.3"),
                transfer: false, actuator: false, ops: 0,
            },
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::RW,
                target: MaybeStr::from_bytes(b"motor.1"),
                transfer: false, actuator: false, ops: 0,
            },
        ],
    )
    .unwrap();
    let task = topo.find_task(&MaybeStr::from_bytes(b"probe")).unwrap();
    let tid = fresh_tid();
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();

    let mut minted = Vec::new();
    for cap in topo.caps_of(task) {
        let handle = crate::cap_seed::seed_one_cap(tid, cap.kind, cap.perms, cap.target.as_str())
            .unwrap_or_else(|| panic!("expected a typed minter for {:?}", cap.kind));
        minted.push((cap.kind, cap.target.as_str().to_string(), handle));
    }
    assert_eq!(minted.len(), 4, "exactly the four declared grants, no more, no less");

    let holds = |key: u16, badge: u32, need: CapPerms| {
        cap_store::with_table(tid, |t| crate::endpoint::table_holds_host_badge_right(t, key, badge, need)).unwrap()
    };
    use azos_devif::{i2c, key};
    for (kind, target, _handle) in minted {
        match (kind, target.as_str()) {
            (CapKind::Endpoint, "gpio.9") => assert!(holds(key::GPIO, 9, CapPerms::RW)),
            (CapKind::Endpoint, "i2c.1.0x76") => {
                assert!(holds(key::I2C, i2c::badge(1, 0x76), CapPerms::READ));
                assert!(!holds(key::I2C, i2c::badge(1, 0x76), CapPerms::WRITE));
            }
            (CapKind::Endpoint, "pwm.3") => assert!(holds(key::PWM, 3, CapPerms::WRITE)),
            (CapKind::Endpoint, "motor.1") => assert!(holds(key::MOTOR, 1, CapPerms::WRITE)),
            other => panic!("unexpected grant in this decl: {:?}", other),
        }
    }
}

/// Kinds with no typed minter yet (`Irq`) or a target that does not parse
/// under its kind's convention are skipped (`None`), not guessed at or
/// panicked on.
///
/// The sensor endpoint's negative cases are in `sensor_endpoint_tests`
/// and in the malformed targets below.
/// **A wheel outside the drivetrain mints nothing.** Ids 2
/// and 3 are real slots in `azos_robot`'s four-motor table, and a minted
/// `motor.2` would be authority over that slot. The two wheels still mint,
/// in the same table.
// the `motor` endpoint is a profile target; without
// `profile-actuation` the parser refuses it and no wheel mints -- this
// test is profile-only.
#[cfg(feature = "profile-actuation")]
#[test]
fn a_motor_id_outside_the_drivetrain_is_not_minted() {
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let tid = fresh_tid();
    for target in ["motor.2", "motor.3", "motor.4", "motor.4294967295"] {
        assert!(
            crate::cap_seed::seed_one_cap(tid, CapKind::Endpoint, CapPerms::RW, target).is_none(),
            "{target}"
        );
    }
    assert_eq!(cap_store::occupied(tid), 0, "and nothing was written to the table");
    assert!(crate::cap_seed::seed_one_cap(tid, CapKind::Endpoint, CapPerms::RW, "motor.0").is_some());
    assert!(crate::cap_seed::seed_one_cap(tid, CapKind::Endpoint, CapPerms::RW, "motor.1").is_some());
}

#[test]
fn unminted_kinds_and_unparseable_targets_are_skipped() {
    let tid = fresh_tid();
    assert!(crate::cap_seed::seed_one_cap(tid, CapKind::Endpoint, CapPerms::READ, "sensor.imu")
        .is_none());
    // `Cap<Irq>` HAS a minter now; line 0 is the one
    // it refuses (SBI/M-mode reserved), so that is the "skipped" case here.
    assert!(crate::cap_seed::seed_one_cap(tid, CapKind::Device, CapPerms::READ, "irq.0").is_none());
    assert!(crate::cap_seed::seed_one_cap(tid, CapKind::Endpoint, CapPerms::RW, "motor.left")
        .is_none());
    // A queue is created by its owner, never granted by a row.
    assert!(
        crate::cap_seed::seed_one_cap(tid, CapKind::Queue, CapPerms::RW, "7")
            .is_none()
    );
}

/// A `nicq.eth<N>.<queue>` row mints a `Cap<NicQueue>` whose resource is
/// the interface (`eth1` is index 2) and the queue, with exactly
/// `READ|WRITE`; an interface past Kconfig `NET_MAX_INTERFACES`, a spelling
/// that is not `eth<N>.<queue>`, a leading zero and any other rights are
/// refused. **Discriminates**: drop the `nicq.` arm of `device_seed` and
/// the first assertion fails (no minter); drop the rights check and the
/// `READ`-only row mints.
/// Mutant `nicq-eth-names-reversed`.
// covers: CONFIG_NET_NICQ_ETH_NAMES test
#[test]
fn a_nic_queue_row_mints_its_interface_and_queue_and_nothing_else() {
    let tid = fresh_tid();
    if !azos_limits::NET_NICQ_ETH_NAMES {
        assert!(crate::cap_seed::seed_one_cap(tid, CapKind::Device, CapPerms::RW, "nicq.eth1.0").is_none(), "this level takes no order");
        return;
    }
    let filter = 1u64 << azos_abi::registry::op_class::queue::FILTER_STEER;
    let ops = 1 << azos_abi::invoke::CLASS_DRIVER | filter;
    let crate::cap_seed::SeedOutcome::Minted(h) = crate::cap_seed::seed_one_cap_ops(tid, CapKind::Device, CapPerms::RW, "nicq.eth1.0", ops) else {
        panic!("eth1 queue 0 mints");
    };
    use azos_abi::invoke::{op, QUEUE_NICQ_ATTACH, QUEUE_NICQ_FILTER};
    let resolve = |op| cap_store::with_table(tid, |t| t.get_op(Cap::<targets::NicQueue>::from_raw(h), CapPerms::RW, op)).expect("a table");
    assert_eq!(resolve(QUEUE_NICQ_ATTACH), Ok(azos_abi::nic_queue::resource(2, 0)));
    assert_eq!(resolve(QUEUE_NICQ_FILTER), Ok(azos_abi::nic_queue::resource(2, 0)), "the row names the filter");
    let promisc = op(azos_abi::cap::CapKind::Queue, azos_abi::registry::op_class::queue::PROMISC, 8);
    assert!(resolve(promisc).is_err(), "and nothing wider");
    let last = azos_limits::NET_MAX_INTERFACES - 1;
    let past = format!("nicq.eth{}.0", last + 1);
    assert!(crate::cap_seed::seed_one_cap(tid, CapKind::Device, CapPerms::RW, &past).is_none(), "past NET_MAX_INTERFACES");
    assert!(crate::cap_seed::seed_one_cap(tid, CapKind::Device, CapPerms::RW, &format!("nicq.eth{last}.0")).is_some(), "the last interface");
    for bad in ["nicq.eth1", "nicq.wlan0.0", "nicq.eth01.0", "nicq.eth1.00", "nicq.eth1.-1", "nicq.eth1.256", "nicq..0"] {
        assert!(crate::cap_seed::seed_one_cap(tid, CapKind::Device, CapPerms::RW, bad).is_none(), "{bad}");
    }
    assert!(crate::cap_seed::seed_one_cap(tid, CapKind::Device, CapPerms::READ, "nicq.eth1.0").is_none(), "READ alone takes no queue");
    assert!(crate::cap_seed::seed_one_cap(tid, CapKind::Device, CapPerms::RW.union(CapPerms::DUP), "nicq.eth1.0").is_none(), "no DUP");
}

/// A row names a NIC by where it sits, whatever number it came up with; the queue is what follows the last dot. No NIC there, no grant.
#[test]
fn nic_place_names_its_interface() {
    crate::cap_seed::set_nic_by_place(|nic| (nic == "pci@1c.0/00.0").then_some(3));
    // Interface 3 has had five NICs before this one.
    crate::cap_seed::set_nic_generation(|ifindex| if ifindex == 3 { 5 } else { 0 });
    let tid = fresh_tid();
    let seed = |target: &str, perms| crate::cap_seed::seed_one_cap(tid, CapKind::Device, perms, target);
    let h = seed("nicq.pci@1c.0/00.0.0", CapPerms::RW).expect("the NIC at 1c.0/00.0 mints");
    let attach = |t: &crate::cap::CapTable| t.get_op(Cap::<targets::NicQueue>::from_raw(h), CapPerms::RW, azos_abi::invoke::QUEUE_NICQ_ATTACH);
    let of_this_nic = azos_abi::nic_queue::at_generation(azos_abi::nic_queue::resource(3, 0), 5);
    assert_eq!(cap_store::with_table(tid, attach), Some(Ok(of_this_nic)));
    assert!(seed("nicq.pci@1d.0.0", CapPerms::RW).is_none(), "no NIC there");
    assert!(seed("nicq.pci@1c.0/00.0", CapPerms::RW).is_none(), "no queue: the last dot is the path's");
    assert!(seed("nicq.pci@1c.0/00.0.0", CapPerms::READ).is_none());
}

/// Kconfig `NET_NICQ_ETH_NAMES` off: `eth<N>`, which follows the order the NICs came up in, names nothing.
/// Canary `nicq-eth-always-canary`.
#[test]
fn eth_names_follow_kconfig() {
    assert_eq!(crate::cap_seed::nic_ifindex("eth1", true), Some(2));
    assert_eq!(crate::cap_seed::nic_ifindex("eth1", false), None);
}

/// The negative half of part B's validation requirement: without
/// seeding, the exact lookup the typed syscall handlers perform
/// (`Cap::from_raw` → `cap_store::get`) reports `Stale`, matching
/// `CapStale` at the syscall boundary.
#[test]
fn without_seeding_the_typed_consumer_path_sees_stale() {
    let tid = fresh_tid();
    let forged: Cap<targets::Socket> = Cap::NULL;
    assert_eq!(
        cap_store::get(tid, forged, CapPerms::WRITE),
        Err(CapError::Stale)
    );
}

/// `default_minimal()`'s "autorun" entry (added for the P1 migration —
/// see `crates/core/topology/src/builder.rs`) round-trips through the same
/// bridge call `kernel/src/tasks/loader.rs`'s autorun block makes, and the
/// result satisfies the pair rule the `Motor` interface enforces for every
/// PID op (`WRITE` on both wheels' endpoints).
#[test]
fn default_minimal_autorun_entry_seeds_a_write_satisfying_motor_pair() {
    let topo = azos_topology::default_minimal();
    let task = topo
        .find_task(&MaybeStr::from_bytes(b"autorun"))
        .expect("autorun task declared in default_minimal()");
    let row = topo.tasks().iter().position(|t| t.name == task.name).unwrap();
    let tid = fresh_tid();
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    // The `mmio.<selector>` grant of the canary build names a device of
    // the machine; this host's has it.
    crate::host_machine::machine();

    let mut minted = 0;
    let mut devices = Vec::new();
    for cap in topo.caps_of(task) {
        let outcome = crate::cap_seed::seed_row_cap_ops(tid, row, cap.kind, cap.grant_perms(), cap.target.as_str(), cap.ops);
        let ok = matches!(outcome, crate::cap_seed::SeedOutcome::Minted(_));
        minted += ok as usize;
        let t = cap.target.as_str();
        if cap.kind == CapKind::Device && (t.starts_with("mmio.") || t.starts_with("irq.")) {
            devices.push((t, ok));
        }
    }
    // Every device the target's row names is on this machine, so each mints.
    let want: Vec<_> = crate::canary_device_grants().into_iter().map(|(t, _)| (t, true)).collect();
    assert_eq!(devices, want);
    // The drivetrain is two of these and moves with `profile-actuation`.
    let motors = if crate::AUTORUN_DRIVETRAIN { 2 } else { 0 };
    assert_eq!(
        minted,
        motors + crate::AUTORUN_COMMANDER.len()
            + crate::AUTORUN_IPC_GRANTS
            + usize::from(azos_topology::builder::AUTORUN_NET.is_some())
            + 17
            + if cfg!(feature = "cap-refusal-canary") { 4 } else { 0 }
            + crate::canary_device_grants().len()
            // Kconfig INSPECT: the task view mints; the regions have no
            // minter on the host.
            + azos_limits::INSPECT as usize,
        "driver-registry + 10 sensor types + 1 camera frame + 1 pwm + 1 gpio + 1 i2c + linkkey + entropy, \
             plus pwm.0/gpio.0, the /fat and scratch trees and the target's devices under the canary, plus the \
             2 motors and the commander's grants only under the actuation profile"
    );

    // The primitive the pair rule uses -- proves the seed is locatable by
    // interface and badge, not just "some cap got minted".
    //
    // And the negative half, which is the point of the generic-deployment rule:
    // without the actuation profile the autorun row holds NEITHER wheel,
    // so the pair rule cannot be satisfied by anything this topology
    // declares. A grant that silently came back would flip this.
    let wheel = |t: &crate::cap::CapTable, w: u32| {
        crate::endpoint::table_holds_host_badge_right(t, azos_devif::key::MOTOR, w, CapPerms::WRITE)
    };
    let holds_either = cap_store::with_table(tid, |t| wheel(t, 0) || wheel(t, 1));
    let pair_ok = cap_store::with_table(tid, |t| wheel(t, 0) && wheel(t, 1));
    if crate::AUTORUN_DRIVETRAIN {
        assert_eq!(pair_ok, Some(true), "the actuation profile declares both wheels");
    } else {
        assert_eq!(holds_either, Some(false),
            "a generic deployment holds no motor capability at all");
    }
}

/// The pair rule, end to end from a declaration: a task declaring BOTH
/// wheels holds `WRITE` on both endpoints; a task declaring one wheel holds
/// `WRITE` on one only, so the `Motor` interface's pair-wide ops
/// (`motor_host.rs`, tested against the real server in `tests/host/syscall-tests`)
/// are refused to it. topology decl -> cap_seed -> the table the server
/// asks.
///
/// The negative half declares one wheel only. That is not a hypothetical
/// shape: `default_minimal()` is a development default and the production
/// path parses a signed `CAPS.TOML`, which can name `motor.0` alone.
// the `motor` endpoint is a profile target; without
// `profile-actuation` the parser refuses it -- this test is profile-only.
#[cfg(feature = "profile-actuation")]
#[test]
fn topology_seeded_endpoints_satisfy_the_pair_rule_only_when_both_wheels_are_declared() {
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let both = [
        CapSpec { kind: CapKind::Endpoint, perms: CapPerms::RW, target: MaybeStr::from_bytes(b"motor.0"), transfer: false, actuator: false, ops: 0 },
        CapSpec { kind: CapKind::Endpoint, perms: CapPerms::RW, target: MaybeStr::from_bytes(b"motor.1"), transfer: false, actuator: false, ops: 0 },
    ];
    let tids = [fresh_tid(), fresh_tid()];
    for (tid, caps) in [(tids[0], &both[..]), (tids[1], &both[..1])] {
        for cap in caps {
            assert!(crate::cap_seed::seed_one_cap(tid, cap.kind, cap.perms, cap.target.as_str()).is_some());
        }
    }
    let pair = |tid: u32| {
        cap_store::with_table(tid, |t| {
            (0..2).all(|w| {
                crate::endpoint::table_holds_host_badge_right(t, azos_devif::key::MOTOR, w, CapPerms::WRITE)
            })
        })
    };
    assert_eq!(pair(tids[0]), Some(true), "both wheels declared: the pair rule is satisfied");
    assert_eq!(pair(tids[1]), Some(false), "one wheel declared: driving the shared drivetrain must be refused");
}

/// A row's mint refused for want of room is not a decision of the topology. The spawn that meets it
/// must stop, not release the child with less than its row declares. `seed_with_room_check` is what
/// tells the two refusals apart: a decline leaves the table with room, a full table does not.
///
/// **Canary** `seed-room-ignored-canary`: every refusal is a plain one, so the full table is read as
/// a decline and the spawn would go on.
#[test]
fn room_refusal_differs_from_decline() {
    use crate::cap_seed::{seed_one_cap_outcome, seed_with_room_check, SeedOutcome, Seeding};

    let _guard = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let tid = fresh_tid();
    let declined = seed_with_room_check(tid, || seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::WRITE, "pwm.left"));
    assert_eq!(declined, Seeding::Outcome(SeedOutcome::Refused), "an unparseable target is a decline");
    let minted = seed_with_room_check(tid, || seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::WRITE, "pwm.0"));
    assert!(matches!(minted, Seeding::Outcome(SeedOutcome::Minted(_))), "{minted:?}");

    while cap_store::grant::<targets::Port>(tid, CapPerms::READ, 0).is_some() {}
    let full = seed_with_room_check(tid, || seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::WRITE, "pwm.1"));
    assert_eq!(full, Seeding::NoRoom, "a full table is no decline");
    let still_declined =
        seed_with_room_check(tid, || seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::WRITE, "pwm.left"));
    assert_eq!(still_declined, Seeding::NoRoom, "with no room left every refusal is for want of room");
}

/// **A grant of a row's Domain by name mints nothing at seeding.** The service asks for each victim when it needs
/// it (`CAP_INFO_VICTIM`): a row not running yet, or restarted, is no refusal, and no other kind of Domain grant
/// follows the name. The view `tasks` still seeds.
///
/// **Mutation.** Mint (or refuse) at seeding: the first assertion goes red.
#[test]
fn victim_grant_seeds_nothing() {
    use crate::cap_seed::{seed_one_cap_outcome as seed, SeedOutcome};
    let _guard = crate::harness::serial();
    let tid = fresh_tid();
    assert_eq!(seed(tid, CapKind::Domain, CapPerms::RW, "victim.VICTIM.ELF"), SeedOutcome::NoMinter);
    assert_eq!(seed(tid, CapKind::Domain, CapPerms::RW, "victim."), SeedOutcome::NoMinter);
    assert_eq!(seed(tid, CapKind::Domain, CapPerms::RW, "tasks"), SeedOutcome::Refused, "the view is READ alone");
    assert!(matches!(seed(tid, CapKind::Domain, CapPerms::READ, "tasks"), SeedOutcome::Minted(_)));
}
