// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::DirRights;
use azos_topology::{default_minimal, MaybeStr};

/// The topology the kernel installs has one writer per motor, and the
/// predicate names the pair when a builder-made topology does not.
/// `parse_caps` applies it to a loaded file; the built-in topology goes
/// through `admission_check`, not the parser.
#[test]
fn the_default_topology_has_one_writer_per_motor() {
    use azos_abi::cap::{CapKind, CapPerms};
    use azos_topology::parser::{motor_write_conflict, MotorWriteConflict};
    use azos_topology::CapSpec;

    let t = default_minimal();
    assert_eq!(motor_write_conflict(&t), None);

    // The FIRST writer is pushed here, not taken from `default_minimal()`.
    // It used to be `autorun`'s `motor.1` grant, which made this test —
    // about a rule of the parser — depend on the default topology being a
    // robot's. Since `profile-actuation` it is not, and the
    // rule still has to hold in both builds, so the test now declares
    // both halves of the conflict itself.
    let mut t = default_minimal();
    t.push_task(
        MaybeStr::from_bytes(b"first_driver"),
        MaybeStr::from_bytes(b"best_effort"),
        0,
        &[CapSpec {
            kind: CapKind::Endpoint,
            perms: CapPerms::RW,
            target: MaybeStr::from_bytes(b"motor.2"),
            transfer: false, actuator: false, ops: 0,
        }],
    )
    .unwrap();
    let autorun = t
        .tasks()
        .iter()
        .position(|task| task.name == MaybeStr::from_bytes(b"first_driver"))
        .expect("the first writer this test just pushed");
    t.push_task(
        MaybeStr::from_bytes(b"second_driver"),
        MaybeStr::from_bytes(b"best_effort"),
        0,
        &[CapSpec {
            kind: CapKind::Endpoint,
            perms: CapPerms::WRITE,
            target: MaybeStr::from_bytes(b"motor.2"),
            transfer: false, actuator: false, ops: 0,
        }],
    )
    .unwrap();
    // Derived, not the literal 3. The index a pushed task lands on moves
    // whenever the default topology gains a row — this test failed once
    // for exactly that reason, reporting a "motor writer conflict" that
    // had nothing to do with motors. `autorun` above was already derived;
    // this half was not.
    let second = t
        .tasks()
        .iter()
        .position(|task| task.name == MaybeStr::from_bytes(b"second_driver"))
        .expect("the task this test just pushed");
    assert_eq!(
        motor_write_conflict(&t),
        Some(MotorWriteConflict { motor_id: 2, first_task: autorun, second_task: second })
    );
}

/// The rule on the path the kernel takes: `state::init_with` runs
/// `admission_check`, not the parser.
#[test]
fn admission_refuses_a_second_writer_on_a_motor() {
    use azos_abi::cap::{CapKind, CapPerms};
    use azos_topology::{AdmissionError, CapSpec};

    let mut t = default_minimal();
    assert_eq!(t.admission_check(), Ok(()));
    // A desktop image holds no motor at all (`desktop-grants-no-motor`),
    // so the second writer is unreachable there: the first is refused.
    if azos_limits::USE_DESKTOP {
        t.push_task(
            MaybeStr::from_bytes(b"first_driver"),
            MaybeStr::from_bytes(b"best_effort"),
            0,
            &[CapSpec { kind: CapKind::Endpoint, perms: CapPerms::RW, target: MaybeStr::from_bytes(b"motor.2"), transfer: false, actuator: false, ops: 0 }],
        )
        .unwrap();
        assert!(matches!(t.admission_check(), Err(AdmissionError::Neverallow(r)) if r.rule == 1));
        return;
    }
    // Both writers are pushed here. Same reason as
    // `the_default_topology_has_one_writer_per_motor`: the rule belongs
    // to admission, not to whether the default topology happens to
    // declare a drivetrain — which, without `profile-actuation`, it does
    // not.
    // `motor.2`, which no row of `default_minimal()` claims in EITHER
    // build — the actuation profile declares wheels 0 and 1, so reusing
    // one of those would have this test collide with the profile instead
    // of with its own second writer, and report a conflict it did not
    // create.
    t.push_task(
        MaybeStr::from_bytes(b"first_driver"),
        MaybeStr::from_bytes(b"best_effort"),
        0,
        &[CapSpec {
            kind: CapKind::Endpoint,
            perms: CapPerms::RW,
            target: MaybeStr::from_bytes(b"motor.2"),
            transfer: false, actuator: false, ops: 0,
        }],
    )
    .unwrap();
    assert_eq!(t.admission_check(), Ok(()),
        "one writer on motor 2 is exactly what the rule allows");
    t.push_task(
        MaybeStr::from_bytes(b"second_driver"),
        MaybeStr::from_bytes(b"best_effort"),
        0,
        &[CapSpec {
            kind: CapKind::Endpoint,
            perms: CapPerms::RW,
            target: MaybeStr::from_bytes(b"motor.2"),
            transfer: false, actuator: false, ops: 0,
        }],
    )
    .unwrap();
    assert_eq!(t.admission_check(), Err(AdmissionError::MotorWriteConflict));
}

#[test]
fn default_topology_has_all_five_classes_and_the_session_class() {
    let t = default_minimal();
    assert_eq!(t.classes_len(), 6);
    // Names match.
    let names: [&[u8]; 6] = [
        b"safety_critical",
        b"hard_rt",
        b"soft_rt",
        b"best_effort",
        b"idle",
        b"session",
    ];
    for (cls, want) in t.classes().iter().zip(names.iter()) {
        assert_eq!(cls.name, MaybeStr::from_bytes(want));
    }
}

/// No task in a BOARD topology may be granted a resource the drivetrain
/// owns.
///
/// The list is restated here rather than imported because
/// `crates/core/topology` parses static configuration and must not depend on
/// `crates/domains/robot/robot` to do it. The source of truth is `robot::robot_init`:
/// motor 0 is PWM channel 0 with direction pins 0 and 1, motor 1 is
/// channel 1 with pins 2 and 3. If that wiring changes, this list is one
/// of the places that has to change with it — which is the cost of the
/// layering, and it is written down rather than assumed.
///
/// This is the check that would have caught the grant while it was
/// unconditional: the two entries read as deliberate in their own file,
/// and nothing asked whether a robot should carry them.
#[test]
fn board_topology_grants_nothing_the_drivetrain_owns() {
    use azos_abi::cap::CapKind;
    const MOTOR_PWM: [&[u8]; 2] = [b"pwm.0", b"pwm.1"];
    const MOTOR_GPIO: [&[u8]; 4] = [b"gpio.0", b"gpio.1", b"gpio.2", b"gpio.3"];

    let t = default_minimal();
    let mut offenders = 0;
    for task in t.tasks() {
        for c in t.caps_of(task) {
            let hit = match c.kind {
                // A device is an endpoint of its interface (`pwm.N`,
                // `gpio.N`): the spelling names the resource.
                CapKind::Endpoint => MOTOR_PWM
                    .iter()
                    .chain(MOTOR_GPIO.iter())
                    .any(|r| c.target == MaybeStr::from_bytes(r)),
                // The `motor.N` endpoints are the drivetrain's OWN family
                // and are granted on purpose — the point of this test is
                // the two families that reach the same hardware from
                // underneath.
                _ => false,
            };
            if hit {
                offenders += 1;
            }
        }
    }
    assert_eq!(
        offenders,
        if cfg!(feature = "cap-refusal-canary") { 2 } else { 0 },
        "a board build must grant no PWM channel and no GPIO pin the \
             motors own; only the refusal canary may, and only two"
    );
}

#[test]
fn default_topology_has_supervisor_and_the_robots_companion_link() {
    let t = default_minimal();
    let names: Vec<&[u8]> = t.tasks().iter().map(|r| r.name.as_bytes()).collect();
    assert_eq!(names, crate::default_rows());
    let supervisor = t
        .find_task(&MaybeStr::from_bytes(b"supervisor"))
        .expect("supervisor present");
    let class = t.find_class(&supervisor.class_name).unwrap();
    assert_eq!(class.name, MaybeStr::from_bytes(b"best_effort"));
    let companion = t.find_task(&MaybeStr::from_bytes(b"companion_link"));
    assert_eq!(companion.is_some(), azos_topology::builder::COMPANION_LINK_ROW, "the companion link's row is the robot extension's");
    if let Some(companion) = companion {
        assert!(t.find_class(&companion.class_name).is_some());
    }
}

/// The board service registry: each real board program the volume carries
/// gets its own topology row (Kconfig `USERSPACE_<IMAGE>`), each carrying zero capabilities — the grant still
/// flows through the generic `autorun` row until the kernel-side P1
/// name→spawn wiring lands. This is the row `tools/image/gen_board_manifest.py`
/// (via the `board_elfs` binary in this crate) reads to build the
/// board's FAT32 ELF list: every `.ELF`-named row, present in EVERY
/// feature combination (unlike `EPSRV.ELF`/`VSSRV.ELF`, which only exist
/// under `ipc-endpoint-canary` and are correctly absent here).
/// The ML service's row is the whole of its authority (it is spawned by
/// the kernel, not run as `autorun`, so nothing else grants it anything):
/// `READ` (serving) on `endpoint.infer`, where the inference broker answers
/// (the behavior task calls it through a capability the kernel mints, and no
/// driver kind is registered any more), `WRITE` on `memctl` (to mark its blob arena droppable
/// between calls: not `READ`, it serves nothing there), and `/fat`
/// read-only, its own directory, where its policy and bundles are; a frame
/// budget of its own.
#[test]
fn the_ml_service_row_grants_exactly_its_endpoints() {
    let t = default_minimal();
    host_needs!(crate::optional_row(&t, b"MLSRV.ELF", azos_limits::USERSPACE_MLSRV).is_some(), "CONFIG_USERSPACE_MLSRV=y");
    let task = crate::shipped_row(&t, b"MLSRV.ELF");
    use azos_abi::cap::{CapKind, CapPerms};
    let caps = t.caps_of(task);
    assert_eq!(caps.len(), 3, "the inference endpoint, memctl and its directory, nothing else");
    assert_eq!((caps[0].kind, caps[0].perms, caps[0].target), (CapKind::Endpoint, CapPerms::READ, MaybeStr::from_bytes(b"endpoint.infer")),
        "READ serves: the broker is the server of its endpoint and calls nothing through it");
    assert_eq!((caps[1].kind, caps[1].perms, caps[1].target), (CapKind::Endpoint, CapPerms::WRITE, MaybeStr::from_bytes(b"memctl")),
        "WRITE changes what reclaim may take of its own object, and is all it does there");
    assert_eq!((caps[2].kind, caps[2].perms, caps[2].target), (CapKind::Node, CapPerms::READ, MaybeStr::from_bytes(b"/fat")),
        "its directory is read-only: it reads and changes nothing");
    assert!(task.mem_pages > azos_limits::INFSRV_BLOB_KIB.div_ceil(4) as u32, "the image and its blob arena");
}

#[test]
fn board_service_registry_declares_the_three_real_board_images() {
    let t = default_minimal();
    assert_eq!(
        t.find_task(&MaybeStr::from_bytes(b"COMPCLI.ELF")).is_some(),
        azos_topology::builder::COMPCLI_ROW,
        "the companion client's row follows USERSPACE_COMPCLI"
    );
    assert_eq!(
        t.find_task(&MaybeStr::from_bytes(b"REFLEX.ELF")).is_some(),
        azos_topology::builder::REFLEX_ROW,
        "the reflex program's row follows USERSPACE_REFLEX"
    );
    let mut names = Vec::<&[u8]>::new();
    if crate::optional_row(&t, b"GPIODRV.ELF", azos_limits::USERSPACE_GPIODRV).is_some() {
        names.push(b"GPIODRV.ELF");
    }
    if azos_topology::builder::REFLEX_ROW {
        names.push(b"REFLEX.ELF");
    }
    if azos_topology::builder::COMPCLI_ROW {
        names.push(b"COMPCLI.ELF");
    }
    for name in names {
        let task = t
            .find_task(&MaybeStr::from_bytes(name))
            .unwrap_or_else(|| panic!("board service row missing: {:?}", core::str::from_utf8(name)));
        // `COMPCLI.ELF` reads `CONFIG.INI` beneath `/fat` and holds nothing else; `GPIODRV.ELF` serves its
        // `DevicePower` endpoint (`pm_endpoint_tests`).
        let want = usize::from(name == b"COMPCLI.ELF" || name == b"GPIODRV.ELF");
        let caps = t.caps_of(task);
        assert_eq!(
            caps.len(),
            want,
            "board service rows carry no caps but `/fat` to read — authority still flows through `autorun`"
        );
        for c in caps {
            use azos_abi::cap::{CapKind, CapPerms};
            if name == b"GPIODRV.ELF" {
                assert_eq!((c.kind, c.perms, c.target), (CapKind::Endpoint, CapPerms::READ, MaybeStr::from_bytes(b"endpoint.pm-io-gpio")));
            } else {
                assert_eq!((c.kind, c.dir_rights(), c.target), (CapKind::Node, Some(azos_abi::cap::DirRights::READ), MaybeStr::from_bytes(b"/fat")));
            }
        }
    }
    // EPSRV.ELF/VSSRV.ELF are canary-only test scaffolding, never a
    // board's — confirms the two registries do not collide by name.
    #[cfg(not(feature = "ipc-endpoint-canary"))]
    {
        assert!(t.find_task(&MaybeStr::from_bytes(b"EPSRV.ELF")).is_none());
        assert!(t.find_task(&MaybeStr::from_bytes(b"VSSRV.ELF")).is_none());
    }
}

#[test]
fn default_topology_has_autorun_motor_and_driver_registry_grants() {
    use azos_abi::cap::{CapKind, CapPerms};
    let t = default_minimal();
    let autorun = t
        .find_task(&MaybeStr::from_bytes(b"autorun"))
        .expect("autorun present — the P1 bridge seeds from this entry");
    let caps = t.caps_of(autorun);
    // 17 on a board; 20 under `cap-refusal-canary`, which adds the two
    // motor-bound grants the refusal scenario needs to hold and the MMIO
    // region `userspace/tests/captest` maps. The 17th is `endpoint.demo` WRITE
    // — the CALLER half of the demo service; the server
    // half is `READ` on the `EPSRV.ELF` row.
    // Under `ipc-endpoint-canary` only: a board topology declares no
    // endpoint it does not serve, so these rows compile out entirely.
    let calls: Vec<&str> = caps.iter()
        .filter(|c| c.kind == CapKind::Endpoint && c.perms == CapPerms::WRITE)
        .map(|c| c.target.as_str())
        .filter(|t| !crate::AUTORUN_COMMANDER.contains(t))
        .collect();
    assert_eq!(
        calls,
        if cfg!(feature = "ipc-endpoint-canary") { vec!["endpoint.demo", "endpoint.bench"] } else { vec![] },
        "the demo endpoint's CALLER half must exist under the canary and only there",
    );
    // **The ordering is load-bearing, so it is asserted rather than
    // assumed.** The boot creates every named endpoint in row order
    // before anything is spawned (`declare_endpoints`), `cap_lookup`
    // matches on the POOL INDEX, and ring 3 has no by-name lookup — so
    // `abitest` reaching `endpoint.demo` at index 0 and `vsbench`
    // `endpoint.bench` at 1 depend on them being the first two endpoint
    // grants of the rows. Swap them, or declare one ahead of them, and
    // this fails, instead of `abitest` silently calling the benchmark's
    // server.
    let mut all: Vec<&[u8]> = Vec::new();
    for task in t.tasks() {
        for c in t.caps_of(task) {
            // The endpoints the KERNEL hosts (`entropy`, ...) take a pool
            // index when first granted, after every named one is declared.
            let hosted = azos_devif::parse_target(c.target.as_str()).is_some();
            if c.kind == CapKind::Endpoint && !hosted && !all.contains(&c.target.as_bytes()) {
                all.push(c.target.as_bytes());
            }
        }
    }
    assert!(
        all.len() >= 2 || !cfg!(feature = "ipc-endpoint-canary"),
        "the demo and bench endpoints are declared under the canary",
    );
    if cfg!(feature = "ipc-endpoint-canary") {
        assert_eq!(&all[..2], &[&b"endpoint.demo"[..], &b"endpoint.bench"[..]][..],
            "`endpoint.demo` and `endpoint.bench` must be the first endpoint grants of the rows");
    }
    let eps: Vec<&[u8]> = caps
        .iter()
        .filter(|c| c.kind == CapKind::Endpoint && azos_devif::parse_target(c.target.as_str()).is_none())
        .map(|c| c.target.as_bytes())
        .collect();
    let mut want: Vec<&[u8]> = if cfg!(feature = "ipc-endpoint-canary") {
        vec![&b"endpoint.demo"[..], &b"endpoint.bench"[..], &b"endpoint.ntest"[..]]
    } else {
        Vec::new()
    };
    want.extend(crate::AUTORUN_COMMANDER.iter().filter(|t| t.starts_with("endpoint.")).map(|t| t.as_bytes()));
    assert_eq!(
        eps, want,
        "endpoint order changed: `endpoint.demo` must be seeded first, and a \
             board topology must declare none but the drivetrain commander's",
    );
    // Shutdown/reboot authority is NOT in the default topology (the power
    // endpoint is minted from the SIGNED
    // topology). Granting it here would hand it to whatever image
    // CONFIG.INI autoruns; before the kind had a minter, ring 3 could not
    // shut the machine down at all, and the default keeps it that way. A
    // signed topology that wants a ring-3 power manager names `power` for
    // that image.
    assert!(
        !caps.iter().any(|c| c.kind == CapKind::Endpoint && c.target == MaybeStr::from_bytes(b"power")),
        "the default topology must not grant the power endpoint to autorun",
    );
    // The companion-link key: the kernel-hosted `linkkey` endpoint, READ only,
    // one grant, never transferable. The kernel additionally withholds it
    // from any image whose seccomp row does not list the interface
    // (kernel/src/tasks/loader.rs autorun seeding), so this row alone does
    // not decide who gets the key.
    let lk: Vec<_> = caps
        .iter()
        .filter(|c| c.kind == CapKind::Endpoint && azos_devif::parse_target(c.target.as_str()).is_some_and(|(i, _)| i.name == "linkkey"))
        .collect();
    assert_eq!(lk.len(), 1, "exactly one linkkey endpoint grant in the default topology");
    assert_eq!(lk[0].perms, CapPerms::READ, "the link key is read, never written");
    assert!(!lk[0].transfer, "the link key capability must not be transferable");
    // The entropy pool: the kernel-hosted `entropy`
    // endpoint, READ only, one grant, never transferable.
    let en: Vec<_> = caps
        .iter()
        .filter(|c| c.kind == CapKind::Endpoint && azos_devif::parse_target(c.target.as_str()).is_some_and(|(i, _)| i.name == "entropy"))
        .collect();
    assert_eq!(en.len(), 1, "exactly one entropy endpoint grant in the default topology");
    assert_eq!(en[0].perms, CapPerms::READ, "the entropy pool is read, never written");
    assert!(!en[0].transfer, "the entropy capability must not be transferable");
    // The camera's frames: the kernel-hosted `frame.0`, READ only, one grant,
    // never transferable. The kernel withholds it from any image whose
    // seccomp row does not list the interface.
    let fr: Vec<_> = caps
        .iter()
        .filter(|c| c.kind == CapKind::Endpoint && azos_devif::parse_target(c.target.as_str()).is_some_and(|(i, _)| i.name == "frame"))
        .collect();
    assert_eq!(fr.len(), 1, "exactly one frame endpoint grant in the default topology");
    assert_eq!((fr[0].perms, fr[0].transfer), (CapPerms::READ, false), "a camera frame is read, never written or passed on");
    assert_eq!(fr[0].target, MaybeStr::from_bytes(b"frame.0"));
    let motors = if crate::AUTORUN_DRIVETRAIN { 2 } else { 0 };
    // The gate image's two partitions under `disk-part-row` only, the data disk's
    // under `disk-data-row` only, and the right to ask for a blank disk under
    // `disk-install-row` only.
    let disk = if cfg!(feature = "disk-part-row") { 2 } else { 0 } + cfg!(feature = "disk-data-row") as usize + cfg!(feature = "disk-install-row") as usize;
    assert_eq!(
        caps.len(),
        motors + disk + crate::AUTORUN_COMMANDER.len()
            + crate::AUTORUN_IPC_GRANTS
            + 17
            + if cfg!(feature = "cap-refusal-canary") { 4 } else { 0 }
            + crate::canary_device_grants().len()
            + azos_topology::builder::AUTORUN_NET.is_some() as usize
            // Kconfig INSPECT: the task view, the public region and (with an
            // admin region) the admin one, last.
            + if azos_limits::INSPECT { 2 + (azos_limits::INSPECT_ADMIN_PAGES != 0) as usize } else { 0 },
        "sensor.0-9 READ + frame.0 READ + pwm.6 RW + gpio.22 RW + i2c.0.0x68 READ + linkkey READ \
             + entropy READ, \
             plus pwm.0/gpio.0, the /fat and scratch trees and the target's devices under the canary, plus \
             motor.0/1 RW and the commander's grants only under the actuation profile"
    );
    // The MMIO and IRQ grants, only in the canary build, each with the
    // rights its target's row names: READ on a device nothing drives, RW on
    // the RTC ring 3 interrupts itself with, READ on the lines.
    let devices: Vec<_> = caps
        .iter()
        .filter(|c| c.kind == CapKind::Device && (c.target.as_str().starts_with("mmio.") || c.target.as_str().starts_with("irq.")))
        .map(|c| (c.target.as_str(), c.perms))
        .collect();
    assert_eq!(devices, crate::canary_device_grants());
    // The partition grants: exactly the raw partition RW and the FAT32 one
    // READ under `disk-part-row`, and no block endpoint of any kind in
    // any other build.
    let disks: Vec<_> = caps.iter()
        .filter(|c| c.kind == CapKind::Endpoint && c.target.as_str().starts_with("block."))
        .collect();
    assert_eq!(disks.len(), disk, "a block grant outside the disk-part-row build");
    for d in &disks {
        assert!(azos_devif::parse_target(d.target.as_str()).is_some(), "a target the seed cannot read");
    }
    if let [d1, d0] = disks[..] {
        assert_eq!((d1.perms, d1.target.as_str()), (CapPerms::RW, "block.gpt.ffb505c5-ca1f-5662-a0fa-fbcc58c6ba3b"));
        assert_eq!((d0.perms, d0.target.as_str()), (CapPerms::READ, "block.gpt.6abc99bf-8a62-5a9b-a710-e54f0d0aa79f"));
        let used = |guid: &str| t.uses_partition(&azos_topology::guid_from_text(guid.as_bytes()).unwrap());
        assert!(used("ffb505c5-ca1f-5662-a0fa-fbcc58c6ba3b") && !used("ffb505c5-ca1f-5662-a0fa-fbcc58c6ba3c"));
    }
    // The root directory (Storage L12): every row reads beneath it, and it writes nothing. `LEND` lends a directory below it to
    // the programs this row starts; no message carries one (`cap-tests` `tree_move_reserves_nothing`).
    let roots: Vec<_> = caps.iter().filter(|c| c.kind == CapKind::Node && c.target.as_str() == "/").collect();
    assert_eq!(roots.len(), 1, "exactly one root directory grant");
    assert_eq!(roots[0].dir_rights(), Some(DirRights::VIEW | DirRights::LEND));
    // The directory trees ring 3 may change, WRITE, never
    // transferable, and only under the canary (a board grants no tree).
    let trees: Vec<_> = caps.iter().filter(|c| {
        let path = c.target.as_str();
        c.kind == CapKind::Node && path.starts_with('/') && path != "/"
    }).collect();
    let want_trees: Vec<&str> = if cfg!(feature = "cap-refusal-canary") {
        vec!["/fat", if azos_topology::builder::PRIVATE_SCRATCH { "/tmp/captest.d" } else { "/tmp" }]
    } else {
        Vec::new()
    };
    assert_eq!(trees.iter().map(|c| c.target.as_str()).collect::<Vec<_>>(), want_trees);
    assert!(trees.iter().all(|c| c.perms == CapPerms::RW && !c.transfer));
    // The two grants that exist to be REFUSED AT USE. Asserted here so a
    // later tidy-up cannot quietly drop them: without the grant, the
    // kernel's `pwm_channel_is_motor_bound` / `gpio_pin_is_motor_bound`
    // guards become unreachable again and `userspace: captest` would pass
    // with them deleted.
    //
    // Both directions are asserted, because both are properties someone
    // could break: under the canary they must be PRESENT (or the refusal
    // stops being observable), and without it they must be ABSENT (or a
    // board build ships a standing capability over motor 0's H-bridge).
    let has_pwm_motor = caps.iter().any(|c| c.kind == CapKind::Endpoint
        && c.target == MaybeStr::from_bytes(b"pwm.0"));
    let has_gpio_motor = caps.iter().any(|c| c.kind == CapKind::Endpoint
        && c.target == MaybeStr::from_bytes(b"gpio.0"));
    assert_eq!(
        has_pwm_motor,
        cfg!(feature = "cap-refusal-canary"),
        "the motor-bound PWM grant is what makes the actuation guard \
             testable from ring 3, and it must exist ONLY there"
    );
    assert_eq!(
        has_gpio_motor,
        cfg!(feature = "cap-refusal-canary"),
        "the motor-bound GPIO grant, same rule"
    );
    // Two wheels under the actuation profile, none without it. Asserted
    // as a count rather than a presence so a topology that declares ONE
    // wheel fails here: `require_pair_write` would refuse it at runtime,
    // which reads as a broken drivetrain rather than a malformed decl.
    assert_eq!(
        caps.iter()
            .filter(|c| c.kind == CapKind::Endpoint && c.target.as_str().starts_with("motor.") && c.perms == CapPerms::RW)
            .count(),
        if crate::AUTORUN_DRIVETRAIN { 2 } else { 0 }
    );
    // The IMU is READ-only, in every build. `i2c.0.0x68` is the MPU-6050
    // that feeds L0's Falling/Spinning/tilt checks; WRITE on it is the
    // authority to sleep the device and blind the reflex layer without
    // tripping anything. Asserted on the PERMS, not on the presence, so a
    // widening back to RW fails here rather than on a robot.
    let imu: Vec<_> = caps
        .iter()
        .filter(|c| c.kind == CapKind::Endpoint && c.target.as_str().starts_with("i2c."))
        .collect();
    assert_eq!(imu.len(), 1, "one I2C grant, the IMU");
    assert_eq!(
        imu[0].perms,
        CapPerms::READ,
        "the IMU grant must never carry WRITE: the `I2c` interface's `read` and \
             `detect` both need only READ, so WRITE buys a reader \
             nothing and buys an attacker `PWR_MGMT_1`"
    );
    assert!(
        !caps.iter().any(|c| c.kind == CapKind::Device && c.target.as_str().starts_with("drv.")),
        "no driver-registry grant: the class is the interface, served on an endpoint"
    );
}

/// Each ring-3 driver row holds exactly the authority its
/// device needs. The INA219 serves its one endpoint and holds its one I2C
/// slave; the buzzer serves its one endpoint (`READ` on
/// `endpoint.buzzer`, which is how it claims it) and holds its one PWM
/// channel, and, where the build has a port space that holds them (x86_64),
/// the PC speaker's two port ranges, its channel there.
#[test]
fn ring3_driver_rows_grant_one_service_and_one_device() {
    use azos_abi::cap::{CapKind, CapPerms};
    host_needs!(azos_topology::builder::BUZZDRV_ROW, "CONFIG_USERSPACE_BUZZDRV=y");
    let t = default_minimal();
    // The buzzer: the endpoint it serves, then its channel.
    let task = t.find_task(&MaybeStr::from_bytes(b"BUZZDRV.ELF")).expect("driver row present");
    let caps = t.caps_of(task);
    let ports = azos_limits::X86_IOPORT_BITMAP_PORTS > 0x61;
    assert_eq!(caps.len(), if ports { 4 } else { 2 });
    assert_eq!((caps[0].kind, caps[0].perms, caps[0].target.as_str()), (CapKind::Endpoint, CapPerms::READ, azos_devif::buzzer::ENDPOINT));
    assert_eq!((caps[1].kind, caps[1].perms, caps[1].target.as_str()), (CapKind::Endpoint, CapPerms::RW, "pwm.5"));
    if ports {
        assert_eq!((caps[2].kind, caps[2].perms, caps[2].target.as_str()), (CapKind::Device, CapPerms::RW, "ioport.66.2"));
        assert_eq!((caps[3].kind, caps[3].perms, caps[3].target.as_str()), (CapKind::Device, CapPerms::RW, "ioport.97.1"));
    }
    assert!(task.mem_pages > 0, "the driver has an image budget");
    // The INA219.
    if !azos_topology::builder::INADRV_ROW {
        assert!(t.find_task(&MaybeStr::from_bytes(b"INADRV.ELF")).is_none());
        return;
    }
    let task = t.find_task(&MaybeStr::from_bytes(b"INADRV.ELF")).expect("driver row present");
    let caps = t.caps_of(task);
    assert_eq!(caps.len(), 3);
    assert_eq!((caps[0].kind, caps[0].perms, caps[0].target.as_str()), (CapKind::Endpoint, CapPerms::RW, "i2c.1.0x40"));
    // The endpoint it serves `PowerMon` on, and the one for `DevicePower`
    // (the power service).
    assert_eq!((caps[1].kind, caps[1].perms, caps[1].target.as_str()), (CapKind::Endpoint, CapPerms::READ, azos_devif::powermon::ENDPOINT));
    assert_eq!((caps[2].kind, caps[2].perms, caps[2].target.as_str()), (CapKind::Endpoint, CapPerms::READ, "endpoint.pm-monitor-ina"));
    assert!(task.mem_pages > 0, "the driver has an image budget");
}

#[test]
fn default_topology_admission_passes() {
    let t = default_minimal();
    t.admission_check()
        .expect("default minimal topology must pass admission");
}
