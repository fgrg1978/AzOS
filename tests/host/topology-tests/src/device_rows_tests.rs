// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::emit::{emit_caps, first_difference};
use azos_topology::{parse_caps, parse_sched, AdmissionError, Binding, ParseError, Topology};

const SCHED: &[u8] = b"[class.best_effort]\ncpu_budget_min_pct = 5\npolicy = \"fair\"\n";

fn parse(text: &str) -> (Topology<'_>, Result<(), ParseError>) {
    let mut t = Topology::empty();
    parse_sched(SCHED, &mut t).unwrap();
    let r = parse_caps(text.as_bytes(), &mut t);
    (t, r)
}

/// **`[device.NAME]`** is what the hardware bus does
/// with the devices `match` selects. `admit` defaults to true; `driver`
/// names another native driver for them.
///
/// **Canary.** Make `commit_device` skip `push_device`: the rows are
/// empty and the first assertion goes red.
#[test]
fn device_rows_parse() {
    let text = "format = 1\n\
[device.nic]\nmatch = \"pci:1af4:1041\"\n\
[device.disk]\nmatch = \"virtio:2\"\ndriver = \"virtio-blk\"\n\
[device.uart]\nmatch = \"dt:ns16550a\"\nadmit = false\n\
[task.A.ELF]\ncaps = []\n";
    let (t, r) = parse(text);
    assert_eq!(r, Ok(()));
    let d = t.devices();
    assert_eq!(d.len(), 3);
    assert_eq!((d[0].name.as_str(), d[0].select.as_str(), d[0].admit, d[0].driver.as_str()),
               ("nic", "pci:1af4:1041", true, ""));
    assert_eq!((d[1].select.as_str(), d[1].driver.as_str()), ("virtio:2", "virtio-blk"));
    assert!(!d[2].admit);
    // The task after the sections is still read.
    assert_eq!(t.tasks().len(), 1);
}

/// A row that selects nothing, a selector the bus cannot read, a name
/// twice, a refusal that also names a driver: all refused, none read as
/// "every device".
#[test]
fn a_malformed_device_row_is_refused() {
    let cases: [(&str, ParseError); 7] = [
        ("[device.a]\n", ParseError::MissingField),
        ("[device.a]\nmatch = \"usb:1:2\"\n", ParseError::Admission(AdmissionError::BadDevice)),
        ("[device.a]\nmatch = \"pci:zz:1\"\n", ParseError::Admission(AdmissionError::BadDevice)),
        ("[device.a]\nmatch = \"virtio:2\"\n[device.a]\nmatch = \"virtio:1\"\n",
         ParseError::Admission(AdmissionError::DuplicateDevice)),
        ("[device.a]\nmatch = \"virtio:2\"\nadmit = false\ndriver = \"x\"\n",
         ParseError::Admission(AdmissionError::BadDevice)),
        ("[device.a]\nmatch = \"virtio:2\"\nmatch = \"virtio:1\"\n", ParseError::BadValue),
        ("[device.a]\nmatch = \"virtio:2\"\nspeed = 3\n", ParseError::UnknownField),
    ];
    for (body, want) in cases {
        let (_, r) = parse(&format!("format = 1\n{body}"));
        assert_eq!(r, Err(want), "{body:?}");
    }
    let many: String = (0..azos_topology::MAX_DEVICE_ROWS + 1)
        .map(|i| format!("[device.d{i}]\nmatch = \"virtio:{i}\"\n"))
        .collect();
    let (_, r) = parse(&format!("format = 1\n{many}"));
    assert_eq!(r, Err(ParseError::Admission(AdmissionError::DuplicateDevice)), "one past the table");
}

/// The emitter writes the rows the parser reads, and `first_difference`
/// sees a changed one.
#[test]
fn device_rows_round_trip_through_the_emitter() {
    let text = "format = 1\n[device.nic]\nmatch = \"pci:1af4:1041\"\n\
[device.uart]\nmatch = \"dt:ns16550a\"\nadmit = false\n[device.x]\nmatch = \"virtio:3\"\ndriver = \"other\"\n";
    let (t, r) = parse(text);
    assert_eq!(r, Ok(()));
    let mut out = String::new();
    emit_caps(&t, &Binding::default(), &mut out).unwrap();
    let out: &str = Box::leak(out.into_boxed_str());
    let (back, r) = parse(out);
    assert_eq!(r, Ok(()));
    assert_eq!(first_difference(&t, &back), None);
    let other = "format = 1\n[device.nic]\nmatch = \"pci:1af4:1042\"\n\
[device.uart]\nmatch = \"dt:ns16550a\"\nadmit = false\n[device.x]\nmatch = \"virtio:3\"\ndriver = \"other\"\n";
    let (changed, _) = parse(other);
    assert_eq!(first_difference(&t, &changed), Some("device row"));
}

/// The read-only interfaces an `lx_class` row may hold
/// (`types::lx_server_reads`) are read off the registry: every interface
/// name, with resource spellings on both sides of the sensor limit, is
/// admitted exactly when the registry spells one of the four read-only
/// interfaces, and each of the four is one of the registry's.
#[cfg(feature = "foreign-drivers-lx")]
#[test]
fn lx_server_reads_is_the_registry() {
    use azos_topology::types::{lx_server_reads, LX_SERVER_READS};
    let read = ["entropy", "sensor", "clock", "time"];
    assert_eq!(LX_SERVER_READS, read);
    assert!(read.iter().all(|n| azos_devif::by_name(n).is_some()), "a read-only interface left the registry");
    let last = format!("{}", azos_devif::sensor::INSTANCES_MAX - 1);
    let past = format!("{}", azos_devif::sensor::INSTANCES_MAX);
    let rests = ["", "0", "1", last.as_str(), past.as_str(), "0x1", "0xa", "0x", "x", "-1", "+1", "1.0", ".", "4294967296"];
    let mut names: Vec<&str> = azos_devif::IFACES.iter().map(|i| i.name).collect();
    names.extend(["endpoint", "sensors", "Clock", ""]);
    for name in names {
        for rest in rests {
            let t = if rest.is_empty() { name.to_string() } else { format!("{name}.{rest}") };
            let want = azos_devif::parse_target(&t).is_some_and(|(i, _)| read.contains(&i.name));
            assert_eq!(lx_server_reads(&t), want, "{t:?}");
        }
    }
}

/// The row of a Linux driver server holds no effect: an actuator endpoint,
/// a launch grant or a device register or line refuses the whole topology,
/// wherever the row sits and whatever order its keys are in; directory trees
/// and read-only entropy, sensor and clock endpoints are admitted, and the same grants on a row without `lx_class` are too.
///
/// **Canary** (`lx-row-caps-canary`): the walk of the row's capabilities
/// is skipped and every refusal below parses.
#[cfg(feature = "foreign-drivers-lx")]
#[test]
fn an_lx_class_row_holds_no_effect_capability() {
    let row = |cap: &str| format!("format = \"1.31\"\n[task.LXFS.ELF]\nlx_class = \"fs\"\ncaps = [ {cap} ]\n[task.N.ELF]\n");
    let refused = [
        "{ kind = \"endpoint\", target = \"gpio.3\", perm = \"r\" }",
        "{ kind = \"endpoint\", target = \"pwm.5\", perm = \"w\" }",
        "{ kind = \"endpoint\", target = \"estop\", perm = \"w\" }",
        "{ kind = \"endpoint\", target = \"payload.0\", perm = \"w\" }",
        "{ kind = \"endpoint\", target = \"buzzer\", perm = \"w\" }",
        "{ kind = \"endpoint\", target = \"endpoint.demo\", perm = \"r\" }",
        "{ kind = \"endpoint\", target = \"sensor.0\", perm = \"rw\" }",
        "{ kind = \"endpoint\", target = \"clock\", perm = \"w\" }",
        "{ kind = \"node\", target = \"L.ELF\", perm = \"x\" }",
        "{ kind = \"device\", target = \"irq.11\", perm = \"r\" }",
        "{ kind = \"device\", target = \"mmio.virtio:4\", perm = \"rw\" }",
    ];
    for cap in refused {
        let src: &str = Box::leak(row(cap).into_boxed_str());
        let mut topo = Topology::empty();
        assert_eq!(parse_caps(src.as_bytes(), &mut topo),
                   Err(ParseError::Admission(AdmissionError::LinuxServerRowHoldsEffect)), "{cap}");
        // As the last row too (the final commit, not only the section switch).
        let last = format!("format = 1\n[task.N.ELF]\n[task.LXFS.ELF]\nlx_class = \"fs\"\ncaps = [ {cap} ]\n");
        let last: &str = Box::leak(last.into_boxed_str());
        let mut topo = Topology::empty();
        assert_eq!(parse_caps(last.as_bytes(), &mut topo),
                   Err(ParseError::Admission(AdmissionError::LinuxServerRowHoldsEffect)), "last {cap}");
        // The same grant on a row that serves no class is not this check's.
        let plain = format!("format = 1\n[task.N.ELF]\ncaps = [ {cap} ]\n");
        let plain: &str = Box::leak(plain.into_boxed_str());
        let mut topo = Topology::empty();
        assert_ne!(parse_caps(plain.as_bytes(), &mut topo),
                   Err(ParseError::Admission(AdmissionError::LinuxServerRowHoldsEffect)), "plain {cap}");
    }
    // The key order does not matter: `lx_class` first, caps after.
    let first = "format = 1\n[task.LXFS.ELF]\nlx_class = \"fs\"\ncaps = [ { kind = \"endpoint\", target = \"gpio.3\", perm = \"r\" } ]\n";
    let mut topo = Topology::empty();
    assert_eq!(parse_caps(first.as_bytes(), &mut topo),
               Err(ParseError::Admission(AdmissionError::LinuxServerRowHoldsEffect)));
    let after = "format = 1\n[task.LXFS.ELF]\ncaps = [ { kind = \"endpoint\", target = \"gpio.3\", perm = \"r\" } ]\nlx_class = \"fs\"\n";
    let mut topo = Topology::empty();
    assert_eq!(parse_caps(after.as_bytes(), &mut topo),
               Err(ParseError::Admission(AdmissionError::LinuxServerRowHoldsEffect)));
    // A motor endpoint parses only in an actuation build, so the check is
    // also driven through the builder.
    use azos_topology::types::MaybeStr;
    let motor = [azos_topology::types::CapSpec {
        kind: azos_abi::cap::CapKind::Endpoint,
        perms: azos_abi::cap::CapPerms::WRITE,
        target: MaybeStr::from_bytes(b"motor.0"),
        transfer: false,
        actuator: false, ops: 0,
    }];
    let mut topo = Topology::empty();
    topo.push_task(MaybeStr::from_bytes(b"LXFS.ELF"), MaybeStr::from_bytes(b"best-effort"), 1, &motor).unwrap();
    assert_eq!(topo.set_last_task_lx_class(MaybeStr::from_bytes(b"fs")),
               Err(AdmissionError::LinuxServerRowHoldsEffect));
    let ok = [
        "{ kind = \"node\", target = \"/fat\", perm = \"r\" }",
        "{ kind = \"endpoint\", target = \"entropy\", perm = \"r\" }",
        "{ kind = \"endpoint\", target = \"sensor.0\", perm = \"r\" }",
        "{ kind = \"endpoint\", target = \"clock\", perm = \"r\" }",
    ];
    for cap in ok {
        let src: &str = Box::leak(row(cap).into_boxed_str());
        let mut topo = Topology::empty();
        assert_eq!(parse_caps(src.as_bytes(), &mut topo), Ok(()), "{cap}");
        assert_eq!(topo.tasks()[0].lx_class.as_str(), "fs");
    }
}

/// `lx_class` marks a row as the server of a Linux driver class:
/// a lower-case word, once.
#[cfg(feature = "foreign-drivers-lx")]
#[test]
fn a_row_may_name_the_linux_class_it_serves() {
    let ok = "format = 1\n[task.LXUSB.ELF]\nstart = true\nlx_class = \"usb\"\ncaps = []\n\
[task.OTHER.ELF]\ncaps = []\n";
    let (t, r) = parse(ok);
    assert_eq!(r, Ok(()));
    assert_eq!(t.tasks()[0].lx_class.as_str(), "usb");
    assert!(t.tasks()[1].lx_class.is_empty(), "the next row does not inherit it");
    // Round trip.
    let mut out = String::new();
    emit_caps(&t, &Binding::default(), &mut out).unwrap();
    assert!(out.contains("lx_class = \"usb\""), "{out}");
    let out: &str = Box::leak(out.into_boxed_str());
    let (back, r) = parse(out);
    assert_eq!(r, Ok(()));
    assert_eq!(first_difference(&t, &back), None);
    // A class is a word.
    for bad in ["", "USB", "u sb", "usb/1", "0123456789012345678901234567890123"] {
        let (_, r) = parse(&format!("format = 1\n[task.A.ELF]\nlx_class = \"{bad}\"\ncaps = []\n"));
        assert!(r.is_err(), "{bad:?} must not parse");
    }
}

/// The built-in rows of the QEMU build admit what its drivers bind, and
/// nothing else; the plain (board) build lists none.
#[test]
fn the_builtin_topology_admits_the_qemu_devices_only_in_the_qemu_build() {
    use azos_topology::builder::{default_minimal, BUILTIN_DEVICE_ROWS};
    let t = default_minimal();
    // The skeleton server's two test nodes have a row of their own under `lx-server`.
    let lx = if cfg!(feature = "lx-server") { 2 } else { 0 };
    if cfg!(feature = "qemu-devices") {
        assert_eq!(t.devices().len(), BUILTIN_DEVICE_ROWS.len() + lx);
        assert!(t.devices().iter().any(|d| d.select.as_str() == "virtio:2" && d.admit),
                "the boot disk is admitted");
        assert!(t.devices().iter().all(|d| azos_hwbus::Pattern::parse(d.select.as_str()).is_some()));
    } else {
        assert!(t.devices().len() == lx && BUILTIN_DEVICE_ROWS.is_empty());
    }
}
