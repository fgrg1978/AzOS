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

/// The built-in rows of the QEMU build admit what its drivers bind, and
/// nothing else; the plain (board) build lists none.
#[test]
fn the_builtin_topology_admits_the_qemu_devices_only_in_the_qemu_build() {
    use azos_topology::builder::{default_minimal, BUILTIN_DEVICE_ROWS};
    let t = default_minimal();
    if cfg!(feature = "qemu-devices") {
        assert_eq!(t.devices().len(), BUILTIN_DEVICE_ROWS.len());
        assert!(t.devices().iter().any(|d| d.select.as_str() == "virtio:2" && d.admit),
                "the boot disk is admitted");
        assert!(t.devices().iter().all(|d| azos_hwbus::Pattern::parse(d.select.as_str()).is_some()));
    } else {
        assert!(t.devices().is_empty() && BUILTIN_DEVICE_ROWS.is_empty());
    }
}
