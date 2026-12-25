// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The CAPS.TOML keys v1 reserves (`telemetry`, `tripwire`, `ttl`,
//! `raise_effect`): a well formed one is refused as
//! `Reserved`, a malformed one by its own error, and the `false` default of
//! the two flags says nothing. The effect rule only raises, and an lx row may
//! hold the shared region of a USB class.

use crate::topo_rows::{parse_with, SCHED};
use azos_topology::parser::{check_effect_raise, effect_class_word, EFFECT_RAISE_KEY, STORAGE_ROOT_MINOR};
#[cfg(feature = "foreign-drivers-lx")]
use azos_topology::AdmissionError;
use azos_topology::{parse_binding, ParseError};

fn caps(body: &str) -> Result<(), ParseError> {
    let src: &'static str = Box::leak(format!("format = 1\n{body}").into_boxed_str());
    parse_with(SCHED, src).1
}

/// A file of the minor that has `[storage]`.
fn storage(rows: &str) -> Result<(), ParseError> {
    let src: &'static str = Box::leak(format!("format = \"1.{STORAGE_ROOT_MINOR}\"\n[storage]\n{rows}").into_boxed_str());
    parse_with(SCHED, src).1
}

fn grant(fields: &str) -> Result<(), ParseError> {
    caps(&format!("[task.A.ELF]\ncaps = [ {{ {fields} }} ]\n"))
}

/// **Canary** `topo-reserved-canary`: a reserved key is read as no key. Mutants: `topo-closed-key-unknown`, `topo-place-key-dropped`, `topo-place-remote-unknown`.
#[test]
fn reserved_keys_are_refused() {
    let node = "kind = \"node\", target = \"/fat\", perm = \"r\"";
    assert_eq!(caps("[task.A.ELF]\ntelemetry = true\n"), Err(ParseError::Reserved));
    assert_eq!(grant(&format!("{node}, tripwire = true")), Err(ParseError::Reserved));
    assert_eq!(grant(&format!("{node}, ttl = 30")), Err(ParseError::Reserved));
    assert_eq!(grant(&format!("{node}, {EFFECT_RAISE_KEY} = \"irreversible\"")), Err(ParseError::Reserved));
    for key in ["mobility = \"pinned\"", "replay = true", "projection = true", "closed = true", "rehearse = true", "stop_bound_ms = 200"] {
        assert_eq!(caps(&format!("[task.A.ELF]\n{key}\n")), Err(ParseError::Reserved), "{key}");
    }
    assert_eq!(grant(&format!("{node}, label = \"secret\"")), Err(ParseError::Reserved));
    let server = "kind = \"endpoint\", target = \"i2c\", perm = \"w\"";
    for place in ["kernel", "ring3", "remote"] {
        assert_eq!(grant(&format!("{server}, place = \"{place}\"")), Err(ParseError::Reserved), "{place}");
    }
    assert_eq!(grant(&format!("{server}, place = \"moon\"")), Err(ParseError::UnknownEnumValue));
    assert_eq!(grant(&format!("{server}, place = true")), Err(ParseError::TypeMismatch));
    let hex = "ab".repeat(32);
    let top = format!("dtb_sha256 = \"{hex}\"\n[task.A.ELF]\n");
    assert_eq!(caps(&top), Err(ParseError::UnknownField));
    assert_eq!(parse_binding(format!("format = 1\ndtb_sha256 = \"{hex}\"\n").as_bytes()), Err(ParseError::UnknownField));
    for root in ["nguid:00", "eui64:00", "wwn:00"] {
        assert_eq!(storage(&format!("root = \"{root}\"\n")), Err(ParseError::Reserved), "{root}");
    }
    assert_eq!(caps("[device.x]\nirq.vectors = 8\n"), Err(ParseError::Reserved));
}

/// `irq.vectors` is read from the minor that has it, survives the emitter, and is a ceiling: the lowest of the rows that name the
/// function, one vector when none does. **Mutation.** Take the highest, or answer the table's size for a function no row names.
#[test]
fn device_vectors_are_a_ceiling() {
    use azos_topology::parser::DEVICE_VECTORS_MINOR;
    let parse = |minor: u16, rows: &str| {
        let src: &'static str = Box::leak(format!("format = \"1.{minor}\"\n{rows}").into_boxed_str());
        parse_with(SCHED, src)
    };
    let row = |name: &str, sel: &str, n: &str| format!("[device.{name}]\nmatch = \"{sel}\"\nirq.vectors = {n}\n");
    let nic = row("nic", "pci:1af4:1041", "8");
    assert_eq!(parse(DEVICE_VECTORS_MINOR - 1, &nic).1, Err(ParseError::Reserved));
    for bad in ["2049", "-1", "\"4\"", "4 5"] {
        assert!(parse(DEVICE_VECTORS_MINOR, &row("nic", "pci:1af4:1041", bad)).1.is_err(), "{bad}");
    }
    let refused = format!("{nic}admit = false\n");
    assert!(parse(DEVICE_VECTORS_MINOR, &refused).1.is_err(), "a device nobody drives has no vectors");
    let two = nic.clone() + &row("net", "pciclass:020000:ff0000", "4") + &row("off", "pci:8086:*", "0");
    let (t, r) = parse(DEVICE_VECTORS_MINOR, &two);
    assert_eq!(r, Ok(()));
    let ceiling = |text: &'static str| t.vector_ceiling(|p| azos_hwbus::Pattern::parse(text).is_some_and(|q| *p == q));
    assert_eq!((ceiling("pci:1af4:1041"), ceiling("pci:8086:*"), ceiling("virtio:4")), (8, 0, 1));
    assert_eq!(t.vector_ceiling(|_| true), 0);
    let mut out = String::new();
    azos_topology::emit::emit_caps(&t, &azos_topology::parser::Binding::default(), &mut out).unwrap();
    assert!(out.contains("irq.vectors = 8\n") && out.contains("irq.vectors = 0\n"), "{out}");
}

/// `[storage] root` is kept as the medium holds a GUID, survives the emitter,
/// and a value that names no partition is refused.
/// Mutation: skip the byte swap in `guid_from_text` (no disk ever matches).
#[test]
fn the_storage_root_is_a_gpt_guid() {
    let text = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
    let body: &'static str = Box::leak(format!("format = \"1.{STORAGE_ROOT_MINOR}\"\n[storage]\nroot = \"gpt:{text}\"\n").into_boxed_str());
    let (t, r) = parse_with(SCHED, body);
    assert_eq!(r, Ok(()));
    let want = [0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b];
    assert_eq!(t.storage_root(), Some(want));
    let mut out = String::new();
    azos_topology::emit::emit_caps(&t, &azos_topology::parser::Binding::default(), &mut out).unwrap();
    assert!(out.contains(&format!("[storage]\nroot = \"gpt:{text}\"\n")), "{out}");
    for bad in ["gpt:x", "gpt:", "x", "gpt:c12a7328f81f11d2ba4b00a0c93ec93b", "gpt:00000000-0000-0000-0000-000000000000",
                "gpt:g12a7328-f81f-11d2-ba4b-00a0c93ec93b"] {
        assert_eq!(storage(&format!("root = \"{bad}\"\n")), Err(ParseError::BadValue), "{bad}");
    }
    let row = format!("root = \"gpt:{text}\"\n");
    assert_eq!(storage(&format!("{row}{row}")), Err(ParseError::BadValue), "twice");
    assert_eq!(storage("swap = \"x\"\n"), Err(ParseError::UnknownField));
}

/// A kernel that does not know the section refuses the file, so a file may not claim an older minor and carry it.
/// Mutation: drop the minor check of the section (an older kernel refuses what this one takes).
#[test]
fn the_storage_section_needs_its_minor() {
    let row = "[storage]\nroot = \"gpt:c12a7328-f81f-11d2-ba4b-00a0c93ec93b\"\n";
    for minor in 0..STORAGE_ROOT_MINOR {
        for body in [row, "[storage]\n"] {
            let src: &'static str = Box::leak(format!("format = \"1.{minor}\"\n{body}").into_boxed_str());
            assert_eq!(parse_with(SCHED, src).1, Err(ParseError::Reserved), "minor {minor}");
        }
    }
    assert_eq!(caps(row), Err(ParseError::Reserved), "a file that names no minor");
    assert!(azos_topology::parser::CAPS_FORMAT_MINOR >= STORAGE_ROOT_MINOR, "the emitter writes what it reads");
}

/// **Canary** `topo-effect-lower-canary`: a lowering passes.
#[test]
fn an_effect_row_only_raises() {
    let class = |w: &str| effect_class_word(w.as_bytes()).unwrap();
    assert_eq!((class("safe"), class("reversible"), class("irreversible")), (1, 2, 3));
    assert_eq!(effect_class_word(b"Safe"), None);
    assert_eq!(check_effect_raise(0, class("safe")), Ok(()));
    assert_eq!(check_effect_raise(class("safe"), class("irreversible")), Ok(()));
    assert_eq!(check_effect_raise(class("reversible"), class("reversible")), Ok(()));
    assert_eq!(check_effect_raise(class("irreversible"), class("reversible")), Err(ParseError::EffectLowered));
    assert_eq!(check_effect_raise(class("reversible"), class("safe")), Err(ParseError::EffectLowered));
    assert_eq!(check_effect_raise(class("safe"), 0), Err(ParseError::EffectLowered));
}

/// **Canary** `lx-usb-region-canary`: the USB region is refused like any
/// other memory object.
#[cfg(feature = "foreign-drivers-lx")]
#[test]
fn lx_row_holds_usb_region() {
    let row = |cap: &str| format!("[task.LXUSB.ELF]\nlx_class = \"usb\"\ncaps = [ {{ kind = \"memobj\", target = \"{cap}\", perm = \"rw\" }} ]\n");
    for ok in ["usb.serial", "usb.hid", "usb.mass-storage"] {
        assert_eq!(caps(&row(ok)), Ok(()), "{ok}");
    }
    let refused = Err(ParseError::Admission(AdmissionError::LinuxServerRowHoldsEffect));
    for bad in ["klog.ring", "stream.x", "usb.", "usb", "usb.Serial", "usb.a.b", "input.events"] {
        assert_eq!(caps(&row(bad)), refused, "{bad}");
    }
    let plain = "[task.N.ELF]\ncaps = [ { kind = \"memobj\", target = \"klog.ring\", perm = \"r\" } ]\n";
    assert_ne!(caps(plain), refused);
}

/// Without the lx environment (Kconfig `FOREIGN_DRIVERS_LX` off, feature
/// `foreign-drivers-lx` off) a row that names a Linux class is refused, not
/// ignored: no server of the class could ever start. With it the same row
/// is admitted.
#[test]
fn lx_class_refused_when_off() {
    let row = "[task.LXFS.ELF]\nlx_class = \"fs\"\n";
    if cfg!(feature = "foreign-drivers-lx") {
        assert_eq!(caps(row), Ok(()));
    } else {
        assert_eq!(caps(row), Err(ParseError::ForeignDriversOff));
    }
}

#[test]
fn an_unknown_key_is_refused() {
    for body in ["[task.A.ELF]\nunknown = 1\n", "[device.x]\nunknown = 1\n"] {
        assert_eq!(caps(body), Err(ParseError::UnknownField));
    }
    let mut topo = Box::new(azos_topology::Topology::empty());
    assert_eq!(azos_topology::parse_sched(b"unknown = 1\n", &mut topo), Err(ParseError::UnknownField));
    assert_eq!(azos_topology::parse_sched(b"[task.A.ELF]\nunknown = 1\n", &mut topo), Err(ParseError::UnknownSection));
    assert_eq!(caps("[sched]\nunknown = 1\n"), Err(ParseError::UnknownSection));
    assert_eq!(azos_topology::parse_sched(b"[energy]\nunknown = 1\n", &mut topo), Err(ParseError::UnknownField));
    assert_eq!(azos_topology::parse_sched(b"[energy.domain.x]\nopps = [ { freq_khz = 1, capacity = 1, power_mw = 1, unknown = 1 } ]\n", &mut topo), Err(ParseError::UnknownField));
    let later = azos_topology::parser::CAPS_FORMAT_MINOR + 1;
    let opt = format!("format = \"1.{later}\"\nopt_unknown = 1\n");
    assert_eq!(parse_binding(opt.as_bytes()).map(|b| b.minor), Ok(later));
    let plain = format!("format = \"1.{later}\"\nunknown = 1\n");
    assert_eq!(parse_binding(plain.as_bytes()), Err(ParseError::UnknownField));
}

#[test]
fn hardened_refuses_dtb_firmware() {
    use azos_topology::parser::{parse_binding_for_posture, DtbSource};
    assert_eq!(parse_binding_for_posture(b"format = \"1.4\"\ndtb = firmware\n", true), Err(ParseError::DtbPosture));
    let binding = parse_binding_for_posture(b"format = \"1.4\"\ndtb = image\n", true).unwrap();
    assert_eq!(binding.dtb, Some(DtbSource::Image));
    let mut emitted = String::new();
    let topology = Box::new(azos_topology::Topology::empty());
    azos_topology::emit::emit_caps(&topology, &binding, &mut emitted).unwrap();
    assert_eq!(parse_binding_for_posture(emitted.as_bytes(), true).unwrap().dtb, Some(DtbSource::Image));
}

/// The reader the boot calls follows this build's option.
#[test]
fn firmware_dtb_follows_the_option() {
    let r = azos_topology::parser::parse_binding(b"format = \"1.4\"\ndtb = firmware\n");
    assert_eq!(r.is_ok(), azos_limits::TOPOLOGY_FIRMWARE_DTB);
}

#[test]
fn general_accepts_dtb_firmware() {
    use azos_topology::parser::{parse_binding_for_posture, DtbSource};
    assert_eq!(parse_binding_for_posture(b"format = \"1.4\"\ndtb = firmware\n", false).unwrap().dtb, Some(DtbSource::Firmware));
    assert_eq!(parse_binding_for_posture(b"dtb = firmware\ndtb = image\n", false), Err(ParseError::BadValue));
    assert_eq!(parse_binding_for_posture(b"dtb = other\n", false), Err(ParseError::UnknownEnumValue));
}

/// A signed topology written for the tree in the image does not run on the firmware's, nor the other way round.
/// Canary `topo-dtb-source-ignored`.
#[test]
fn tree_source_is_the_boots() {
    use azos_topology::parser::DtbSource::{Firmware, Image};
    use azos_topology::signed::{check_tree, SignedRefusal};
    let image = b"format = \"1.4\"\ndtb = image\n";
    assert_eq!(check_tree(image, Some(Image)), Ok(()));
    assert_eq!(check_tree(image, Some(Firmware)), Err(SignedRefusal::DeviceTree));
    assert_eq!(check_tree(image, None), Ok(()), "x86_64 has no tree");
    assert_eq!(check_tree(b"format = \"1.4\"\n", Some(Firmware)), Ok(()), "the file does not say");
    assert_eq!(SignedRefusal::DeviceTree.code() >> 28, 14);
}
