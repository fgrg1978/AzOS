// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The CAPS.TOML keys v1 reserves (`telemetry`, `tripwire`, `ttl`,
//! `raise_effect`): a well formed one is refused as
//! `Reserved`, a malformed one by its own error, and the `false` default of
//! the two flags says nothing. The effect rule only raises, and an lx row may
//! hold the shared region of a USB class.

use crate::topo_rows::{parse_with, SCHED};
use azos_topology::parser::{check_effect_raise, effect_class_word, EFFECT_RAISE_KEY};
#[cfg(feature = "foreign-drivers-lx")]
use azos_topology::AdmissionError;
use azos_topology::{parse_binding, ParseError};

fn caps(body: &str) -> Result<(), ParseError> {
    let src: &'static str = Box::leak(format!("format = 1\n{body}").into_boxed_str());
    parse_with(SCHED, src).1
}

fn grant(fields: &str) -> Result<(), ParseError> {
    caps(&format!("[task.A.ELF]\ncaps = [ {{ {fields} }} ]\n"))
}

/// **Canary** `topo-reserved-canary`: a reserved key is read as no key.
#[test]
fn reserved_keys_are_refused() {
    let node = "kind = \"node\", target = \"/fat\", perm = \"r\"";
    assert_eq!(caps("[task.A.ELF]\ntelemetry = true\n"), Err(ParseError::Reserved));
    assert_eq!(grant(&format!("{node}, tripwire = true")), Err(ParseError::Reserved));
    assert_eq!(grant(&format!("{node}, ttl = 30")), Err(ParseError::Reserved));
    assert_eq!(grant(&format!("{node}, {EFFECT_RAISE_KEY} = \"irreversible\"")), Err(ParseError::Reserved));
    for key in ["mobility = \"pinned\"", "replay = true", "projection = true"] {
        assert_eq!(caps(&format!("[task.A.ELF]\n{key}\n")), Err(ParseError::Reserved), "{key}");
    }
    assert_eq!(grant(&format!("{node}, label = \"secret\"")), Err(ParseError::Reserved));
    let hex = "ab".repeat(32);
    let top = format!("dtb_sha256 = \"{hex}\"\n[task.A.ELF]\n");
    assert_eq!(caps(&top), Err(ParseError::UnknownField));
    assert_eq!(parse_binding(format!("format = 1\ndtb_sha256 = \"{hex}\"\n").as_bytes()), Err(ParseError::UnknownField));
    assert_eq!(caps("[storage]\nroot = \"gpt:x\"\n"), Err(ParseError::Reserved));
    assert_eq!(caps("[device.x]\nirq.vectors = 8\n"), Err(ParseError::Reserved));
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
