// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The CAPS.TOML keys v1 reserves (`telemetry`, `tripwire`, `ttl`,
//! `dtb_sha256`, `raise_effect`, and the wake keys `thaws` and `wakes`): a
//! well formed one is refused as
//! `Reserved`, a malformed one by its own error, and the `false` default of
//! the two flags says nothing. The effect rule only raises, and an lx row may
//! hold the shared region of a USB class.

use crate::topo_rows::{parse_with, SCHED};
use azos_topology::parser::{check_effect_raise, effect_class_word, EFFECT_RAISE_KEY};
#[cfg(feature = "foreign-drivers-lx")]
use azos_topology::AdmissionError;
use azos_topology::{parse_binding, ParseError, MAX_TASK_NAME_LEN};

fn caps(body: &str) -> Result<(), ParseError> {
    let src: &'static str = Box::leak(format!("format = 1\n{body}").into_boxed_str());
    parse_with(SCHED, src).1
}

fn grant(fields: &str) -> Result<(), ParseError> {
    caps(&format!("[task.A.ELF]\ncaps = [ {{ {fields} }} ]\n"))
}

fn activity(keys: &str) -> Result<(), ParseError> {
    caps(&format!("[task.A.ELF]\n[activity.tick]\ntask = \"A.ELF\"\n{keys}"))
}

const IRQ: &str = "kind = \"device\", target = \"irq.33\", perm = \"r\"";

/// **Canary** `topo-reserved-canary`: a reserved key is read as no key.
#[test]
fn reserved_keys_are_refused() {
    let node = "kind = \"node\", target = \"/fat\", perm = \"r\"";
    assert_eq!(caps("[task.A.ELF]\ntelemetry = true\n"), Err(ParseError::Reserved));
    assert_eq!(grant(&format!("{node}, tripwire = true")), Err(ParseError::Reserved));
    assert_eq!(grant(&format!("{node}, ttl = 30")), Err(ParseError::Reserved));
    assert_eq!(grant(&format!("{node}, {EFFECT_RAISE_KEY} = \"irreversible\"")), Err(ParseError::Reserved));
    let hex = "ab".repeat(32);
    let top = format!("dtb_sha256 = \"{hex}\"\n[task.A.ELF]\n");
    assert_eq!(caps(&top), Err(ParseError::Reserved));
    assert_eq!(parse_binding(format!("format = 1\ndtb_sha256 = \"{hex}\"\n").as_bytes()), Err(ParseError::Reserved));
    assert_eq!(grant(&format!("{IRQ}, thaws = \"UI.ELF\"")), Err(ParseError::Reserved));
    assert_eq!(grant("kind = \"device\", target = \"msi.0\", thaws = \"UI.ELF\""), Err(ParseError::Reserved));
    assert_eq!(grant("kind = \"memobj\", target = \"input.events\", thaws = \"UI.ELF\""), Err(ParseError::Reserved));
    assert_eq!(activity("trigger = \"timer\"\nperiod_ms = 60000\nwakes = true\n"), Err(ParseError::Reserved));
}

/// A wake key is checked for where it may stand: `thaws` on an interrupt or
/// the input stream only, `wakes` on a timer activity only, and `wakes =
/// false` says nothing.
#[test]
fn wake_keys_are_validated() {
    assert_eq!(grant(IRQ), Ok(()));
    assert_eq!(grant(&format!("{IRQ}, thaws = \"\"")), Err(ParseError::BadValue));
    assert_eq!(grant(&format!("{IRQ}, thaws = 1")), Err(ParseError::TypeMismatch));
    assert_eq!(grant(&format!("{IRQ}, thaws = \"{}\"", "A".repeat(MAX_TASK_NAME_LEN + 1))), Err(ParseError::BadValue));
    assert_eq!(grant("kind = \"device\", target = \"mmio.0\", thaws = \"UI.ELF\""), Err(ParseError::BadValue));
    assert_eq!(grant("kind = \"memobj\", target = \"klog.ring\", thaws = \"UI.ELF\""), Err(ParseError::BadValue));
    assert_eq!(grant("kind = \"endpoint\", target = \"entropy\", thaws = \"UI.ELF\""), Err(ParseError::BadValue));
    assert_eq!(activity("trigger = \"timer\"\nperiod_ms = 60000\nwakes = false\n"), Ok(()));
    assert_eq!(activity("trigger = \"idle\"\nwakes = true\n"), Err(ParseError::BadValue));
    assert_eq!(activity("trigger = \"timer\"\nperiod_ms = 1\nwakes = 1\n"), Err(ParseError::BadValue));
    assert_eq!(activity("trigger = \"timer\"\nperiod_ms = 1\nwakes = true\nwakes = true\n"), Err(ParseError::BadValue));
}

/// A reserved key that is malformed fails by its own error, and a flag at
/// its default is read and says nothing.
#[test]
fn reserved_keys_are_validated() {
    let node = "kind = \"node\", target = \"/fat\", perm = \"r\"";
    assert_eq!(caps("[task.A.ELF]\ntelemetry = false\n"), Ok(()));
    assert_eq!(grant(&format!("{node}, tripwire = false")), Ok(()));
    assert_eq!(grant(&format!("{node}, ttl = 0")), Err(ParseError::BadValue));
    assert_eq!(grant(&format!("{node}, ttl = \"x\"")), Err(ParseError::TypeMismatch));
    assert_eq!(grant(&format!("{node}, tripwire = 1")), Err(ParseError::TypeMismatch));
    assert_eq!(grant("kind = \"endpoint\", target = \"entropy\", tripwire = true"), Err(ParseError::BadValue));
    assert_eq!(grant(&format!("{node}, {EFFECT_RAISE_KEY} = \"loud\"")), Err(ParseError::UnknownEnumValue));
    assert_eq!(grant(&format!("{node}, {EFFECT_RAISE_KEY} = 2")), Err(ParseError::TypeMismatch));
    assert!(caps("[task.A.ELF]\ntelemetry = 2\n").is_err());
    assert_ne!(caps("dtb_sha256 = \"abc\"\n[task.A.ELF]\n"), Err(ParseError::Reserved));
    assert!(caps("dtb_sha256 = \"abc\"\n[task.A.ELF]\n").is_err());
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
