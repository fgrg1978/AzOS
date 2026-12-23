// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The task keys `install` and `filled_by`: a row is required or deferred, and a deferred row names who fills it.

use azos_topology::emit::emit_caps;
use azos_topology::parser::{CAPS_FORMAT_MAX, CAPS_FORMAT_MINOR, INSTALL_ROW_MINOR};
use azos_topology::install::{on_missing_image, MissingImageAction};
use azos_topology::types::{deferred_allowed, FilledBy, InstallMode};
use azos_topology::{AdmissionError, Binding, MaybeStr, ParseError, RowKind, Topology};

use crate::topo_rows::{parse_with, round_trip, SCHED};

const HEX: &str = "ab";

fn digest() -> [u8; 32] {
    [0xab; 32]
}

fn parse(minor: u16, keys: &str) -> (Box<Topology<'static>>, Result<(), ParseError>) {
    let src = format!("format = \"{CAPS_FORMAT_MAX}.{minor}\"\n[task.SVC.ELF]\n{keys}caps = []\n");
    parse_with(SCHED, Box::leak(src.into_boxed_str()))
}

fn current(keys: &str) -> (Box<Topology<'static>>, Result<(), ParseError>) {
    parse(CAPS_FORMAT_MINOR, keys)
}

fn bad_row(r: &Result<(), ParseError>) -> bool {
    matches!(r, Err(ParseError::Admission(AdmissionError::BadRow(RowKind::Task))))
}

#[test]
fn install_defaults_to_required() {
    let (t, r) = current("");
    assert_eq!(r, Ok(()));
    assert_eq!((t.tasks()[0].install, t.tasks()[0].filled_by), (InstallMode::Required, None));
    let mut caps = String::new();
    emit_caps(&t, &Binding::default(), &mut caps).unwrap();
    assert!(!caps.contains("install") && !caps.contains("filled_by"), "{caps}");
    let (t, r) = current("install = \"required\"\n");
    assert_eq!(r, Ok(()));
    assert_eq!(t.tasks()[0].install, InstallMode::Required);
}

#[test]
fn deferred_names_its_filler() {
    let keys = format!("install = \"deferred\"\nfilled_by = {{ signer = \"vendor\", image_sha256 = \"{}\" }}\n", HEX.repeat(32));
    let (t, r) = current(&keys);
    assert_eq!(r, Ok(()));
    let task = &t.tasks()[0];
    assert_eq!(task.install, InstallMode::Deferred);
    let f = task.filled_by.unwrap();
    assert_eq!((f.signer.as_bytes(), f.image_sha256), (&b"vendor"[..], Some(digest())));
    assert_eq!(round_trip(&t), None);
    let (_, r) = current("install = \"deferred\"\nfilled_by = { signer = \"vendor\" }\n");
    assert_eq!(r, Ok(()));
}

#[test]
fn deferred_without_filler_refused() {
    let (_, r) = current("install = \"deferred\"\n");
    assert!(bad_row(&r), "{r:?}");
    let (_, r) = current("install = \"deferred\"\nfilled_by = {}\n");
    assert!(bad_row(&r), "{r:?}");
}

#[test]
fn required_with_filler_refused() {
    let (_, r) = current("filled_by = { signer = \"vendor\" }\n");
    assert!(bad_row(&r), "{r:?}");
}

/// **Canary** `deferred-required-canary`: a deferred row says `required = true` and is admitted.
#[test]
fn deferred_required_refused() {
    let deferred = "install = \"deferred\"\nfilled_by = { signer = \"vendor\" }\n";
    for keys in [format!("required = true\n{deferred}"), format!("{deferred}required = true\n")] {
        let (_, r) = current(&keys);
        assert!(bad_row(&r), "{r:?}");
    }
    let (t, r) = current(&format!("required = false\n{deferred}"));
    assert_eq!(r, Ok(()));
    assert!(!t.tasks()[0].required);
    let (t, r) = current("required = true\n");
    assert_eq!(r, Ok(()));
    assert!(t.tasks()[0].required);
}

#[test]
fn deferred_lazy_row_accepted() {
    let (t, r) = current("install = \"deferred\"\nstart = false\nfilled_by = { signer = \"vendor\" }\n");
    assert_eq!(r, Ok(()));
    assert!(!t.tasks()[0].start);
}

#[test]
fn install_values_checked() {
    let (_, r) = current("install = \"later\"\n");
    assert_eq!(r, Err(ParseError::UnknownEnumValue));
    let (_, r) = current("install = \"deferred\"\nfilled_by = { signer = \"v\", nick = \"x\" }\n");
    assert_eq!(r, Err(ParseError::UnknownField));
    let (_, r) = current("install = \"deferred\"\nfilled_by = { image_sha256 = \"abcd\" }\n");
    assert!(r.is_err(), "{r:?}");
    let (_, r) = current("install = \"deferred\"\ninstall = \"deferred\"\n");
    assert_eq!(r, Err(ParseError::BadValue));
}

#[test]
fn install_keys_need_minor_six() {
    assert_eq!(INSTALL_ROW_MINOR, 8);
    assert!(CAPS_FORMAT_MINOR >= INSTALL_ROW_MINOR);
    for minor in 0..INSTALL_ROW_MINOR {
        let (_, r) = parse(minor, "install = \"required\"\n");
        assert_eq!(r, Err(ParseError::UnknownField), "minor {minor}");
        let (_, r) = parse(minor, "install = \"deferred\"\nfilled_by = { signer = \"v\" }\n");
        assert_eq!(r, Err(ParseError::UnknownField), "minor {minor}");
    }
}

#[test]
fn deferred_refused_on_static_postures() {
    assert!(deferred_allowed(true));
    assert!(!deferred_allowed(false));
    let filler = Some(FilledBy { signer: MaybeStr::from_bytes(b"vendor"), image_sha256: None });
    for accepted in [true, false] {
        let (mut t, r) = current("");
        assert_eq!(r, Ok(()));
        let r = t.set_last_task_install_under(accepted, InstallMode::Deferred, filler);
        if accepted {
            assert_eq!(r, Ok(true));
            assert_eq!(t.tasks()[0].install, InstallMode::Deferred);
        } else {
            assert_eq!(r, Err(AdmissionError::BadRow(RowKind::Task)));
            assert_eq!(t.tasks()[0].install, InstallMode::Required);
        }
        let r = t.set_last_task_install_under(accepted, InstallMode::Required, None);
        assert_eq!(r, Ok(true), "a required row is admitted either way");
    }
}

/// The setter the parser calls follows this build's option.
#[test]
fn deferred_rows_follow_the_option() {
    let filler = Some(FilledBy { signer: MaybeStr::from_bytes(b"vendor"), image_sha256: None });
    let (mut t, r) = current("");
    assert_eq!(r, Ok(()));
    assert_eq!(t.set_last_task_install(InstallMode::Deferred, filler).is_ok(), azos_limits::TOPOLOGY_DEFERRED_ROWS);
}

#[test]
fn only_the_named_filler_fills() {
    let both = FilledBy { signer: MaybeStr::from_bytes(b"vendor"), image_sha256: Some(digest()) };
    assert!(both.admits(b"vendor", &digest()));
    assert!(!both.admits(b"other", &digest()));
    assert!(!both.admits(b"vendor", &[0; 32]));
    let signer_only = FilledBy { signer: MaybeStr::from_bytes(b"vendor"), image_sha256: None };
    assert!(signer_only.admits(b"vendor", &[7; 32]));
    assert!(!signer_only.admits(b"", &[7; 32]));
    let digest_only = FilledBy { signer: MaybeStr::from_bytes(b""), image_sha256: Some(digest()) };
    assert!(digest_only.admits(b"anyone", &digest()));
    assert!(!digest_only.admits(b"anyone", &[0; 32]));
    let nobody = FilledBy { signer: MaybeStr::from_bytes(b""), image_sha256: None };
    assert!(!nobody.admits(b"vendor", &digest()));
}

fn filler_file(signer_row: &str) -> String {
    format!(
        "format = \"{CAPS_FORMAT_MAX}.{CAPS_FORMAT_MINOR}\"\n{signer_row}[task.SVC.ELF]\n\
         install = \"deferred\"\nfilled_by = {{ signer = \"vendor\" }}\ncaps = []\n"
    )
}

#[test]
fn filler_must_be_listed() {
    let signer = format!("[signer.vendor]\nkey_id = \"{}\"\nmem_pages_max = 64\n", "01".repeat(32));
    let with: &'static str = Box::leak(filler_file(&signer).into_boxed_str());
    let without: &'static str = Box::leak(filler_file("").into_boxed_str());
    let (t, r) = parse_with(SCHED, with);
    assert_eq!(r, Ok(()));
    assert_eq!(t.filler_of(b"SVC.ELF").map(|f| f.signer.as_bytes().to_vec()), Some(b"vendor".to_vec()));
    assert_eq!(t.filler_of(b"OTHER.ELF"), None);
    let listed = t.admission_check();
    let (t, r) = parse_with(SCHED, without);
    assert_eq!(r, Ok(()));
    let unlisted = t.admission_check();
    assert_ne!(listed, unlisted, "the same file is admitted only with its signer listed");
    assert_eq!(unlisted, Err(AdmissionError::BadRow(RowKind::Task)));
}

#[test]
fn a_missing_image_is_recorded() {
    for hardened in [false, true] {
        for safe_set in [false, true] {
            for holds in [false, true] {
                assert!(on_missing_image(holds, hardened, safe_set).record, "holds {holds} hardened {hardened} safe_set {safe_set}");
            }
        }
    }
}

#[test]
fn missing_image_reaction_by_build() {
    assert_eq!(on_missing_image(true, true, true).action, MissingImageAction::SafeMode);
    assert_eq!(on_missing_image(true, false, true).action, MissingImageAction::Warn);
    for hardened in [false, true] {
        assert_eq!(on_missing_image(true, hardened, false).action, MissingImageAction::RefuseAlarm);
    }
}

/// Safe mode never confirms a boot: a row that does not hold the boot (not the manager, not `required = true`) is only left out,
/// in every build. Canary `missing-optional-holds-boot-canary`: it reacts as a row that holds it.
#[test]
fn optional_image_gap_leaves_boot() {
    for hardened in [false, true] {
        for safe_set in [false, true] {
            assert_eq!(on_missing_image(false, hardened, safe_set).action, MissingImageAction::Left, "hardened {hardened} safe_set {safe_set}");
        }
    }
}
