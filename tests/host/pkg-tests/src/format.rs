// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The container and the metadata parser, byte by byte.

use super::*;
use azos_pkg::container::ParseError;
use azos_pkg::meta::{Meta, MetaError, LONG_IMAGE_NAME_META_MINOR, LONG_IMAGE_STEM_MAX, META_FORMAT_MINOR};
use azos_pkg::Package;

#[test]
fn the_container_splits_into_its_parts() {
    let bytes = build(&Spec::acme(), &author());
    let p = Package::parse(&bytes).unwrap();
    assert_eq!((p.alg_id, p.key.len(), p.sig.len()), (1, 32, 64));
    assert!(p.meta.starts_with(b"format = 1"));
    assert_eq!(p.images.len(), 300);
    assert_eq!(p.message().len(), 78);
    // The id of the key is its algorithm and bytes, hashed.
    assert_eq!(p.key_id(), key_id(1, author().verifying_key().as_bytes()));
    assert_ne!(key_id(1, &[1; 32]), key_id(2, &[1; 32]));
}

/// No prefix of a package is one, and nothing may follow it.
#[test]
fn every_truncation_and_extension_is_refused() {
    let bytes = build(&Spec::acme(), &author());
    for n in 0..bytes.len() {
        assert_eq!(Package::parse(&bytes[..n]).unwrap_err(), ParseError::Short, "prefix {n}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(Package::parse(&longer).unwrap_err(), ParseError::Length);
    let mut bad = bytes.clone();
    bad[0] = b'X';
    assert_eq!(Package::parse(&bad).unwrap_err(), ParseError::Magic);
    let mut bad = bytes.clone();
    bad[4] = 2;
    assert_eq!(Package::parse(&bad).unwrap_err(), ParseError::Format(2));
    // Lengths that would wrap a narrow sum, or past a ceiling.
    let mut bad = bytes.clone();
    bad[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    bad[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(Package::parse(&bad).unwrap_err(), ParseError::Length);
    let mut bad = bytes.clone();
    bad[8..10].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(Package::parse(&bad).unwrap_err(), ParseError::Length);
}

fn meta_with(edit: impl Fn(&str) -> String) -> Result<(), MetaError> {
    let text = edit(&Spec::acme().meta());
    Meta::parse(text.as_bytes()).map(|_| ())
}

#[test]
fn the_metadata_is_read_exactly() {
    let text = Spec::acme().meta();
    let m = Meta::parse(text.as_bytes()).unwrap();
    assert_eq!((m.name, m.version, m.abi), ("acme-vision", "1.2.0", azos_abi::ABI_VERSION));
    assert!(m.runs_on(HwClass::Sbc) && m.runs_on(HwClass::Desktop));
    assert!(!m.runs_on(HwClass::Embedded) && !m.runs_on(HwClass::Server));
    assert_eq!(m.api(), &[("Names", 1)]);
    assert_eq!((m.images().len(), m.images()[0].name, m.images()[0].size), (1, "ACME.ELF", 300));
    // Comments, blank lines, CRLF.
    assert!(Meta::parse(text.replace('\n', "\r\n").replace("format", "# c\r\nformat").as_bytes()).is_ok());
}

#[test]
fn a_malformed_metadata_is_refused() {
    let cases: &[(&str, Box<dyn Fn(&str) -> String>, MetaError)] = &[
        ("format 2", Box::new(|t| t.replacen("format = 1", "format = 2", 1)), MetaError::Format),
        ("format not first", Box::new(|t| t.replacen("format = 1\n", "", 1).replacen("version", "format = 1\nversion", 1)), MetaError::Format),
        ("repeated name", Box::new(|t| t.replacen("name", "name = \"x\"\nname", 1)), MetaError::Repeated),
        ("unknown key", Box::new(|t| t.replacen("abi", "colour = 1\nabi", 1)), MetaError::Unknown),
        ("name outside its alphabet", Box::new(|t| t.replace("acme-vision", "acme vision")), MetaError::Value),
        ("name with a quote", Box::new(|t| t.replace("\"acme-vision\"", "\"acme\\\"x\"")), MetaError::Value),
        ("epoch repeated", Box::new(|t| t.replacen("sec_epoch", "sec_epoch = 1\nsec_epoch", 1)), MetaError::Repeated),
        ("epoch not a number", Box::new(|t| t.replacen("sec_epoch = 0", "sec_epoch = \"0\"", 1)), MetaError::Value),
        ("missing epoch", Box::new(|t| t.replacen("sec_epoch", "#sec_epoch", 1)), MetaError::Missing),
        ("abi leading zero", Box::new(|t| t.replacen("abi = ", "abi = 0", 1)), MetaError::Value),
        ("unknown hardware", Box::new(|t| t.replace("\"sbc\"", "\"toaster\"")), MetaError::Value),
        ("hardware twice", Box::new(|t| t.replace("\"desktop\"", "\"sbc\"")), MetaError::Value),
        ("empty hardware", Box::new(|t| t.replace("[\"sbc\", \"desktop\"]", "[]")), MetaError::Value),
        ("short sbom hash", Box::new(|t| t.replacen("sbom_sha256 = \"", "sbom_sha256 = \"00", 1)), MetaError::Value),
        ("upper-case hash", Box::new(|t| t.replacen("sbom_sha256 = \"", "sbom_sha256 = \"A", 1).replacen("A", "A", 1)), MetaError::Value),
        ("missing abi", Box::new(|t| t.replacen("abi", "#abi", 1)), MetaError::Missing),
        ("no image", Box::new(|t| t.split("[image.").next().unwrap().to_string()), MetaError::Missing),
        ("image without a hash", Box::new(|t| t.replace("\nsha256 =", "\n#sha256 =")), MetaError::Missing),
        ("image not 8.3", Box::new(|t| t.replace("ACME.ELF", "ACMEACMEA.ELF")), MetaError::Value),
        ("image lower case", Box::new(|t| t.replace("ACME.ELF", "acme.ELF")), MetaError::Value),
        ("image not an ELF", Box::new(|t| t.replace("ACME.ELF", "ACME.BIN")), MetaError::Value),
        ("image path", Box::new(|t| t.replace("ACME.ELF", "../ACME.ELF")), MetaError::Value),
        ("image twice", Box::new(|t| format!("{t}\n[image.ACME.ELF]\nsize = 1\nsha256 = \"{}\"\n", "00".repeat(32))), MetaError::Repeated),
        ("zero size", Box::new(|t| t.replace("size = 300", "size = 0")), MetaError::Value),
        ("size twice", Box::new(|t| t.replace("size = 300", "size = 300\nsize = 300")), MetaError::Repeated),
        ("unknown section", Box::new(|t| format!("{t}\n[extra]\n")), MetaError::Unknown),
        ("api level zero", Box::new(|t| t.replace("Names = 1", "Names = 0")), MetaError::Value),
        ("api twice", Box::new(|t| t.replace("Names = 1", "Names = 1\nNames = 1")), MetaError::Repeated),
        ("api after an image", Box::new(|t| format!("{}\n[api]\nX = 1\n", t.replace("\n[api]\nNames = 1\n", ""))), MetaError::Unknown),
        ("api twice as a section", Box::new(|t| format!("{}\n[api]\nX = 1\n", t)), MetaError::Repeated),
        ("a line that is nothing", Box::new(|t| format!("{t}garbage\n")), MetaError::Syntax),
    ];
    for (what, edit, want) in cases {
        assert_eq!(meta_with(edit), Err(*want), "{what}");
    }
    assert_eq!(Meta::parse(&[0xFF, 0xFE]).map(|_| ()), Err(MetaError::Text));
    // More images or levels than the Kconfig tables hold.
    let many: String = (0..azos_pkg::MAX_IMAGES + 1)
        .map(|i| format!("\n[image.I{i}.ELF]\nsize = 1\nsha256 = \"{}\"\n", "00".repeat(32)))
        .collect();
    let head = Spec::acme().meta().split("[image.").next().unwrap().to_string();
    assert_eq!(Meta::parse(format!("{head}{many}").as_bytes()).map(|_| ()), Err(MetaError::TooMany));
}

#[test]
fn object_section_needs_known_kind() {
    for kind in ["", "unknown", "\"\""] {
        assert_eq!(meta_with(|t| format!("{t}\n[object.x]\nkind = {kind}\n")), Err(MetaError::Value));
    }
    assert_eq!(meta_with(|t| format!("{t}\n[object.x]\n")), Err(MetaError::Missing));
    for kind in ["driver", "firmware", "module"] {
        assert_eq!(meta_with(|t| format!("{t}\n[object.x]\nkind = {kind}\n")), Err(MetaError::Reserved));
    }
}

/// **Discriminates.** A driver manifest is refused as reserved whatever place it names, and `place` outside the manifest is an unknown key.
#[test]
fn driver_manifest_is_reserved() {
    for place in ["kernel", "ring3", "lx", "lxvm", "lxvm-user"] {
        assert_eq!(meta_with(|t| format!("{t}\n[driver]\nplace = \"{place}\"\n")), Err(MetaError::Reserved), "{place}");
    }
    assert_eq!(meta_with(|t| format!("{t}\nplace = \"lxvm\"\n")), Err(MetaError::Unknown));
}

/// The metadata of `acme` in format 1.3, with `lines` under `[driver]`.
fn driver_meta(lines: &str) -> Result<Vec<String>, MetaError> {
    let mut s = Spec::acme();
    s.driver = Some(lines.into());
    let text = s.meta();
    Meta::parse(text.as_bytes()).map(|m| m.driver().expect("a driver").matches().map(|p| format!("{p:?}")).collect())
}

/// Place and match, once each, after the images. Every way to write another section is refused by what is wrong with it.
#[test]
fn driver_section_is_closed() {
    let ring3 = |list: &str| driver_meta(&format!("place = \"ring3\"\nmatch = {list}"));
    assert_eq!(ring3("[\"virtio:4\", \"dt:sifive,test1\"]"), Ok(vec!["Virtio(4)".into(), "Dt(\"sifive,test1\")".into()]));
    for (list, why) in [
        ("[]", MetaError::Missing),
        ("[\"virtio:4\", \"virtio:4\"]", MetaError::Repeated),
        ("[\"virtio:4\",]", MetaError::Value),
        ("[\"virtio:4\" \"virtio:5\"]", MetaError::Value),
        ("[, \"virtio:4\"]", MetaError::Value),
        ("[virtio:4]", MetaError::Value),
        ("\"virtio:4\"", MetaError::Value),
        ("[\"virtio:four\"]", MetaError::Value),
        ("[\"usb:1d6b:2\"]", MetaError::Reserved),
        ("[\"usbclass:3\"]", MetaError::Reserved),
    ] {
        assert_eq!(ring3(list), Err(why), "{list}");
    }
    let one = "match = [\"virtio:4\"]";
    for (lines, why) in [
        (one.to_string(), MetaError::Missing),
        ("place = \"ring3\"".into(), MetaError::Missing),
        (format!("place = \"kernel\"\n{one}"), MetaError::Reserved),
        (format!("place = \"lxvm\"\n{one}"), MetaError::Reserved),
        (format!("place = \"ring0\"\n{one}"), MetaError::Value),
        (format!("place = \"ring3\"\n{one}\n{one}"), MetaError::Repeated),
        (format!("place = \"ring3\"\n{one}\npriority = 1"), MetaError::Unknown),
        (format!("place = \"ring3\"\n{one}\n[driver]"), MetaError::Repeated),
        (format!("place = \"ring3\"\n{one}\n[image.B.ELF]"), MetaError::Unknown),
    ] {
        assert_eq!(driver_meta(&lines), Err(why), "{lines}");
    }
}

/// A place on the bus is no identity: two equal devices swap theirs with the slot they are in. **Canary.**
/// `pkg-selector-order-canary`: the section reads.
#[test]
fn driver_match_has_no_order() {
    for s in ["virtio:4#1", "dt:sifive,test1#0"] {
        assert_eq!(driver_meta(&format!("place = \"ring3\"\nmatch = [\"{s}\"]")), Err(MetaError::Value), "{s}");
    }
}

#[test]
fn path_not_object_name() {
    for name in ["../x", "x/y", "x\\y", ".", "..", ""] {
        assert_eq!(meta_with(|t| format!("{t}\n[object.{name}]\nkind = firmware\n")), Err(MetaError::Value));
    }
}

fn with_format(v: &str) -> Result<(), MetaError> {
    meta_with(|t| t.replacen("format = 1", &format!("format = {v}"), 1))
}

/// The version is the string `"1.N"`, up to this build's minor; the bare major `1` still reads.
#[test]
fn string_metadata_version_read() {
    assert_eq!(with_format("\"1.0\""), Ok(()));
    assert_eq!(with_format("\"1.1\""), Ok(()));
    assert_eq!(with_format("1"), Ok(()));
    for minor in 0..=META_FORMAT_MINOR {
        assert_eq!(with_format(&format!("\"1.{minor}\"")), Ok(()), "{minor}");
    }
    assert_eq!(with_format(&format!("\"1.{}\"", META_FORMAT_MINOR + 1)), Err(MetaError::Format));
    for v in ["\"2.0\"", "\"1\"", "\"1.\"", "\".0\"", "\"1.0.0\"", "\"01.0\"", "\"\"", "\"1.0"] {
        assert_eq!(with_format(v), Err(MetaError::Format), "{v}");
    }
}

/// An unquoted `1.0` is a float to a TOML reader (1.10 reads as 1.1): refused with the error that names the fix.
#[test]
fn float_metadata_version_refused() {
    for v in ["1.0", "1.1", "1.10", "2.0", "1.", "1.x"] {
        assert_eq!(with_format(v), Err(MetaError::FormatWriteAsString), "{v}");
    }
    assert_eq!(with_format(".5"), Err(MetaError::Format));
}

const LONG: &str = "ACME_VISION_DAEMON.ELF";

fn long_meta(minor: u32) -> String {
    let head = format!("format = \"1.{minor}\"\n");
    Spec::acme().meta().replacen("format = 1\n", &head, 1).replace("ACME.ELF", LONG)
}

/// **A long image name needs its minor**: below it the name is 8.3.
///
/// **Canary.** `pkg-long-name-any-minor-canary`: the long form is read at every minor.
#[test]
fn long_name_needs_its_minor() {
    assert_eq!(Meta::parse(long_meta(1).as_bytes()).map(|_| ()), Err(MetaError::Value));
    let text = long_meta(LONG_IMAGE_NAME_META_MINOR);
    let m = Meta::parse(text.as_bytes()).unwrap();
    assert_eq!(m.images()[0].name, LONG);
}

/// **A long name has its bound and its alphabet**: the stem is as long as a row name allows, upper case.
#[test]
fn long_name_is_bounded() {
    let named = |n: &str| long_meta(LONG_IMAGE_NAME_META_MINOR).replace(LONG, n);
    let at = format!("{}.ELF", "A".repeat(LONG_IMAGE_STEM_MAX));
    assert!(Meta::parse(named(&at).as_bytes()).is_ok());
    let over = format!("{}.ELF", "A".repeat(LONG_IMAGE_STEM_MAX + 1));
    for bad in [over.as_str(), ".ELF", "acme_vision_daemon.ELF", "ACME-VISION.ELF", "ACME_VISION_DAEMON.BIN", "../ACME_VISION.ELF"] {
        assert_eq!(Meta::parse(named(bad).as_bytes()).map(|_| ()), Err(MetaError::Value), "{bad}");
    }
}

/// **A set's `row` names a long image** the way the image is named.
#[test]
fn long_name_row_key() {
    let text = format!(
        "{}\n[image.HELPER.ELF]\nrow = \"{LONG}\"\nsize = 1\nsha256 = \"{}\"\n",
        long_meta(LONG_IMAGE_NAME_META_MINOR),
        "00".repeat(32)
    );
    let m = Meta::parse(text.as_bytes()).unwrap();
    assert_eq!(m.images()[1].row_name(), LONG);
}
