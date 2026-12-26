// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every refusal of the installer and of the boot's apply has a test that produces it: the variants are read from the source, so
//! one added without a line in [`TABLE`] fails here. The refusals of a whole-system update are not in it.

use azos_pkg::apply::BootWhy;
use azos_pkg::receipt::lacking;

/// The refusal; the module and the test that produce it; what that test asserts, when it does not name the refusal.
const TABLE: &[(&str, &str, &str, &str)] = &[
    ("Refusal::Container", "service", "garbage_is_refused_and_recorded", ""),
    ("Refusal::Algorithm", "cases", "an_algorithm_id_this_build_does_not_verify_is_refused", ""),
    ("Refusal::UnknownSigner", "cases", "a_package_signed_by_another_author_is_refused", ""),
    ("Refusal::NoSigner", "cases", "device_without_signers_says_so", ""),
    ("Refusal::Signature", "cases", "a_forged_signature_is_refused", ""),
    ("Refusal::Meta", "cases", "a_package_cannot_replace_a_row", ""),
    ("Refusal::Images", "cases", "an_image_that_is_not_the_signed_one_is_refused", ""),
    ("Refusal::Hardware", "cases", "a_package_runs_only_where_its_manifest_says", ""),
    ("Refusal::Abi", "cases", "a_package_runs_only_where_its_manifest_says", ""),
    ("Refusal::Epoch", "cases", "a_package_below_the_epoch_floor_is_refused", ""),
    ("Refusal::Api", "cases", "interface_levels_are_checked_against_the_device", ""),
    ("Refusal::ForeignSection", "cases", "a_package_cannot_carry_policy", ""),
    ("Refusal::Rows", "cases", "a_refusal_at_the_rows_carries_the_parse_error", ""),
    ("Refusal::RowsImages", "cases", "rows_and_images_correspond_one_to_one", ""),
    ("Refusal::OutsideWarrants", "cases", "a_row_outside_the_signers_ceiling_is_refused", ""),
    ("Refusal::OutsideImports", "cases", "a_row_that_imports_a_name_outside_the_signers_ceiling_is_refused", ""),
    ("Refusal::OutsideReceives", "cases", "a_row_that_receives_a_name_outside_the_signers_ceiling_is_refused", ""),
    ("Refusal::OutsideClass", "cases", "class_outside_the_signers_is_refused", ""),
    ("Refusal::OutsidePrincipal", "cases", "principal_follows_the_class", ""),
    ("Refusal::OutsideKey", "row_keys", "partition_of_another_is_refused", "refused(PackageKey::Partition)"),
    ("Refusal::RealTime", "cases", "real_time_and_frames_are_the_signers_to_allow", ""),
    ("Refusal::Frames", "cases", "real_time_and_frames_are_the_signers_to_allow", ""),
    ("Refusal::Auditor", "auditor", "a_certified_vendors_auditor_row_is_admitted_and_no_other", ""),
    ("Refusal::Required", "required", "required_package_row_refused", ""),
    ("Refusal::DeferredFiller", "deferred", "wrong_signer_filler_is_refused", ""),
    ("Refusal::Profile", "calls", "call_past_ceiling_refused", ""),
    ("Refusal::OutsideMatch", "cases", "grants_stay_inside_the_driver_match", ""),
    ("Refusal::Admission", "cases", "a_manifest_that_breaks_a_neverallow_rule_is_refused", ""),
    ("Refusal::Boot", "apply", "unread_package_keeps_its_programs", ""),
    ("Refusal::Index", "upgrade", "taken_index_slot_is_refused", ""),
    ("Refusal::Upgrade", "upgrade", "upgrade_without_a_report_or_for_a_package_that_is_not_staged_is_refused", ""),
    ("Refusal::FloorQuota", "upgrade", "an_install_past_the_signers_floor_quota_is_refused", ""),
    ("PackageKey::TrustClass", "row_keys", "kernel_sets_what_keeps_packages_apart", ""),
    ("PackageKey::Partition", "row_keys", "partition_of_another_is_refused", ""),
    ("PackageKey::CpuWeight", "row_keys", "cpu_weight_and_kernel_memory_are_capped", ""),
    ("PackageKey::KernelMemory", "row_keys", "cpu_weight_and_kernel_memory_are_capped", ""),
    ("BootWhy::Admission", "apply", "the_kernels_check_refusing_the_merge_undoes_the_trial", "boot admission (step 19)"),
    ("BootWhy::Unconfirmed", "apply", "a_trial_that_never_confirms_is_rolled_back_to_the_snapshot", "unconfirmed trial (step 20)"),
    ("BootWhy::Volume", "apply", "unread_package_keeps_its_programs", ""),
    ("BootWhy::StageLimit", "apply", "bounded_staging_receipts_each_skip", ""),
    ("BootWhy::StageName", "apply", "bounded_staging_receipts_each_skip", ""),
    ("BootWhy::Duplicate", "apply", "bounded_staging_receipts_each_skip", ""),
    ("BootWhy::Binding", "binding", "same_bytes_owners_bind_once", "binding()"),
    ("BootWhy::NoVolume", "refusal_table", "lacking_boot_names_why", ""),
    ("BootWhy::Fewer", "refusal_table", "lacking_boot_names_why", ""),
    ("BootWhy::NotUndone", "apply", "failed_rollback_is_recorded", ""),
    ("IndexWhy::Short", "index", "a_file_that_is_not_an_index_is_refused_before_anything_is_read", ""),
    ("IndexWhy::Magic", "index", "a_file_that_is_not_an_index_is_refused_before_anything_is_read", ""),
    ("IndexWhy::Format", "index", "a_file_that_is_not_an_index_is_refused_before_anything_is_read", ""),
    ("IndexWhy::Length", "index", "a_file_that_is_not_an_index_is_refused_before_anything_is_read", ""),
    ("IndexWhy::Algorithm", "index", "an_index_signed_by_a_key_the_device_does_not_admit_is_refused", ""),
    ("IndexWhy::UnknownSigner", "index", "an_index_signed_by_a_key_the_device_does_not_admit_is_refused", ""),
    ("IndexWhy::Signature", "index", "a_tampered_index_is_refused", ""),
    ("IndexWhy::Text", "index", "a_malformed_body_is_refused_even_when_signed", ""),
    ("IndexWhy::Syntax", "index", "a_malformed_body_is_refused_even_when_signed", ""),
    ("IndexWhy::Unknown", "index", "a_malformed_body_is_refused_even_when_signed", ""),
    ("IndexWhy::Repeated", "index", "a_malformed_body_is_refused_even_when_signed", ""),
    ("IndexWhy::Value", "index", "a_malformed_body_is_refused_even_when_signed", ""),
    ("IndexWhy::Missing", "index", "a_malformed_body_is_refused_even_when_signed", ""),
    ("IndexWhy::TooMany", "index", "a_malformed_body_is_refused_even_when_signed", ""),
    ("IndexWhy::BodyFormat", "index", "a_malformed_body_is_refused_even_when_signed", ""),
    ("IndexWhy::Stale", "index", "an_older_serial_is_stale_and_the_same_index_is_not_a_different_one", ""),
    ("IndexWhy::Diverged", "index", "an_older_serial_is_stale_and_the_same_index_is_not_a_different_one", ""),
    ("IndexWhy::SlotTaken", "upgrade", "taken_index_slot_is_refused", ""),
    ("IndexWhy::Expired", "index", "index_fresh_until_expiry", ""),
    ("UpgradeWhy::NotInstalled", "upgrade", "upgrade_without_a_report_or_for_a_package_that_is_not_staged_is_refused", ""),
    ("UpgradeWhy::NotListed", "index", "only_a_newer_listed_version_under_the_same_signer_is_an_upgrade", ""),
    ("UpgradeWhy::OtherSigner", "index", "only_a_newer_listed_version_under_the_same_signer_is_an_upgrade", ""),
    ("UpgradeWhy::Unordered", "index", "an_upgrade_is_refused_for_a_downgrade_a_floor_a_stranger_or_a_swapped_file", ""),
    ("UpgradeWhy::NotNewer", "index", "an_upgrade_is_refused_for_a_downgrade_a_floor_a_stranger_or_a_swapped_file", ""),
    ("UpgradeWhy::NameMismatch", "index", "an_upgrade_is_refused_for_a_downgrade_a_floor_a_stranger_or_a_swapped_file", ""),
    ("UpgradeWhy::IdMismatch", "index", "an_upgrade_is_refused_for_a_downgrade_a_floor_a_stranger_or_a_swapped_file", ""),
    ("UpgradeWhy::VersionMismatch", "index", "an_upgrade_is_refused_for_a_downgrade_a_floor_a_stranger_or_a_swapped_file", ""),
    ("UpgradeWhy::SignerChanged", "index", "an_upgrade_is_refused_for_a_downgrade_a_floor_a_stranger_or_a_swapped_file", ""),
    ("UpgradeWhy::Downgrade", "index", "an_upgrade_is_refused_for_a_downgrade_a_floor_a_stranger_or_a_swapped_file", ""),
    ("UpgradeWhy::BelowFloor", "index", "an_upgrade_is_refused_for_a_downgrade_a_floor_a_stranger_or_a_swapped_file", ""),
    ("UpgradeWhy::Pending", "upgrade", "upgrade_installs_the_newer_version_in_place_of_the_staged_one", ""),
    ("ParseError::Short", "format", "every_truncation_and_extension_is_refused", ""),
    ("ParseError::Magic", "format", "every_truncation_and_extension_is_refused", ""),
    ("ParseError::Format", "format", "every_truncation_and_extension_is_refused", ""),
    ("ParseError::Length", "format", "every_truncation_and_extension_is_refused", ""),
    ("MetaError::Text", "format", "a_malformed_metadata_is_refused", ""),
    ("MetaError::Syntax", "format", "a_malformed_metadata_is_refused", ""),
    ("MetaError::Unknown", "format", "a_malformed_metadata_is_refused", ""),
    ("MetaError::Repeated", "format", "a_malformed_metadata_is_refused", ""),
    ("MetaError::Value", "format", "a_malformed_metadata_is_refused", ""),
    ("MetaError::Missing", "format", "a_malformed_metadata_is_refused", ""),
    ("MetaError::TooMany", "format", "a_malformed_metadata_is_refused", ""),
    ("MetaError::Format", "format", "a_malformed_metadata_is_refused", ""),
    ("MetaError::Reserved", "format", "driver_manifest_is_reserved", ""),
    ("MetaError::FormatWriteAsString", "format", "float_metadata_version_refused", ""),
    ("step::NO_TOPOLOGY", "service", "a_device_without_a_signed_topology_admits_nothing", ""),
    ("step::ALREADY_STAGED", "service", "installing_twice_and_removing_what_is_not_staged_are_refused", ""),
    ("step::NOT_STAGED", "service", "installing_twice_and_removing_what_is_not_staged_are_refused", ""),
    ("step::NO_ROOM", "service", "only_so_many_packages_are_staged", ""),
    ("step::IO", "service", "a_volume_that_fails_leaves_no_install_behind", ""),
    ("step::NO_BOOT_RECORD", "update", "without_a_boot_record_there_is_nowhere_to_stage", ""),
    ("step::DELTA", "update", "every_delta_refusal_prints_its_reason", ""),
    ("step::FETCH", "service", "a_fetch_that_fails_is_a_status_and_leaves_no_trace", ""),
    ("step::NO_REPORT", "upgrade", "upgrade_without_a_report_or_for_a_package_that_is_not_staged_is_refused", ""),
    ("step::BAD_ARG", "upgrade", "refresh_reports_what_is_behind_and_what_is_below_its_floor", ""),
    ("step::NO_MEMORY", "service", "no_memory_refuses_every_request", ""),
    ("io::READ_PACKAGE", "service", "a_volume_that_fails_leaves_no_install_behind", ""),
    ("io::WRITE_PACKAGE", "service", "a_volume_that_fails_leaves_no_install_behind", ""),
    ("io::JOURNAL", "service", "a_volume_that_fails_leaves_no_install_behind", ""),
    ("io::NO_STAGE_DIR", "service", "a_volume_without_the_staging_directory_is_an_error_not_an_install", ""),
    ("io::REMOVE", "service", "failed_removal_names_its_part", ""),
    ("io::INDEX_SLOT", "service", "unread_index_refuses_install", ""),
    ("io::SUPERSEDE", "service", "unread_upgrade_record_refuses_changes", ""),
    ("io::LISTING", "service", "unlisted_packages_refuse_every_request", ""),
    ("io::STAGED", "service", "unread_staged_package_refuses_install", ""),
];

const TESTS: &[(&str, &str)] = &[
    ("apply", include_str!("apply.rs")),
    ("auditor", include_str!("auditor.rs")),
    ("binding", include_str!("binding.rs")),
    ("calls", include_str!("calls.rs")),
    ("cases", include_str!("cases.rs")),
    ("deferred", include_str!("deferred.rs")),
    ("format", include_str!("format.rs")),
    ("index", include_str!("index.rs")),
    ("refusal_table", include_str!("refusal_table.rs")),
    ("required", include_str!("required.rs")),
    ("row_keys", include_str!("row_keys.rs")),
    ("service", include_str!("service.rs")),
    ("update", include_str!("update.rs")),
    ("upgrade", include_str!("upgrade.rs")),
];

/// The name before `::`, the line that opens it in its source, and the source.
const REFUSALS: &[(&str, &str, &str)] = &[
    ("Refusal", "pub enum Refusal {", include_str!("../../../../crates/core/pkg/src/lib.rs")),
    ("PackageKey", "pub enum PackageKey {", include_str!("../../../../crates/core/topology/src/types/package.rs")),
    ("BootWhy", "pub enum BootWhy {", include_str!("../../../../crates/core/pkg/src/apply.rs")),
    ("IndexWhy", "pub enum IndexWhy {", include_str!("../../../../crates/core/pkg/src/index.rs")),
    ("UpgradeWhy", "pub enum UpgradeWhy {", include_str!("../../../../crates/core/pkg/src/index.rs")),
    ("ParseError", "pub enum ParseError {", include_str!("../../../../crates/core/pkg/src/container.rs")),
    ("MetaError", "pub enum MetaError {", include_str!("../../../../crates/core/pkg/src/meta.rs")),
    ("step", "pub mod step {", include_str!("../../../../userspace/lib/packages/src/lib.rs")),
    ("io", "pub mod io {", include_str!("../../../../userspace/lib/packages/src/lib.rs")),
];

/// `step::ROW` is the status of a report row, not a refusal.
const NOT_REFUSALS: &[&str] = &["step::ROW"];

/// The variants of the enum, or the constants of the module, that `open` begins in `source`.
fn members(kind: &str, open: &str, source: &str) -> Vec<String> {
    let body = source.split_once(&format!("\n{open}\n")).unwrap_or_else(|| panic!("no `{open}`")).1;
    let body = &body[..body.find("\n}\n").expect("it closes")];
    let word = |s: &str| s.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect::<String>();
    body.lines()
        .filter_map(|l| l.strip_prefix("    "))
        .map(|l| word(l.strip_prefix("pub const ").unwrap_or(l)))
        .filter(|w| w.starts_with(|c: char| c.is_ascii_uppercase()))
        .map(|w| format!("{kind}::{w}"))
        .collect()
}

/// The body of the test `name`; nothing for one that is ignored, behind a feature or not a test.
fn body<'a>(source: &'a str, name: &str) -> Option<&'a str> {
    let rest = source.split_once(&format!("#[test]\nfn {name}() {{\n"))?.1;
    rest.split_once("\n}\n").map(|(b, _)| b)
}

/// What is wrong with `table`, against the refusals `all` and the test sources.
fn faults(all: &[String], table: &[(&str, &str, &str, &str)], tests: &[(&str, &str)]) -> Vec<String> {
    let mut out: Vec<String> = all.iter().filter(|r| !table.iter().any(|t| t.0 == **r)).map(|r| format!("{r} has no test")).collect();
    for &(refusal, module, test, seen) in table {
        let found = tests.iter().find(|t| t.0 == module).and_then(|t| body(t.1, test));
        if !all.iter().any(|r| r == refusal) {
            out.push(format!("{refusal} is not a refusal"));
        } else if !found.is_some_and(|b| b.contains(if seen.is_empty() { refusal } else { seen })) {
            out.push(format!("{module}::{test} does not produce {refusal}"));
        }
    }
    out
}

/// **Mutant** `pkg-refusal-without-a-test`.
#[test]
fn every_refusal_has_a_test() {
    let mut all = Vec::new();
    for (kind, open, source) in REFUSALS {
        let found = members(kind, open, source);
        assert!(found.len() >= 4, "the members of {kind} were not read: {found:?}");
        all.extend(found.into_iter().filter(|r| !NOT_REFUSALS.contains(&r.as_str())));
    }
    let found = faults(&all, TABLE, TESTS);
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn untested_refusal_is_a_fault() {
    let source = "\npub enum Why {\n    /// One.\n    Old,\n    /// Two.\n    New {\n        /// Which.\n        row: u16,\n    },\n    Last(u16),\n}\n";
    let all = members("Why", "pub enum Why {", source);
    assert_eq!(all, ["Why::Old", "Why::New", "Why::Last"]);
    let tests = [("t", "#[test]\nfn makes() {\n    a(Why::Old, 7);\n}\n#[test]\n#[ignore]\nfn skipped() {\n    a(Why::New);\n}\n")];
    let (old, last) = (("Why::Old", "t", "makes", ""), ("Why::Last", "t", "makes", "7"));
    assert!(faults(&all, &[old, ("Why::New", "t", "makes", "a("), last], &tests).is_empty());
    assert_eq!(faults(&all, &[old, last], &tests), ["Why::New has no test"]);
    assert_eq!(faults(&all, &[old, ("Why::New", "t", "skipped", ""), last], &tests), ["t::skipped does not produce Why::New"]);
    assert_eq!(faults(&all, &[old, ("Why::New", "t", "makes", ""), last], &tests), ["t::makes does not produce Why::New"]);
    assert_eq!(faults(&all[..2], &[old, ("Why::New", "t", "makes", "a("), last], &tests), ["Why::Last is not a refusal"]);
}

/// A boot that lacks packages says whether their volume gave nothing or gave fewer; with none before there is nothing to lack.
#[test]
fn lacking_boot_names_why() {
    assert_eq!(lacking(None, 2), Some(BootWhy::NoVolume));
    assert_eq!(lacking(Some(1), 2), Some(BootWhy::Fewer));
    assert_eq!(lacking(Some(0), 2), Some(BootWhy::Fewer), "a blank volume in its place");
    assert_eq!((lacking(None, 0), lacking(Some(0), 0)), (None, None));
}
