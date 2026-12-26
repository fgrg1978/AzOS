// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

// ── Bound to the bytes, not the name ─────

/// The Makefile's `IMAGE_ELFS`: `(NAME, $(VAR))` in order.
fn image_elfs_rule() -> Vec<(String, String)> {
    let mut text = String::new();
    let mut on = false;
    for l in MAKEFILE.lines() {
        on |= l.starts_with("IMAGE_ELFS :=");
        if on {
            text.push_str(l.trim_end_matches('\\'));
            text.push(' ');
            if !l.ends_with('\\') {
                break;
            }
        }
    }
    assert!(on, "the Makefile has no IMAGE_ELFS");
    text.trim_start_matches("IMAGE_ELFS :=")
        .split_whitespace()
        .map(|t| {
            let (name, var) = t.split_once('=').unwrap_or_else(|| panic!("IMAGE_ELFS token {t}"));
            (name.to_string(), var.to_string())
        })
        .collect()
}

/// `(NAME, $(VAR))` of each `mcopy -i $@ $(VAR) ::NAME.ELF` in the
/// RISC-V image recipe (`$AZOS_OUT/build/disk.img` and its siblings), in order.
///
/// **`_AARCH64`-suffixed variables are excluded.** Phase 6 (userspace on
/// aarch64) added a second, independent `mcopy -i $@ $(..._AARCH64)
/// ::NAME.ELF` recipe (`$AZOS_OUT/build/disk-aarch64.img`, `Makefile`) for the
/// aarch64 ELFs — same `NAME.ELF` targets, deliberately, since both
/// kernels look up `HELLO.ELF` etc. by the same FAT32 name. Before that
/// recipe existed, EVERY `mcopy -i $@ ... ::NAME.ELF` line in the whole
/// Makefile belonged to the one recipe this function (and `IMAGE_ELFS`)
/// is about, so no filter was needed. Widening the raw scan to match
/// both recipes would make this function assert riscv64's `IMAGE_ELFS`
/// against a LIST TWICE AS LONG as it (correctly) is — this crate's own
/// `crates/core/caps/src/seccomp.rs` `include!`s a SEPARATE, aarch64-only
/// table (`$AZOS_OUT/build/image_hashes_aarch64.rs`) for exactly this reason: one
/// ISA's recipe, one ISA's `IMAGE_ELFS`, checked against each other. A
/// dedicated `IMAGE_ELFS_AARCH64` check is `Makefile`/`build.rs`-side
/// tooling this host crate does not duplicate.
fn image_recipe_copies() -> Vec<(String, String)> {
    // Each (name, ELF) pair once, at its first copy: one ELF may be copied
    // onto several volumes.
    let mut seen = std::collections::BTreeSet::new();
    MAKEFILE
        .lines()
        .filter_map(|l| {
            let (_, var, name) = copy_line(l)?;
            (var.starts_with("$(") && !var.contains("_AARCH64") && !var.contains("_X86_64")
                && name.ends_with(".ELF") && !name.contains('/'))
                .then(|| (name.to_string(), var.to_string()))
        })
        .filter(|p| seen.insert(p.clone()))
        .collect()
}

/// The aarch64 mirror of `image_elfs_rule`: `IMAGE_ELFS_AARCH64`'s
/// `(NAME, $(VAR))` pairs, in order. Same continuation-line join, same
/// token shape (`Makefile` line 388, `HELLO.ELF=$(HELLO_ELF_AARCH64)
/// SYSTEST.ELF=$(SYSTEST_ELF_AARCH64) \` etc.).
fn image_elfs_rule_aarch64() -> Vec<(String, String)> {
    let mut text = String::new();
    let mut on = false;
    for l in MAKEFILE.lines() {
        on |= l.starts_with("IMAGE_ELFS_AARCH64 :=");
        if on {
            text.push_str(l.trim_end_matches('\\'));
            text.push(' ');
            if !l.ends_with('\\') {
                break;
            }
        }
    }
    assert!(on, "the Makefile has no IMAGE_ELFS_AARCH64");
    text.trim_start_matches("IMAGE_ELFS_AARCH64 :=")
        .split_whitespace()
        .map(|t| {
            let (name, var) = t.split_once('=').unwrap_or_else(|| panic!("IMAGE_ELFS_AARCH64 token {t}"));
            (name.to_string(), var.to_string())
        })
        .collect()
}

/// The aarch64 mirror of `image_recipe_copies`: `(NAME, $(VAR))` of each
/// `mcopy -i $@ $(..._AARCH64) ::NAME.ELF` in the aarch64 image recipe
/// (`$AZOS_OUT/build/disk-aarch64.img` and its siblings — `$AZOS_OUT/build/disk-aarch64-
/// systest.img`, `$AZOS_OUT/build/disk-aarch64-abitest.img`, all one shared
/// recipe body, so one set of `mcopy` lines). The riscv64 scan above
/// excludes `_AARCH64`-suffixed variables (see its own doc for why);
/// this one requires them, so the two scans partition every `mcopy
/// -i $@ ... ::NAME.ELF` line in the Makefile between them rather than
/// leaving this recipe unchecked, closing the gap that function's doc
/// names.
fn image_recipe_copies_aarch64() -> Vec<(String, String)> {
    // Each (name, ELF) pair once, at its first copy: one ELF may be copied
    // onto several volumes.
    let mut seen = std::collections::BTreeSet::new();
    MAKEFILE
        .lines()
        .filter_map(|l| {
            let (_, var, name) = copy_line(l)?;
            (var.starts_with("$(") && var.contains("_AARCH64") && name.ends_with(".ELF") && !name.contains('/'))
                .then(|| (name.to_string(), var.to_string()))
        })
        .filter(|p| seen.insert(p.clone()))
        .collect()
}

/// The x86_64 mirror of `image_elfs_rule_aarch64`: `IMAGE_ELFS_X86_64`'s
/// `(NAME, $(VAR))` tokens in order.
fn image_elfs_rule_x86_64() -> Vec<(String, String)> {
    let mut on = false;
    let mut text = String::new();
    for l in MAKEFILE.lines() {
        on |= l.starts_with("IMAGE_ELFS_X86_64 :=");
        if on {
            text.push_str(l.trim_end_matches('\\'));
            text.push(' ');
            if !l.ends_with('\\') {
                break;
            }
        }
    }
    assert!(on, "the Makefile has no IMAGE_ELFS_X86_64");
    text.trim_start_matches("IMAGE_ELFS_X86_64 :=")
        .split_whitespace()
        .map(|t| {
            let (name, var) = t.split_once('=').unwrap_or_else(|| panic!("IMAGE_ELFS_X86_64 token {t}"));
            (name.to_string(), var.to_string())
        })
        .collect()
}

/// The x86_64 mirror of `image_recipe_copies_aarch64`: the
/// `mcopy -i $@ $(..._X86_64) ::NAME.ELF` lines of the x86_64 disk
/// recipe, which the riscv64 scan excludes as it excludes `_AARCH64`.
fn image_recipe_copies_x86_64() -> Vec<(String, String)> {
    let mut seen = std::collections::BTreeSet::new();
    MAKEFILE
        .lines()
        .filter_map(|l| {
            let (_, var, name) = copy_line(l)?;
            (var.starts_with("$(") && var.contains("_X86_64") && name.ends_with(".ELF"))
                .then(|| (name.to_string(), var.to_string()))
        })
        .filter(|p| seen.insert(p.clone()))
        .collect()
}

/// The path `$(VAR)` names: its `VAR := path` line in the Makefile.
fn makefile_var(var: &str) -> String {
    let key = var.trim_start_matches("$(").trim_end_matches(')');
    MAKEFILE
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(":=")?;
            (k.trim() == key).then(|| v.trim().to_string())
        })
        .unwrap_or_else(|| panic!("the Makefile does not define {key}"))
}

/// The bytes the image carries under `name`, as the build left them in
/// `$AZOS_OUT/build`.
pub(crate) fn shipped_elf(name: &str) -> Vec<u8> {
    let (_, var) = image_elfs_rule()
        .into_iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| panic!("IMAGE_ELFS has no {name}"));
    // The Makefile spells the path `$(OUT_BUILD)/<name>`: the outputs live under $AZOS_OUT.
    let path = makefile_var(&var).replace("$(OUT_BUILD)", concat!(env!("AZOS_OUT"), "/build"));
    std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "{path}: {e}. The seccomp image table is generated from the ELFs of the images \
             the .config enables (CONFIG_USERSPACE_{}): run `make $AZOS_OUT/build/image_hashes.rs`, \
             which builds them, before this suite.",
            name.trim_end_matches(".ELF"),
        )
    })
}

/// The digest the exec sites compute is SHA-256: the FIPS 180-4 examples,
/// including a message that needs a second padding block and one of a
/// million bytes.
#[test]
fn the_digest_computed_at_exec_is_sha256() {
    let hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(hex(image_digest(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(hex(image_digest(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(
        hex(image_digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    );
    assert_eq!(
        hex(image_digest(&vec![b'a'; 1_000_000])),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
    );
}

/// The hash rule hashes exactly what the image recipe copies: the same
/// names from the same files, in the same order. A binary in one list and
/// not the other would ship unbound (refused at exec), or be bound and not
/// shipped.
#[test]
fn the_hash_rule_lists_exactly_what_the_image_recipe_copies() {
    let rule = image_elfs_rule();
    assert_eq!(rule, image_recipe_copies(), "IMAGE_ELFS vs the disk-image recipe's mcopy lines");
    assert_eq!(rule.len(), IMAGE_PROFILES.len());
}

/// The aarch64 mirror of the test above. Before this, `image_recipe_
/// copies` explicitly excluded every `_AARCH64` variable and nothing
/// else in this suite ever looked at them, so a name added to
/// `IMAGE_ELFS_AARCH64` without a matching `mcopy` line (or vice versa)
/// in `$AZOS_OUT/build/disk-aarch64.img`'s recipe went unchecked — the exact gap
/// `image_recipe_copies`'s own doc comment names. `>= 13` rather than
/// an exact `IMAGE_PROFILES` comparison: the aarch64 recipe ships
/// GPIODRV.ELF/UHELLO.ELF/REFLEX.ELF/COMPCLI.ELF too, which carry no
/// seccomp profile of their own (`IMAGE_PROFILES` is a riscv64-side
/// table this crate owns; nothing analogous exists per-ISA yet), so the
/// two lists are not expected to be the same LENGTH as `IMAGE_PROFILES`
/// — only internally consistent with each other, which the `assert_eq!`
/// below is what actually proves.
#[test]
fn the_aarch64_hash_rule_lists_exactly_what_the_aarch64_image_recipe_copies() {
    let rule = image_elfs_rule_aarch64();
    assert_eq!(
        rule, image_recipe_copies_aarch64(),
        "IMAGE_ELFS_AARCH64 vs the aarch64 disk-image recipe's mcopy lines",
    );
    assert!(rule.len() >= 13, "found only {rule:?} in the aarch64 Makefile image recipe");
}

/// The x86_64 mirror of the aarch64 test above: the x86_64 digest table
/// (`IMAGE_ELFS_X86_64`) hashes exactly what the x86_64 disk recipe
/// copies, under the same names, in the same order.
#[test]
fn the_x86_64_hash_rule_lists_exactly_what_the_x86_64_image_recipe_copies() {
    let rule = image_elfs_rule_x86_64();
    assert_eq!(
        rule, image_recipe_copies_x86_64(),
        "IMAGE_ELFS_X86_64 vs the x86_64 disk-image recipe's mcopy lines",
    );
    assert!(rule.len() >= 13, "found only {rule:?} in the x86_64 Makefile image recipe");
}

/// The ported programs (`PORTS_BIN_<port> := <binaries>` in the Makefile): their
/// images are `<BINARY>.ELF`, built from a vendored tree and named by their own
/// Kconfig symbol `USERSPACE_<BINARY>`.
fn port_images() -> Vec<String> {
    let v: Vec<String> = MAKEFILE
        .lines()
        .filter_map(|l| {
            let (k, bin) = l.split_once(":=")?;
            k.trim().starts_with("PORTS_BIN_").then_some(bin)
        })
        .flat_map(|bins| bins.split_whitespace().map(|b| format!("{}.ELF", b.to_uppercase())))
        .collect();
    assert!(v.len() >= 3, "found only {v:?} of the ported programs");
    v
}

/// The copy lines of the recipes whose variables carry `suffix` (`""` for
/// riscv64, which excludes the other two) that run when the configuration
/// enables `on` (`USERSPACE_<SYM>` symbols), as `NAME.ELF`, once each, in order.
fn recipe_copies_under(suffix: &str, on: &[&str]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    MAKEFILE
        .lines()
        .filter_map(|l| {
            let (cond, var, name) = copy_line(l)?;
            let isa = if var.contains("_AARCH64") { "_AARCH64" } else if var.contains("_X86_64") { "_X86_64" } else { "" };
            (var.starts_with("$(") && isa == suffix && name.ends_with(".ELF") && !name.contains('/')
                && cond.is_none_or(|c| on.contains(&c)))
                .then(|| name.to_string())
        })
        .filter(|n| seen.insert(n.clone()))
        .collect()
}

/// **A volume carries a ported program only when its configuration enables
/// it, and the copy lines still list exactly what the hash rule does.** The
/// ported programs (rg, fd, kibi, the uutils commands) are built from a vendored tree, so a volume
/// that listed them whatever `USERSPACE_<NAME>` says would build them for a
/// system that did not ask. Each copy of one is `$(call image_if,<SYM>,...)`
/// with its own symbol, the recipe's prerequisite is guarded by the same
/// symbol (never a bare `$(..._ELF)`), and for every configuration the copies
/// are the hash rule's catalogue less the ported images it leaves off.
///
/// **Canaries.** Write one copy line bare (`mcopy -i $@ $(RG_ELF) ::RG.ELF`):
/// the first assertion names it. Guard `FD.ELF` by `RG`: the symbol assertion
/// names it. Put a bare `$(KIBI_ELF)` back in `disk-sh.img`'s prerequisites:
/// the prerequisite assertion names it. Drop `image_if` from the line while
/// leaving the copy conditional: the catalogue comparison goes red for the
/// configuration without the image.
#[test]
fn a_volume_copies_a_ported_program_only_when_its_symbol_is_on() {
    let mut ports = port_images();
    // No ported program, but optional as they are (Kconfig X86_ACPI_SERVICE).
    ports.push("ACPID.ELF".to_string());
    let mut header = String::new();
    let mut in_recipe = false;
    let mut conditional = 0;
    for l in MAKEFILE.lines() {
        if !l.starts_with('\t') {
            if in_recipe {
                header.clear();
                in_recipe = false;
            }
            header.push_str(l);
            header.push(' ');
            continue;
        }
        in_recipe = true;
        let Some((cond, var, name)) = copy_line(l) else { continue };
        if !ports.iter().any(|p| p == name) {
            assert!(cond.is_none(), "{name} is not an optional program but its copy is conditional");
            continue;
        }
        let sym = name.trim_end_matches(".ELF");
        assert_eq!(cond, Some(sym), "the copy of {name} must be `image_if,{sym},...`: {}", l.trim());
        // An x86_64 volume follows the configuration of its own kernel, the others the current one.
        let image_if = if var.ends_with("_X86_64)") { "image_if_x86_64" } else { "image_if" };
        assert!(l.contains(&format!("$(call {image_if},")), "the copy of {name} must be `{image_if},{sym},...`: {}", l.trim());
        let guarded = format!("$(call {image_if},{sym},{var})");
        assert!(!header.replace(&guarded, "").contains(var), "a prerequisite names {var} outside its image_if: {header}");
        conditional += 1;
    }
    assert!(conditional >= 3 * ports.len(), "found only {conditional} guarded copies of {ports:?}");

    let all: Vec<&str> = ports.iter().map(|p| p.trim_end_matches(".ELF")).collect();
    let configs: [&[&str]; 5] = [&all, &[], &["KIBI"], &["RG", "FD"], &["UUTILS"]];
    for on in configs {
        for (suffix, catalogue) in [
            ("", image_elfs_rule()),
            ("_AARCH64", image_elfs_rule_aarch64()),
            ("_X86_64", image_elfs_rule_x86_64()),
        ] {
            let want: Vec<String> = catalogue
                .into_iter()
                .map(|(n, _)| n)
                .filter(|n| !ports.contains(n) || on.contains(&n.trim_end_matches(".ELF")))
                .collect();
            assert_eq!(recipe_copies_under(suffix, on), want, "{suffix:?} volume with USERSPACE {on:?} on");
        }
    }
}

/// Every digest is bound to a row, in Makefile copy order, and no two shipped
/// ELFs have the same bytes, which would bind one binary to the other's row.
/// The table lists the images the .config enables (Kconfig USERSPACE_<NAME>),
/// so a row may have no digest; the profiles stay whole, as a configuration
/// that enables the image needs its policy.
#[test]
fn every_digest_is_bound_to_a_row() {
    let rows: Vec<&str> = IMAGE_PROFILES.iter().map(|p| p.image).collect();
    let bound: Vec<&str> = IMAGE_SHA256.iter().map(|(n, _)| *n).collect();
    let mut rest = rows.iter();
    assert!(
        bound.iter().all(|n| rest.any(|r| r == n)),
        "IMAGE_SHA256 {bound:?} is not an ordered subset of IMAGE_PROFILES {rows:?}",
    );
    let digests: BTreeSet<[u8; 32]> = IMAGE_SHA256.iter().map(|(_, d)| *d).collect();
    assert_eq!(digests.len(), IMAGE_SHA256.len(), "two shipped ELFs have the same bytes");
}

/// The profile table keeps the riscv64 catalogue's order (`IMAGE_ELFS`),
/// whatever the .config enabled when the digest table was generated, so a
/// configuration that enables any subset of the images binds an ordered
/// subset of rows.
#[test]
fn profile_rows_follow_catalogue_order() {
    let rows: Vec<&str> = IMAGE_PROFILES.iter().map(|p| p.image).collect();
    let catalogue = image_elfs_rule();
    let in_rows: Vec<&str> = catalogue.iter().map(|(n, _)| n.as_str()).filter(|n| rows.contains(n)).collect();
    let mut rest = rows.iter();
    assert!(
        in_rows.iter().all(|n| rest.any(|r| r == n)),
        "IMAGE_ELFS order {in_rows:?} is not an ordered subset of IMAGE_PROFILES {rows:?}",
    );
}

/// **Not stale.** The digests the kernel is built with are those of the ELFs
/// in $AZOS_OUT/build/ now, which the next disk image carries. A table generated
/// before an ELF was rebuilt fails here, instead of refusing that binary at
/// boot.
#[test]
fn the_table_is_the_sha256_of_the_elfs_the_image_ships() {
    for (name, digest) in IMAGE_SHA256 {
        let got = image_digest(&shipped_elf(name));
        assert!(
            got == *digest,
            "{name}: $AZOS_OUT/build/image_hashes.rs is stale against its ELF. Run \
             `make $AZOS_OUT/build/image_hashes.rs` and rebuild the kernel.",
        );
        assert_eq!(image_for_digest(digest).map(|p| p.image), Some(*name));
    }
}

/// **Renaming does not widen.** uhello's bytes copied over ABITEST.ELF (the
/// image of the `seccomp: renamed image keeps its profile` scenario) are
/// bound to UHELLO.ELF's row, which refuses uhello's probe (the fast IPC
/// call), not to ABITEST.ELF's, which allows it.
#[test]
fn a_renamed_binary_keeps_its_own_profile() {
    use azos_abi::syscall_nr as nr;
    let probe = nr::SYS_IPC_CALL as u16;
    let p = image_for_digest(&image_digest(&shipped_elf("UHELLO.ELF"))).expect("uhello's bytes are bound");
    assert_eq!(p.image, "UHELLO.ELF");
    assert_eq!(image_filter(p).verdict(probe), FilterVerdict::Deny);
    assert_eq!(
        image_filter(row("ABITEST.ELF")).verdict(probe),
        FilterVerdict::Allow,
        "the scenario discriminates only while the name it borrows allows uhello's probe",
    );
}

/// **Replacing refuses.** Every shipped ELF with one byte appended (the image
/// of the `seccomp: replaced image is refused` scenario), one byte flipped,
/// or its last byte dropped is bound to no row, so the exec sites refuse it.
#[test]
fn a_replaced_binary_has_no_profile() {
    for (name, _) in IMAGE_SHA256 {
        let shipped = shipped_elf(name);
        let mut longer = shipped.clone();
        longer.push(b'\n');
        let mut flipped = shipped.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0x01;
        let shorter = &shipped[..shipped.len() - 1];
        for (how, bytes) in [("appended", &longer[..]), ("flipped", &flipped[..]), ("dropped", shorter)] {
            assert!(
                image_for_digest(&image_digest(bytes)).is_none(),
                "{name} with one byte {how} is still bound to a row",
            );
        }
    }
    assert!(image_for_digest(&image_digest(b"")).is_none());
}

// ── Spawn: refusal, filter and capability key ───────────

/// **Every shipped image spawns under its own row, keyed by its own name.**
/// The filter is the row's, entry for entry, audit mode included, and the
/// topology key is the name the build copied the bytes under (owner
/// decision 73): the name a file is opened under is not an input at all.
#[test]
fn a_spawn_plan_is_its_images_row_and_name() {
    use crate::spawn_policy::plan_spawn;
    for (name, _) in IMAGE_SHA256 {
        let plan = plan_spawn(&image_digest(&shipped_elf(name)))
            .unwrap_or_else(|e| panic!("{name}: a shipped image is refused ({e:?})"));
        let want = image_filter(row(name));
        let f = plan.filter;
        assert_eq!(plan.profile.image, *name);
        assert_eq!(plan.topology_key, *name, "{name}: the capability key is the image name");
        assert!(f.enabled, "{name}: the child's filter must be on");
        assert_eq!(f.audit, want.audit, "{name}: audit mode");
        assert_eq!(
            &f.allowed[..f.count as usize],
            &want.allowed[..want.count as usize],
            "{name}: the child's filter is not its row",
        );
    }
}

/// **A file bound to no row is refused with `Denied`**, before anything is
/// created: bytes no image carries, and every shipped image with one byte
/// flipped (`a_replaced_binary_has_no_profile` for the exec sites).
#[test]
fn spawning_a_file_bound_to_no_row_is_eacces() {
    use crate::spawn_policy::plan_spawn;
    use azos_abi::error::Status;
    let refused = |bytes: &[u8]| plan_spawn(&image_digest(bytes)).err();
    assert_eq!(refused(b"# AzOS Configuration\n"), Some(Status::Denied));
    assert_eq!(refused(b""), Some(Status::Denied));
    for (name, _) in IMAGE_SHA256 {
        let mut flipped = shipped_elf(name);
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0x01;
        assert_eq!(refused(&flipped), Some(Status::Denied), "{name} with one byte flipped");
    }
}

/// **The kernel's spawn path takes the plan's filter and only it.** The two
/// spawn files, comments removed: neither reads, copies or installs a
/// current task's filter; the handler plans from the digest and hands the
/// plan's filter to `spawn_prepare`, which puts it in `TaskInit`, so it is
/// on the slot before the task is runnable. Source, not execution: the
/// handler needs a live task pool. `userspace: ABI conformance` runs it.
#[test]
fn the_spawn_path_installs_the_plans_filter_and_no_other() {
    let handler = lex(include_str!("../../../../../crates/core/syscall/src/spawn.rs"), false);
    let create = lex(include_str!("../../../../../crates/core/sched/src/spawn.rs"), false);
    for (file, src) in [("syscall/src/spawn.rs", &handler), ("sched/src/spawn.rs", &create)] {
        for banned in [
            "current_syscall_filter",
            "set_current_syscall_filter",
            "set_task_syscall_filter",
            "install_image_profile",
            "activate_profile",
        ] {
            assert!(!src.contains(banned), "{file} names `{banned}`");
        }
    }
    assert!(handler.contains("spawn_policy::plan_spawn(&digest)"), "the handler plans from the digest");
    assert!(
        handler.contains("spawn_prepare(elf, plan.filter,"),
        "the handler passes the plan's filter to spawn_prepare",
    );
    assert!(create.contains("syscall_filter: Some(filter)"), "spawn_prepare installs it through TaskInit");
}
