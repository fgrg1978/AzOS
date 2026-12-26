// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The digest table an x86_64 kernel is built with binds the programs of that kernel's configuration (mk/vars.mk, mk/kernel.mk).

use std::path::PathBuf;
use std::process::Command;

const KERNEL_RULES: &str = include_str!("../../../../mk/kernel.mk");
const IMAGE_RULES: &str = include_str!("../../../../mk/images.mk");
const ACPID: &str = "CONFIG_ARCH_X86_64=y\\nCONFIG_USERSPACE_ACPID=y\\n";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("azos-image-table-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("primary.config"), "CONFIG_ARCH_RISCV64=y\nCONFIG_USERSPACE_HELLO=y\n").unwrap();
        Self(dir)
    }

    /// What `goal` of `rules`, read after the tree's own mk/vars.mk, prints. The kernel's configuration is `cell.config`.
    fn make(&self, rules: &str, goal: &str) -> String {
        let (dir, file) = (self.0.display(), self.0.join("probe.mk"));
        std::fs::write(&file, format!("include mk/vars.mk\n{rules}")).unwrap();
        let out = Command::new("make")
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../.."))
            .env_remove("MAKEFLAGS").env_remove("TABLE_KCONFIG_OUT").env_remove("TABLE_KCONFIG_ALSO").env_remove("ALL_USER_IMAGES")
            .args(["-s", "-f"]).arg(&file).arg(goal)
            .arg(format!("MAKE=make -s -f {}", file.display()))
            .arg(format!("AZOS_OUT={dir}/out"))
            .arg(format!("KCONFIG_CONFIG={dir}/primary.config"))
            .arg(format!("X86_64_KCONFIG={dir}/cell.config"))
            .output().expect("make runs");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The primary configuration of a gate is a riscv64 one, which has no ACPID. The other tables stay as they were.
///
/// Mutants `x86-table-primary-only`, `x86-volume-primary-only`.
#[test]
fn x86_table_binds_kernel_programs() {
    let dir = Scratch::new("bound");
    std::fs::write(dir.0.join("cell.config"), ACPID.replace("\\n", "\n")).unwrap();
    let names = "$(foreach e,$(1),$(firstword $(subst =, ,$(e))))";
    let rules = format!(
        "names = {names}\nprobe:\n\t@echo $(call names,$(IMAGE_ELFS_X86_64_BOUND))\n\t@echo $(call names,$(IMAGE_ELFS_BOUND))\n\
         \t@echo $(call names,$(IMAGE_ELFS_X86_64_VOLUME))\n"
    );
    let out = dir.make(&rules, "probe");
    let lists: Vec<Vec<&str>> = out.lines().map(|l| l.split(' ').collect()).collect();
    assert_eq!(lists.len(), 3, "{out}");
    assert!(lists[0].contains(&"ACPID.ELF") && lists[0].contains(&"HELLO.ELF"), "the x86_64 table: {out}");
    assert_eq!(lists[1], ["HELLO.ELF"], "the riscv64 table");
    assert_eq!(lists[2], ["ACPID.ELF"], "an x86_64 volume");
}

/// make reads the kernel's configuration before it expands it, so the first build of a cell chooses its table without it: the
/// kernel's recipe makes the table again, once. The table has a stamp of its own to notice.
///
/// Mutants `x86-table-not-remade`, `x86-table-stamp-shared`.
#[test]
fn expanded_config_remakes_table() {
    let start = KERNEL_RULES.find("\nkernel-x86_64: ").expect("the kernel's rule") + 1;
    let rule: String = KERNEL_RULES[start..].lines().take(2).flat_map(|l| [l, "\n"]).collect();
    let rules = format!(
        "$(X86_64_KCONFIG):\n\t@printf '{ACPID}' > $@\n\
         $(IMAGE_HASHES_X86_64): FORCE\n\t@echo table $(if $(filter ACPID.ELF=%,$(IMAGE_ELFS_X86_64_BOUND)),with,without) ACPID\n\
         FORCE:\n{rule}"
    );
    let dir = Scratch::new("expanded");
    assert_eq!(dir.make(&rules, "kernel-x86_64"), "table without ACPID\ntable with ACPID\n");
    assert_eq!(dir.make(&rules, "kernel-x86_64"), "table with ACPID\n", "an expanded configuration needs one table");
    assert!(IMAGE_RULES.contains("$(IMAGE_ELF_PATHS_X86_64_BOUND) $(USER_ON_STAMP_X86_64) \\\n"));
}
