# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Keep the qualifiers on public descriptions of optional behavior."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[3]


class PublicContractDocs(unittest.TestCase):
    def wording(self, path, *phrases):
        page = " ".join((ROOT / path).read_text(encoding="utf-8").split())
        for phrase in phrases:
            self.assertTrue(phrase in page, f"{path} must say {phrase!r}")

    def test_packages_require_volume(self):
        self.wording("ARCHITECTURE.md", "Installing one requires a mounted package volume")

    def test_deadlines_are_optional(self):
        self.wording("ROADMAP.md", "descriptor calls can carry deadlines", "carries no deadline of its own")

    def test_boot_checks_require_slots(self):
        self.wording("Documentation/security.md", "checks slot images only with `BOOT_SLOTS`",
                     "With slots enabled and enforcement off, verification still runs")

    def test_console_login_defaults(self):
        self.wording("Documentation/security.md", "Where the native shell is the console program, `CONSOLE_LOGIN` defaults to on",
                     "`CONSOLE_FIRST_USER` gates it even with no account")
        self.wording("CHANGELOG.md", "on by default for the native shell outside `DEV_RELAXED_ACCESS`",
                     "With nobody enrolled, `CONSOLE_FIRST_USER` keeps the console locked")

    def test_lockdown_has_exceptions(self):
        self.wording("Documentation/security.md", "defaults to `CONSOLE_LOCKDOWN` except with `MICRO` or `CONSOLE_PROGRAM_NONE`",
                     "(defaults to `y` with a console program outside the development profile and `MICRO`)")

    def test_cfi_detection_and_enforcement(self):
        self.wording("Documentation/security.md", "`RV_ZICFILP` and `RV_ZICFISS` only detect",
                     "kernel text only with `A64_BTI_ENFORCE`, which defaults to off", "Ring 0 has none.")

    def test_pool_needs_policy(self):
        self.wording("Documentation/security.md", "Separation-static outside the Industrial and Automotive presets",
                     "`probe` and `require` are unavailable with `HV`",
                     "when a hardware key policy is enabled or `PT_PROTECTION_SOFT` is on")

    def test_kaslr_depends_on_configuration(self):
        self.wording("Documentation/security.md", "on riscv64 outside the Embedded hardware class, and on x86_64 with loaders other than Limine",
                     "prints its base on the `[KASLR]` line only with `KASLR_PRINT_SLIDE`")

    def test_seal_backend_is_selectable(self):
        self.wording("Documentation/security.md", "Forward-only sealing can be selected even with a TPM.",
                     "falls back to forward-only sealing")

    def test_vdso_check_is_optional(self):
        self.wording("Documentation/capabilities.md", "With `SYSCALL_VDSO_ONLY` enabled (the default on non-micro builds)")

    def test_transfers_return_typed_errors(self):
        self.wording("Documentation/ipc.md", "| `CapStale`, `CapPerms`, `TableFull` |",
                     "Capability entries can fail with `CapStale`, `CapPerms` or `TableFull`, as in a call.")
        self.wording("Documentation/capabilities.md", "a caller with no room answers `TableFull`")

    def test_deadline_inheritance_is_optional(self):
        self.wording("Documentation/ipc.md", "One deadline for the whole chain (`IPC_DEADLINE_CHAIN`)")
        self.wording("Documentation/abi.md", "With `IPC_DEADLINE_CHAIN` enabled, a call it makes")

    def test_submit_can_do_disk_work(self):
        self.wording("Documentation/ipc.md", "option off, a submit allowed to block can run disk work synchronously")

    def test_package_floor_default(self):
        self.wording("CHANGELOG.md", "defaults to off in General development builds and on elsewhere when `USERSPACE_PKGD` is enabled")

    def test_memobj_counts_domains(self):
        self.wording("Documentation/ipc.md", "one row per Domain that references or maps it",
                     "`MAX_MEMOBJ_HOLDERS` (default 8 on Embedded and 16 elsewhere)")


if __name__ == "__main__":
    unittest.main()
