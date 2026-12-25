# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# User space: the ring-3 ELF rules on the three ISAs, the SDK, the Linux
# personality binaries and modules (lxhello, kbuild), relibc.
# Included by the top-level Makefile; the order of the includes there is part of the contract.

# ── The module loader's test module and digest table ────
#
# LXTEST.KO is a relocatable object (ET_REL, the shape of a Linux `.ko`)
# compiled from our own C (`userspace/tests/lxmod/lxtest.c`, Apache-2.0 OR
# GPL-2.0-only, no Linux header), so the loader, `DOMAIN_MODULE_VERIFY` and the
# token-gated `DOMAIN_MODULE_MAP_X` run end to end with no GPL object in any
# image (stage L1, the first Linux object, needs the owner's sign-off).
# `-mno-relax`/`-mcmodel=medany` (riscv64), `-mgeneral-regs-only` (aarch64)
# and `-mno-red-zone -mgeneral-regs-only` (x86_64) are the only flags the
# loader accepts.
#
# The kernel binds each module to the SHA-256 of these exact bytes
# (`build/module_hashes*.rs`, `include!`d under the `lx-loader` feature only).
# The default kernel neither includes the table nor has the two syscalls.
include mk/userspace-deps.mk
cargo_elf_deps = $(or $(CARGO_ELF_DEPS_$(1)),$(error Run tools/build/gen_elf_deps.py for $(1))) mk/userspace-deps.mk $(USER_LTO_TABLE) $(USER_LTO_SH)

# The image $@ from the ELF $(1): no loader reads the symbol table, so the image goes without it. The ELF stays beside it as
# NAME.sym, where tools/lint/user_stacks.py reads the image's functions.
define strip_image
cp $(1) $(@:.elf=.sym)
$(AARCH64_OBJCOPY) --strip-all $(1) $@
endef

LX_CC ?= $(or $(shell prefix=$$(brew --prefix llvm 2>/dev/null) && [ -n "$$prefix" ] && [ -x "$$prefix/bin/clang" ] && printf '%s' "$$prefix/bin/clang"),clang)
LXMOD_SRC := userspace/tests/lxmod/lxtest.c
LXMOD_CFLAGS := -ffreestanding -fno-pic -fno-common -fno-builtin -nostdinc -O2 \
                -Wall -Wextra -Werror
LXTEST_KO := $(OUT_BUILD)/lx/lxtest-riscv64.ko
LXTEST_KO_AARCH64 := $(OUT_BUILD)/lx/lxtest-aarch64.ko
LXTEST_KO_X86_64 := $(OUT_BUILD)/lx/lxtest-x86_64.ko
MODULE_HASHES := $(OUT_BUILD)/module_hashes.rs
MODULE_HASHES_AARCH64 := $(OUT_BUILD)/module_hashes_aarch64.rs
MODULE_HASHES_X86_64 := $(OUT_BUILD)/module_hashes_x86_64.rs

$(LXTEST_KO): $(LXMOD_SRC)
	@mkdir -p $(OUT_BUILD)/lx
	$(LX_CC) --target=riscv64-unknown-elf -march=rv64imac -mabi=lp64 \
		-mcmodel=medany -mno-relax $(LXMOD_CFLAGS) -c $< -o $@

$(LXTEST_KO_AARCH64): $(LXMOD_SRC)
	@mkdir -p $(OUT_BUILD)/lx
	$(LX_CC) --target=aarch64-unknown-elf -mgeneral-regs-only -mcmodel=small \
		$(LXMOD_CFLAGS) -c $< -o $@

# x86_64: Linux's module flags (no red zone, no FP/SIMD state, no unwind
# tables) with the small code model a ring-3 server's low region can hold.
$(LXTEST_KO_X86_64): $(LXMOD_SRC)
	@mkdir -p $(OUT_BUILD)/lx
	$(LX_CC) --target=x86_64-unknown-elf -mcmodel=small -mno-red-zone -mgeneral-regs-only \
		-fno-asynchronous-unwind-tables $(LXMOD_CFLAGS) -c $< -o $@

# The Linux modules, built by Linux's own Kbuild against the
# pinned tree inside a pinned container (round 49: podman on
# this Mac). `make lx-kbuild-image` builds the image (the one step that uses
# the network: the base pull and apt) and records it in
# tools/build/lx_kbuild/IMAGE; `make lx-kbuild` runs Kbuild for both ISAs with no
# network and the tree mounted read-only, writes $(LX_KBUILD_DIR), and runs
# the licence lint over the .ko set. Without podman, a running podman
# machine, the image or a fetched tree it prints `SKIP: <reason>` and the
# module table and the lx disks simply omit the Linux modules.
# `LX_LINUX_SRC=<tree>` builds from a tree fetched elsewhere (the iCloud
# checkout cannot hold one). `make lx-kbuild-repro` rebuilds from scratch
# into a second directory and requires identical .ko hashes.
LX_KBUILD_DIR := $(OUT_BUILD)/lx/kbuild
# A third-party tree's pinned upstream tag (.gitmodules), by name; the Linux
# release is the Linux tree's, without its `v`.
tp_tag = $(shell git config -f .gitmodules submodule.third_party/$(1).tag)
LX_LINUX_RELEASE := $(patsubst v%,%,$(call tp_tag,linux))
# lxsrv reads it at compile time (`option_env!`) to build the vermagic it
# admits; exported so its recipe keeps the plain `$(USPACE_BUILD)` form.
export LX_LINUX_RELEASE
LX_KO_RV := $(wildcard $(LX_KBUILD_DIR)/riscv64/lxbase.ko $(LX_KBUILD_DIR)/riscv64/xz_dec.ko)
LX_KO_A64 := $(wildcard $(LX_KBUILD_DIR)/aarch64/lxbase.ko $(LX_KBUILD_DIR)/aarch64/xz_dec.ko)
LX_XZTEST := $(wildcard $(LX_KBUILD_DIR)/XZTEST.XZ)

.PHONY: lx-kbuild-image lx-kbuild lx-kbuild-repro lx-compare
# AzOS vs Linux, same QEMU, same .ko, instruction counts (-icount): see
# tools/build/lx_kbuild/compare.sh. Rebuilds the kernels with bench-minimal.
lx-compare:
	@bash tools/build/lx_kbuild/compare.sh
lx-kbuild-image:
	tools/build/lx_kbuild/run.sh image

lx-kbuild:
	@rc=0; tools/build/lx_kbuild/run.sh build $(LX_KBUILD_DIR) || rc=$$?; \
	if [ $$rc -eq 3 ]; then exit 0; elif [ $$rc -ne 0 ]; then exit $$rc; fi; \
	python3 tools/lint/lx_license_lint.py --ko $(LX_KBUILD_DIR)

lx-kbuild-repro:
	@rc=0; tools/build/lx_kbuild/run.sh build $(OUT_BUILD)/lx/kbuild-repro > /dev/null || rc=$$?; \
	if [ $$rc -eq 3 ]; then tools/build/lx_kbuild/run.sh check; exit 0; elif [ $$rc -ne 0 ]; then exit $$rc; fi; \
	diff $(LX_KBUILD_DIR)/SHA256SUMS $(OUT_BUILD)/lx/kbuild-repro/SHA256SUMS && \
	echo "lx-kbuild-repro: two clean builds, identical .ko and fixture hashes"

# The post-relocation rows (Kconfig LX_MODULE_POSTRELOC_DIGEST) hash the text as
# the server leaves it, so they depend on the server image (its symbol
# addresses), the loader and the module window.
LX_POSTRELOC_SRC := $(wildcard crates/core/relobj/src/*.rs crates/drivers/lx/loader/src/*.rs crates/drivers/lx/loader/src/rewrite/*.rs) \
                    $(wildcard tests/host/lx-loader-tests/src/*.rs tests/host/lx-loader-tests/src/bin/*.rs) \
                    crates/core/syscall/src/module_postreloc.rs crates/drivers/lx/HOST_ABI \
                    tools/build/lx_module_map.py tools/build/lx_device_table.py \
                    crates/drivers/lx/DEVICE_SOURCES crates/drivers/lx/FIXTURE_IDS

$(MODULE_HASHES): tools/build/module_hashes.py $(LXTEST_KO) $(LX_KO_RV) $(LXSRV_ELF) $(LX_POSTRELOC_SRC) $(KCONFIG_CONFIG)
	KCONFIG_CONFIG=$(abspath $(KCONFIG_CONFIG)) python3 tools/build/module_hashes.py $@ --postreloc riscv64 $(LXSRV_ELF) LXTEST.KO=$(LXTEST_KO) --skip-missing \
		LXBASE.KO=$(LX_KBUILD_DIR)/riscv64/lxbase.ko XZ_DEC.KO=$(LX_KBUILD_DIR)/riscv64/xz_dec.ko

$(MODULE_HASHES_AARCH64): tools/build/module_hashes.py $(LXTEST_KO_AARCH64) $(LX_KO_A64) $(LXSRV_ELF_AARCH64) $(LX_POSTRELOC_SRC) $(KCONFIG_CONFIG)
	KCONFIG_CONFIG=$(abspath $(KCONFIG_CONFIG)) python3 tools/build/module_hashes.py $@ --postreloc aarch64 $(LXSRV_ELF_AARCH64) LXTEST.KO=$(LXTEST_KO_AARCH64) --skip-missing \
		LXBASE.KO=$(LX_KBUILD_DIR)/aarch64/lxbase.ko XZ_DEC.KO=$(LX_KBUILD_DIR)/aarch64/xz_dec.ko

# x86_64: the Kbuild modules are built for riscv64 and aarch64 only, so the
# table holds the test module.
$(MODULE_HASHES_X86_64): tools/build/module_hashes.py $(LXTEST_KO_X86_64) $(LXSRV_ELF_X86_64) $(LX_POSTRELOC_SRC) $(KCONFIG_CONFIG)
	KCONFIG_CONFIG=$(abspath $(KCONFIG_CONFIG)) python3 tools/build/module_hashes.py $@ --postreloc x86_64 $(LXSRV_ELF_X86_64) LXTEST.KO=$(LXTEST_KO_X86_64)

.PHONY: lx-modules
lx-modules: $(MODULE_HASHES) $(MODULE_HASHES_AARCH64) $(MODULE_HASHES_X86_64)

userspace: $(IMAGE_ELF_PATHS_ON)

# E11.AQ3 ring-3 driver — Rust no_std ELF, for the riscv64 target spec
# ($(RV_UFLAGS), sdk/targets: the layout too, no linker script).  The output
# is copied (not stripped) into build/gpio_drv.elf for the disk image to pick up.
$(GPIO_DRV_ELF): $(call cargo_elf_deps,$(GPIO_DRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(GPIO_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(GPIO_DRV_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# ── The images that trust the topology key ──────────────────────────────────
# MLSRV.ELF verifies POLICY.SIG and the model bundles with it, PKGD.ELF the signed topology
# (`azos_topology::TRUSTED_PUBKEY`). crates/core/topology/build.rs embeds the file TOPOLOGY_PUBKEY_PATH names or, built
# with `dev-key`, the TEST key, and an explicit path beats the feature. Both images take the limits and the key of the
# configuration their kernel is built from, and trust the key that signs their volume: the test key where the kernel
# does (Kconfig QEMU_DEV_KEYS, a development build for QEMU, or <qemu> for a target Kconfig's board choice does not
# name); any other, and a board's (<named>, or IMAGE_NAMED_KEY=1 for a whole make), takes the key TOPOLOGY_PUBKEY_PATH
# names, or refuses. $(call image_...,<.config>,<named>[,<qemu>]); tools/lint/pkgd_recipe_lint.py runs the recipes
# that use them.
IMAGE_NAMED_KEY ?=
image_test_key = $(if $(2),,$(or $(3),$(shell grep -qsx 'CONFIG_QEMU_DEV_KEYS=y' '$(1)' </dev/null && echo y)))
image_env = env $(if $(call image_test_key,$(1),$(2)),-u TOPOLOGY_PUBKEY_PATH,TOPOLOGY_PUBKEY_PATH="$(BOARD_TOPOLOGY_KEY)") KCONFIG_CONFIG='$(abspath $(1))'
# The configuration and the key an ELF was built with: another one of either rebuilds it, whatever the files' times,
# so an image table never binds the image of another configuration. A missing key is refused here.
image_choice_text = $$(shasum -a 256 '$(1)' | cut -c1-64) $(if $(call image_test_key,$(1),$(2)),dev-key,$(BOARD_KEY_CHOICE))
define image_choice
	$(if $(call image_test_key,$(1),$(2)),,$(call require_board_key,IMAGE-KEY))
	@mkdir -p $(@D)
	@printf '%s\n' "$(call image_choice_text,$(1),$(2))" | cmp -s - $@ || printf '%s\n' "$(call image_choice_text,$(1),$(2))" >$@
endef
define image_choice_rule
$(1).choice: $(2) FORCE
	$$(call image_choice,$(2),$(3))
endef
$(foreach e,$(PKGD_ELF) $(MLSRV_ELF),$(eval $(call image_choice_rule,$(e),$(SDK_KCONFIG_riscv64),$(IMAGE_NAMED_KEY))))
$(foreach e,$(PKGD_ELF_AARCH64) $(MLSRV_ELF_AARCH64),$(eval $(call image_choice_rule,$(e),$(SDK_KCONFIG_aarch64),$(IMAGE_NAMED_KEY))))
$(foreach e,$(PKGD_ELF_X86_64) $(MLSRV_ELF_X86_64),$(eval $(call image_choice_rule,$(e),$(SDK_KCONFIG_x86_64),$(IMAGE_NAMED_KEY))))
$(foreach e,$(PKGD_ELF_BOARD) $(MLSRV_ELF_BOARD),$(eval $(call image_choice_rule,$(e),$(BOARD_KCONFIG),board)))
.PHONY: FORCE
FORCE:

# The ML service's builds stay `$(USPACE_BUILD)` recipes (tests/host/seccomp-tests checks that); each ELF names its
# configuration in MLSRV_KCONFIG.
$(MLSRV_ELF): MLSRV_KCONFIG = $(SDK_KCONFIG_riscv64)
$(MLSRV_ELF_AARCH64): MLSRV_KCONFIG = $(SDK_KCONFIG_aarch64)
$(MLSRV_ELF_X86_64): MLSRV_KCONFIG = $(SDK_KCONFIG_x86_64)
MLSRV_KEY_FEATURES = $(if $(call image_test_key,$(MLSRV_KCONFIG),$(IMAGE_NAMED_KEY)),--features dev-key)
MLSRV_QEMU_BUILD = $(call image_env,$(MLSRV_KCONFIG),$(IMAGE_NAMED_KEY)) $(USPACE_BUILD)
MLSRV_BOARD_BUILD = $(call image_env,$(BOARD_KCONFIG),board) $(USPACE_BUILD)

# The signing key choice, as a stamp (a hash of the seed, never the seed): a
# changed or removed key re-signs the board sidecars instead of reusing them.
BOARD_PRIV_STAMP := $(BOARD_DIR)/signing_key.stamp
BOARD_PRIV_CHOICE := $(if $(TOPOLOGY_PRIVKEY_PATH),key $(TOPOLOGY_PRIVKEY_PATH) $(shell shasum -a 256 "$(TOPOLOGY_PRIVKEY_PATH)" 2>/dev/null | cut -c1-64),no-key)
$(BOARD_PRIV_STAMP): FORCE
	@mkdir -p $(BOARD_DIR)
	@[ "$$(cat $@ 2>/dev/null)" = "$(BOARD_PRIV_CHOICE)" ] || printf '%s\n' "$(BOARD_PRIV_CHOICE)" > $@

# The key choice the stamps above hold.
BOARD_KEY_CHOICE := $(if $(TOPOLOGY_PUBKEY_PATH),key $(TOPOLOGY_PUBKEY_PATH) $(shell shasum -a 256 "$(TOPOLOGY_PUBKEY_PATH)" 2>/dev/null | cut -c1-64),no-key)

# Kconfig IDL_UNSTABLE_OPS: the service serves the Infer ops marked
# #[unstable] (azos_idl's `unstable`). The stamp holds the choice, so a change
# rebuilds the service instead of shipping the other one.
IDL_UNSTABLE_OPS = $(shell grep -qs '^CONFIG_IDL_UNSTABLE_OPS=y' $(or $(KCONFIG_CONFIG),.config) </dev/null && echo yes)
MLSRV_IDL_FEATURES = $(if $(IDL_UNSTABLE_OPS),--features azos_idl/unstable)
MLSRV_IDL_STAMP := $(OUT_BUILD)/mlsrv.features
$(MLSRV_IDL_STAMP): FORCE
	@mkdir -p $(OUT_BUILD)
	@printf '%s\n' '$(MLSRV_IDL_FEATURES)' | cmp -s - $@ \
	    || printf '%s\n' '$(MLSRV_IDL_FEATURES)' >$@
$(MLSRV_ELF): $(call cargo_elf_deps,$(MLSRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(KCONFIG_FILES) $(wildcard .config) $(wildcard tools/keys/test_pub.bin) $(MLSRV_ELF).choice \
    $(MLSRV_IDL_STAMP)
	@mkdir -p $(OUT_BUILD)
	cd $(MLSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(MLSRV_QEMU_BUILD) $(RV_UFLAGS) $(MLSRV_KEY_FEATURES) $(MLSRV_IDL_FEATURES)
	cp $(MLSRV_BUILT) $@

# The package installer is a std program (it fetches over TLS, userspace/lib/tls): built like the relay of the
# QUIC link below, by tools/build/sdk_cargo.py on the vendored tree, in the same target directory as the probe. It
# admits what its kernel admits, so it has the kernel's parser features (topo_features, mk/images.mk) too.
PKGD_CARGO = --vendored -- build --release --manifest-path $(PKGD_DIR)/Cargo.toml
pkgd_features = feats="$(call topo_features,$(1),,,pkgd)$(if $(call image_test_key,$(1),$(2)),dev-key)"
$(PKGD_ELF) $(PKGD_ELF_AARCH64) $(PKGD_ELF_X86_64) $(PKGD_ELF_BOARD): mk/images.mk mk/userspace.mk kernel/Cargo.toml

$(PKGD_ELF): $(call cargo_elf_deps,$(PKGD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    third_party/VENDOR_PIN $(KCONFIG_FILES) $(wildcard .config) $(wildcard tools/keys/test_pub.bin) \
    $(PKGD_ELF).choice $(RV_USER_KCONFIG) $(SDK_KEY_riscv64)
	@mkdir -p $(OUT_BUILD)
	$(call pkgd_features,$(SDK_KCONFIG_riscv64),$(IMAGE_NAMED_KEY)) && $(call image_env,$(SDK_KCONFIG_riscv64),$(IMAGE_NAMED_KEY)) $(SDK_CARGO_riscv64) --target-dir $(TLSPROBE_TGT) $(PKGD_CARGO) --features "$$feats"
	$(call strip_image,$(TLSPROBE_TGT)/$(TARGET_RISCV64_USER)/release/pkgd)
	@echo "[SDK] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# A target dir of its own: under `make -j` the QEMU installer above is built at the same time.
PKGD_BOARD_TGT = $(TLSPROBE_TGT)-board
$(PKGD_ELF_BOARD): $(call cargo_elf_deps,$(PKGD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    third_party/VENDOR_PIN $(KCONFIG_FILES) $(wildcard .config) $(wildcard tools/keys/test_pub.bin) \
    $(PKGD_ELF_BOARD).choice $(RV_USER_KCONFIG) $(SDK_KEY_riscv64)
	@mkdir -p $(BOARD_DIR)
	$(call pkgd_features,$(BOARD_KCONFIG),board) && $(call image_env,$(BOARD_KCONFIG),board) $(SDK_CARGO_riscv64) --target-dir $(PKGD_BOARD_TGT) $(PKGD_CARGO) --features "$$feats"
	$(BOARD_KEYCHECK) elf "$(BOARD_TOPOLOGY_KEY)" tools/keys/test_pub.bin $(PKGD_BOARD_TGT)/$(TARGET_RISCV64_USER)/release/pkgd
	$(call strip_image,$(PKGD_BOARD_TGT)/$(TARGET_RISCV64_USER)/release/pkgd)

# The board volume's ML service, in a target dir of its own as its installer.
$(MLSRV_ELF_BOARD): $(call cargo_elf_deps,$(MLSRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(KCONFIG_FILES) $(wildcard .config) $(wildcard tools/keys/test_pub.bin) $(MLSRV_ELF_BOARD).choice \
    $(MLSRV_IDL_STAMP)
	@mkdir -p $(BOARD_DIR)
	cd $(MLSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)-board" && $(MLSRV_BOARD_BUILD) $(RV_UFLAGS) $(MLSRV_IDL_FEATURES)
	$(BOARD_KEYCHECK) elf "$(BOARD_TOPOLOGY_KEY)" tools/keys/test_pub.bin $(UTGT_RV64)-board/$(TARGET_RISCV64_USER)/release/infsrv
	cp $(UTGT_RV64)-board/$(TARGET_RISCV64_USER)/release/infsrv $@

# The ring-3 buzzer and INA219 drivers: gpio_drv's pattern. Their chip
# logic is a crate (crates/drivers/buzzer, crates/drivers/ina219) the
# in-kernel placement compiles too, so its files are prerequisites of the
# image, and the built ELF must carry that source's marker
# (tools/lint/chip_source_check.py): a host that stopped linking the
# crate does not build.
CHIP_SRC_COMMON := crates/drivers/chip_source.rs tools/lint/chip_source_check.py
INA219_CHIP_SRC := $(wildcard crates/drivers/ina219/src/*.rs) crates/drivers/ina219/Cargo.toml \
                   crates/drivers/ina219/build.rs $(CHIP_SRC_COMMON)
# The buzzer's host itself (azos_devhost_api) and the safety-read list its
# entry is checked against (azos_safety_list, generated from
# config/subsys/Kconfig.drivers and the hwbus id files).
$(BUZZ_DRV_ELF): $(call cargo_elf_deps,$(BUZZ_DRV_DIR)) $(CHIP_SRC_COMMON) config/subsys/Kconfig.drivers \
    $(wildcard crates/drivers/*/hwbus.ids) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(BUZZ_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	python3 tools/lint/chip_source_check.py buzzer $(BUZZ_DRV_BUILT)
	cp $(BUZZ_DRV_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# Extra ina_drv cargo features: its gate canary, by hand
# (`INA_DRV_FEATURES=serve-spin-canary`, kernel/src/smokes/ring3_drv_smoke.rs).
# The stamp holds the set the ELFs were built with, as vsbench's does, so a
# canary ELF is never reused by a later default build.
INA_DRV_FEATURES ?=
# Kconfig DRV_INA219_PLACEMENT_MODULE: INADRV.ELF is built without the chip
# logic (feature `az`) and loads INA219.AZ, which the volume carries; a change
# to the chip then rebuilds the module alone, not INADRV.ELF.
INA219_AS_MODULE = $(shell grep -qs '^CONFIG_DRV_INA219_PLACEMENT_MODULE=y' $(or $(KCONFIG_CONFIG),.config) </dev/null && echo yes)
INA_DRV_ALL_FEATURES = $(strip $(INA_DRV_FEATURES) $(if $(INA219_AS_MODULE),az))
INA_DRV_FEATURES_ARG = $(if $(INA219_AS_MODULE),--no-default-features) $(if $(INA_DRV_ALL_FEATURES),--features '$(INA_DRV_ALL_FEATURES)')
# What INADRV.ELF is built from besides its main.rs: the chip's source, or
# (as a module host) the board constants, the host and the module loader.
INA_DRV_AZ_SRC := crates/drivers/ina219/src/board.rs $(INA_DRV_DIR)/src/az.rs $(wildcard crates/core/azmod/src/*.rs) \
                  $(wildcard crates/core/relobj/src/*.rs) crates/drivers/kit/src/az.rs
INA_DRV_CHIP = $(if $(INA219_AS_MODULE),$(INA_DRV_AZ_SRC),$(INA219_CHIP_SRC))
INA_DRV_SOURCE_CHECK = $(if $(INA219_AS_MODULE),@true,python3 tools/lint/chip_source_check.py ina219)
$(OUT_BUILD)/ina_drv.features: FORCE
	@mkdir -p $(OUT_BUILD)
	@printf '%s\n' '$(INA_DRV_ALL_FEATURES)' | cmp -s - $@ \
	    || printf '%s\n' '$(INA_DRV_ALL_FEATURES)' >$@

# ── Native driver modules (.az, Documentation/design/az-modules.md) ─────────
# `make az MOD=<driver>` builds crates/drivers/<driver>/az for every ISA (or
# AZ_ISA=<isa>) and signs it with the test module key: $(AZ_OUT)/<isa>/<NAME>.AZ.
# No kernel or host program is rebuilt.
AZ_OUT := $(AZOS_OUT)/az
AZ_TGT := $(OUT_TGT)/az
.PHONY: az
az: tools/keys/test_module_priv.bin
	@test -n "$(MOD)" || { echo "usage: make az MOD=<driver> [AZ_ISA=riscv64|aarch64|x86_64]"; exit 2; }
	CARGO_TARGET_DIR="$(AZ_TGT)" python3 tools/build/az_module.py $(MOD) --out $(AZ_OUT) $(if $(AZ_ISA),--isa $(AZ_ISA))
INA219_AZ_SRC := crates/drivers/ina219/az/src/lib.rs crates/drivers/ina219/az/Cargo.toml $(INA219_CHIP_SRC) \
                 $(wildcard crates/drivers/kit/src/*.rs) tools/build/az_module.py tools/sign/sigalg.py
$(AZ_OUT)/%/INA219.AZ: $(INA219_AZ_SRC) tools/keys/test_module_priv.bin
	CARGO_TARGET_DIR="$(AZ_TGT)" python3 tools/build/az_module.py ina219 --isa $* --out $(AZ_OUT)
	python3 tools/lint/chip_source_check.py ina219 $(AZ_OUT)/work/$*/*.o
# Kconfig DRV_INA219_PLACEMENT_KMODULE: the kernel loads the same INA219.AZ
# into ring 0 from the volume.
INA219_AS_KMODULE = $(shell grep -qs '^CONFIG_DRV_INA219_PLACEMENT_KMODULE=y' $(or $(KCONFIG_CONFIG),.config) </dev/null && echo yes)
# The module the drivers disks carry, for INADRV.ELF or for the kernel.
INA219_AZ_ON_DISK = $(or $(INA219_AS_MODULE),$(INA219_AS_KMODULE))
INA219_AZ_RV64    = $(if $(INA219_AZ_ON_DISK),$(AZ_OUT)/riscv64/INA219.AZ)
INA219_AZ_AARCH64 = $(if $(INA219_AZ_ON_DISK),$(AZ_OUT)/aarch64/INA219.AZ)
INA219_AZ_X86_64  = $(if $(INA219_AZ_ON_DISK),$(AZ_OUT)/x86_64/INA219.AZ)

$(INA_DRV_ELF): $(call cargo_elf_deps,$(INA_DRV_DIR)) $(INA_DRV_CHIP) userspace/rustc_stable_metadata.py \
    $(SYSIMG_MODE) $(OUT_BUILD)/ina_drv.features
	@mkdir -p $(OUT_BUILD)
	cd $(INA_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS) $(INA_DRV_FEATURES_ARG)
	$(INA_DRV_SOURCE_CHECK) $(INA_DRV_BUILT)
	cp $(INA_DRV_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# The ring-3 virtio-rng driver and the device logic it hosts.
# Extra rng_drv cargo features: its gate mode, by hand
# (`RNG_DRV_FEATURES=exit-mid-request`); the stamp as ina_drv's.
RNG_DRV_FEATURES ?=
RNG_DRV_FEATURES_ARG := $(if $(strip $(RNG_DRV_FEATURES)),--features $(strip $(RNG_DRV_FEATURES)))
$(OUT_BUILD)/rng_drv.features: FORCE
	@mkdir -p $(OUT_BUILD)
	@printf '%s\n' '$(strip $(RNG_DRV_FEATURES))' | cmp -s - $@ \
	    || printf '%s\n' '$(strip $(RNG_DRV_FEATURES))' >$@

$(RNG_DRV_ELF): $(call cargo_elf_deps,$(RNG_DRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(OUT_BUILD)/rng_drv.features
	@mkdir -p $(OUT_BUILD)
	cd $(RNG_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS) $(RNG_DRV_FEATURES_ARG)
	cp $(RNG_DRV_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# The ring-3 RTC driver and the chip logic it hosts, with the host and the
# endpoint loop it shares with the kernel's contract test.

$(RTC_DRV_ELF): $(call cargo_elf_deps,$(RTC_DRV_DIR)) $(CHIP_SRC_COMMON) userspace/rustc_stable_metadata.py \
    $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(RTC_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	python3 tools/lint/chip_source_check.py rtc $(RTC_DRV_BUILT)
	cp $(RTC_DRV_BUILT) $@

# The ring-3 USB HID driver and the class logic and boundary it hosts.

$(HID_DRV_ELF): $(call cargo_elf_deps,$(HID_DRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(HID_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(HID_DRV_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# The user shell and its tool image.
$(SH_ELF): $(call cargo_elf_deps,$(SH_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(SH_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(SH_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# Extra termd cargo features: its gate canary (`TERMD_FEATURES=canary-keep-mode`,
# the `sh: kibi ... canary` row: a job's end leaves its raw mode behind). The
# stamp as ina_drv's, so the canary ELF is never reused by a later default build.
TERMD_FEATURES ?=
TERMD_FEATURES_ARG := $(if $(strip $(TERMD_FEATURES)),--features $(strip $(TERMD_FEATURES)))
$(OUT_BUILD)/termd.features: FORCE
	@mkdir -p $(OUT_BUILD)
	@printf '%s\n' '$(strip $(TERMD_FEATURES))' | cmp -s - $@ \
	    || printf '%s\n' '$(strip $(TERMD_FEATURES))' >$@

$(TERMD_ELF): $(call cargo_elf_deps,$(TERMD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(OUT_BUILD)/termd.features
	@mkdir -p $(OUT_BUILD)
	cd $(TERMD_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS) $(TERMD_FEATURES_ARG)
	cp $(TERMD_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(NAMESD_ELF): $(call cargo_elf_deps,$(NAMESD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(NAMESD_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(NAMESD_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# Changing the gate's selected mutation must also rebuild the clean image.
compmgr_features = $(shell sed -n -e 's/^CONFIG_COMPMGR_POLL_CANARY=y$$/--features=compmgr-poll-canary/p' \
    -e 's/^CONFIG_COMPMGR_SETTLED_LIE_CANARY=y$$/--features=compmgr-settled-lie-canary/p' \
    -e 's/^CONFIG_FOREIGN_DRIVERS_LX=y$$/--features=foreign-drivers-lx/p' "$(1)")
$(OUT_BUILD)/compmgr.features: $(RV_USER_KCONFIG)
$(AARCH64_DIR)/compmgr.features: $(AARCH64_USER_KCONFIG)
$(X86_64_DIR)/compmgr.features: $(X86_64_KCONFIG)
$(OUT_BUILD)/compmgr.features $(AARCH64_DIR)/compmgr.features $(X86_64_DIR)/compmgr.features: FORCE
	@mkdir -p $(@D)
	@flags='$(call compmgr_features,$(filter-out FORCE,$^))'; \
	    printf '%s\n' "$$flags" | cmp -s - $@ || printf '%s\n' "$$flags" >$@

$(COMPMGR_ELF): $(OUT_BUILD)/compmgr.features $(call cargo_elf_deps,$(COMPMGR_DIR)) \
    $(shell find userspace/lib/packages/src crates/core/pkg/src -maxdepth 1 -name '*.rs' -not -name '* [0-9]*') \
    crates/core/pkg/Cargo.toml userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(COMPMGR_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS) $$(cat "$(OUT_BUILD)/compmgr.features")
	cp $(COMPMGR_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(TOOLBOX_ELF): $(call cargo_elf_deps,$(TOOLBOX_DIR)) crates/drivers/console/src/klog/wire.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(TOOLBOX_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	$(call strip_image,$(TOOLBOX_BUILT))
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(COREUTIL_ELF): $(call cargo_elf_deps,$(COREUTIL_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(COREUTIL_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	$(call strip_image,$(COREUTIL_BUILT))
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# Extra ext4d cargo features: its gate canary (`EXT4D_FEATURES=short-read-canary`,
# the ext4 canary row: every read answers half and never says the file
# ended). The stamp as ina_drv's, so a canary ELF is never reused.
EXT4D_FEATURES ?=
EXT4D_FEATURES_ARG := $(if $(strip $(EXT4D_FEATURES)),--features $(strip $(EXT4D_FEATURES)))
$(OUT_BUILD)/ext4d.features: FORCE
	@mkdir -p $(OUT_BUILD)
	@printf '%s\n' '$(strip $(EXT4D_FEATURES))' | cmp -s - $@ \
	    || printf '%s\n' '$(strip $(EXT4D_FEATURES))' >$@

$(EXT4D_ELF): $(call cargo_elf_deps,$(EXT4D_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(OUT_BUILD)/ext4d.features
	@mkdir -p $(OUT_BUILD)
	cd $(EXT4D_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS) $(EXT4D_FEATURES_ARG)
	$(call strip_image,$(EXT4D_BUILT))
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(POWER_ELF): $(call cargo_elf_deps,$(POWER_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(POWER_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(POWER_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(INSTALL_ELF): $(call cargo_elf_deps,$(INSTALL_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(INSTALL_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/install $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(TRACECTL_ELF): $(call cargo_elf_deps,$(TRACECTL_DIR)) crates/core/trace/src/prof.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(TRACECTL_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(TRACECTL_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(DECISD_ELF): $(call cargo_elf_deps,$(DECISD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(DECISD_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(DECISD_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(ACPID_ELF): $(call cargo_elf_deps,$(ACPID_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(ACPID_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(ACPID_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(INPUTD_ELF): $(call cargo_elf_deps,$(INPUTD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(INPUTD_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(INPUTD_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(COMPSRV_ELF): $(call cargo_elf_deps,$(COMPSRV_DIR)) crates/drivers/fb/src/font.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(COMPSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	$(call strip_image,$(COMPSRV_BUILT))
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(LOGD_ELF): $(call cargo_elf_deps,$(LOGD_DIR)) crates/drivers/console/src/klog/wire.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(LOGD_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(LOGD_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(WHY_ELF): $(call cargo_elf_deps,$(WHY_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(RV_USER_KCONFIG) $(SDK_KEY_riscv64)
	@mkdir -p $(OUT_BUILD)
	$(SDK_BUILD_riscv64) --manifest-path $(WHY_DIR)/Cargo.toml
	$(call strip_image,$(SDK_OUT_riscv64)/why)
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(PKG_ELF): $(call cargo_elf_deps,$(PKG_DIR)) \
    $(shell find userspace/lib/packages/src crates/core/pkg/src -maxdepth 1 -name '*.rs' -not -name '* [0-9]*') \
    crates/core/pkg/Cargo.toml userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(PKG_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(PKG_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(RPCSRV_ELF): $(call cargo_elf_deps,$(RPCSRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(RPCSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(RPCSRV_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(ZENOHD_ELF): $(call cargo_elf_deps,$(ZENOHD_DIR)) $(or $(KCONFIG_CONFIG),.config) \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(ZENOHD_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(ZENOHD_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(PTPD_ELF): $(call cargo_elf_deps,$(PTPD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(PTPD_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(PTPD_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(NTPD_ELF): $(call cargo_elf_deps,$(NTPD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(NTPD_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(NTPD_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(AUDIOD_ELF): $(call cargo_elf_deps,$(AUDIOD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(AUDIOD_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(AUDIOD_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(MCPD_ELF): $(call cargo_elf_deps,$(MCPD_DIR)) $(or $(KCONFIG_CONFIG),.config) \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(MCPD_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(MCPD_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(SSHD_ELF): $(call cargo_elf_deps,$(SSHD_DIR)) userspace/services/termd/src/disc.rs \
    userspace/services/termd/src/edit.rs userspace/services/sh/src/path.rs userspace/services/sh/src/req.rs \
    $(or $(KCONFIG_CONFIG),.config) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(SSHD_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(SSHD_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(AUDREF_ELF): $(call cargo_elf_deps,$(AUDREF_DIR)) crates/drivers/console/src/klog/wire.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(AUDREF_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(AUDREF_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(PRESSD_ELF): $(call cargo_elf_deps,$(PRESSD_DIR)) \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(PRESSD_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(PRESSD_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(LOGIND_ELF): $(call cargo_elf_deps,$(LOGIND_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(LOGIND_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(LOGIND_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(VMMD_ELF): $(call cargo_elf_deps,$(VMMD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(VMMD_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(VMMD_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(LXRT_ELF): $(call cargo_elf_deps,$(LXRT_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(RV_USER_KCONFIG) $(LXRT_FORCE)
	@mkdir -p $(OUT_BUILD)
	cd $(LXRT_DIR) && export KCONFIG_CONFIG='$(abspath $(RV_USER_KCONFIG))' CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(LXRT_UFLAGS_RISCV64) $(LXRT_FEATURE_FLAGS)
	cp $(LXRT_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# The Linux personality's vDSO: a position-independent shared object (crates/core/linux-vdso/object),
# built for rustc's soft-float targets with the flags of the LXVDSO_UFLAGS_* sets (vars.mk), which stand
# in for the root `.cargo/config.toml` flags (that file links the riscv64 kernel; only riscv64 shares its
# target with it, hence RUSTFLAGS there). Fat LTO whatever the
# Kconfig LTO choices say: it removes the panic locations whose pointers would need relocations, and
# x86_64 calls go through the PLT so no GOT entry needs one either. It is not a sealed-image client.
# Each object is checked as it is built (tests/host/linux-vdso-tests/test_elf.py).
LXVDSO_CHECK := tests/host/linux-vdso-tests/test_elf.py
$(LXVDSO_SO) $(LXVDSO_SO_AARCH64) $(LXVDSO_SO_X86_64): SYSIMG_CLIENT :=
$(LXVDSO_SO) $(LXVDSO_SO_AARCH64) $(LXVDSO_SO_X86_64): USER_LTO_ENV = CARGO_PROFILE_RELEASE_LTO=fat
define lxvdso_finish
	cp $(3)/$(2)/release/lxvdso $@
	python3 $(LXVDSO_CHECK) $(1)=$@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"
endef
$(LXVDSO_SO): $(call cargo_elf_deps,$(LXVDSO_DIR)) userspace/rustc_stable_metadata.py $(LXVDSO_CHECK)
	@mkdir -p $(dir $@)
	cd $(LXVDSO_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" RUSTFLAGS='$(LXVDSO_RUSTFLAGS_RISCV64)' && $(USPACE_BUILD) $(LXVDSO_UFLAGS_RISCV64)
	$(call lxvdso_finish,riscv64,$(LXVDSO_TARGET_RISCV64),$(UTGT_RV64))
$(LXVDSO_SO_AARCH64): $(call cargo_elf_deps,$(LXVDSO_DIR)) userspace/rustc_stable_metadata.py $(LXVDSO_CHECK)
	@mkdir -p $(dir $@)
	cd $(LXVDSO_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(LXVDSO_UFLAGS_AARCH64)
	$(call lxvdso_finish,aarch64,$(LXVDSO_TARGET_AARCH64),$(UTGT_AARCH64))
$(LXVDSO_SO_X86_64): $(call cargo_elf_deps,$(LXVDSO_DIR)) userspace/rustc_stable_metadata.py $(LXVDSO_CHECK)
	@mkdir -p $(dir $@)
	cd $(LXVDSO_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(LXVDSO_UFLAGS_X86_64)
	$(call lxvdso_finish,x86_64,$(LXVDSO_TARGET_X86_64),$(UTGT_X86_64))

# One binary of the family-tools crate per image.
$(FLIGHT_ELF): $(call cargo_elf_deps,$(FAMTOOLS_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(FAMTOOLS_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS) --bin flight
	cp $(FAMTOOLS_OUT)/flight $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(BEHAVIOR_ELF): $(call cargo_elf_deps,$(FAMTOOLS_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(FAMTOOLS_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS) --bin behavior
	cp $(FAMTOOLS_OUT)/behavior $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(CONFIG_ELF): $(call cargo_elf_deps,$(FAMTOOLS_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(FAMTOOLS_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS) --bin config
	cp $(FAMTOOLS_OUT)/config $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(OTA_ELF): $(call cargo_elf_deps,$(FAMTOOLS_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(FAMTOOLS_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS) --bin ota
	cp $(FAMTOOLS_OUT)/ota $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# Extra lxsrv cargo features: its gate canary (`LXSRV_FEATURES=tasks-clock-canary`,
# the `aarch64 lx: tasks clock canary` row). The stamp as ina_drv's, so the
# canary ELF is never reused by a later default build.
LXSRV_FEATURES ?=
LXSRV_FEATURES_ARG := $(if $(strip $(LXSRV_FEATURES)),--features $(strip $(LXSRV_FEATURES)))
$(OUT_BUILD)/lxsrv.features: FORCE
	@mkdir -p $(OUT_BUILD)
	@printf '%s\n' '$(strip $(LXSRV_FEATURES))' | cmp -s - $@ \
	    || printf '%s\n' '$(strip $(LXSRV_FEATURES))' >$@

$(LXSRV_ELF): $(call cargo_elf_deps,$(LXSRV_DIR)) $(or $(KCONFIG_CONFIG),.config) \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE) .gitmodules $(OUT_BUILD)/lxsrv.features
	@mkdir -p $(OUT_BUILD)
	cd $(LXSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS) $(LXSRV_FEATURES_ARG)
	cp $(LXSRV_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# Same standalone pattern as gpio_drv: one crate, one image, the target spec
# and userspace/.cargo/config.toml (build-std) for every one.
$(UHELLO_ELF): $(call cargo_elf_deps,$(UHELLO_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(UHELLO_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(UHELLO_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(EPSRV_ELF): $(call cargo_elf_deps,$(EPSRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(EPSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(EPSRV_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(ABICHILD_ELF): $(call cargo_elf_deps,$(ABICHILD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(ABICHILD_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(ABICHILD_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# Depends on vsbench's `serve.rs` as well as its own source: the loop is
# pulled in with `#[path]` and cargo does not track that as a dependency.
$(VSSRV_ELF): $(call cargo_elf_deps,$(VSSRV_DIR)) userspace/bench/vsbench/src/serve.rs \
    userspace/bench/vsbench/src/ipc_proto.rs userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(VSSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(VSSRV_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(REFLEX_ELF): $(call cargo_elf_deps,$(REFLEX_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(REFLEX_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(REFLEX_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(COMPCLI_ELF): $(call cargo_elf_deps,$(COMPCLI_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(COMPCLI_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(COMPCLI_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(CAPTEST_ELF): $(call cargo_elf_deps,$(CAPTEST_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(KCONFIG_CONFIG)
	@mkdir -p $(OUT_BUILD)
	cd $(CAPTEST_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(CAPTEST_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# Extra vsbench cargo features (its canaries, e.g.
# `VSBENCH_FEATURES=switch-peer-canary`; tools/bench/vsbench_compare.sh passes its
# VSBENCH_BENCH_FEATURES here). The stamp holds the set the ELFs were built
# with and changes only when the set does, so a canary ELF can never be
# reused by a later default build.
VSBENCH_FEATURES ?=
# The disk copies of VSBENCH.ELF are STRIPPED: about 60 KiB
# of the unstripped file was `.symtab`/`.strtab`, which no loader reads, and
# the autorun loader stages every byte of the file. The loaded segments are
# byte-identical; the symbols stay in the cargo target.
VSBENCH_KERNEL_SELECTION = $(VSBENCH_AZOS_EXTRA_FEATURES)
# The RISC-V comparison boots the same disk with both kernel selections.
$(OUT_BUILD)/vsbench.features: VSBENCH_KERNEL_SELECTION += $(VSBENCH_PRODUCT_EXTRA_FEATURES)
$(OUT_BUILD)/vsbench.features: $(RV_USER_KCONFIG)
$(AARCH64_DIR)/vsbench.features: $(AARCH64_KCONFIG)
$(X86_64_DIR)/vsbench.features: $(X86_64_KCONFIG)

# Read the expanded configuration after its rule has run. The ELF consumes
# this exact feature set; changing another ISA's stamp cannot rebuild it.
vsbench_kernel_pmm = $(filter pmm-counters,$(subst $(comma), ,$(VSBENCH_KERNEL_SELECTION))) $(shell grep -qsx 'CONFIG_PMM_COUNTERS=y' '$(filter-out FORCE,$^)' && echo pmm-counters)
$(OUT_BUILD)/vsbench.features $(AARCH64_DIR)/vsbench.features $(X86_64_DIR)/vsbench.features: FORCE
	@mkdir -p $(@D)
	@features='$(sort azos $(subst $(comma), ,$(VSBENCH_FEATURES)) $(vsbench_kernel_pmm))'; \
	    printf '%s\n' "$$features" | cmp -s - $@ || printf '%s\n' "$$features" >$@

$(VSBENCH_ELF): $(call cargo_elf_deps,$(VSBENCH_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(OUT_BUILD)/vsbench.features $(KCONFIG_CONFIG)
	@mkdir -p $(OUT_BUILD)
	cd $(VSBENCH_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS) --features "$$(cat '$(abspath $(@D)/vsbench.features)')"
	$(call strip_image,$(VSBENCH_BUILT))
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(LATBENCH_ELF): $(call cargo_elf_deps,$(LATBENCH_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(LATBENCH_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(LATBENCH_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(ABITEST_ELF): $(call cargo_elf_deps,$(ABITEST_DIR)) $(ABICHILD_DIR)/src/shared.rs $(ABICHILD_DIR)/src/notes.rs crates/core/recovery/src/crashdump.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(ABITEST_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(ABITEST_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(NTEST_ELF): $(call cargo_elf_deps,$(NTEST_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(NTEST_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(NTEST_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(IPCTEST_ELF): $(call cargo_elf_deps,$(IPCTEST_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(KCONFIG_CONFIG)
	@mkdir -p $(OUT_BUILD)
	cd $(IPCTEST_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(IPCTEST_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(MEMPRESS_ELF): $(call cargo_elf_deps,$(MEMPRESS_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(OUT_BUILD)
	cd $(MEMPRESS_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(MEMPRESS_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(STRESS_ELF): $(call cargo_elf_deps,$(STRESS_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(KCONFIG_CONFIG)
	@mkdir -p $(OUT_BUILD)
	cd $(STRESS_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS)
	cp $(STRESS_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# Extra accel cargo features: its gate canaries, by hand
# (`ACCEL_FEATURES=no-wake-canary`); the stamp as rng_drv's.
ACCEL_FEATURES ?=
ACCEL_FEATURES_ARG := $(if $(strip $(ACCEL_FEATURES)),--features $(strip $(ACCEL_FEATURES)))
$(OUT_BUILD)/accel.features: FORCE
	@mkdir -p $(OUT_BUILD)
	@printf '%s\n' '$(strip $(ACCEL_FEATURES))' | cmp -s - $@ \
	    || printf '%s\n' '$(strip $(ACCEL_FEATURES))' >$@

$(ACCEL_ELF): $(call cargo_elf_deps,$(ACCEL_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(OUT_BUILD)/accel.features
	@mkdir -p $(OUT_BUILD)
	cd $(ACCEL_DIR) && export CARGO_TARGET_DIR="$(UTGT_RV64)" && $(USPACE_BUILD) $(RV_UFLAGS) $(ACCEL_FEATURES_ARG)
	cp $(ACCEL_BUILT) $@
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# ── The Linux personality's test binary ──────────────────────────
# A static Linux ELF from userspace/tests/lxhello/lxhello.c: no C library,
# its own `_start`, Linux syscall numbers. `LX_CC` is any clang that targets
# riscv64 and aarch64 Linux (Apple's /usr/bin/clang has no riscv64 backend;
# Homebrew's llvm does); the linker is rustc's own rust-lld, with lld's
# default layout for a static executable (what an unmodified Linux binary
# has), the page size the kernel maps.
LX_LLD = $(shell rustc --print sysroot)/lib/rustlib/$(shell rustc -vV | sed -n 's/^host: //p')/bin/rust-lld
LX_CFLAGS := -std=c11 -O2 -Wall -Wextra -Werror -ffreestanding -fno-builtin -fno-pic -fno-pie \
             -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables -nostdlib
# The same default layout at every aarch64 granule: lld puts the headers and
# `.rodata` in an R segment and starts the RX `.text` on the next page of
# `-z max-page-size` (same file offset, no padding), so no page is shared and
# `.rodata` is not executable. `--no-rosegment`, used above 4 KiB before,
# folded the headers and `.rodata` into the RX segment (the loader now
# refuses that, Kconfig ELF_REFUSE_EXEC_HEADERS; tools/lint/elf_page_perms.py).

$(LXHELLO_ELF): $(LXHELLO_DIR)/lxhello.c
	@mkdir -p $(OUT_BUILD)
	$(LX_CC) --target=riscv64-unknown-linux-musl -march=rv64imac -mabi=lp64 -mno-relax $(LX_CFLAGS) \
		-c $< -o $(OUT_BUILD)/lxhello.o
	$(LX_LLD) -flavor gnu -static -e _start -z max-page-size=4096 -o $@ $(OUT_BUILD)/lxhello.o
	@echo "[USPACE] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes, static Linux ELF)"

# The link flags as a prerequisite (rewritten only when they change): an
# image linked with other flags, `--no-rosegment` above all, is relinked.
LX_A64_LINK := -static -e _start -z max-page-size=65536
$(AARCH64_DIR)/lxhello.link: FORCE
	@mkdir -p $(AARCH64_DIR)
	@printf '%s\n' '$(LX_A64_LINK)' | cmp -s - $@ || printf '%s\n' '$(LX_A64_LINK)' >$@

$(LXHELLO_ELF_AARCH64): $(LXHELLO_DIR)/lxhello.c $(AARCH64_DIR)/lxhello.link
	@mkdir -p $(AARCH64_DIR)
	$(LX_CC) --target=aarch64-unknown-linux-musl -mgeneral-regs-only $(LX_CFLAGS) \
		-c $< -o $(AARCH64_DIR)/lxhello.o
	$(LX_LLD) -flavor gnu $(LX_A64_LINK) -o $@ $(AARCH64_DIR)/lxhello.o
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes, static Linux ELF)"

# x86_64: its own program (lxhello_x86_64.c): Linux's x86-64 numbers and
# registers differ from the asm-generic ones the file above is written in, and
# the stage it runs is the ring-3 runtime's (`lxhello rt`). The image keeps the
# name LXHELLO.ELF: the same topology row, the same shell command.
$(LXHELLO_ELF_X86_64): $(LXHELLO_DIR)/lxhello_x86_64.c
	@mkdir -p $(X86_64_DIR)
	$(LX_CC) --target=x86_64-unknown-linux-musl $(LX_CFLAGS) -c $< -o $(X86_64_DIR)/lxhello.o
	$(LX_LLD) -flavor gnu -static -e _start -z max-page-size=4096 -o $@ $(X86_64_DIR)/lxhello.o
	@echo "[USPACE-X86_64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes, static Linux ELF)"

# ── C programs linked by an external toolchain (zig) ──────────────
# Their digests are in tables of their own (empty without a build), which bind
# each program to its row in crates/core/caps/src/seccomp.rs.
ZIG_CC ?= $(or $(LX_ZIG),zig)
THIRDPARTY_HASHES := $(OUT_BUILD)/thirdparty_hashes.rs
THIRDPARTY_HASHES_AARCH64 := $(OUT_BUILD)/thirdparty_hashes_aarch64.rs
THIRDPARTY_HASHES_X86_64 := $(OUT_BUILD)/thirdparty_hashes_x86_64.rs
# NAME=path of each table; the ELF variables are defined further down.
THIRDPARTY_ELFS_RISCV64 = LXTHR.ELF=$(LXTHR_ELF_RISCV64) HELLOC.ELF=$(RELIBC_HELLO_ELF_riscv64)
THIRDPARTY_ELFS_AARCH64 = LXTHR.ELF=$(LXTHR_ELF_AARCH64) HELLOC.ELF=$(RELIBC_HELLO_ELF_aarch64)
THIRDPARTY_ELFS_X86_64 = HELLOC.ELF=$(RELIBC_HELLO_ELF_x86_64)

.PHONY: thirdparty-hashes
# The third-party digest tables: each ELF that was built, empty otherwise.
# Written with every image-hash table, and again by
# `make lxthreads` and `make relibc-one`.
thirdparty-hashes:
	python3 userspace/image_hashes.py --const THIRDPARTY_SHA256 --skip-missing $(THIRDPARTY_HASHES) $(THIRDPARTY_ELFS_RISCV64)
	python3 userspace/image_hashes.py --const THIRDPARTY_SHA256 --skip-missing $(THIRDPARTY_HASHES_AARCH64) $(THIRDPARTY_ELFS_AARCH64)
	python3 userspace/image_hashes.py --const THIRDPARTY_SHA256 --skip-missing $(THIRDPARTY_HASHES_X86_64) $(THIRDPARTY_ELFS_X86_64)

# ── THREADS: LXTHR.ELF, pthreads under the Linux personality ──────
# Our own C (userspace/tests/lxthreads/lxthreads.c, Apache-2.0 OR
# GPL-2.0-only) linked statically with musl (MIT) by `zig cc`, both ISAs.
# Built only by `make lxthreads`, which needs zig and fetches nothing;
# it is not part of the base image, and its digests are in
# build/thirdparty_hashes{,_aarch64}.rs (empty without a build), binding
# LXTHR.ELF to its row in crates/core/caps/src/seccomp.rs.
LXTHR_SRC         := userspace/tests/lxthreads/lxthreads.c
LXTHR_ELF_RISCV64 := $(OUT_BUILD)/lxthreads/lxthr-riscv64.elf
LXTHR_ELF_AARCH64 := $(OUT_BUILD)/lxthreads/lxthr-aarch64.elf
# `-z stack-size`: musl sizes every thread's stack from the main program's
# PT_GNU_STACK, which zig sets to 8 MiB; this kernel's mmap commits and charges
# each page, so the program declares musl's own default, 128 KiB.
LXTHR_CFLAGS      := -static -O2 -s -std=c11 -Wall -Wextra -Werror -D_GNU_SOURCE \
                     -Wl,-z,stack-size=131072

.PHONY: lxthreads lxthreads-check
lxthreads-check:
	@command -v $(ZIG_CC) >/dev/null 2>&1 || { \
	  echo "lxthreads: no zig ($(ZIG_CC)): install zig (Homebrew: zig) or set LX_ZIG=<path>"; exit 1; }

LXTHR_CC = ZIG_CC=$(ZIG_CC) ZIG_CC_TARGET=$(1)-linux-musl tools/build/zig_cc.sh $(LXTHR_CFLAGS) -Wl,-z,max-page-size=$(if $(filter aarch64,$(1)),65536,4096)

$(LXTHR_ELF_RISCV64): $(LXTHR_SRC) tools/build/zig_cc.sh tools/build/zig_repro.sh
	@$(MAKE) -s lxthreads-check
	@mkdir -p $(dir $@)
	$(call LXTHR_CC,riscv64) -o $@ $<
	@echo "[LXTHR] $@ ($$(wc -c < $@ | tr -d ' ') bytes, static musl)"

$(LXTHR_ELF_AARCH64): $(LXTHR_SRC) tools/build/zig_cc.sh tools/build/zig_repro.sh
	@$(MAKE) -s lxthreads-check
	@mkdir -p $(dir $@)
	$(call LXTHR_CC,aarch64) -o $@ $<
	@echo "[LXTHR] $@ ($$(wc -c < $@ | tr -d ' ') bytes, static musl)"

lxthreads: $(LXTHR_ELF_RISCV64) $(LXTHR_ELF_AARCH64)
	$(MAKE) thirdparty-hashes

# ── C on the native ABI: relibc (Redox's libc, MIT; plan decision D12) ───────
# relibc is the porting layer for C code, not the native model: POSIX is a
# personality here (userspace/lib/relibc-azos). `make relibc` builds the pinned
# relibc (the gitlink third_party/relibc, checked out by
# `tools/build/third_party_fetch.sh relibc`; make never downloads) with the patch and
# the `azos` platform module of userspace/lib/relibc-azos, then the C programs
# of userspace/tests/relibc (every .c there) against it with `zig cc`, into
# build/relibc/<isa>/. Kconfig RELIBC (config/axes/Kconfig.libc) decides it per ISA:
# each ISA is built only when ITS configuration (RELIBC_KCONFIG_<isa>, the one
# its userspace is built from) sets CONFIG_RELIBC=y. The codegen baseline of each
# ISA is the one its userspace images use (Kconfig, tools/build/kconfig_to_cargo.py
# --user-rustflags). The ELFs are checked for the loader's page rules
# (tools/lint/elf_page_perms.py). Each ISA's hello.elf (4 KiB granule) runs
# as HELLOC.ELF on its build/disk-*relibc.img: its digest is in the ISA's
# build/thirdparty_hashes*.rs, bound by its row in
# crates/core/caps/src/seccomp.rs. The other programs are in no volume of the
# build: the kernel runs an image only when a seccomp row or a signed package
# binds its digest (tools/gate/relibc_package_disk.sh). Needs zig and
# cbindgen (tools/build/relibc_build.sh).
RELIBC_SRC   ?= $(CURDIR)/third_party/relibc
RELIBC_ZIG   ?= $(ZIG_CC)
RELIBC_ISAS  := riscv64 aarch64 x86_64
RELIBC_PROGS := $(basename $(notdir $(wildcard userspace/tests/relibc/*.c)))
RELIBC_KCONFIG_riscv64 = $(RV_USER_KCONFIG)
RELIBC_KCONFIG_aarch64 = $(AARCH64_USER_KCONFIG)
RELIBC_KCONFIG_x86_64  = $(X86_64_KCONFIG)
RELIBC_TOML_riscv64 = $(RV_USER_ISA)
RELIBC_TOML_aarch64 = $(AARCH64_USER_ISA)
RELIBC_TOML_x86_64  = $(if $(wildcard $(X86_64_KCONFIG)),$(shell python3 tools/build/kconfig_to_cargo.py --user-rustflags --toml $(X86_64_KCONFIG)))
# An aarch64 image of another granule (AARCH64_PAGE_SIZE) goes to its own directory.
RELIBC_OUT_riscv64 := $(OUT_BUILD)/relibc
RELIBC_OUT_x86_64  := $(OUT_BUILD)/relibc
RELIBC_OUT_aarch64 := $(OUT_BUILD)/relibc$(AARCH64_PG_SUFFIX)
# The seccomp row binds the 4 KiB build only.
$(foreach isa,$(RELIBC_ISAS),$(eval RELIBC_HELLO_ELF_$(isa) := $(OUT_BUILD)/relibc/$(isa)/hello.elf))
RELIBC_RUN = KCONFIG_CONFIG='$(abspath $(RELIBC_KCONFIG_$(ISA)))' RELIBC_SRC='$(RELIBC_SRC)' RELIBC_ZIG='$(RELIBC_ZIG)' RELIBC_OUT='$(RELIBC_OUT_$(ISA))' bash tools/build/relibc_build.sh

.PHONY: relibc relibc-check relibc-one
relibc-check:
	@command -v $(RELIBC_ZIG) >/dev/null 2>&1 || { \
	  echo "relibc: no zig ($(RELIBC_ZIG)): install zig (Homebrew: zig) or set LX_ZIG=<path>"; exit 1; }
	@[ -e '$(RELIBC_SRC)/.git' ] || { \
	  echo "relibc: no checkout at $(RELIBC_SRC): run tools/build/third_party_fetch.sh relibc (make never downloads)"; exit 1; }

# One ISA: relibc-one ISA=<riscv64|aarch64|x86_64>, when its configuration asks.
relibc-one:
	@case "$(ISA)" in riscv64|aarch64|x86_64) ;; *) echo "relibc-one: ISA must be riscv64, aarch64 or x86_64"; exit 1;; esac
	@$(MAKE) -s $(RELIBC_KCONFIG_$(ISA))
	@grep -q '^CONFIG_RELIBC=y' $(RELIBC_KCONFIG_$(ISA)) || { \
	  echo "relibc: CONFIG_RELIBC is not set in $(RELIBC_KCONFIG_$(ISA)) ($(ISA))"; exit 1; }
	@kb="$$(sed -n 's/^CONFIG_USER_STACK_SIZE_KB=//p' $(RELIBC_KCONFIG_$(ISA)) 2>/dev/null)"; \
	  [ -z "$$kb" ] || export AZOS_USER_STACK_BYTES=$$((kb * 1024)); \
	  export AZOS_ENTROPY_UNSEEDED_FAIL_CLOSED=1; \
	  if grep -qx '# CONFIG_ENTROPY_UNSEEDED_FAIL_CLOSED is not set' $(RELIBC_KCONFIG_$(ISA)); then export AZOS_ENTROPY_UNSEEDED_FAIL_CLOSED=0; fi; \
	  export RELIBC_RUSTFLAGS_TOML='$(RELIBC_TOML_$(ISA))'; \
	  $(RELIBC_RUN) headers && $(RELIBC_RUN) libs $(ISA) && \
	  for p in $(RELIBC_PROGS); do \
	    $(RELIBC_RUN) cc $(ISA) $(RELIBC_OUT_$(ISA))/$(ISA)/$$p.elf userspace/tests/relibc/$$p.c || exit 1; \
	  done && \
	  python3 tools/lint/elf_page_perms.py $(foreach p,$(RELIBC_PROGS),$(RELIBC_OUT_$(ISA))/$(ISA)/$(p).elf) && \
	  echo "[RELIBC] $(ISA): $(foreach p,$(RELIBC_PROGS),$(RELIBC_OUT_$(ISA))/$(ISA)/$(p).elf)"
	$(if $(filter $(RELIBC_HELLO_ELF_$(ISA)),$(RELIBC_OUT_$(ISA))/$(ISA)/hello.elf),$(MAKE) thirdparty-hashes)

# Every ISA whose configuration sets CONFIG_RELIBC; none is an error.
# (Their configurations are made first, in the recipe: x86_64's variable is
# defined further down the file than a prerequisite list can see.)
relibc: relibc-check
	@$(MAKE) -s $(foreach i,$(RELIBC_ISAS),$(RELIBC_KCONFIG_$(i)))
	@set -e; n=0; \
	for isa in $(RELIBC_ISAS); do \
	  case $$isa in riscv64) c='$(RELIBC_KCONFIG_riscv64)';; aarch64) c='$(RELIBC_KCONFIG_aarch64)';; x86_64) c='$(RELIBC_KCONFIG_x86_64)';; esac; \
	  if grep -q '^CONFIG_RELIBC=y' $$c; then $(MAKE) -s relibc-one ISA=$$isa; n=$$((n + 1)); \
	  else echo "[RELIBC] $$isa: CONFIG_RELIBC is not set in $$c, skipped"; fi; \
	done; \
	[ $$n -gt 0 ] || { echo "relibc: no ISA configuration sets CONFIG_RELIBC (make config: C library)"; exit 1; }

# The hand-assembled tests use the same target spec as the Rust images.
USER_LD_RISCV64 = python3 tools/build/user_link_args.py riscv64 -- $(LX_LLD) -flavor gnu
$(HELLO_ELF): $(HELLO_DIR)/hello.S $(wildcard $(USER_SPECS)/riscv64*.json) tools/build/user_link_args.py tools/build/syscall_defs.py crates/core/abi/src/syscall_nr.rs crates/core/abi/src/invoke.rs crates/core/abi/src/vdso.rs crates/core/abi/src/ushell.rs
	@mkdir -p $(OUT_BUILD)
	$(RISCV_AS) -march=rv64imac -mabi=lp64 $(shell python3 tools/build/syscall_defs.py SYS_EXIT SYS_INVOKE SYS_CAP_INFO INVOKE_CONSOLE_WRITE CONSOLE_TYPE) -o $(OUT_BUILD)/hello.o $(HELLO_DIR)/hello.S
	$(USER_LD_RISCV64) -o $@ $(OUT_BUILD)/hello.o
	@echo "[USPACE] Built $@"

# Build the syscall test user-space binary (Phase G3).
syscall-test: $(SYSTEST_ELF)

$(SYSTEST_ELF): $(SYSTEST_DIR)/test.S $(wildcard $(USER_SPECS)/riscv64*.json) tools/build/user_link_args.py tools/build/syscall_defs.py crates/core/abi/src/syscall_nr.rs crates/core/abi/src/invoke.rs crates/core/abi/src/vdso.rs crates/core/abi/src/ushell.rs
	@mkdir -p $(OUT_BUILD)
	$(RISCV_AS) -march=rv64imac -mabi=lp64 $(shell python3 tools/build/syscall_defs.py SYS_EXIT SYS_GETPID SYS_INVOKE SYS_CAP_INFO SYS_MO_MAP INVOKE_CONSOLE_WRITE CONSOLE_TYPE) -o $(OUT_BUILD)/syscall_test.o $(SYSTEST_DIR)/test.S
	$(USER_LD_RISCV64) -o $@ $(OUT_BUILD)/syscall_test.o
	@echo "[USPACE] Built $@"

# Every ELF of the aarch64 hash table (`IMAGE_ELFS_AARCH64`, the path after each
# `NAME.ELF=`), not a second hand-kept list.
IMAGE_ELF_PATHS_AARCH64 := $(foreach e,$(IMAGE_ELFS_AARCH64),$(lastword $(subst =, ,$(e))))
# The target spec is every image's layout: an edit of it rebuilds them (cargo
# hashes its contents into the fingerprint, so the link reruns too).
$(IMAGE_ELF_PATHS_AARCH64): $(USER_SPECS)/$(TARGET_AARCH64).json
IMAGE_ELF_PATHS_RISCV64 := $(foreach e,$(IMAGE_ELFS),$(lastword $(subst =, ,$(e))))
$(IMAGE_ELF_PATHS_RISCV64): $(wildcard $(USER_SPECS)/riscv64*.json)

userspace-aarch64: $(IMAGE_ELF_PATHS_AARCH64_ON)

$(HELLO_ELF_AARCH64): $(call cargo_elf_deps,$(HELLO_DIR))
	@mkdir -p $(AARCH64_DIR)
	cd $(HELLO_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/hello_aarch64 $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(SYSTEST_ELF_AARCH64): $(call cargo_elf_deps,$(SYSTEST_DIR))
	@mkdir -p $(AARCH64_DIR)
	cd $(SYSTEST_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/syscall_test_aarch64 $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(GPIO_DRV_ELF_AARCH64): $(call cargo_elf_deps,$(GPIO_DRV_DIR)) userspace/rustc_stable_metadata.py \
    $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(GPIO_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/gpio_drv $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# Hard-float: `aarch64-unknown-none` (the kernel alone is soft-float).
$(MLSRV_ELF_AARCH64): $(call cargo_elf_deps,$(MLSRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(KCONFIG_FILES) $(wildcard .config) $(wildcard tools/keys/test_pub.bin) $(MLSRV_ELF_AARCH64).choice \
    $(MLSRV_IDL_STAMP)
	@mkdir -p $(AARCH64_DIR)
	cd $(MLSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(MLSRV_QEMU_BUILD) $(AARCH64_UFLAGS) $(MLSRV_KEY_FEATURES) $(MLSRV_IDL_FEATURES)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/infsrv $@

$(BUZZ_DRV_ELF_AARCH64): $(call cargo_elf_deps,$(BUZZ_DRV_DIR)) $(CHIP_SRC_COMMON) config/subsys/Kconfig.drivers \
    $(wildcard crates/drivers/*/hwbus.ids) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(BUZZ_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	python3 tools/lint/chip_source_check.py buzzer $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/buzz_drv
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/buzz_drv $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(INA_DRV_ELF_AARCH64): $(call cargo_elf_deps,$(INA_DRV_DIR)) $(INA_DRV_CHIP) userspace/rustc_stable_metadata.py \
    $(SYSIMG_MODE) $(OUT_BUILD)/ina_drv.features
	@mkdir -p $(AARCH64_DIR)
	cd $(INA_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS) $(INA_DRV_FEATURES_ARG)
	$(INA_DRV_SOURCE_CHECK) $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/ina_drv
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/ina_drv $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(RNG_DRV_ELF_AARCH64): $(call cargo_elf_deps,$(RNG_DRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(OUT_BUILD)/rng_drv.features
	@mkdir -p $(AARCH64_DIR)
	cd $(RNG_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS) $(RNG_DRV_FEATURES_ARG)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/rng_drv $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(RTC_DRV_ELF_AARCH64): $(call cargo_elf_deps,$(RTC_DRV_DIR)) $(CHIP_SRC_COMMON) \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(RTC_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	python3 tools/lint/chip_source_check.py rtc $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/rtc_drv
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/rtc_drv $@

$(HID_DRV_ELF_AARCH64): $(call cargo_elf_deps,$(HID_DRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(HID_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/hid_drv $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(TERMD_ELF_AARCH64): $(call cargo_elf_deps,$(TERMD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(OUT_BUILD)/termd.features
	@mkdir -p $(AARCH64_DIR)
	cd $(TERMD_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS) $(TERMD_FEATURES_ARG)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/termd $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(NAMESD_ELF_AARCH64): $(call cargo_elf_deps,$(NAMESD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(NAMESD_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/namesd $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(COMPMGR_ELF_AARCH64): $(AARCH64_DIR)/compmgr.features $(call cargo_elf_deps,$(COMPMGR_DIR)) \
    $(shell find userspace/lib/packages/src crates/core/pkg/src -maxdepth 1 -name '*.rs' -not -name '* [0-9]*') \
    crates/core/pkg/Cargo.toml userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(COMPMGR_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS) $$(cat "$(AARCH64_DIR)/compmgr.features")
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/compmgr $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(SH_ELF_AARCH64): $(call cargo_elf_deps,$(SH_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(SH_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/sh $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(COREUTIL_ELF_AARCH64): $(call cargo_elf_deps,$(COREUTIL_DIR)) userspace/rustc_stable_metadata.py \
    $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(COREUTIL_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	$(call strip_image,$(UTGT_AARCH64)/$(TARGET_AARCH64)/release/coreutil)
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(EXT4D_ELF_AARCH64): $(call cargo_elf_deps,$(EXT4D_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(OUT_BUILD)/ext4d.features
	@mkdir -p $(AARCH64_DIR)
	cd $(EXT4D_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS) $(EXT4D_FEATURES_ARG)
	$(call strip_image,$(UTGT_AARCH64)/$(TARGET_AARCH64)/release/ext4d)
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(TOOLBOX_ELF_AARCH64): $(call cargo_elf_deps,$(TOOLBOX_DIR)) crates/drivers/console/src/klog/wire.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(TOOLBOX_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	$(call strip_image,$(UTGT_AARCH64)/$(TARGET_AARCH64)/release/toolbox)
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(POWER_ELF_AARCH64): $(call cargo_elf_deps,$(POWER_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(POWER_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/power $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(INSTALL_ELF_AARCH64): $(call cargo_elf_deps,$(INSTALL_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(INSTALL_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/install $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(TRACECTL_ELF_AARCH64): $(call cargo_elf_deps,$(TRACECTL_DIR)) crates/core/trace/src/prof.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(TRACECTL_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/tracectl $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(DECISD_ELF_AARCH64): $(call cargo_elf_deps,$(DECISD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(DECISD_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/decisd $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(ACPID_ELF_AARCH64): $(call cargo_elf_deps,$(ACPID_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(ACPID_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/acpid $@

$(INPUTD_ELF_AARCH64): $(call cargo_elf_deps,$(INPUTD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(INPUTD_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/inputd $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(COMPSRV_ELF_AARCH64): $(call cargo_elf_deps,$(COMPSRV_DIR)) crates/drivers/fb/src/font.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(COMPSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	$(call strip_image,$(UTGT_AARCH64)/$(TARGET_AARCH64)/release/compositor)
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(LOGD_ELF_AARCH64): $(call cargo_elf_deps,$(LOGD_DIR)) crates/drivers/console/src/klog/wire.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(LOGD_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/logd $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(WHY_ELF_AARCH64): $(call cargo_elf_deps,$(WHY_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(AARCH64_USER_KCONFIG) $(SDK_KEY_aarch64)
	@mkdir -p $(AARCH64_DIR)
	$(SDK_BUILD_aarch64) --manifest-path $(WHY_DIR)/Cargo.toml
	$(call strip_image,$(SDK_OUT_aarch64)/why)
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(PKGD_ELF_AARCH64): $(call cargo_elf_deps,$(PKGD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    third_party/VENDOR_PIN $(KCONFIG_FILES) $(wildcard .config) $(wildcard tools/keys/test_pub.bin) \
    $(PKGD_ELF_AARCH64).choice $(AARCH64_USER_KCONFIG) $(SDK_KEY_aarch64)
	@mkdir -p $(AARCH64_DIR)
	$(call pkgd_features,$(SDK_KCONFIG_aarch64),$(IMAGE_NAMED_KEY)) && $(call image_env,$(SDK_KCONFIG_aarch64),$(IMAGE_NAMED_KEY)) $(SDK_CARGO_aarch64) --target-dir $(TLSPROBE_TGT)$(AARCH64_PG_SUFFIX) $(PKGD_CARGO) --features "$$feats"
	$(call strip_image,$(TLSPROBE_TGT)$(AARCH64_PG_SUFFIX)/aarch64-unknown-azos/release/pkgd)
	@echo "[SDK] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(PKG_ELF_AARCH64): $(call cargo_elf_deps,$(PKG_DIR)) \
    $(shell find userspace/lib/packages/src crates/core/pkg/src -maxdepth 1 -name '*.rs' -not -name '* [0-9]*') \
    crates/core/pkg/Cargo.toml userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(PKG_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/azpkg $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(RPCSRV_ELF_AARCH64): $(call cargo_elf_deps,$(RPCSRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(RPCSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/rpcsrv $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(ZENOHD_ELF_AARCH64): $(call cargo_elf_deps,$(ZENOHD_DIR)) $(or $(KCONFIG_CONFIG),.config) \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(ZENOHD_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/zenohd $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(PTPD_ELF_AARCH64): $(call cargo_elf_deps,$(PTPD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(PTPD_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/ptpd $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(NTPD_ELF_AARCH64): $(call cargo_elf_deps,$(NTPD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(NTPD_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/ntpd $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(AUDIOD_ELF_AARCH64): $(call cargo_elf_deps,$(AUDIOD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(AUDIOD_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/audiod $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(MCPD_ELF_AARCH64): $(call cargo_elf_deps,$(MCPD_DIR)) $(or $(KCONFIG_CONFIG),.config) \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(MCPD_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/mcpd $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(SSHD_ELF_AARCH64): $(call cargo_elf_deps,$(SSHD_DIR)) userspace/services/termd/src/disc.rs \
    userspace/services/termd/src/edit.rs userspace/services/sh/src/path.rs userspace/services/sh/src/req.rs \
    $(or $(KCONFIG_CONFIG),.config) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(SSHD_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/sshd $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(AUDREF_ELF_AARCH64): $(call cargo_elf_deps,$(AUDREF_DIR)) crates/drivers/console/src/klog/wire.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(AUDREF_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/audref $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(PRESSD_ELF_AARCH64): $(call cargo_elf_deps,$(PRESSD_DIR)) \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(PRESSD_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/pressd $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(LOGIND_ELF_AARCH64): $(call cargo_elf_deps,$(LOGIND_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(LOGIND_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/logind $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(VMMD_ELF_AARCH64): $(call cargo_elf_deps,$(VMMD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(VMMD_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/vmmd $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# The Linux runtime shares the program's FP/SIMD state, so it is built with the
# soft-float target (no vector register is named anywhere in it), where every
# other image is hard-float. 4 KiB granule only.
$(LXRT_ELF_AARCH64): $(call cargo_elf_deps,$(LXRT_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(AARCH64_USER_KCONFIG) $(LXRT_FORCE)
	@mkdir -p $(AARCH64_DIR)
	cd $(LXRT_DIR) && export KCONFIG_CONFIG='$(abspath $(AARCH64_USER_KCONFIG))' CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(LXRT_UFLAGS_AARCH64) $(LXRT_FEATURE_FLAGS)
	cp $(UTGT_AARCH64)/$(LXRT_TARGET_AARCH64)/release/lxrt $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# x86_64: the same, on rustc's soft-float `x86_64-unknown-none` (not the
# hard-float `x86_64-unknown-azos` the other images use, and none of the
# Kconfig baseline flags, which would enable SSE: lxrt/build.rs).
$(LXRT_ELF_X86_64): $(call cargo_elf_deps,$(LXRT_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG) $(LXRT_FORCE)
	@mkdir -p $(X86_64_DIR)
	cd $(LXRT_DIR) && export KCONFIG_CONFIG='$(abspath $(X86_64_KCONFIG))' CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(LXRT_UFLAGS_X86_64) $(LXRT_FEATURE_FLAGS)
	cp $(UTGT_X86_64)/$(LXRT_TARGET_X86_64)/release/lxrt $@
	@echo "[USPACE-X86_64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(FLIGHT_ELF_AARCH64): $(call cargo_elf_deps,$(FAMTOOLS_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(FAMTOOLS_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS) --bin flight
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/flight $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(BEHAVIOR_ELF_AARCH64): $(call cargo_elf_deps,$(FAMTOOLS_DIR)) userspace/rustc_stable_metadata.py \
    $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(FAMTOOLS_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS) --bin behavior
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/behavior $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(CONFIG_ELF_AARCH64): $(call cargo_elf_deps,$(FAMTOOLS_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(FAMTOOLS_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS) --bin config
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/config $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(OTA_ELF_AARCH64): $(call cargo_elf_deps,$(FAMTOOLS_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(FAMTOOLS_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS) --bin ota
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/ota $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(LXSRV_ELF_AARCH64): $(call cargo_elf_deps,$(LXSRV_DIR)) $(or $(KCONFIG_CONFIG),.config) \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE) .gitmodules $(OUT_BUILD)/lxsrv.features
	@mkdir -p $(AARCH64_DIR)
	cd $(LXSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS) $(LXSRV_FEATURES_ARG)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/lxsrv $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(UHELLO_ELF_AARCH64): $(call cargo_elf_deps,$(UHELLO_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(UHELLO_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/uhello $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(EPSRV_ELF_AARCH64): $(call cargo_elf_deps,$(EPSRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(EPSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/epsrv $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(ABICHILD_ELF_AARCH64): $(call cargo_elf_deps,$(ABICHILD_DIR)) userspace/rustc_stable_metadata.py \
    $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(ABICHILD_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/abichild $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(VSSRV_ELF_AARCH64): $(call cargo_elf_deps,$(VSSRV_DIR)) userspace/bench/vsbench/src/serve.rs \
    userspace/bench/vsbench/src/ipc_proto.rs userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(VSSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/vssrv $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(REFLEX_ELF_AARCH64): $(call cargo_elf_deps,$(REFLEX_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(REFLEX_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/reflex $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(COMPCLI_ELF_AARCH64): $(call cargo_elf_deps,$(COMPCLI_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(COMPCLI_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/companion_client $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(CAPTEST_ELF_AARCH64): $(call cargo_elf_deps,$(CAPTEST_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(KCONFIG_CONFIG)
	@mkdir -p $(AARCH64_DIR)
	cd $(CAPTEST_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/captest $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(VSBENCH_ELF_AARCH64): $(call cargo_elf_deps,$(VSBENCH_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(AARCH64_DIR)/vsbench.features $(KCONFIG_CONFIG)
	@mkdir -p $(AARCH64_DIR)
	cd $(VSBENCH_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS) --features "$$(cat '$(abspath $(@D)/vsbench.features)')"
	$(call strip_image,$(UTGT_AARCH64)/$(TARGET_AARCH64)/release/vsbench)
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(LATBENCH_ELF_AARCH64): $(call cargo_elf_deps,$(LATBENCH_DIR)) userspace/rustc_stable_metadata.py \
    $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(LATBENCH_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/latbench $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(ABITEST_ELF_AARCH64): $(call cargo_elf_deps,$(ABITEST_DIR)) $(ABICHILD_DIR)/src/shared.rs $(ABICHILD_DIR)/src/notes.rs crates/core/recovery/src/crashdump.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(ABITEST_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/abitest $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(NTEST_ELF_AARCH64): $(call cargo_elf_deps,$(NTEST_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(NTEST_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/ntest $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(IPCTEST_ELF_AARCH64): $(call cargo_elf_deps,$(IPCTEST_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(KCONFIG_CONFIG)
	@mkdir -p $(AARCH64_DIR)
	cd $(IPCTEST_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/ipctest $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(MEMPRESS_ELF_AARCH64): $(call cargo_elf_deps,$(MEMPRESS_DIR)) userspace/rustc_stable_metadata.py \
    $(SYSIMG_MODE)
	@mkdir -p $(AARCH64_DIR)
	cd $(MEMPRESS_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/mempress $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(STRESS_ELF_AARCH64): $(call cargo_elf_deps,$(STRESS_DIR)) userspace/rustc_stable_metadata.py \
    $(SYSIMG_MODE) $(KCONFIG_CONFIG)
	@mkdir -p $(AARCH64_DIR)
	cd $(STRESS_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/stress $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(ACCEL_ELF_AARCH64): $(call cargo_elf_deps,$(ACCEL_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(OUT_BUILD)/accel.features
	@mkdir -p $(AARCH64_DIR)
	cd $(ACCEL_DIR) && export CARGO_TARGET_DIR="$(UTGT_AARCH64)" && $(USPACE_BUILD) $(AARCH64_UFLAGS) $(ACCEL_FEATURES_ARG)
	cp $(UTGT_AARCH64)/$(TARGET_AARCH64)/release/accel $@
	@echo "[USPACE-AARCH64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(IMAGE_ELF_PATHS_X86_64): $(USER_SPECS)/$(TARGET_X86_64).json
.PHONY: userspace-x86_64
userspace-x86_64: $(IMAGE_ELF_PATHS_X86_64_ON)

$(HELLO_ELF_X86_64): $(call cargo_elf_deps,$(HELLO_DIR)) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(HELLO_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/hello_aarch64 $@

$(UHELLO_ELF_X86_64): $(call cargo_elf_deps,$(UHELLO_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(UHELLO_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/uhello $@

$(EPSRV_ELF_X86_64): $(call cargo_elf_deps,$(EPSRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(EPSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/epsrv $@

$(ABICHILD_ELF_X86_64): $(call cargo_elf_deps,$(ABICHILD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(ABICHILD_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/abichild $@

$(REFLEX_ELF_X86_64): $(call cargo_elf_deps,$(REFLEX_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(REFLEX_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/reflex $@

$(COMPCLI_ELF_X86_64): $(call cargo_elf_deps,$(COMPCLI_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(COMPCLI_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/companion_client $@

$(ABITEST_ELF_X86_64): $(call cargo_elf_deps,$(ABITEST_DIR)) $(ABICHILD_DIR)/src/shared.rs $(ABICHILD_DIR)/src/notes.rs crates/core/recovery/src/crashdump.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(ABITEST_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/abitest $@

$(IPCTEST_ELF_X86_64): $(call cargo_elf_deps,$(IPCTEST_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(IPCTEST_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/ipctest $@

$(NTEST_ELF_X86_64): $(call cargo_elf_deps,$(NTEST_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(NTEST_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/ntest $@

$(MEMPRESS_ELF_X86_64): $(call cargo_elf_deps,$(MEMPRESS_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(MEMPRESS_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/mempress $@

$(STRESS_ELF_X86_64): $(call cargo_elf_deps,$(STRESS_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(STRESS_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/stress $@

$(ACCEL_ELF_X86_64): $(call cargo_elf_deps,$(ACCEL_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(OUT_BUILD)/accel.features $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(ACCEL_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS) $(ACCEL_FEATURES_ARG)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/accel $@

$(SYSTEST_ELF_X86_64): $(call cargo_elf_deps,$(SYSTEST_DIR)) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(SYSTEST_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/syscall_test_aarch64 $@

$(CAPTEST_ELF_X86_64): $(call cargo_elf_deps,$(CAPTEST_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(CAPTEST_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/captest $@

$(LATBENCH_ELF_X86_64): $(call cargo_elf_deps,$(LATBENCH_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(LATBENCH_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/latbench $@

$(LXSRV_ELF_X86_64): $(call cargo_elf_deps,$(LXSRV_DIR)) $(or $(KCONFIG_CONFIG),.config) \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE) .gitmodules $(X86_64_KCONFIG) $(OUT_BUILD)/lxsrv.features
	@mkdir -p $(X86_64_DIR)
	cd $(LXSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS) $(LXSRV_FEATURES_ARG)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/lxsrv $@

$(GPIO_DRV_ELF_X86_64): $(call cargo_elf_deps,$(GPIO_DRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(GPIO_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/gpio_drv $@

$(BUZZ_DRV_ELF_X86_64): $(call cargo_elf_deps,$(BUZZ_DRV_DIR)) $(CHIP_SRC_COMMON) config/subsys/Kconfig.drivers \
    $(wildcard crates/drivers/*/hwbus.ids) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(BUZZ_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	python3 tools/lint/chip_source_check.py buzzer $(UTGT_X86_64)/$(X86_64_UBUILT)/buzz_drv
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/buzz_drv $@

$(INA_DRV_ELF_X86_64): $(call cargo_elf_deps,$(INA_DRV_DIR)) $(INA_DRV_CHIP) userspace/rustc_stable_metadata.py \
    $(SYSIMG_MODE) $(X86_64_KCONFIG) $(OUT_BUILD)/ina_drv.features
	@mkdir -p $(X86_64_DIR)
	cd $(INA_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS) $(INA_DRV_FEATURES_ARG)
	$(INA_DRV_SOURCE_CHECK) $(UTGT_X86_64)/$(X86_64_UBUILT)/ina_drv
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/ina_drv $@

$(RNG_DRV_ELF_X86_64): $(call cargo_elf_deps,$(RNG_DRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG) $(OUT_BUILD)/rng_drv.features
	@mkdir -p $(X86_64_DIR)
	cd $(RNG_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS) $(RNG_DRV_FEATURES_ARG)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/rng_drv $@

$(HID_DRV_ELF_X86_64): $(call cargo_elf_deps,$(HID_DRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(HID_DRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/hid_drv $@

$(MLSRV_ELF_X86_64): $(call cargo_elf_deps,$(MLSRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(KCONFIG_FILES) $(wildcard .config) $(wildcard tools/keys/test_pub.bin) $(MLSRV_ELF_X86_64).choice \
    $(X86_64_KCONFIG) $(MLSRV_IDL_STAMP)
	@mkdir -p $(X86_64_DIR)
	cd $(MLSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(MLSRV_QEMU_BUILD) $(X86_64_UFLAGS) $(MLSRV_KEY_FEATURES) $(MLSRV_IDL_FEATURES)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/infsrv $@

$(TERMD_ELF_X86_64): $(call cargo_elf_deps,$(TERMD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG) $(OUT_BUILD)/termd.features
	@mkdir -p $(X86_64_DIR)
	cd $(TERMD_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS) $(TERMD_FEATURES_ARG)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/termd $@

$(NAMESD_ELF_X86_64): $(call cargo_elf_deps,$(NAMESD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(NAMESD_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/namesd $@

$(COMPMGR_ELF_X86_64): $(X86_64_DIR)/compmgr.features $(call cargo_elf_deps,$(COMPMGR_DIR)) \
    $(shell find userspace/lib/packages/src crates/core/pkg/src -maxdepth 1 -name '*.rs' -not -name '* [0-9]*') \
    crates/core/pkg/Cargo.toml userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(COMPMGR_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS) $$(cat "$(X86_64_DIR)/compmgr.features")
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/compmgr $@

$(SH_ELF_X86_64): $(call cargo_elf_deps,$(SH_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(SH_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/sh $@

$(COREUTIL_ELF_X86_64): $(call cargo_elf_deps,$(COREUTIL_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(COREUTIL_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	$(call strip_image,$(UTGT_X86_64)/$(X86_64_UBUILT)/coreutil)

$(EXT4D_ELF_X86_64): $(call cargo_elf_deps,$(EXT4D_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG) $(OUT_BUILD)/ext4d.features
	@mkdir -p $(X86_64_DIR)
	cd $(EXT4D_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS) $(EXT4D_FEATURES_ARG)
	$(call strip_image,$(UTGT_X86_64)/$(X86_64_UBUILT)/ext4d)

$(TOOLBOX_ELF_X86_64): $(call cargo_elf_deps,$(TOOLBOX_DIR)) crates/drivers/console/src/klog/wire.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(TOOLBOX_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	$(call strip_image,$(UTGT_X86_64)/$(X86_64_UBUILT)/toolbox)

$(POWER_ELF_X86_64): $(call cargo_elf_deps,$(POWER_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(POWER_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/power $@

$(INSTALL_ELF_X86_64): $(call cargo_elf_deps,$(INSTALL_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(INSTALL_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/install $@

$(TRACECTL_ELF_X86_64): $(call cargo_elf_deps,$(TRACECTL_DIR)) crates/core/trace/src/prof.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(TRACECTL_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/tracectl $@

$(DECISD_ELF_X86_64): $(call cargo_elf_deps,$(DECISD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(DECISD_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/decisd $@

$(ACPID_ELF_X86_64): $(call cargo_elf_deps,$(ACPID_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(ACPID_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/acpid $@

$(INPUTD_ELF_X86_64): $(call cargo_elf_deps,$(INPUTD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(INPUTD_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/inputd $@

$(COMPSRV_ELF_X86_64): $(call cargo_elf_deps,$(COMPSRV_DIR)) crates/drivers/fb/src/font.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(COMPSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	$(call strip_image,$(UTGT_X86_64)/$(X86_64_UBUILT)/compositor)

$(LOGD_ELF_X86_64): $(call cargo_elf_deps,$(LOGD_DIR)) crates/drivers/console/src/klog/wire.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(LOGD_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/logd $@

$(WHY_ELF_X86_64): $(call cargo_elf_deps,$(WHY_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG) $(SDK_KEY_x86_64)
	@mkdir -p $(X86_64_DIR)
	$(SDK_BUILD_x86_64) --manifest-path $(WHY_DIR)/Cargo.toml
	$(call strip_image,$(SDK_OUT_x86_64)/why)

# The TLS/QUIC probe (userspace/lib/tls-probe): a std program that links rustls
# (the rustls-rustcrypto provider) and quinn-proto from third_party/vendor, the
# one tree crates.io dependencies of std programs come from (sdk_cargo.py
# --vendored: offline, locked, scoped to these builds; the kernel workspace's
# cargo config never sees it). Its own target directory: the flags differ from
# the other SDK programs', and a shared one would rebuild std on every switch.
TLSPROBE_DIR     := userspace/lib/tls-probe
TLSPROBE_TGT     := $(OUT_BUILD)/sdk/target-vendored
TLSPROBE_ELF     := $(OUT_BUILD)/tls-probe.elf
TLSPROBE_ELF_AARCH64 := $(OUT_BUILD)/aarch64$(AARCH64_PG_SUFFIX)/tls-probe.elf
TLSPROBE_ELF_X86_64  := $(OUT_BUILD)/x86_64/tls-probe.elf
TLSPROBE_CARGO    = --vendored -- build --release --manifest-path $(TLSPROBE_DIR)/Cargo.toml

$(TLSPROBE_ELF): $(call cargo_elf_deps,$(TLSPROBE_DIR)) \
    $(wildcard $(TLSPROBE_DIR)/src/*.rs $(TLSPROBE_DIR)/pki/*.der) third_party/VENDOR_PIN $(RV_USER_KCONFIG) \
    $(SDK_KEY_riscv64)
	@mkdir -p $(dir $@)
	$(SDK_CARGO_riscv64) --target-dir $(TLSPROBE_TGT) $(TLSPROBE_CARGO)
	cp $(TLSPROBE_TGT)/$(TARGET_RISCV64_USER)/release/tls-probe $@
	@echo "[SDK] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(TLSPROBE_ELF_AARCH64): $(call cargo_elf_deps,$(TLSPROBE_DIR)) \
    $(wildcard $(TLSPROBE_DIR)/src/*.rs $(TLSPROBE_DIR)/pki/*.der) third_party/VENDOR_PIN \
    $(AARCH64_USER_KCONFIG) $(SDK_KEY_aarch64)
	@mkdir -p $(dir $@)
	$(SDK_CARGO_aarch64) --target-dir $(TLSPROBE_TGT)$(AARCH64_PG_SUFFIX) $(TLSPROBE_CARGO)
	cp $(TLSPROBE_TGT)$(AARCH64_PG_SUFFIX)/aarch64-unknown-azos/release/tls-probe $@
	@echo "[SDK] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(TLSPROBE_ELF_X86_64): $(call cargo_elf_deps,$(TLSPROBE_DIR)) \
    $(wildcard $(TLSPROBE_DIR)/src/*.rs $(TLSPROBE_DIR)/pki/*.der) third_party/VENDOR_PIN $(X86_64_KCONFIG) \
    $(SDK_KEY_x86_64)
	@mkdir -p $(dir $@)
	$(SDK_CARGO_x86_64) --target-dir $(TLSPROBE_TGT) $(TLSPROBE_CARGO)
	cp $(TLSPROBE_TGT)/x86_64-unknown-azos/release/tls-probe $@
	@echo "[SDK] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# The relay of the QUIC link (userspace/services/rpcquic over the library in
# userspace/lib/quic; Kconfig RPC_QUIC): a
# std program on the same vendored tree and target directory as the probe above.
# It is on every image like the other services; its topology row comes with
# RPC_QUIC.
RPCQUIC_DIR      := userspace/services/rpcquic
RPCQUIC_LIB      := userspace/lib/quic
RPCQUIC_CARGO     = --vendored -- build --release --manifest-path $(RPCQUIC_DIR)/Cargo.toml

$(RPCQUIC_ELF): $(call cargo_elf_deps,$(RPCQUIC_DIR)) third_party/VENDOR_PIN $(RV_USER_KCONFIG) \
    $(SDK_KEY_riscv64)
	@mkdir -p $(dir $@)
	$(SDK_CARGO_riscv64) --target-dir $(TLSPROBE_TGT) $(RPCQUIC_CARGO)
	$(call strip_image,$(TLSPROBE_TGT)/$(TARGET_RISCV64_USER)/release/rpcquic)
	@echo "[SDK] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(RPCQUIC_ELF_AARCH64): $(call cargo_elf_deps,$(RPCQUIC_DIR)) third_party/VENDOR_PIN $(AARCH64_USER_KCONFIG) \
    $(SDK_KEY_aarch64)
	@mkdir -p $(dir $@)
	$(SDK_CARGO_aarch64) --target-dir $(TLSPROBE_TGT)$(AARCH64_PG_SUFFIX) $(RPCQUIC_CARGO)
	$(call strip_image,$(TLSPROBE_TGT)$(AARCH64_PG_SUFFIX)/aarch64-unknown-azos/release/rpcquic)
	@echo "[SDK] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(RPCQUIC_ELF_X86_64): $(call cargo_elf_deps,$(RPCQUIC_DIR)) third_party/VENDOR_PIN $(X86_64_KCONFIG) \
    $(SDK_KEY_x86_64)
	@mkdir -p $(dir $@)
	$(SDK_CARGO_x86_64) --target-dir $(TLSPROBE_TGT) $(RPCQUIC_CARGO)
	$(call strip_image,$(TLSPROBE_TGT)/x86_64-unknown-azos/release/rpcquic)
	@echo "[SDK] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

# The ported programs (third_party/ports: ripgrep `rg`, fd-find `fd` and kibi `kibi`,
# system-volume images by Kconfig USERSPACE_RG, USERSPACE_FD and USERSPACE_KIBI) on the
# same vendored tree and target directory as the probe. `make ports` builds the three for
# the three ISAs.
PORTS_DIR := third_party/ports
PORTS_BIN_ripgrep := rg
PORTS_BIN_fd-find := fd
PORTS_BIN_kibi    := kibi
PORTS_NAMES       := ripgrep fd-find kibi
PORTS_SRC          = $(shell find $(PORTS_DIR) -type f) third_party/VENDOR_PIN
PORTS_ELF_riscv64  = $(foreach p,$(PORTS_NAMES),$(OUT_BUILD)/ports/riscv64/$(PORTS_BIN_$(p)).elf)
PORTS_ELF_aarch64  = $(foreach p,$(PORTS_NAMES),$(OUT_BUILD)/ports/aarch64$(AARCH64_PG_SUFFIX)/$(PORTS_BIN_$(p)).elf)
PORTS_ELF_x86_64   = $(foreach p,$(PORTS_NAMES),$(OUT_BUILD)/ports/x86_64/$(PORTS_BIN_$(p)).elf)

# port_rule(port, isa, target triple, output dir, target-dir suffix, expanded kconfig)
define port_rule
$(4)/$$(PORTS_BIN_$(1)).elf: $$(call cargo_elf_deps,$$(PORTS_DIR)/$(1)) $$(PORTS_SRC) $(6) $$(SDK_KEY_$(2))
	@mkdir -p $$(dir $$@)
	$$(SDK_CARGO_$(2)) --target-dir $$(TLSPROBE_TGT)$(5) --vendored -- build --release --manifest-path $$(PORTS_DIR)/$(1)/Cargo.toml
	cp $$(TLSPROBE_TGT)$(5)/$(3)/release/$$(PORTS_BIN_$(1)) $$@
	@echo "[SDK] Built $$@ ($$$$(wc -c < $$@ | tr -d ' ') bytes)"
endef
$(foreach p,$(PORTS_NAMES),$(eval $(call port_rule,$(p),riscv64,$$(TARGET_RISCV64_USER),$(OUT_BUILD)/ports/riscv64,,$(RV_USER_KCONFIG))))
$(foreach p,$(PORTS_NAMES),$(eval $(call port_rule,$(p),aarch64,aarch64-unknown-azos,$(OUT_BUILD)/ports/aarch64$(AARCH64_PG_SUFFIX),$(AARCH64_PG_SUFFIX),$(AARCH64_USER_KCONFIG))))
$(foreach p,$(PORTS_NAMES),$(eval $(call port_rule,$(p),x86_64,x86_64-unknown-azos,$(OUT_BUILD)/ports/x86_64,,$(X86_64_KCONFIG))))

.PHONY: ports
ports: $(PORTS_ELF_riscv64) $(PORTS_ELF_aarch64) $(PORTS_ELF_x86_64)

# The SDK's own test (userspace/tests/sdktest): a std program that runs the user-code
# harness over the port. Built here; booting it needs an image whose topology
# row grants it the entropy capability and the `net` op class (nothing ships it
# yet).
SDKTEST_DIR      := userspace/tests/sdktest
SDK_TEST_ELFS_riscv64 = $(SDKTEST_ELF) $(TLSPROBE_ELF)
SDK_TEST_ELFS_aarch64 = $(SDKTEST_ELF_AARCH64) $(TLSPROBE_ELF_AARCH64)
SDK_TEST_ELFS_x86_64  = $(SDKTEST_ELF_X86_64) $(TLSPROBE_ELF_X86_64)
SDK_TEST_ELFS         = $(if $(SDK_TEST_ON),$(SDK_TEST_ELFS_$(KCONFIG_ISA)))

# The allocator benchmark is also a native std program, built with the SDK
# on each ISA. Its Linux build uses the same crate with the Linux toolchain.
MALLOCBENCH_DIR := userspace/bench/mallocbench
MALLOCBENCH_ELF := $(OUT_BUILD)/mallocbench.elf
MALLOCBENCH_ELF_AARCH64 := $(AARCH64_DIR)/mallocbench.elf
MALLOCBENCH_ELF_X86_64 := $(X86_64_DIR)/mallocbench.elf

$(MALLOCBENCH_ELF): $(call cargo_elf_deps,$(MALLOCBENCH_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(RV_USER_KCONFIG) $(SDK_KEY_riscv64)
	@mkdir -p $(dir $@)
	$(SDK_BUILD_riscv64) --manifest-path $(MALLOCBENCH_DIR)/Cargo.toml
	cp $(SDK_OUT_riscv64)/mallocbench $@

$(MALLOCBENCH_ELF_AARCH64): $(call cargo_elf_deps,$(MALLOCBENCH_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(AARCH64_USER_KCONFIG) $(SDK_KEY_aarch64)
	@mkdir -p $(dir $@)
	$(SDK_BUILD_aarch64) --manifest-path $(MALLOCBENCH_DIR)/Cargo.toml
	cp $(SDK_OUT_aarch64)/mallocbench $@

$(MALLOCBENCH_ELF_X86_64): $(call cargo_elf_deps,$(MALLOCBENCH_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG) $(SDK_KEY_x86_64)
	@mkdir -p $(dir $@)
	$(SDK_BUILD_x86_64) --manifest-path $(MALLOCBENCH_DIR)/Cargo.toml
	cp $(SDK_OUT_x86_64)/mallocbench $@

.PHONY: sdk sdk-check
sdk: $(SDK_KEY_$(KCONFIG_ISA))

# The SDK of an ISA is built when its sources or its configuration are newer than its key; the
# builder compares the content key and builds nothing when it is the one it holds.
define sdk_rule
$(SDK_KEY_$(1)): $(SDK_SRC) $(SDK_KCONFIG_$(1)) $(SYSIMG_MODE)
	@mkdir -p $(SDK_DIR_$(1))
	$$(PYTHON) tools/build/sdk_build.py --isa $(1) --kconfig $(SDK_KCONFIG_$(1)) --out $(SDK_DIR_$(1)) $(SDK_SHARED)
endef
$(foreach isa,riscv64 aarch64 x86_64,$(eval $(call sdk_rule,$(isa))))

# The std port layer type-checks alone on the three ISAs (the pinned toolchain's
# stock library, no std), and its host tests run.
sdk-check: $(RV_USER_KCONFIG) $(AARCH64_USER_KCONFIG) $(X86_64_KCONFIG)
	$(PYTHON) tools/build/sdk_cargo.py --isa riscv64 --kconfig $(RV_USER_KCONFIG) --build-std core --target-dir $(SDK_TARGET_DIR)/check -- check --release --manifest-path crates/core/stdrt/Cargo.toml
	$(PYTHON) tools/build/sdk_cargo.py --isa aarch64 --kconfig $(AARCH64_USER_KCONFIG) --build-std core --target-dir $(SDK_TARGET_DIR)/check$(AARCH64_PG_SUFFIX) -- check --release --manifest-path crates/core/stdrt/Cargo.toml
	$(PYTHON) tools/build/sdk_cargo.py --isa x86_64 --kconfig $(X86_64_KCONFIG) --build-std core --target-dir $(SDK_TARGET_DIR)/check -- check --release --manifest-path crates/core/stdrt/Cargo.toml
	cd tests/host/stdrt-tests && CARGO_TARGET_DIR="$(OUT_TGT)/tests/host/stdrt-tests" $(CARGO) test --release
	cd crates/core/libsys-macros && CARGO_TARGET_DIR="$(OUT_TGT)/crates/core/libsys-macros" $(CARGO) test --offline

$(SDKTEST_ELF): $(call cargo_elf_deps,$(SDKTEST_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(RV_USER_KCONFIG) $(SDK_KEY_riscv64)
	@mkdir -p $(OUT_BUILD)
	$(SDK_BUILD_riscv64) --manifest-path $(SDKTEST_DIR)/Cargo.toml
	$(call strip_image,$(SDK_OUT_riscv64)/sdktest)
	@echo "[SDK] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(SDKTEST_ELF_AARCH64): $(call cargo_elf_deps,$(SDKTEST_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(AARCH64_USER_KCONFIG) $(SDK_KEY_aarch64)
	@mkdir -p $(dir $@)
	$(SDK_BUILD_aarch64) --manifest-path $(SDKTEST_DIR)/Cargo.toml
	$(call strip_image,$(SDK_OUT_aarch64)/sdktest)
	@echo "[SDK] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(SDKTEST_ELF_X86_64): $(call cargo_elf_deps,$(SDKTEST_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG) $(SDK_KEY_x86_64)
	@mkdir -p $(dir $@)
	$(SDK_BUILD_x86_64) --manifest-path $(SDKTEST_DIR)/Cargo.toml
	$(call strip_image,$(SDK_OUT_x86_64)/sdktest)
	@echo "[SDK] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(PKGD_ELF_X86_64): $(call cargo_elf_deps,$(PKGD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    third_party/VENDOR_PIN $(KCONFIG_FILES) $(wildcard .config) $(wildcard tools/keys/test_pub.bin) \
    $(PKGD_ELF_X86_64).choice $(X86_64_KCONFIG) $(SDK_KEY_x86_64)
	@mkdir -p $(X86_64_DIR)
	$(call pkgd_features,$(SDK_KCONFIG_x86_64),$(IMAGE_NAMED_KEY)) && $(call image_env,$(SDK_KCONFIG_x86_64),$(IMAGE_NAMED_KEY)) $(SDK_CARGO_x86_64) --target-dir $(TLSPROBE_TGT) $(PKGD_CARGO) --features "$$feats"
	$(call strip_image,$(TLSPROBE_TGT)/x86_64-unknown-azos/release/pkgd)
	@echo "[SDK] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(PKG_ELF_X86_64): $(call cargo_elf_deps,$(PKG_DIR)) \
    $(shell find userspace/lib/packages/src crates/core/pkg/src -maxdepth 1 -name '*.rs' -not -name '* [0-9]*') \
    crates/core/pkg/Cargo.toml userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(PKG_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/azpkg $@

$(RPCSRV_ELF_X86_64): $(call cargo_elf_deps,$(RPCSRV_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(RPCSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/rpcsrv $@

$(ZENOHD_ELF_X86_64): $(call cargo_elf_deps,$(ZENOHD_DIR)) $(or $(KCONFIG_CONFIG),.config) \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(ZENOHD_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/zenohd $@

$(PTPD_ELF_X86_64): $(call cargo_elf_deps,$(PTPD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(PTPD_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/ptpd $@

$(NTPD_ELF_X86_64): $(call cargo_elf_deps,$(NTPD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(NTPD_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/ntpd $@

$(AUDIOD_ELF_X86_64): $(call cargo_elf_deps,$(AUDIOD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(AUDIOD_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/audiod $@

$(MCPD_ELF_X86_64): $(call cargo_elf_deps,$(MCPD_DIR)) $(or $(KCONFIG_CONFIG),.config) \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(MCPD_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/mcpd $@

$(SSHD_ELF_X86_64): $(call cargo_elf_deps,$(SSHD_DIR)) userspace/services/termd/src/disc.rs \
    userspace/services/termd/src/edit.rs userspace/services/sh/src/path.rs userspace/services/sh/src/req.rs \
    $(or $(KCONFIG_CONFIG),.config) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(SSHD_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/sshd $@

$(AUDREF_ELF_X86_64): $(call cargo_elf_deps,$(AUDREF_DIR)) crates/drivers/console/src/klog/wire.rs \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(AUDREF_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/audref $@

$(PRESSD_ELF_X86_64): $(call cargo_elf_deps,$(PRESSD_DIR)) \
    userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(PRESSD_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/pressd $@

$(LOGIND_ELF_X86_64): $(call cargo_elf_deps,$(LOGIND_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(LOGIND_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/logind $@

$(VMMD_ELF_X86_64): $(call cargo_elf_deps,$(VMMD_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(VMMD_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/vmmd $@

$(FLIGHT_ELF_X86_64): $(call cargo_elf_deps,$(FAMTOOLS_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(FAMTOOLS_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS) --bin flight
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/flight $@

$(BEHAVIOR_ELF_X86_64): $(call cargo_elf_deps,$(FAMTOOLS_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(FAMTOOLS_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS) --bin behavior
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/behavior $@

$(CONFIG_ELF_X86_64): $(call cargo_elf_deps,$(FAMTOOLS_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(FAMTOOLS_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS) --bin config
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/config $@

$(OTA_ELF_X86_64): $(call cargo_elf_deps,$(FAMTOOLS_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(FAMTOOLS_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS) --bin ota
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/ota $@

# vsbench: stripped, as on the other two ISAs (the autorun cap).
# vsbench's ipc-roundtrip peer (spawned as /fat/VSSRV.ELF, endpoint.bench).
$(VSSRV_ELF_X86_64): $(call cargo_elf_deps,$(VSSRV_DIR)) userspace/bench/vsbench/src/serve.rs \
    userspace/bench/vsbench/src/ipc_proto.rs userspace/rustc_stable_metadata.py $(SYSIMG_MODE) $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(VSSRV_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS)
	cp $(UTGT_X86_64)/$(X86_64_UBUILT)/vssrv $@
	@echo "[USPACE-X86_64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(VSBENCH_ELF_X86_64): $(call cargo_elf_deps,$(VSBENCH_DIR)) userspace/rustc_stable_metadata.py $(SYSIMG_MODE) \
    $(X86_64_DIR)/vsbench.features $(X86_64_KCONFIG)
	@mkdir -p $(X86_64_DIR)
	cd $(VSBENCH_DIR) && export CARGO_TARGET_DIR="$(UTGT_X86_64)" && $(USPACE_BUILD) $(X86_64_UFLAGS) --features "$$(cat '$(abspath $(@D)/vsbench.features)')"
	$(call strip_image,$(UTGT_X86_64)/$(X86_64_UBUILT)/vsbench)
	@echo "[USPACE-X86_64] Built $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

