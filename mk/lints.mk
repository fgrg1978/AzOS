# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Checks: `make ARCH=<isa> check` and the CI tiers (check0, check1, ...).
# Included by the top-level Makefile; the order of the includes there is part of the contract.

# ── make ARCH=<isa> check ───────────────────────────────────────────────────
# Type-check the kernel for one ISA without linking (config/arch/Kconfig.isa
# ARCH_RISCV64 / ARCH_AARCH64 / ARCH_X86_64). The target triple
# and the baseline codegen flags (`--rustflags`: x86_64's X86_64_LEVEL) come
# from the expanded defconfig through tools/build/kconfig_to_cargo.py, and
# `-Zbuild-std` (.cargo/config.toml) builds core/alloc from rust-src, so no
# target has to be installed. RUSTFLAGS is set only when the ISA has baseline
# flags: an empty one would override riscv64's build.rustflags.
# Desktop and server use their own hardware classes. The other gate cells use SBC.
CHECK_PRESET ?= generic
CHECK_BASE_PRESET := $(CHECK_PRESET)
ifeq ($(CHECK_PRESET),pci-selftests)
CHECK_BASE_PRESET := generic
CHECK_IOMMU_riscv64 := iommu-riscv
CHECK_IOMMU_aarch64 := iommu-smmuv3
CHECK_IOMMU_x86_64 := iommu-vtd,iommu-amdvi
override CHECK_SELECT += pci,boot-selftests,$(CHECK_IOMMU_$(ARCH))
endif
CHECK_OVERLAYS_microvm := qemu
CHECK_OVERLAYS_server := qemu+linux
# What an installed system is: on PCI, without the boot self-tests, which the cells above that have PCI turn on.
ifneq ($(filter desktop-pci server-pci,$(CHECK_PRESET)),)
CHECK_BASE_PRESET := $(CHECK_PRESET:-pci=)
endif
CHECK_OVERLAYS_desktop-pci := qemu+gui+pci
CHECK_OVERLAYS_server-pci := qemu+pci+install
CHECK_OVERLAYS = $(or $(CHECK_OVERLAYS_$(CHECK_PRESET)),qemu+linux+gui)
ifeq ($(filter desktop server,$(CHECK_BASE_PRESET)),)
CHECK_DEFCONFIG_$(ARCH) ?= config/defconfigs/$(CHECK_BASE_PRESET)-sbc-$(ARCH)-dev+$(CHECK_OVERLAYS).config
endif
ifneq ($(CHECK_DEFCONFIG_$(ARCH)),)
seed_config = cp "$(CHECK_DEFCONFIG_$(ARCH))" "$(1)"
else
seed_config = $(PYTHON) tools/build/gen_defconfigs.py --print "$(CHECK_BASE_PRESET)-$(CHECK_BASE_PRESET)-$(ARCH)-dev+$(CHECK_OVERLAYS)" > "$(1)"
endif
check_seed = $(call seed_config,$(CHECK_KCONFIG))
# CHECK_CELL names a cell of the official check (tools/build/check_cells.py): cells of one preset check in parallel.
CHECK_CELL ?=
CHECK_KCONFIG := $(OUT_BUILD)/check-$(ARCH)-$(CHECK_PRESET)$(if $(CHECK_CELL),-$(CHECK_CELL)).config
# The image table the kernel `include!`s. A type-check builds no userspace image: a missing table is made from the ELFs that
# exist, a program that is not built takes a stand-in (crates/core/topology/build.rs), and the cargo line below says AZOS_TYPECHECK=1.
# A crate type-checked that way cannot be built: `make build` and the other image targets refuse the variable (mk/vars.mk).
CHECK_TABLE_riscv64 := $(IMAGE_HASHES)
CHECK_TABLE_aarch64 := $(IMAGE_HASHES_AARCH64)
CHECK_TABLE_x86_64  := $(OUT_BUILD)/image_hashes_x86_64.rs
CHECK_ELFS_riscv64  := $(IMAGE_ELFS)
CHECK_ELFS_aarch64  := $(IMAGE_ELFS_AARCH64)
CHECK_ELFS_x86_64   := $(IMAGE_ELFS_X86_64)
CHECK_THIRD_riscv64 = $(THIRDPARTY_HASHES)
CHECK_THIRD_aarch64 = $(THIRDPARTY_HASHES_AARCH64)
CHECK_THIRDELFS_riscv64 = $(THIRDPARTY_ELFS_RISCV64)
CHECK_THIRDELFS_aarch64 = $(THIRDPARTY_ELFS_AARCH64)
# The Linux vDSO object the kernel embeds under PERSONALITY_LINUX (every cell the overlays name has it): made when missing.
CHECK_VDSO_riscv64 := $(LXVDSO_SO)
CHECK_VDSO_aarch64 := $(LXVDSO_SO_AARCH64)
CHECK_VDSO_x86_64  := $(LXVDSO_SO_X86_64)

.PHONY: check
# CHECK_SELECT is a selection on the cell (`make check CHECK_SELECT=ktest`,
# tools/build/kconfig_to_cargo.py --select): a ktest-only file is otherwise never compiled.
CHECK_SELECT ?=
# CHECK_APPEND adds lines to the cell's config before it is expanded
# (`make check CHECK_APPEND='# CONFIG_KLOG is not set'`: a cell the defconfigs
# do not name, such as the structured log off with its sink built).
CHECK_APPEND ?=
# The profile of the type-check: release (the default) or validate
# (.cargo/config.toml: release's code, 16 codegen units, incremental), which
# `make check0 COMPILE_ONLY=1` and `make check-compile` use. Neither emits code.
CHECK_PROFILE ?= release
CHECK_PROFILE_FLAG = $(if $(filter release,$(CHECK_PROFILE)),--release,--profile $(CHECK_PROFILE))
# The target dir of the type-check: one per preset under the output root, except in the
# validate profile, where every checkout shares one per ISA and preset
# (tools/lib/out_dir.py --shared-target; AZOS_SHARED_TARGET=0 turns it off): build-std and
# the crates.io dependencies are built once, and the units of this checkout's own
# packages are tagged (`--cfg azos_wt=<id>`), so no two checkouts share a unit. Freshness
# is judged by the sources' checksums (`-Zchecksum-freshness`), never by mtimes: a run
# stopped half-way or a tree moved to another commit can leave a unit newer than sources
# it never read, and the mtime test would take it for fresh. The tag changes the code, so
# only a profile that emits none may use it.
# One per preset because a target dir keeps one run of each build script: the
# cells (and `make build`) give azos_limits different KCONFIG_CONFIGs, and in one
# dir each cell reran it and rebuilt every crate above it.
SHARED_TARGET := $(shell AZOS_SHARED_TARGET='$(AZOS_SHARED_TARGET)' python3 "$(CURDIR)/tools/lib/out_dir.py" --shared-target)
CHECK_SHARED := $(and $(SHARED_TARGET),$(filter validate,$(CHECK_PROFILE)))
AZOS_WT_TAG ?= $(notdir $(realpath $(CURDIR)))-$(shell printf %s '$(realpath $(CURDIR))' | shasum | cut -c1-8)
CHECK_TARGET_DIR ?= $(if $(CHECK_SHARED),$(SHARED_TARGET)/check-$(ARCH)-$(CHECK_PRESET),$(OUT_TARGET)/check-$(CHECK_PRESET))
CHECK_CARGO_CONFIG = $(if $(CHECK_SHARED),-Zchecksum-freshness -Zprofile-rustflags --config 'profile.validate.rustflags=["--cfg"$(comma)"azos_wt=\"$(AZOS_WT_TAG)\""]' --config 'profile.validate.package."*".rustflags=[]')
# What a type-check reads that a build makes: the vDSO object and the image tables.
.PHONY: check-inputs
check-inputs: | $(filter-out $(wildcard $(CHECK_VDSO_$(ARCH))),$(CHECK_VDSO_$(ARCH)))
	@test -n "$(filter riscv64 aarch64 x86_64,$(ARCH))" || { echo "[CHECK] unknown ARCH=$(ARCH) (riscv64, aarch64, x86_64)"; exit 1; }
	@mkdir -p $(OUT_BUILD)
	@test -f "$(CHECK_TABLE_$(ARCH))" || $(PYTHON) userspace/image_hashes.py --skip-missing "$(CHECK_TABLE_$(ARCH))" $(CHECK_ELFS_$(ARCH))
	$(if $(CHECK_THIRD_$(ARCH)),@test -f "$(CHECK_THIRD_$(ARCH))" || $(PYTHON) userspace/image_hashes.py --const THIRDPARTY_SHA256 --skip-missing "$(CHECK_THIRD_$(ARCH))" $(CHECK_THIRDELFS_$(ARCH)))

check: check-inputs
	$(check_seed)
	@if [ -n "$(CHECK_APPEND)" ]; then printf '%s\n' "$(CHECK_APPEND)" >> "$(CHECK_KCONFIG)"; fi
	KCONFIG_CONFIG="$(CHECK_KCONFIG)" $(PYTHON) -m olddefconfig
	$(call kernel_select,$(CHECK_KCONFIG),$(CHECK_SELECT),$(CHECK_KCONFIG:.config=-sel.config)); \
	rf="$$(python3 tools/build/kconfig_to_cargo.py --rustflags "$(CHECK_KCONFIG)")"; \
	if [ -n "$$rf" ]; then export RUSTFLAGS="$$rf"; else unset RUSTFLAGS; fi; \
	env -u CARGO_BUILD_RUSTFLAGS AZOS_TYPECHECK=1 CARGO_TARGET_DIR="$(CHECK_TARGET_DIR)" KCONFIG_CONFIG="$(CHECK_KCONFIG:.config=-sel.config)" \
	    $(BUILDQ_BIN) $(CARGO) check $(CHECK_PROFILE_FLAG) $(CHECK_CARGO_CONFIG) -p azos_kernel $$args

# The installed desktop and server systems (CHECK_PRESET desktop-pci, server-pci) really built: the kernel, the ring-3
# images and the image table the kernel includes from them, with no stand-in, so a renamed or missing image fails here,
# not only at a boot. An installed system has neither the boot self-tests nor ktest: a configuration that turns one on
# is refused before the build. Each system has an output root of its own, kept between runs
# ($(AZOS_OUT)/product/<preset>-<isa>); PRODUCT_CONFIG_ONLY=1 stops after the configuration.
PRODUCT_ISAS ?= aarch64 x86_64
PRODUCT_PRESETS ?= desktop-pci server-pci
PRODUCT_ROOT = $(AZOS_OUT)/product/$(CHECK_PRESET)-$(ARCH)
PRODUCT_KCONFIG = $(PRODUCT_ROOT)/product.config
.PHONY: product-images product-image
product-images:
	@n=0; for isa in $(PRODUCT_ISAS); do for p in $(PRODUCT_PRESETS); do \
	    $(MAKE) --no-print-directory product-image ARCH=$$isa CHECK_PRESET=$$p || exit 1; n=$$((n + 1)); done; done; \
	echo "[PRODUCT] $$n systems built"

product-image:
	@test -n "$(filter desktop-pci server-pci,$(CHECK_PRESET))" || { echo "[PRODUCT] CHECK_PRESET=$(CHECK_PRESET) is not an installed system (desktop-pci, server-pci)"; exit 1; }
	@mkdir -p "$(PRODUCT_ROOT)"
	@$(call seed_config,$(PRODUCT_KCONFIG).new)
	@if [ -n "$(CHECK_APPEND)" ]; then printf '%s\n' "$(CHECK_APPEND)" >> "$(PRODUCT_KCONFIG).new"; fi
	@KCONFIG_CONFIG="$(PRODUCT_KCONFIG).new" $(PYTHON) -m olddefconfig > /dev/null
	@if grep -E '^CONFIG_(BOOT_SELFTESTS|KTEST)=y' "$(PRODUCT_KCONFIG).new"; then \
	    echo "[PRODUCT] $(CHECK_PRESET) $(ARCH): an installed system has its self-tests on"; exit 1; fi
	@if cmp -s "$(PRODUCT_KCONFIG).new" "$(PRODUCT_KCONFIG)"; then rm -f "$(PRODUCT_KCONFIG).new"; else mv "$(PRODUCT_KCONFIG).new" "$(PRODUCT_KCONFIG)"; fi
	$(if $(filter 1,$(PRODUCT_CONFIG_ONLY)),@echo "[PRODUCT] $(CHECK_PRESET) $(ARCH): $(PRODUCT_KCONFIG)",$(MAKE) --no-print-directory build KCONFIG_CONFIG="$(PRODUCT_KCONFIG)" AZOS_OUT="$(PRODUCT_ROOT)/out")

.PHONY: check-image-id
check-image-id: $(SYSTEM_KERNEL)
	$(PYTHON) tools/sign/test_image_id.py
	$(PYTHON) tools/sign/image_id.py --verify $(KERNEL_ELF)

.PHONY: check-deps
# The kernel's dependency set for the type-check's cell (`cargo tree`, no
# build): one package name a line. tools/lint/profile_cut_lint.py reads it.
check-deps:
	@test -n "$(filter riscv64 aarch64 x86_64,$(ARCH))" || { echo "[CHECK] unknown ARCH=$(ARCH) (riscv64, aarch64, x86_64)"; exit 1; }
	@mkdir -p $(OUT_BUILD)
	@$(check_seed)
	@KCONFIG_CONFIG="$(CHECK_KCONFIG)" $(PYTHON) -m olddefconfig >/dev/null
	@$(call kernel_select,$(CHECK_KCONFIG),$(CHECK_SELECT),$(CHECK_KCONFIG:.config=-sel.config)); \
	env -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$(CHECK_KCONFIG:.config=-sel.config)" \
	    $(CARGO) tree -p azos_kernel $$args -e normal --prefix none --format '{p}'

# The generated files: tools/gate/ci_check.sh, tools/gate/gate_tier.sh and the three generated documents. A branch edits
# their sources; land.py runs this after it replays a branch and commits what changed.
regen:
	@python3 tools/gate/gen_driver.py --write
	@python3 tools/build/gen_config_index.py
	@python3 tools/build/gen_feature_matrix.py
	@python3 tools/build/gen_domain_matrix.py

# ── CI: build all feature combinations (0 errors, 0 warnings). ───────────────
ci:
	@env -u CARGO_TARGET_DIR bash tools/gate/ci_check.sh

# The short tiers (tools/gate/gate_tier.sh): N0 the edit loop (`cargo check` per
# ISA + the host suites the diff reaches), N1 the front check (N0's suites,
# then the per-ISA smoke boots and the gate rows the diff maps to,
# tools/gate/rows_for_diff.py). GATE_BASE=<rev> diffs against a revision, not HEAD.
# N0 also runs the output-dir lint (tools/lint/out_dir_lint.py): nothing may write
# into the checkout.
check0:
	@env -u CARGO_TARGET_DIR bash tools/gate/gate_tier.sh n0

# N0 with the companion repo hidden (AZOS_COMPANION_DIR names a path that does not exist),
# after the checks that nothing else asks for it (tools/gate/nocompanion_check.sh).
check0-nocompanion:
	@bash tools/gate/nocompanion_check.sh --n0

# The fastest check of a front: `cargo check` (no codegen, `validate` profile) of the
# kernel cells the diff reaches (ISAs and presets from the paths,
# tools/gate/compile_plan.py) and of the host suites it reaches; no lints, no
# budgets, nothing boots. `make check0 COMPILE_ONLY=1` is the batch form: check0's
# lints and host suites with the type-checks and the suites' builds in the validate
# profile; the validate type-checks share build-std and the dependencies between
# checkouts (CHECK_TARGET_DIR above).
# Both profiles are for validation only: the size budget, vsbench and every
# measurement row stay on `release`.
.PHONY: check-compile
check-compile:
	@env -u CARGO_TARGET_DIR bash tools/gate/gate_tier.sh compile

# A variant with the Linux runtime reads its program too.
VARIANTS_LXRT_riscv64 = $(LXRT_ELF)
VARIANTS_LXRT_aarch64 = $(LXRT_ELF_AARCH64)
VARIANTS_LXRT_x86_64 = $(LXRT_ELF_X86_64)
.PHONY: variants-inputs
variants-inputs: check-inputs | $(VARIANTS_LXRT_$(ARCH))

# Every kernel a gate row builds, type-checked on its ISA without a boot (VARIANTS_ISA=<isa> for one ISA,
# VARIANTS_LANES=<n> for the compilers at once): tools/gate/kernel_variants.py.
.PHONY: check-variants
VARIANTS_ISA ?= riscv64 aarch64 x86_64
check-variants:
	@$(PYTHON) tools/build/gen_userspace_kconfig.py
	@for isa in $(VARIANTS_ISA); do $(MAKE) --no-print-directory ARCH=$$isa variants-inputs || exit 1; done
	@for page in $(if $(filter aarch64,$(VARIANTS_ISA)),16384 65536); do $(MAKE) --no-print-directory ARCH=aarch64 AARCH64_PAGE_SIZE=$$page check-inputs || exit 1; done
	@$(BUILDQ_BIN) $(PYTHON) tools/gate/kernel_variants.py check $(VARIANTS_ISA)

# The iteration check of a batch of edits: `cargo check` of the kernel cells and host suites that own
# the given paths or crate names (tools/gate/check_compile.sh), not queued.
#   make check-crate CHECK_FOR="kernel/src/sched azos_abi" [CHECK_ISA=aarch64]
.PHONY: check-crate
check-crate:
	@env -u CARGO_TARGET_DIR bash tools/gate/check_compile.sh $(CHECK_FOR) $(CHECK_ISA)

# Every lint of the tree and nothing else, no build (the lint role's one entry
# point; check0 runs the same list after its per-ISA checks).
.PHONY: lint
lint:
	@env -u CARGO_TARGET_DIR bash tools/gate/gate_tier.sh lints

# Only the lints the branch's paths reach (tools/lint/lint_touched.sh; GATE_BASE, GATE_DRY=1).
.PHONY: lint-touched
lint-touched:
	@env -u CARGO_TARGET_DIR bash tools/lint/lint_touched.sh

# The contract tier: the API surface lint and the contract tests (tools/gate/gate_tier.sh).
.PHONY: check-contracts
check-contracts:
	@env -u CARGO_TARGET_DIR bash tools/gate/gate_tier.sh contracts

check1:
	@env -u CARGO_TARGET_DIR bash tools/gate/gate_tier.sh n1

# Every preset (config/axes/Kconfig.preset) expands on every ISA and the cargo
# bridge accepts it (tools/lint/check_presets.py). No kernel is built.
check-presets:
	@$(PYTHON) tools/lint/check_presets.py

# No preset's topology breaks a neverallow rule (tools/lint/check_neverallow.py):
# the built-in topology of every preset on every ISA, of every defconfig, and
# the micro kernel's, against crates/core/topology/src/neverallow.rs. Host
# builds only; no kernel is built and nothing boots.
check-neverallow:
	@$(PYTHON) tools/lint/check_neverallow.py

# Every Kconfig help `Cost` figure is computed from tools/lint/kconfig_cost.tsv or
# listed in tools/lint/kconfig_cost_known.tsv (tools/lint/kconfig_cost.py).
check-kconfig-cost:
	@$(PYTHON) tools/lint/kconfig_cost.py --self-test
	@$(PYTHON) tools/lint/kconfig_cost.py lint

# The two `unsafe` ratchets (tools/lint/unsafe_budget.py, baseline
# tools/lint/areas/*/unsafe_budget.tsv): per crate the unsafe count and whether it forbids
# unsafe code, per kernel crate and in total the share of code lines in files
# with unsafe. The gate's n0 tier and tools/gate/ci_check.sh run it too.
.PHONY: unsafe-budget
unsafe-budget:
	@$(PYTHON) tools/lint/unsafe_budget.py --self-test
	@$(PYTHON) tools/lint/unsafe_budget.py

# The size cells are built with KERNEL_LTO_THIN (the release choice) and also run the
# symbol check (tools/lint/kernel_symbols.py: the asm entries and the context switch
# survive LTO on every ISA): `make size-check` for riscv64, `make size-check-microvm`
# for the other two. A link that breaks under thin LTO fails these rows.
# One riscv64 kernel cell with a private output root, target dir and kconfig: its defconfig
# (P_DEFCONFIG) plus the line P_EXTRA adds, olddefconfig, the image-hash table of that
# configuration, then the kernel. $(call kernel_cell,P,target) defines the rules of target.
define kernel_cell
$$($(1)_KCONFIG): $$($(1)_DEFCONFIG) FORCE
	@mkdir -p $$(dir $$@)
	@cp $$($(1)_DEFCONFIG) $$@.new
	$$($(1)_EXTRA)
	@KCONFIG_CONFIG=$$@.new $$(PYTHON) -m olddefconfig >/dev/null
	@if cmp -s $$@.new $$@; then $$(RM) $$@.new; else mv $$@.new $$@; fi

$(2): $$($(1)_KCONFIG)
	KCONFIG_CONFIG="$$($(1)_KCONFIG)" $$(MAKE) --no-print-directory AZOS_OUT=$$($(1)_OUT) $$($(1)_OUT)/build/image_hashes.rs
	rf="$$$$(python3 tools/build/kconfig_to_cargo.py --rustflags --toml --skip-base $$($(1)_KCONFIG))"; \
	isa=""; [ -z "$$$$rf" ] || isa="target.$$(RISCV64_TARGET).rustflags=[$$$$rf]"; \
	env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$$($(1)_KCONFIG)" AZOS_OUT=$$($(1)_OUT) \
	    $$(BUILDQ_BIN) $$(CARGO) build --release --target-dir $$($(1)_DIR) -p azos_kernel \
	    $$$${isa:+--config "$$$$isa"} $$$$(python3 tools/build/kconfig_to_cargo.py $$($(1)_KCONFIG))
	$$(EMBED_IMAGE_ID) $$($(1)_ELF)
	@$$(MAKE) --no-print-directory prune
endef

# The size budget (tools/lint/size_budget.py, baseline tools/lint/size_budget.tsv): the
# .text/.rodata/.data/.bss of the kernel the product runs, built from
# config/defconfigs/robot-sbc-riscv64-dev+qemu+native+gui.config as shipped (neither the developer's .config nor
# qemu-dev.config's log level) and from no caller RUSTFLAGS, into a target dir
# of its own so it never invalidates the development build. The config is
# rewritten only when its text changes: a fresh mtime would rebuild every
# crate behind azos_limits. The kernel binds the image-hash table of the
# userspace images the configuration enables, so the table is made from this
# configuration too: its rows are .rodata, and what the last `make` here left
# (no .config: none; the gate's: all) moved the measure by a page. Build only;
# nothing boots. The Linux personality has no budget: the product does not carry it.
# `make size-update REASON=".."` moves the baseline (in the commit that grows
# or shrinks the image).
SIZE_DEFCONFIG := config/defconfigs/robot-sbc-riscv64-dev+qemu+native+gui.config
SIZE_KCONFIG   := $(OUT_BUILD)/size-riscv64.config
SIZE_DIR       := $(AZOS_OUT)/target/size
SIZE_ELF       := $(SIZE_DIR)/$(RISCV64_TARGET)/release/kernel
SIZE_LABEL     := riscv64-qemu
SIZE_EXTRA      = @echo CONFIG_KERNEL_LTO_THIN=y >> $@.new
# The size kernels (and the native riscv64 one below) build their ring-3 images,
# SDK and image table from a configuration other than the gate's, each in an
# output root of its own: in $(AZOS_OUT) they rewrote the shared ELFs and
# tables, and the cells, the split kernel and host-image-table rebuilt azos_caps,
# the kernel and the SDK programs after them on every check0, and the next
# check0's size step rebuilt them back.
SIZE_OUT        := $(AZOS_OUT)/sel-size
SIZE_MV_OUT     := $(AZOS_OUT)/sel-size-microvm
.PHONY: size-kernel size-check size-update
$(eval $(call kernel_cell,SIZE,size-kernel))

size-check: size-kernel
	@$(PYTHON) tools/lint/size_budget.py --self-test
	@$(PYTHON) tools/lint/size_budget.py $(SIZE_LABEL)=$(SIZE_ELF)
	@$(PYTHON) tools/lint/kernel_symbols.py --self-test
	@$(PYTHON) tools/lint/kernel_symbols.py riscv64=$(SIZE_ELF)

# The sealed system image (Kconfig SHARED_SYSIMAGE), label riscv64-sysimage:
# SYSIMG.ELF's .rodata and .text as tools/image/sysimage_system.sh builds the
# riscv64 QEMU development system with the option on.
SYSIMG_SIZE_OUT = $(AZOS_OUT)/sysimg-system-riscv64
.PHONY: size-check-sysimage size-update-sysimage
size-check-sysimage:
	@tools/image/sysimage_system.sh riscv64 $(SYSIMG_SIZE_OUT) >/dev/null
	@$(PYTHON) tools/lint/size_budget.py riscv64-sysimage=$(SYSIMG_SIZE_OUT)/build/SYSIMG.ELF
size-update-sysimage:
	@test -n "$(REASON)" || { echo 'make size-update-sysimage REASON="why the image moved"'; exit 1; }
	@tools/image/sysimage_system.sh riscv64 $(SYSIMG_SIZE_OUT) >/dev/null
	@$(PYTHON) tools/lint/size_budget.py --update --reason "$(REASON)" riscv64-sysimage=$(SYSIMG_SIZE_OUT)/build/SYSIMG.ELF

size-update: size-kernel
	@test -n "$(REASON)" || { echo 'make size-update REASON="why the image moved"'; exit 1; }
	@$(PYTHON) tools/lint/size_budget.py --report $(SIZE_LABEL)=$(SIZE_ELF)
	@$(PYTHON) tools/lint/size_budget.py --update --reason "$(REASON)" $(SIZE_LABEL)=$(SIZE_ELF)

# The microvm cells' size budget (labels x86_64-microvm and aarch64-microvm in
# tools/lint/size_budget.tsv) builds each ISA's kernel from config/defconfigs/microvm-sbc-<isa>-dev+qemu.config,
# with the image table of that configuration, into target dirs of their own.
# `make size-update-microvm REASON=".."` moves both lines. Each microvm sub-make has an SDK directory of its
# own: its ring-3 allocator knobs differ from the generic cell's, and one shared SDK would flip its key.
SIZE_MV_DIR := $(AZOS_OUT)/target/size-microvm
SIZE_MV_ELF_x86_64  := $(SIZE_MV_DIR)/x86_64/$(X86_64_TARGET)/release/kernel
SIZE_MV_ELF_aarch64 := $(SIZE_MV_DIR)/aarch64/$(AARCH64_TARGET)/release/kernel
SIZE_MV_LABELS := x86_64-microvm=$(SIZE_MV_ELF_x86_64) aarch64-microvm=$(SIZE_MV_ELF_aarch64)
.PHONY: size-kernel-microvm size-check-microvm size-update-microvm
size-kernel-microvm:
	@mkdir -p $(OUT_BUILD)
	@for isa in x86_64 aarch64; do \
	    k="$(OUT_BUILD)/size-$$isa-microvm.config"; \
	    cp "config/defconfigs/microvm-sbc-$$isa-dev+qemu.config" "$$k.new"; \
	    echo CONFIG_KERNEL_LTO_THIN=y >> "$$k.new"; \
	    KCONFIG_CONFIG="$$k.new" $(PYTHON) -m olddefconfig >/dev/null; \
	    if cmp -s "$$k.new" "$$k"; then rm -f "$$k.new"; else mv "$$k.new" "$$k"; fi; \
	done
	KCONFIG_CONFIG="$(OUT_BUILD)/size-x86_64-microvm.config" $(MAKE) --no-print-directory AZOS_OUT=$(SIZE_MV_OUT) kernel-x86_64 KERNEL_LTO=THIN \
	    X86_64_DEFCONFIG=config/defconfigs/microvm-sbc-x86_64-dev+qemu.config \
	    X86_64_KCONFIG=$(OUT_BUILD)/size-x86_64-microvm.config X86_64_TARGET_DIR=$(SIZE_MV_DIR)/x86_64 \
	    X86_64_IMG=$(OUT_BUILD)/size-kernel-x86_64-microvm.elf \
	    SDK_DIR_x86_64=$(AZOS_OUT)/sdk/x86_64-microvm
	KCONFIG_CONFIG="$(OUT_BUILD)/size-aarch64-microvm.config" $(MAKE) --no-print-directory AZOS_OUT=$(SIZE_MV_OUT) kernel-aarch64 KERNEL_LTO=THIN \
	    AARCH64_DEFCONFIG=config/defconfigs/microvm-sbc-aarch64-dev+qemu.config \
	    AARCH64_KCONFIG=$(OUT_BUILD)/size-aarch64-microvm.config AARCH64_USER_KCONFIG=$(OUT_BUILD)/size-aarch64-microvm.config \
	    AARCH64_KTARGET_ENV='CARGO_TARGET_DIR=$(SIZE_MV_DIR)/aarch64' AARCH64_ELF=$(SIZE_MV_ELF_aarch64) \
	    AARCH64_IMG=$(OUT_BUILD)/size-kernel-aarch64-microvm.img \
	    SDK_DIR_aarch64=$(AZOS_OUT)/sdk/aarch64-microvm

size-check-microvm: size-kernel-microvm
	@$(PYTHON) tools/lint/size_budget.py $(SIZE_MV_LABELS)
	@$(PYTHON) tools/lint/kernel_symbols.py --self-test
	@$(PYTHON) tools/lint/kernel_symbols.py x86_64=$(SIZE_MV_ELF_x86_64) aarch64=$(SIZE_MV_ELF_aarch64)

size-update-microvm: size-kernel-microvm
	@test -n "$(REASON)" || { echo 'make size-update-microvm REASON="why the image moved"'; exit 1; }
	@$(PYTHON) tools/lint/size_budget.py --report $(SIZE_MV_LABELS)
	@$(PYTHON) tools/lint/size_budget.py --update --reason "$(REASON)" $(SIZE_MV_LABELS)

# What each ring-3 program takes at launch (`size_budget.py --programs`, numbers in tools/lint/size_programs.tsv):
# every program $(KCONFIG_CONFIG) enables, one ISA a target. The plain numbers are of the gate's generic cells
# (tools/gate/ci_check.sh, PRIMARY_CONFIG); another preset is held to the lines that name it, and its other programs
# to the plain ones. SIZE_PROGRAMS_TABLE checks against another table (the gate's canary drops the preset's lines).
SIZE_PROGRAMS_riscv64 := $(IMAGE_ELF_PATHS_ON)
SIZE_PROGRAMS_aarch64 := $(IMAGE_ELF_PATHS_AARCH64_ON)
SIZE_PROGRAMS_x86_64  := $(IMAGE_ELF_PATHS_X86_64_ON)
define size_programs
.PHONY: size-check-programs-$(1) size-update-programs-$(1)
size-check-programs-$(1): $$(SIZE_PROGRAMS_$(1))
	@$$(PYTHON) tools/lint/size_budget.py --programs $(1) --config '$$(KCONFIG_CONFIG)' $$(if $$(SIZE_PROGRAMS_TABLE),--table '$$(SIZE_PROGRAMS_TABLE)') $$(SIZE_PROGRAMS_$(1))
size-update-programs-$(1): $$(SIZE_PROGRAMS_$(1))
	@$$(PYTHON) tools/lint/size_budget.py --programs $(1) --config '$$(KCONFIG_CONFIG)' --update $$(if $$(REASON),--reason "$$(REASON)") $$(SIZE_PROGRAMS_$(1))
endef
$(foreach isa,riscv64 aarch64 x86_64,$(eval $(call size_programs,$(isa))))

# The native-not-Unix ratchets (tools/lint/native_not_unix.py): the symbol and data denylist
# reads the USERLAND_NATIVE kernel of each ISA. x86_64 and aarch64 are the microvm size cells
# above; riscv64 is built here from its microvm defconfig the way size-kernel builds the product
# cell. The control is the robot cell with the Linux personality on (control-kernel-riscv64,
# thin LTO as the size cell is): every marker must find its symbols there.
NATIVE_RV_DEFCONFIG := config/defconfigs/microvm-sbc-riscv64-dev+qemu.config
NATIVE_RV_KCONFIG   := $(OUT_BUILD)/native-riscv64.config
NATIVE_RV_DIR       := $(AZOS_OUT)/target/native-riscv64
NATIVE_RV_ELF       := $(NATIVE_RV_DIR)/$(RISCV64_TARGET)/release/kernel
NATIVE_RV_OUT       := $(AZOS_OUT)/sel-native
NATIVE_RV_EXTRA     :=
CONTROL_DEFCONFIG := config/defconfigs/robot-sbc-riscv64-dev+qemu+linux+gui.config
CONTROL_KCONFIG   := $(OUT_BUILD)/control-riscv64.config
CONTROL_DIR       := $(AZOS_OUT)/target/control-riscv64
CONTROL_ELF       := $(CONTROL_DIR)/$(RISCV64_TARGET)/release/kernel
CONTROL_OUT       := $(AZOS_OUT)/sel-control
CONTROL_EXTRA      = $(SIZE_EXTRA)
.PHONY: native-kernel-riscv64 control-kernel-riscv64 native-not-unix
$(eval $(call kernel_cell,NATIVE_RV,native-kernel-riscv64))
$(eval $(call kernel_cell,CONTROL,control-kernel-riscv64))

native-not-unix: size-kernel-microvm native-kernel-riscv64 control-kernel-riscv64
	@$(PYTHON) tools/lint/native_not_unix.py --self-test
	@$(PYTHON) tools/lint/native_not_unix.py --require-elf riscv64=$(NATIVE_RV_ELF) x86_64=$(SIZE_MV_ELF_x86_64) aarch64=$(SIZE_MV_ELF_aarch64) control=$(CONTROL_ELF)

# The Linux-off proof (tools/lint/linux_off_proof.py): per ISA, `make build` of the native microvm
# preset with PERSONALITY_LINUX and PERSONALITY_FOREIGN off (OFF) and of the same
# preset with the two on (ON), each in an output of its own; the proof reads OFF's kernel, .config
# and system volume against ON's kernel and .config. `linux-off-proof` also holds every exception row
# to a finding on one of the three ISAs. Build only; nothing boots. A step that fails names itself and
# its log (lxoff-<isa>-<side>/<step>.log).
LXOFF_ISAS := riscv64 aarch64 x86_64
LXOFF_OFF  := CONFIG_PERSONALITY_LINUX=n,CONFIG_PERSONALITY_FOREIGN=n
LXOFF_ON   := CONFIG_USERLAND_BOTH=y,CONFIG_PERSONALITY_LINUX=y,CONFIG_PERSONALITY_FOREIGN=y
LXOFF_ARG   = v() { KCONFIG_CONFIG="$(AZOS_OUT)/lxoff-$$1-$$2/lxoff.config" $(MAKE) -s --no-print-directory \
                AZOS_OUT="$(AZOS_OUT)/lxoff-$$1-$$2" print-$$3; }; \
              arg() { o="$(AZOS_OUT)/lxoff-$$1"; printf '%s=%s,%s,%s,%s,%s ' "$$1" "$$(v $$1 off KERNEL_ELF)" \
                "$$(v $$1 on KERNEL_ELF)" "$$o-off/lxoff.config" "$$o-on/lxoff.config" "$$(v $$1 off SYSTEM_VOLUME)"; }
.PHONY: linux-off-proof $(addprefix linux-off-proof-build-,$(LXOFF_ISAS)) $(addprefix linux-off-proof-,$(LXOFF_ISAS))
$(addprefix linux-off-proof-build-,$(LXOFF_ISAS)): linux-off-proof-build-%:
	@step() { l="$$o/$$1.log"; s="$$1"; shift; "$$@" > "$$l" 2>&1 && return 0; \
	    echo "linux-off-proof: $* $$side: step $$s failed (log: $$l)"; \
	    grep -E "^error|\*\*\*|kconfig_to_cargo:" "$$l" | sed -n 1,8p | sed 's/^/  /'; exit 1; }; \
	for side in off on; do \
	    o="$(AZOS_OUT)/lxoff-$*-$$side"; k="$$o/lxoff.config"; mkdir -p "$$o"; \
	    if [ $$side = off ]; then sel="$(LXOFF_OFF)"; else sel="$(LXOFF_ON)"; fi; \
	    step preset cp "config/defconfigs/microvm-sbc-$*-dev+qemu.config" "$$o/preset.config"; \
	    step expand env KCONFIG_CONFIG="$$o/preset.config" $(PYTHON) -m olddefconfig; \
	    step options $(PYTHON) tools/build/kconfig_to_cargo.py --select "$$sel" --out "$$k" "$$o/preset.config"; \
	    step build env KCONFIG_CONFIG="$$k" $(MAKE) --no-print-directory AZOS_OUT="$$o" build; \
	done

$(addprefix linux-off-proof-,$(LXOFF_ISAS)): linux-off-proof-%: linux-off-proof-build-%
	@$(PYTHON) tools/lint/native_lx_free_lint.py
	@$(PYTHON) tools/lint/linux_off_proof.py --self-test
	@$(LXOFF_ARG); $(PYTHON) tools/lint/linux_off_proof.py $$(arg $*)

linux-off-proof: $(addprefix linux-off-proof-build-,$(LXOFF_ISAS))
	@$(PYTHON) tools/lint/native_lx_free_lint.py
	@$(PYTHON) tools/lint/linux_off_proof.py --self-test
	@$(LXOFF_ARG); $(PYTHON) tools/lint/linux_off_proof.py $(foreach i,$(LXOFF_ISAS),$$(arg $(i)))

# RustSec advisories against the snapshot in third_party/advisory-db (tools/lint/advisories.sh).
.PHONY: advisories advisories-update
advisories:
	@bash tools/lint/advisories.sh check

advisories-update:
	@bash tools/lint/advisories.sh update

# The fronts' check (tools/gate/check_fast.sh): per ISA one ktest boot, one boot
# of the same kernel with every composable runtime canary armed, one
# userspace (abitest) boot, judged by tools/gate/check_fast.py. CI_JOBS ISAs at once.
check-fast:
	@env -u CARGO_TARGET_DIR bash tools/gate/check_fast.sh

# One host suite (SUITE= its name or tests/host/<name>) under the gate's configuration (tools/test/host_env.sh), or the Python gate-tool tests.
.PHONY: host-test
host-test:
	@test -n "$$SUITE" || { echo "usage: make host-test SUITE=<suite> (a name under tests/host, or its path) [TEST_ARGS=...]" >&2; exit 2; }
	@suite=$${SUITE#./}; suite=$${suite#tests/host/}; suite=$${suite%/}; \
	case "$$suite" in ''|.|..|*/*) echo "host-test: invalid suite $$SUITE" >&2; exit 2 ;; esac; \
	test -d "tests/host/$$suite" || { echo "host-test: no suite tests/host/$$suite" >&2; exit 2; }; \
	if [ "$$suite" = gate-tools-tests ]; then \
	    $(PYTHON) tools/build/gen_userspace_kconfig.py && $(PYTHON) tools/gate/tool_tests.py $(TEST_ARGS); \
	else \
	    cd "tests/host/$$suite" && CARGO_TARGET_DIR="$(OUT_TGT)/tests/host/$$suite" bash ../../../tools/test/host_env.sh $(CARGO) test --release $(TEST_ARGS); \
	fi

# The host-suite reds of REV (default main); OTHER=<rev> lists those new or gone against REV, CELL=tier
# builds with gate_tier.sh's configuration (tools/test/main_baseline.sh).
.PHONY: host-baseline
host-baseline:
	@bash tools/test/main_baseline.sh $(if $(OTHER),--diff $(OTHER)) $(if $(CELL),--cell $(CELL)) $(REV)

# Full CI: azos builds, then the optional companion repo's tests and protocol sync (skipped when it is absent).
ci-full:
	@bash tools/gate/ci_full.sh

