# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Kernel: the build recipes (the configured system, boards, the riscv64,
# aarch64 and x86_64 kernels, micro), the Kconfig targets and the expanded
# configurations.
# Included by the top-level Makefile; the order of the includes there is part of the contract.

EMBED_IMAGE_ID = $(PYTHON) tools/sign/image_id.py --embed

# `make build`: the system $(KCONFIG_CONFIG) selects (mk/vars.mk, "The
# configured system"). The ISA's expanded configuration is made by a make of
# its own first: the images' codegen flags are read from it when the makefiles
# are (AARCH64_USER_ISA), so it must exist before the make that
# builds them starts. What is built is a target of its own: make expands a whole recipe before its first line runs, so in
# one recipe the names that depend on the configuration (a signed volume) would be read from the one before it, or none.
.PHONY: kernel-riscv64 kernel-aarch64 kernel-x86_64 build-configured
build: $(KCONFIG_CONFIG) $(QEMU_DEV_KCONFIG) $(TEST_PRIV_KEY) $(TEST_PUB_KEY) $(TEST_MODULE_PUB_KEY)
	@$(MAKE) --no-print-directory $(SYSTEM_KCONFIG)
	@$(MAKE) --no-print-directory build-configured

build-configured:
	@$(MAKE) --no-print-directory sdk
	@$(MAKE) --no-print-directory $(SYSTEM_KERNEL) $(SYSTEM_VOLUME) $(SDK_TEST_ELFS)
	@$(if $(and $(filter y,$(call QEMU_CONFIG,X86_BOOT_EFI)),$(filter y,$(call QEMU_CONFIG,BOOT_SLOTS))),$(MAKE) --no-print-directory efi-slot-a,:)
	@$(if $(filter y,$(call QEMU_CONFIG,KEYSTORE_TPM_NV_AUTHORIZE)),$(MAKE) --no-print-directory tpm-approval,:)
	@$(if $(filter y,$(call QEMU_CONFIG,SECURE_BOOT_ENFORCED)),$(MAKE) --no-print-directory recovery-slot,:)
	@$(if $(filter y,$(call QEMU_CONFIG,BOOT_SLOTS)),$(MAKE) --no-print-directory system-set,:)
	@$(if $(filter y,$(call QEMU_CONFIG,X86_BOOT_EFI)),$(MAKE) --no-print-directory efi-disk,$(if $(PKG_VOLUME_ON),$(MAKE) --no-print-directory system-disk,:))
	@$(MAKE) --no-print-directory prune
	@echo "[BUILD] $(KCONFIG_ISA), from $(KCONFIG_CONFIG) ($(SYSTEM_KCONFIG)):"
	@echo "  kernel  $(if $(filter y,$(call QEMU_CONFIG,X86_BOOT_EFI)),$(X86_EFI_IMG),$(KERNEL_IMAGE))"
	@echo "  volume  $(QEMU_MEDIUM)"
	@echo "  SDK     $(SDK_DIR_$(KCONFIG_ISA)); a std program: $(SDK_BUILD) --manifest-path <crate>/Cargo.toml"
	@echo "  boot    make qemu"

# The kernel BOOTX64.EFI carries, as slot A of the system volume (signed where the build signs one): the kernel knows
# its slot by this file, and a boot no slot file names is never confirmed. Without BOOT_SLOTS nothing looks for it.
.PHONY: efi-slot-a
efi-slot-a:
	mcopy -o -i $(SYSTEM_VOLUME) $(X86_EFI_PAYLOAD) ::KERN_A.BIN || \
	    { mdel -i $(SYSTEM_VOLUME) ::KERN_A.BIN 2>/dev/null; \
	      echo "[EFI] KERN_A.BIN ($(X86_EFI_PAYLOAD)) does not fit on $(SYSTEM_VOLUME): no boot of this system could be confirmed or updated. Turn images off, or BOOT_SLOTS." >&2; exit 1; }
	$(if $(SECBOOT_SUFFIX),python3 tools/sign/sign_ota.py $(X86_EFI_PAYLOAD) --fw-version 1 --priv $(TEST_PRIV_KEY) --out $(X86_EFI_PAYLOAD).sig)
	$(if $(SECBOOT_SUFFIX),mcopy -o -i $(SYSTEM_VOLUME) $(X86_EFI_PAYLOAD).sig ::KERN_A.SIG)

# The release key's approval of the kernel and its loaders, as slot A's KERN_A.TPL (Kconfig KEYSTORE_TPM_NV_AUTHORIZE).
# The TEST key signs a development image whose configuration names it; any other key signs away from this tree and
# TPM_APPROVAL=<file> brings the result (Documentation/update.md, "The release's TPM approval").
# TPM_LOADERS: EFI applications the firmware starts before this build's own, such as a shim.
TPM_APPROVAL ?=
TPM_LOADERS ?=
TPM_LOADER_x86_64  = $(if $(filter y,$(call QEMU_CONFIG,X86_BOOT_EFI)),$(X86_EFI_IMG))
TPM_LOADER_aarch64 = $(if $(filter y,$(call QEMU_CONFIG,A64_EFI_ENTRY)),$(A64_EFI_IMG))
TPM_LOADER_riscv64 = $(if $(filter y,$(call QEMU_CONFIG,RV_EFI_ENTRY)),$(RV_EFI_ESP)/EFI/BOOT/BOOTRISCV64.EFI)
TPM_LOADERS_ALL    = $(strip $(TPM_LOADERS) $(TPM_LOADER_$(KCONFIG_ISA)))
.PHONY: tpm-approval
tpm-approval:
	$(PYTHON) tools/sign/tpm_approval.py build --kconfig $(SYSTEM_KCONFIG) --elf $(KERNEL_ELF) \
	    $(if $(TPM_LOADERS_ALL),$(addprefix --loader ,$(TPM_LOADERS_ALL)),--no-loader) \
	    --approval '$(TPM_APPROVAL)' --request $(OUT_BUILD)/tpm-approval -o $(OUT_BUILD)/KERN_A.TPL
	@mdel -i $(SYSTEM_VOLUME) ::KERN_A.TPL 2>/dev/null || :
	@if [ -f $(OUT_BUILD)/KERN_A.TPL ]; then mcopy -o -i $(SYSTEM_VOLUME) $(OUT_BUILD)/KERN_A.TPL ::KERN_A.TPL; fi

# The recovery slot of the volume (tools/sign/recovery_slot.py): a build that enforces signatures writes it or stops, as
# no update key could be retired on its machine. RECOVERY_KERNEL=<file> brings a recovery kernel, with <file>.sig from
# `make sign-recovery`; a development image signs with the TEST key. $(call recovery_slot,<config>,<kernel>,<medium>)
RECOVERY_KERNEL ?=
recovery_slot = $(PYTHON) tools/sign/recovery_slot.py --kconfig $(1) --kernel $(2) --medium $(3) \
	    --pub "$(or $(PROD_PUBKEY_PATH),tools/keys/prod_pub.bin)" --request $(OUT_BUILD)/recovery-to-sign.bin --recovery '$(RECOVERY_KERNEL)'
# The kernel as a loader reads it from a slot. QEMU's -kernel reads none, so there the slot holds what KERN_A.BIN does: a stand-in.
RECOVERY_FLAT_riscv64 = $(OUT_BUILD)/kernel-riscv64.bin
RECOVERY_FLAT = $(if $(filter y,$(call QEMU_CONFIG,X86_BOOT_EFI)),$(X86_EFI_PAYLOAD),$(if $(SECBOOT_SUFFIX),$(OUT_BUILD)/KERN_R.BIN,$(or $(RECOVERY_FLAT_$(KCONFIG_ISA)),$(KERNEL_IMAGE))))
.PHONY: recovery-slot
recovery-slot: $(filter %/KERN_R.BIN,$(RECOVERY_FLAT))
	$(if $(filter $(RECOVERY_FLAT_riscv64),$(RECOVERY_FLAT)),riscv64-unknown-elf-objcopy -O binary $(KERNEL_ELF) $(RECOVERY_FLAT))
	@$(call recovery_slot,$(SYSTEM_KCONFIG),$(RECOVERY_FLAT),$(SYSTEM_VOLUME))

# The signed set of the volume's own system, so that slot A starts with a known epoch (tools/sign/delivered_set.py).
# SYSTEM_SET=<file> brings one of `make sign-update`; a development image signs with the TEST key, at SYSTEM_EPOCH.
SYSTEM_SET ?=
SYSTEM_EPOCH ?= 1
.PHONY: system-set
system-set:
	@$(PYTHON) tools/sign/delivered_set.py --kconfig $(SYSTEM_KCONFIG) --kernel $(RECOVERY_FLAT) --medium $(SYSTEM_VOLUME) \
	    --pub "$(or $(PROD_PUBKEY_PATH),tools/keys/prod_pub.bin)" --request $(OUT_BUILD)/system-to-sign --epoch $(SYSTEM_EPOCH) --set '$(SYSTEM_SET)'

# The disk a UEFI machine boots: one GPT, whose EFI system partition is the system volume with the application on it.
# The kernel mounts the partition its loader was read from and no other, so the files it needs have to be there.
.PHONY: efi-disk
efi-disk: $(if $(PKG_VOLUME_ON),pkg-volume)
	cp $(SYSTEM_VOLUME) $(X86_EFI_DISK).vol
	mmd -i $(X86_EFI_DISK).vol ::EFI ::EFI/BOOT
	mcopy -i $(X86_EFI_DISK).vol $(X86_EFI_IMG) ::EFI/BOOT/BOOTX64.EFI || \
	    { echo "[EFI] BOOTX64.EFI does not fit on $(SYSTEM_VOLUME) (X86_SYS_KIB, mk/system.mk)" >&2; exit 1; }
	python3 tools/image/make_parted_disk.py --gpt --esp $(X86_EFI_SECOND) $(PKG_VOLUME_ARGS) $(X86_EFI_DISK).vol $(X86_EFI_DISK)

# A USB image a person starts recovery from on a UEFI machine, for `dd` onto a stick: the volume of `make build` with the
# recovery slot alone, and the signed set it repairs the machine's own disk with (tools/sign/repair_set.py; REPAIR_SET=<file>
# brings one). Its GUIDs come from its content, so they are not those of the machine's disk. KEY_RECORDS=<file> brings the
# records of the update key changes so far, the newest KEYSET.A of a machine: one that counts more of them refuses the medium.
RECOVERY_MEDIUM := $(OUT_BUILD)/recovery-medium.img
REPAIR_SET ?=
KEY_RECORDS ?=
.PHONY: recovery-medium
recovery-medium:
	@$(if $(filter y,$(call QEMU_CONFIG,X86_BOOT_EFI)),:,echo "[RECOVERY] a recovery medium needs the kernel's own EFI application that knows its slot (X86_BOOT_EFI)" >&2; exit 1)
	cp $(SYSTEM_VOLUME) $(RECOVERY_MEDIUM).vol
	@$(call recovery_slot,$(SYSTEM_KCONFIG),$(X86_EFI_PAYLOAD),$(RECOVERY_MEDIUM).vol) --starts \
	    --records '$(KEY_RECORDS)' --root "$(or $(ROOT_PUBKEY_PATH),tools/keys/root_pub.bin)" --module '$(MODULE_PUBKEY_PATH)'
	mmd -i $(RECOVERY_MEDIUM).vol ::EFI ::EFI/BOOT
	mcopy -i $(RECOVERY_MEDIUM).vol $(X86_EFI_IMG) ::EFI/BOOT/BOOTX64.EFI
	@$(PYTHON) tools/sign/repair_set.py --kconfig $(SYSTEM_KCONFIG) --kernel $(X86_EFI_PAYLOAD) --loader $(X86_EFI_IMG) --medium $(RECOVERY_MEDIUM).vol \
	    --epoch $(SYSTEM_EPOCH) --set '$(REPAIR_SET)'
	python3 tools/image/make_parted_disk.py --gpt --esp $(RECOVERY_MEDIUM).vol $(RECOVERY_MEDIUM)

# The disk of a system with a package volume (Kconfig PKG_VOLUME) that no firmware boots: the system volume and that one.
.PHONY: system-disk pkg-volume
system-disk: pkg-volume
	python3 tools/image/make_parted_disk.py --gpt $(PKG_VOLUME_ARGS) $(SYSTEM_VOLUME) $(SYSTEM_DISK)

# Empty but for the package source, when there is one: the installer and the kernel make the rest.
pkg-volume:
	$(if $(PKG_SOURCE),mkdir -p $(PKG_VOLUME_IMG).root && cp "$(PKG_SOURCE)" $(PKG_VOLUME_IMG).root/SOURCE.CFG)
	python3 tools/image/mkazvol.py create $(PKG_VOLUME_IMG) --size $(call QEMU_CONFIG,PKG_VOLUME_MIB)M --label packages $(if $(PKG_SOURCE),--root $(PKG_VOLUME_IMG).root)

# The riscv64 kernel of $(QEMU_DEV_KCONFIG): `make build` with a riscv64
# configuration.
kernel-riscv64: $(IMAGE_HASHES) $(KCONFIG_CONFIG) $(QEMU_DEV_KCONFIG)
	$(call kernel_select,$(QEMU_DEV_KCONFIG),$(RISCV64_SELECT),$(QEMU_DEV_KCONFIG:.config=-sel.config)); \
	$(QEMU_DEV_ISA) KCONFIG_CONFIG="$(QEMU_DEV_KCONFIG:.config=-sel.config)" $(call secboot_key_env,$(QEMU_DEV_KCONFIG)) $(BUILDQ_BIN) $(CARGO) build $(CARGO_FLAGS) -p azos_kernel \
		$${isa:+--config "$$isa"} \
		$$args
	$(EMBED_IMAGE_ID) $(RISCV64_KERNEL_ELF)
	@if grep -qsx 'CONFIG_RV_EFI_ENTRY=y' $(QEMU_DEV_KCONFIG:.config=-sel.config); then \
	    mkdir -p $(RV_EFI_ESP)/EFI/BOOT && \
	    CARGO='$(CARGO)' $(BUILDQ_BIN) bash arch/uefi/boot/build_riscv64.sh $(RISCV64_KERNEL_ELF) \
	        $(QEMU_DEV_KCONFIG:.config=-sel.config) $(OUT_TARGET)/efi-riscv64 $(RV_EFI_ESP)/EFI/BOOT/BOOTRISCV64.EFI && \
	    echo "[RISCV64] Built $(RV_EFI_ESP)/EFI/BOOT/BOOTRISCV64.EFI"; \
	fi

# Cargo never deletes an artifact: every feature set leaves another copy of
# every crate in deps/. `prune` drops crates this tree no longer has and build
# variants not among the newest 8 per crate AND older than 7 days
# (tools/build/prune_build.py; PRUNE_ARGS="--dry-run" to only report). Every build
# target runs it; the gate runs it at start.
PRUNE_ARGS ?= --quiet
prune:
	@python3 tools/build/prune_build.py $(PRUNE_ARGS)

# Build kernel with RVV 1.0 support (requires QEMU with -cpu rv64,v=true):
# the development configuration with the vector extension probed (RV_V_PROBE).
build-rvv: $(IMAGE_HASHES) $(QEMU_DEV_KCONFIG)
	$(call kernel_select,$(QEMU_DEV_KCONFIG),CONFIG_RV_V_PROBE=y,$(OUT_BUILD)/qemu-dev-rvv.config); \
	$(QEMU_DEV_ISA) KCONFIG_CONFIG="$(OUT_BUILD)/qemu-dev-rvv.config" $(BUILDQ_BIN) $(CARGO) build $(CARGO_FLAGS) -p azos_kernel $${isa:+--config "$$isa"} $$args
	$(EMBED_IMAGE_ID) $(RISCV64_KERNEL_ELF)
	@$(MAKE) --no-print-directory prune

# Build kernel with the fleet defconfig (HWCLASS_SERVER) and the fleet linker script
# (1022 MiB RAM region for the 256 MiB heap + per-task tables that
# overflow the default 8 MiB linker).  This target is the kernel side of
# the fleet defconfig and runs only on gateway boards with
# >= 1 GiB RAM.  Not part of the default `build` target — opt-in.
build-fleet: $(IMAGE_HASHES_BOARD) $(OUT_BUILD)/disk-board-fleet.img
	$(call require_board_key,FLEET)
	$(call require_prod_key,FLEET)
	$(call check_board_priv_if_given,FLEET)
	$(call require_board_kconfig,FLEET,$(OUT_BUILD)/fleet.config)
	@$(MAKE) defconfig-generic-server-riscv64+board-generic
	$(call kernel_select,.config,board-image,$(OUT_BUILD)/fleet-image.config); \
	TOPOLOGY_PUBKEY_PATH="$(BOARD_TOPOLOGY_KEY)" KCONFIG_CONFIG="$(OUT_BUILD)/fleet-image.config" \
	RUSTFLAGS="$(FLEET_RUSTFLAGS) $$(python3 tools/build/kconfig_to_cargo.py --rustflags .config)" \
	$(BUILDQ_BIN) $(CARGO) build $(CARGO_FLAGS) -p azos_kernel $$args
	$(EMBED_IMAGE_ID) $(RISCV64_KERNEL_ELF)
	riscv64-unknown-elf-objcopy -O binary $(RISCV64_KERNEL_ELF) $(OUT_BUILD)/kernel-fleet.bin
	@$(call recovery_slot,$(OUT_BUILD)/fleet.config,$(OUT_BUILD)/kernel-fleet.bin,$(OUT_BUILD)/disk-board-fleet.img)
	@echo "[FLEET] kernel built, volume $(OUT_BUILD)/disk-board-fleet.img (signed topology) — use a gateway board with >= 1 GiB RAM"
	@$(MAKE) --no-print-directory prune

# Build the minimal hello.elf user-space test binary + GPIO ring-3 driver.
# ── VisionFive 2 targets ──────────────────────────────────────────────────────

# expand config/defconfigs/robot-sbc-riscv64+vf2.config the way `aarch64:` expands its own
# profile, instead of building from whatever the workspace `.config` happens
# to hold. Before this, `vf2:` never read config/defconfigs/robot-sbc-riscv64+vf2.config at all — only
# comments referenced it — so a VF2 image built after `make defconfig-generic-sbc-riscv64-dev`
# (BOARD_QEMU, RAM_SIZE=256) shipped an 8 GiB board's `azos_limits` with
# QEMU's 256 MiB expected-RAM bound, silently.
# The config of each vf2 variant: the profile, the lines the variant adds
# (VF2_EXTRA_<variant>), olddefconfig, and a guard that every one of them survived the
# expansion (a symbol that does not exist, or whose dependency is unmet, is
# dropped silently otherwise). VF2_KCONFIG, the variant of this invocation,
# is defined with BUILD_TYPE.
VF2_VARIANT_CONFIGS := $(OUT_BUILD)/vf2-dev.config $(OUT_BUILD)/vf2-ktest.config $(OUT_BUILD)/vf2-pstore.config
VF2_EXTRA_dev    := CONFIG_BUILD_TYPE_DEV=y
# ktest runs in kernel_main after install_topology: under the profile's
# TOPOLOGY_SOURCE_SIGNED_REQUIRED a board with no working storage would halt
# there, before the first test. The test kernel takes the built-in topology.
# A development build defaults LOCKDEP_HOLD_ENFORCE off (QEMU's timer is host
# wall time); on the board the hold times are real, so the ktest image enforces.
VF2_EXTRA_ktest  := CONFIG_BUILD_TYPE_DEV=y CONFIG_KTEST=y CONFIG_TOPOLOGY_SOURCE_BUILTIN=y CONFIG_LOCKDEP_HOLD_ENFORCE=y
VF2_EXTRA_pstore := CONFIG_BUILD_TYPE_DEV=y CONFIG_PSTORE_SIZE_KB=4
VF2_KCONFIG_DEPS := config/defconfigs/robot-sbc-riscv64+vf2.config \
		$(KCONFIG_FILES)

# What a variant adds is a stamp its config depends on (rewritten only when the
# text changes): a config built before the variant's lines changed is rebuilt,
# not trusted.
.PRECIOUS: $(OUT_BUILD)/vf2-%.extra
$(OUT_BUILD)/vf2-%.extra: FORCE
	@mkdir -p $(OUT_BUILD)
	@[ "$$(cat $@ 2>/dev/null)" = "$(VF2_EXTRA_$*)" ] || printf '%s\n' "$(VF2_EXTRA_$*)" > $@

$(OUT_BUILD)/vf2.config: $(VF2_KCONFIG_DEPS)
	@mkdir -p $(OUT_BUILD)
	cp config/defconfigs/robot-sbc-riscv64+vf2.config $@
	KCONFIG_CONFIG=$@ $(PYTHON) -m olddefconfig
	@grep -q '^CONFIG_BOARD_VF2=y$$' $@ || { echo "[VF2] $@ lost CONFIG_BOARD_VF2"; exit 1; }

$(VF2_VARIANT_CONFIGS): $(OUT_BUILD)/vf2-%.config: $(VF2_KCONFIG_DEPS) $(OUT_BUILD)/vf2-%.extra
	@mkdir -p $(OUT_BUILD)
	cp config/defconfigs/robot-sbc-riscv64+vf2.config $@
	@for l in $(VF2_EXTRA_$*); do echo "$$l" >> $@; done
	KCONFIG_CONFIG=$@ $(PYTHON) -m olddefconfig
	@grep -q '^CONFIG_BOARD_VF2=y$$' $@ || { echo "[VF2] $@ lost CONFIG_BOARD_VF2"; exit 1; }
	@for l in $(VF2_EXTRA_$*); do grep -qx "$$l" $@ || { echo "[VF2] $@ lost $$l"; exit 1; }; done

# The selection a vf2 kernel builds with beyond its config: the board volume's
# image table (BOARD_IMAGE), and the pstore variant's smoke
# (kernel/src/pstore.rs), a test hook.
VF2_SELECT := board-image$(if $(filter pstore,$(VF2_TEST)),$(comma)pstore-smoke)

# Build kernel for VisionFive 2 (JH7110). --target/--features come from the
# expanded profile through tools/build/kconfig_to_cargo.py, as the configured system build does;
# the linker script stays on the command line (RUSTFLAGS + --config), since
# the bridge only derives target/features, never link args.
# `make vf2 BUILD_TYPE=DEV` is the development image (see BUILD_TYPE above).
vf2: $(IMAGE_HASHES_BOARD) $(VF2_KCONFIG) $(VF2_DISK)
	$(call require_board_key,VF2)
	$(call require_prod_key,VF2)
	$(call check_board_priv_if_given,VF2)
	$(call require_board_kconfig,VF2,$(VF2_KCONFIG))
	$(call kernel_select,$(VF2_KCONFIG),$(VF2_SELECT),$(VF2_KCONFIG:.config=-image.config)); \
	TOPOLOGY_PUBKEY_PATH="$(BOARD_TOPOLOGY_KEY)" \
	KCONFIG_CONFIG="$(VF2_KCONFIG:.config=-image.config)" \
	RUSTFLAGS="$(VF2_RUSTFLAGS) $$(python3 tools/build/kconfig_to_cargo.py --rustflags $(VF2_KCONFIG))" \
	$(BUILDQ_BIN) $(CARGO) build --release --target-dir $(VF2_TARGET_DIR) -p azos_kernel $$args \
		--config "build.rustflags=['-C','link-arg=-T$(VF2_LINKER)']"
	$(EMBED_IMAGE_ID) $(VF2_TARGET_DIR)/$(RISCV64_TARGET)/release/kernel
	@mkdir -p $(OUT_BUILD)
	riscv64-unknown-elf-objcopy -O binary \
		$(VF2_TARGET_DIR)/$(RISCV64_TARGET)/release/kernel $(VF2_BIN)
	@$(call recovery_slot,$(VF2_KCONFIG),$(VF2_BIN),$(VF2_DISK))
	@echo "[VF2] Built $(VF2_BIN) and its volume $(VF2_DISK) (signed topology)"
	@ls -lh $(VF2_BIN)

# The recovery slot of a board volume, where its build wrote one, on a card mounted at <dir>. $(call card_recovery,<volume>,<dir>)
card_recovery = { ! mdir -i $(1) ::KERN_R.BIN >/dev/null 2>&1 || mcopy -o -i $(1) ::KERN_R.BIN ::KERN_R.SIG $(2)/; }

# Flash kernel.bin to SD card for VisionFive 2 boot.
# Boot flow: U-Boot SPL → OpenSBI → U-Boot proper → kernel.bin from SD fat32 /boot/
flash-vf2: vf2
	@echo "[VF2] Flashing $(VF2_BIN) to SD card $(VF2_SD)"
	@echo "  Make sure $(VF2_SD)1 is FAT32 and mounted at /mnt/vf2boot (or adjust)"
	@if [ -b "$(VF2_SD)1" ]; then \
		mkdir -p /mnt/vf2boot && \
		mount $(VF2_SD)1 /mnt/vf2boot && \
		cp $(VF2_BIN) /mnt/vf2boot/kernel.bin && \
		$(call card_recovery,$(VF2_DISK),/mnt/vf2boot) && \
		umount /mnt/vf2boot && \
		echo "[VF2] kernel.bin written to $(VF2_SD)1:/kernel.bin"; \
	else \
		echo "[VF2] $(VF2_SD)1 not found — copy $(VF2_BIN) manually to the SD FAT32 partition"; \
	fi

# The farm's runs (tools/dev/farm/README.md): build the development image, stage
# it on the board's TFTP root, power-cycle the board, judge its console. The
# farm check comes first: no board configured on this host is exit 3 before a
# build is spent on it.
FARM := python3 tools/dev/farm/farm.py
FARM_TARGET_DIR := $(OUT_TARGET)/farm
vf2-ktest:
	@$(FARM) check
	$(MAKE) --no-print-directory vf2 BUILD_TYPE=DEV VF2_TEST=ktest VF2_TARGET_DIR=$(FARM_TARGET_DIR)
	$(FARM) run ktest --kernel $(OUT_BUILD)/kernel-vf2-ktest.bin --elf $(FARM_TARGET_DIR)/$(RISCV64_TARGET)/release/kernel

vf2-pstore:
	@$(FARM) check
	$(MAKE) --no-print-directory vf2 BUILD_TYPE=DEV VF2_TEST=pstore VF2_TARGET_DIR=$(FARM_TARGET_DIR)
	$(FARM) run pstore --kernel $(OUT_BUILD)/kernel-vf2-pstore.bin

# Open serial console to VF2 (requires minicom or picocom).
vf2-console:
	@echo "[VF2] Opening $(VF2_SERIAL) at $(VF2_BAUD) baud (Ctrl+A X to exit)"
	picocom -b $(VF2_BAUD) $(VF2_SERIAL) || \
	minicom -b $(VF2_BAUD) -D $(VF2_SERIAL)

# ── SpacemiT K1 (BananaPi BPI-F3) targets ────────────────────────────────────

# same fix as $(VF2_KCONFIG) above, for K1's own profile.
K1_KCONFIG := $(OUT_BUILD)/k1.config

# The fleet profile expanded on its own: `build-fleet` expands it
# into the workspace .config (`defconfig-generic-server-riscv64+board-generic`); its volume's topology is
# emitted from this copy, which the same defconfig yields.
$(OUT_BUILD)/fleet.config: config/defconfigs/generic-server-riscv64+board-generic.config \
		$(KCONFIG_FILES)
	@mkdir -p $(OUT_BUILD)
	cp config/defconfigs/generic-server-riscv64+board-generic.config $@
	KCONFIG_CONFIG=$@ $(PYTHON) -m olddefconfig

$(K1_KCONFIG): config/defconfigs/robot-sbc-riscv64+k1.config \
		$(KCONFIG_FILES)
	@mkdir -p $(OUT_BUILD)
	cp config/defconfigs/robot-sbc-riscv64+k1.config $@
	KCONFIG_CONFIG=$@ $(PYTHON) -m olddefconfig
	@grep -q '^CONFIG_BOARD_K1=y$$' $@ || { echo "[K1] $@ lost CONFIG_BOARD_K1"; exit 1; }

# Build kernel for K1 (RV64GCVB + native RVV 1.0, VLEN=256). Its RV64GCV level
# (BOARD_K1's default) makes RV_V require, and HAS_RVV emits `rvv`.
k1: $(IMAGE_HASHES_BOARD) $(K1_KCONFIG) $(OUT_BUILD)/disk-board-k1.img
	$(call require_board_key,K1)
	$(call require_prod_key,K1)
	$(call check_board_priv_if_given,K1)
	$(call require_board_kconfig,K1,$(K1_KCONFIG))
	$(call kernel_select,$(K1_KCONFIG),board-image,$(K1_KCONFIG:.config=-image.config)); \
	TOPOLOGY_PUBKEY_PATH="$(BOARD_TOPOLOGY_KEY)" \
	KCONFIG_CONFIG="$(K1_KCONFIG:.config=-image.config)" \
	RUSTFLAGS="$(K1_RUSTFLAGS) $$(python3 tools/build/kconfig_to_cargo.py --rustflags $(K1_KCONFIG))" \
	$(BUILDQ_BIN) $(CARGO) build --release -p azos_kernel $$args \
		--config "build.rustflags=['-C','link-arg=-T$(K1_LINKER)']"
	$(EMBED_IMAGE_ID) $(OUT_TARGET)/$(RISCV64_TARGET)/release/kernel
	@mkdir -p $(OUT_BUILD)
	riscv64-unknown-elf-objcopy -O binary \
		$(OUT_TARGET)/$(RISCV64_TARGET)/release/kernel $(K1_BIN)
	@$(call recovery_slot,$(K1_KCONFIG),$(K1_BIN),$(OUT_BUILD)/disk-board-k1.img)
	@echo "[K1] Built $(K1_BIN) and its volume $(OUT_BUILD)/disk-board-k1.img (signed topology)"
	@ls -lh $(K1_BIN)

# Flash kernel.bin to SD card for K1 boot.
# Boot flow: Boot ROM → U-Boot SPL → OpenSBI → U-Boot proper → kernel.bin
# K1 U-Boot expects the kernel at offset 0x200000 in the boot partition.
flash-k1: k1
	@echo "[K1] Flashing $(K1_BIN) to SD card $(K1_SD)"
	@echo "  Make sure $(K1_SD)1 is FAT32 and mounted at /mnt/k1boot (or adjust)"
	@if [ -b "$(K1_SD)1" ]; then \
		mkdir -p /mnt/k1boot && \
		mount $(K1_SD)1 /mnt/k1boot && \
		cp $(K1_BIN) /mnt/k1boot/kernel.bin && \
		$(call card_recovery,$(OUT_BUILD)/disk-board-k1.img,/mnt/k1boot) && \
		umount /mnt/k1boot && \
		echo "[K1] kernel.bin written to $(K1_SD)1:/kernel.bin"; \
	else \
		echo "[K1] $(K1_SD)1 not found — copy $(K1_BIN) manually to the SD FAT32 partition"; \
	fi

# Open serial console to K1 (requires minicom or picocom).
k1-console:
	@echo "[K1] Opening $(K1_SERIAL) at $(K1_BAUD) baud (Ctrl+A X to exit)"
	picocom -b $(K1_BAUD) $(K1_SERIAL) || \
	minicom -b $(K1_BAUD) -D $(K1_SERIAL)

# ── Kconfig targets ─────────────────────────────────────────────────
# kconfiglib and its tools are third_party/kconfiglib (PYTHONPATH, Makefile).

KCONFIG_DEFCONFIG_DIR := config/defconfigs
# The newest interpreter on PATH that can run the tools, whatever installed it.
ifeq ($(origin PYTHON),undefined)
PYTHON := $(shell sh tools/build/pick_python.sh '$(AZOS_OUT)/venv/build/bin/python')
endif

# Colour scheme of `make config` / `menuconfig` / `nconfig`: white text on a
# black background, whatever the terminal's own theme is (every element names
# both colours). The selected row is inverted, the separators are a grey bar,
# and items hidden by a dependency are red. kconfiglib's own `MENUCONFIG_STYLE`
# syntax; an exported MENUCONFIG_STYLE overrides this one (`make config
# MENUCONFIG_STYLE=default` brings back the stock yellow-on-white theme).
MENUCONFIG_STYLE   ?= path=fg:white,bg:black,bold \
                      separator=fg:white,bg:brightblack,bold \
                      list=fg:white,bg:black \
                      selection=fg:black,bg:white,bold \
                      inv-list=fg:red,bg:black \
                      inv-selection=fg:red,bg:white \
                      help=path show-help=list \
                      frame=fg:black,bg:white,bold \
                      body=fg:white,bg:black \
                      edit=fg:black,bg:white jump-edit=edit \
                      text=list

.PHONY: menuconfig config nconfig oldconfig olddefconfig
menuconfig:
	MENUCONFIG_STYLE='$(MENUCONFIG_STYLE)' $(PYTHON) tools/build/kconfig_level.py --menu

config: menuconfig

# kconfiglib has one curses front end, menuconfig (it takes no style argument).
nconfig: menuconfig

oldconfig:
	@[ ! -f $(KCONFIG_CONFIG) ] || $(PYTHON) tools/build/kconfig_level.py $(KCONFIG_CONFIG)
	$(PYTHON) -m oldconfig

olddefconfig:
	@[ ! -f $(KCONFIG_CONFIG) ] || $(PYTHON) tools/build/kconfig_level.py $(KCONFIG_CONFIG)
	@[ ! -f $(KCONFIG_CONFIG) ] || $(PYTHON) tools/build/kconfig_dropped.py $(KCONFIG_CONFIG)
	$(PYTHON) -m olddefconfig
	@$(PYTHON) tools/build/kconfig_level.py --gaps $(KCONFIG_CONFIG)

# A seeded combination of the selected ISA's native gate cell.
.PHONY: randconfig
randconfig:
	$(PYTHON) tools/build/randconfig.py --arch "$(ARCH)" --seed "$(KCONFIG_SEED)" --out "$(KCONFIG_CONFIG)"

# `make defconfig`: two questions, the ISA (the host's by default) and the domain
# (a preset), and a defconfig that builds and boots in QEMU; ARCH= and PRESET=
# answer them. defconfig-<name> stays for boards and advanced combinations.
.PHONY: defconfig
defconfig:
	@name="$$($(PYTHON) tools/build/defconfig_menu.py $(if $(filter command line,$(origin ARCH)),--arch $(ARCH)) $(if $(PRESET),--preset $(PRESET)))" \
	  && $(MAKE) --no-print-directory defconfig-$$name \
	  && $(PYTHON) tools/build/defconfig_menu.py --after "$$name"

# A committed config/defconfigs/NAME.config, else NAME assembled from the
# fragments under config/fragments/ (tools/build/gen_defconfigs.py: the name is
# <preset>-<hwclass>-<arch>[-<build>][+<overlay>...]).
defconfig-%:
	@if [ -f $(KCONFIG_DEFCONFIG_DIR)/$*.config ]; then cp $(KCONFIG_DEFCONFIG_DIR)/$*.config $(KCONFIG_CONFIG); \
	else $(PYTHON) tools/build/gen_defconfigs.py --print '$*' >$(KCONFIG_CONFIG).new && mv $(KCONFIG_CONFIG).new $(KCONFIG_CONFIG); fi
	@$(PYTHON) tools/build/kconfig_dropped.py $(KCONFIG_CONFIG) || { rm -f $(KCONFIG_CONFIG); exit 1; }
	@KCONFIG_CONFIG=$(KCONFIG_CONFIG) $(PYTHON) -m olddefconfig
	@echo "[CONFIG] active = $*"
	@$(PYTHON) tools/build/kconfig_level.py --gaps $(KCONFIG_CONFIG)

# The committed defconfigs, regenerated from their fragments (`make lint`
# checks them with --check).
.PHONY: defconfigs
defconfigs:
	$(PYTHON) tools/build/gen_defconfigs.py

.PHONY: savedefconfig
savedefconfig:
	@mkdir -p $(OUT_BUILD)
	$(PYTHON) -m savedefconfig --out $(OUT_BUILD)/last_saved.config

$(KCONFIG_CONFIG):
	@echo "[CONFIG] no .config — falling back to generic-sbc-riscv64-dev"
	@$(MAKE) defconfig-generic-sbc-riscv64-dev

# The development QEMU kernels' configuration (see `build`): `.config` at
# QEMU_LOG_LEVEL. Re-derived on every make, replaced only when it changed
# (`azos_limits` rebuilds on the file).
QEMU_LOG_LEVEL ?= debug
QEMU_LEVEL_LINE = CONFIG_LOG_LEVEL_$(shell printf '%s' '$(QEMU_LOG_LEVEL)' | tr '[:lower:]' '[:upper:]')=y
$(QEMU_DEV_KCONFIG): $(KCONFIG_CONFIG) FORCE
	@mkdir -p $(dir $@)
	@$(PYTHON) tools/build/kconfig_level.py --check $(KCONFIG_CONFIG)
	@case '$(QEMU_LOG_LEVEL)' in err|warn|info|debug) ;; \
	  *) echo "QEMU_LOG_LEVEL=$(QEMU_LOG_LEVEL): want err, warn, info or debug" >&2; exit 1 ;; esac
	@{ grep -v 'LOG_LEVEL' $(KCONFIG_CONFIG) && echo '$(QEMU_LEVEL_LINE)'; } >$@.new
	@KCONFIG_CONFIG=$@.new $(PYTHON) -m olddefconfig >/dev/null
	@grep -qx '$(QEMU_LEVEL_LINE)' $@.new || { echo "could not set $(QEMU_LEVEL_LINE) in $@" >&2; exit 1; }
	@if cmp -s $@.new $@; then rm -f $@.new; else mv $@.new $@; fi

# What an image is compiled for: its target and the codegen flags of its configuration. The file is rewritten
# only when they change, so another baseline or calling convention rebuilds the images and nothing else in the
# configuration does.
define user_isa_stamp
$(1): $(2) FORCE
	@mkdir -p $$(@D)
	@flags="$(3) $$$$($(PYTHON) tools/build/kconfig_to_cargo.py --user-rustflags $(2))" || exit 1; \
	    printf '%s\n' "$$$$flags" | cmp -s - $$@ || printf '%s\n' "$$$$flags" >$$@
endef
$(eval $(call user_isa_stamp,$(OUT_BUILD)/user-isa.flags,$(RV_USER_KCONFIG),$$(TARGET_RISCV64_USER)))
$(eval $(call user_isa_stamp,$(AARCH64_DIR)/user-isa.flags,$(AARCH64_USER_KCONFIG),$(TARGET_AARCH64)))
$(eval $(call user_isa_stamp,$(X86_64_DIR)/user-isa.flags,$(X86_64_KCONFIG),$(TARGET_X86_64)))
$(RV_USER_ELFS): $(OUT_BUILD)/user-isa.flags
$(AARCH64_USER_ELFS): $(AARCH64_DIR)/user-isa.flags
$(IMAGE_ELF_PATHS_X86_64): $(X86_64_DIR)/user-isa.flags

# The riscv64 user images' configuration when .config selects another ISA
# (`make check ARCH=riscv64`): the shipped default, as the other ISAs'.
$(OUT_BUILD)/riscv64.config: $(RISCV64_USER_DEFCONFIG) $(KCONFIG_FILES)
	@mkdir -p $(dir $@)
	cp $(RISCV64_USER_DEFCONFIG) $@
	KCONFIG_CONFIG=$@ $(PYTHON) -m olddefconfig
	@grep -q '^CONFIG_ARCH_RISCV64=y$$' $@ || { echo "[RISCV64] $@ lost CONFIG_ARCH_RISCV64"; exit 1; }

# An expansion is made from the file its DEFCONFIG names: the .config's
# expansion when it selects the ISA, the shipped default otherwise. make
# compares modification times only, so after the .config changes ISA an
# expansion of the other source would be kept for being newer. The stamp
# holds the name of the source and is rewritten only when it changes.
define config_source_stamp
$(1).src: FORCE
	@mkdir -p $$(dir $$@)
	@printf '%s\n' '$(2)' | cmp -s - $$@ || printf '%s\n' '$(2)' >$$@
endef
$(eval $(call config_source_stamp,$(X86_64_KCONFIG),$(X86_64_DEFCONFIG)))
$(eval $(call config_source_stamp,$(AARCH64_KCONFIG),$(AARCH64_DEFCONFIG)))

.PHONY: x86_64
$(X86_64_KCONFIG): $(X86_64_DEFCONFIG) $(X86_64_KCONFIG).src $(KCONFIG_FILES)
	@mkdir -p $(dir $@)
	cp $(X86_64_DEFCONFIG) $@
	$(if $(KERNEL_LTO),echo "CONFIG_KERNEL_LTO_$(KERNEL_LTO)=y" >> $@)
	KCONFIG_CONFIG=$@ $(PYTHON) -m olddefconfig
	@grep -q '^CONFIG_ARCH_X86_64=y$$' $@ || { echo "[X86_64] $@ lost CONFIG_ARCH_X86_64"; exit 1; }

# Compatibility alias for the gate's kernel-only builds. Remove after one release.
x86_64: kernel-x86_64

# A configuration this make has just expanded may turn on programs the table was not made with: it is made again.
kernel-x86_64: $(X86_64_KCONFIG) $(IMAGE_HASHES_X86_64)
	@[ '$(X86_64_ON)' = '$(x86_64_on)' ] || $(MAKE) --no-print-directory $(IMAGE_HASHES_X86_64)
	$(call kernel_select,$(X86_64_KCONFIG),$(X86_64_SELECT),$(X86_64_KCONFIG:.config=-sel.config)); \
	linker='$(X86_64_LINKER)'; \
	if grep -qsx 'CONFIG_X86_BOOT_EFI=y' $(X86_64_KCONFIG:.config=-sel.config); then linker=arch/x86_64/boot/linker-x86_64-efi.ld; fi; \
	env -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$(X86_64_KCONFIG:.config=-sel.config)" CARGO_TARGET_DIR="$(X86_64_TARGET_DIR)" $(call secboot_key_env,$(X86_64_KCONFIG)) \
	    RUSTFLAGS="-C link-arg=-T$$linker -C relocation-model=static $(X86_64_DALEK) $$(python3 tools/build/kconfig_to_cargo.py --rustflags $(X86_64_KCONFIG))" \
	    $(BUILDQ_BIN) $(CARGO) build --release -p azos_kernel $$args
	@mkdir -p $(OUT_BUILD)
	$(EMBED_IMAGE_ID) $(X86_64_ELF)
	cp $(X86_64_ELF) $(X86_64_IMG)
	@echo "[X86_64] Built $(X86_64_IMG)"
	@if grep -qsx 'CONFIG_X86_BOOT_EFI=y' $(X86_64_KCONFIG:.config=-sel.config); then \
	    feats=x86-efi-stub; if grep -qsx 'CONFIG_X86_EFI_CORRUPT_MAP_CANARY=y' $(X86_64_KCONFIG:.config=-sel.config); then feats=$$feats,x86-efi-corrupt-map-canary; fi; \
	    python3 arch/x86_64/boot/efi_payload.py $(X86_64_IMG) $(X86_EFI_PAYLOAD) && \
	    env -u CARGO_BUILD_RUSTFLAGS RUSTFLAGS='-C debuginfo=0 -C link-arg=/fixed:no' AZOS_EFI_PAYLOAD='$(abspath $(X86_EFI_PAYLOAD))' \
	        CARGO_TARGET_DIR='$(X86_EFI_TARGET_DIR)' $(BUILDQ_BIN) $(CARGO) build --release \
	        -p azos_arch_x86_64 --bin azos-efi --features "$$feats" --target x86_64-unknown-uefi && \
	    cp $(X86_EFI_TARGET_DIR)/x86_64-unknown-uefi/release/azos-efi.efi $(X86_EFI_IMG) && \
	    mkdir -p $(X86_EFI_ESP)/EFI/BOOT && \
	    cp $(X86_EFI_IMG) $(X86_EFI_ESP)/EFI/BOOT/BOOTX64.EFI; \
	fi

# Ignore numbered iCloud copies, which Make splits at spaces. This is
# inlined so a board Kconfig rule
# defined earlier in this file (`$(VF2_KCONFIG)`/`$(K1_KCONFIG)`) does not
# depend on a `:=` assignment that has not been parsed yet.
$(AARCH64_KCONFIG): $(AARCH64_DEFCONFIG) $(AARCH64_KCONFIG).src \
		$(KCONFIG_FILES)
	@mkdir -p $(dir $@)
	cp $(AARCH64_DEFCONFIG) $@
	$(if $(KERNEL_LTO),echo "CONFIG_KERNEL_LTO_$(KERNEL_LTO)=y" >> $@)
	$(if $(AARCH64_PG_SUFFIX),echo "CONFIG_AARCH64_PAGE_$(subst -,,$(subst k,K,$(AARCH64_PG_SUFFIX)))=y" >> $@)
	KCONFIG_CONFIG=$@ $(PYTHON) -m olddefconfig
	@grep -q '^CONFIG_ARCH_AARCH64=y$$' $@ || { echo "[AARCH64] $@ lost CONFIG_ARCH_AARCH64"; exit 1; }
	@grep -q '^CONFIG_PAGE_SHIFT=$(if $(filter 16384,$(AARCH64_PAGE_SIZE)),14,$(if $(filter 65536,$(AARCH64_PAGE_SIZE)),16,12))$$' $@ \
		|| { echo "[AARCH64] $@ does not carry the $(AARCH64_PAGE_SIZE)-byte granule"; exit 1; }

# --target and --features come from the expanded profile through
# tools/build/kconfig_to_cargo.py, as `make build-fleet` does; the rule above has
# already checked CONFIG_ARCH_AARCH64=y, which that script maps to
# $(AARCH64_TARGET), so $(AARCH64_ELF) is the file cargo writes.
#
# `env -u CARGO_BUILD_RUSTFLAGS` and an explicit RUSTFLAGS: an environment
# RUSTFLAGS — even an empty one — overrides `build.rustflags`, so the script is
# passed here rather than through `--config`, where a stray variable in the
# caller's shell would silently drop it.
kernel-aarch64: $(AARCH64_KCONFIG) $(IMAGE_HASHES_AARCH64)
	$(call kernel_select,$(AARCH64_KCONFIG),$(AARCH64_SELECT),$(AARCH64_KCONFIG:.config=-sel.config)); \
	if grep -q '^CONFIG_HYP_MONITOR=y' "$(AARCH64_KCONFIG:.config=-sel.config)"; then \
	    KCONFIG_CONFIG="$(AARCH64_KCONFIG:.config=-sel.config)" AZOS_OUT="$(AZOS_OUT)" bash tools/build/hyp_mon.sh aarch64 "$(OUT_BUILD)/aarch64/hyp-mon.bin" || exit 1; \
	fi; \
	env -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$(AARCH64_KCONFIG:.config=-sel.config)" $(AARCH64_KTARGET_ENV) $(call secboot_key_env,$(AARCH64_KCONFIG)) \
	    RUSTFLAGS="-C link-arg=-T$(AARCH64_LINKER) $$(python3 tools/build/kconfig_to_cargo.py --rustflags $(AARCH64_KCONFIG))" \
	    $(BUILDQ_BIN) $(CARGO) build --release -p azos_kernel $$args
	@mkdir -p $(OUT_BUILD)
	$(PYTHON) tools/lint/a53_843419.py $(AARCH64_ELF)
	@! grep -qsx 'CONFIG_A64_ERRATUM_835769=y' $(AARCH64_KCONFIG:.config=-sel.config) || $(PYTHON) tools/lint/a53_835769.py $(AARCH64_ELF)
	$(EMBED_IMAGE_ID) $(AARCH64_ELF)
	"$(AARCH64_OBJCOPY)" -O binary $(AARCH64_ELF) $(AARCH64_IMG)
	@echo "[AARCH64] Built $(AARCH64_IMG)"
	@if grep -qsx 'CONFIG_A64_EFI_ENTRY=y' $(AARCH64_KCONFIG:.config=-sel.config); then \
	    feats=aarch64-app; \
	    ! grep -qx 'CONFIG_KASLR_PHYSICAL=y' $(AARCH64_KCONFIG:.config=-sel.config) || feats="$$feats,place-random"; \
	    ! grep -qx 'CONFIG_KASLR_REQUIRE=y' $(AARCH64_KCONFIG:.config=-sel.config) || feats="$$feats,seed-required"; \
	    python3 arch/uefi/boot/payload_digest.py $(AARCH64_IMG) && \
	    env -u CARGO_BUILD_RUSTFLAGS RUSTFLAGS='-C debuginfo=0 -C link-arg=/fixed:no' AZOS_EFI_PAYLOAD='$(abspath $(AARCH64_IMG))' \
	        CARGO_TARGET_DIR='$(A64_EFI_TARGET_DIR)' $(BUILDQ_BIN) $(CARGO) build --release \
	        -p azos_uefi --bin azos-efi-aarch64 --features "$$feats" --target aarch64-unknown-uefi && \
	    cp $(A64_EFI_TARGET_DIR)/aarch64-unknown-uefi/release/azos-efi-aarch64.efi $(A64_EFI_IMG) && \
	    mkdir -p $(A64_EFI_ESP)/EFI/BOOT && cp $(A64_EFI_IMG) $(A64_EFI_ESP)/EFI/BOOT/BOOTAA64.EFI && \
	    echo "[AARCH64] Built $(A64_EFI_IMG)"; \
	fi
	@$(MAKE) --no-print-directory prune

# ── Raspberry Pi 5 (aarch64) ───────────────────────────────────────
# `make defconfig-robot-sbc-aarch64+rpi5` selects the board in .config. `make rpi5` expands the
# same profile into build/rpi5.config, builds the aarch64 kernel from it and
# writes the flat Image the Pi firmware loads, build/rpi5/kernel8.img: copy it
# to the SD card's FAT boot partition next to config.txt and the BCM2712 DTB, with the KERN_R.BIN and KERN_R.SIG beside it.
# The firmware always loads that one file: put the same image there as KERN_A.BIN and `azos.slot=a` in cmdline.txt,
# or a build that is not a development one does not know its slot (Documentation/update.md, "The slot that ran").
# Nothing here writes a card, so the boot partition is not named: on a GPT card, `azos.part=<GUID of that partition>` in
# cmdline.txt names it (Documentation/storage.md, "The boot partition").
# Every board fact comes from that DTB at boot, so the image holds none. Like
# every board target it needs the fleet's public key (TOPOLOGY_PUBKEY_PATH)
# and refuses the test key; the check runs first, before any user image is
# built.
#
# `make rpi5 BUILD_TYPE=DEV` is the bring-up image, build/rpi5-dev/kernel8.img
# from build/rpi5-dev.config: BUILD_TYPE_DEV (secure boot off, the TEST key
# allowed) and the built-in topology, since the Pi 5 has no storage driver
# yet and a release image halts at the signed boot slots it cannot read; and
# info-level console lines, the boot steps a board check reads.
RPI5_SUFFIX  := $(if $(BOARD_DEV),-dev)
RPI5_EXTRA   := $(if $(BOARD_DEV),CONFIG_BUILD_TYPE_DEV=y CONFIG_TOPOLOGY_SOURCE_BUILTIN=y CONFIG_LOG_LEVEL_INFO=y)
RPI5_KCONFIG := $(OUT_BUILD)/rpi5$(RPI5_SUFFIX).config
RPI5_IMG     := $(OUT_BUILD)/rpi5$(RPI5_SUFFIX)/kernel8.img
.PHONY: rpi5 rpi5-key rpi5-image
# The variant's lines as a stamp, as for the vf2 variants: a config expanded
# before they changed is rebuilt.
.PRECIOUS: $(OUT_BUILD)/rpi5$(RPI5_SUFFIX).extra
$(OUT_BUILD)/rpi5$(RPI5_SUFFIX).extra: FORCE
	@mkdir -p $(OUT_BUILD)
	@[ "$$(cat $@ 2>/dev/null)" = "$(RPI5_EXTRA)" ] || printf '%s\n' "$(RPI5_EXTRA)" > $@
$(RPI5_KCONFIG): config/defconfigs/robot-sbc-aarch64+rpi5.config $(OUT_BUILD)/rpi5$(RPI5_SUFFIX).extra \
		$(KCONFIG_FILES)
	@mkdir -p $(OUT_BUILD)
	cp config/defconfigs/robot-sbc-aarch64+rpi5.config $@
	@for l in $(RPI5_EXTRA); do echo "$$l" >> $@; done
	KCONFIG_CONFIG=$@ $(PYTHON) -m olddefconfig
	@grep -q '^CONFIG_BOARD_RPI5=y$$' $@ || { echo "[RPI5] $@ lost CONFIG_BOARD_RPI5"; exit 1; }
	@for l in $(RPI5_EXTRA); do grep -qx "$$l" $@ || { echo "[RPI5] $@ lost $$l"; exit 1; }; done

rpi5-key:
	$(call require_board_key,RPI5)
	$(call require_prod_key,RPI5)

# The board's programs, their image table and the kernel that binds it are built from the board's configuration in an
# out dir of their own: the shared one holds the programs of the .config, or QEMU's.
RPI5_OUT := $(AZOS_OUT)/rpi5$(RPI5_SUFFIX)
rpi5: rpi5-key $(RPI5_KCONFIG)
	@$(MAKE) --no-print-directory rpi5-image AZOS_OUT="$(RPI5_OUT)" KCONFIG_CONFIG="$(RPI5_KCONFIG)" \
	    AARCH64_USER_KCONFIG="$(RPI5_KCONFIG)" IMAGE_NAMED_KEY=1 TOPOLOGY_PUBKEY_PATH="$(BOARD_TOPOLOGY_KEY)" RPI5_IMG="$(RPI5_IMG)"

rpi5-image: $(IMAGE_HASHES_AARCH64)
	@grep -qx 'CONFIG_BOARD_RPI5=y' "$(KCONFIG_CONFIG)" || { echo "[RPI5] $(KCONFIG_CONFIG) is not the board's: run make rpi5"; exit 1; }
	TOPOLOGY_PUBKEY_PATH="$(BOARD_TOPOLOGY_KEY)" env -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$(KCONFIG_CONFIG)" $(AARCH64_KTARGET_ENV) \
	    RUSTFLAGS="-C link-arg=-T$(AARCH64_LINKER) $$(python3 tools/build/kconfig_to_cargo.py --rustflags $(KCONFIG_CONFIG))" \
	    $(BUILDQ_BIN) $(CARGO) build --release -p azos_kernel \
	    $$(python3 tools/build/kconfig_to_cargo.py $(KCONFIG_CONFIG) | tr -s ' ')
	@mkdir -p $(dir $(RPI5_IMG))
	$(PYTHON) tools/lint/a53_843419.py $(AARCH64_ELF)
	$(EMBED_IMAGE_ID) $(AARCH64_ELF)
	"$(AARCH64_OBJCOPY)" -O binary $(AARCH64_ELF) $(RPI5_IMG)
	@$(call recovery_slot,$(KCONFIG_CONFIG),$(RPI5_IMG),$(patsubst %/,%,$(dir $(RPI5_IMG))))
	@echo "[RPI5] Built $(RPI5_IMG)"

# ── AzOS-micro: the MCU kernel (strategic plan, phase 8) ─────────────────────
#
# A separate kernel (micro/, its own workspace): riscv32imac, M-mode, PMP
# region domains. It is built from the same Kconfig (config/kernel/Kconfig.micro,
# config/defconfigs/generic-embedded-riscv64-dev+board-generic+micro.config), reads a signed topology in the main
# kernel's format, and shares the pure crates of the main kernel. Nothing
# here touches the main kernel's build or its .config.
#
#   make micro-config     build/micro.config from config/defconfigs/generic-embedded-riscv64-dev+board-generic+micro.config
#   make micro-topology   build/micro/topology/{CAPS.TOM,CAPS.SIG,SCHED.TOM}
#   make micro-check      type-check the image (no link)
#   make micro            build/micro/azos-micro.elf
#   make micro-test       the host suite (tests/host/micro-tests)
#   make micro-qemu       run the image on QEMU virt rv32 (PMP on)
#
# The image verifies its topology against the TEST key (cargo feature
# dev-key) in a BUILD_TYPE_DEV configuration built for QEMU's rv32 virt only:
# MICRO_BOARD=qemu, the default and the one `micro-qemu` runs. For any other
# MICRO_BOARD the fleet key is TOPOLOGY_PUBKEY_PATH and MICRO_PRIV the
# matching private key, both named, and the test key is refused. The rv32 target is built from source (`-Zbuild-std`, cargo
# config in micro/.cargo), so no rustup target is needed.
MICRO_CONFIG   := $(OUT_BUILD)/micro.config
MICRO_TOPO_DIR := $(OUT_BUILD)/micro/topology
MICRO_ELF      := $(OUT_BUILD)/micro/azos-micro.elf
MICRO_BOARD    ?= qemu
MICRO_QEMU_DEV  = $(if $(filter qemu,$(MICRO_BOARD)),$(shell grep -qsx 'CONFIG_BUILD_TYPE_DEV=y' '$(MICRO_CONFIG)' && echo y))
MICRO_FEATURES ?= $(if $(call image_test_key,$(MICRO_CONFIG),,$(MICRO_QEMU_DEV)),dev-key)
MICRO_PRIV     ?= $(if $(MICRO_QEMU_DEV),$(TEST_PRIV_KEY))
MICRO_ENV       = KCONFIG_CONFIG="$(abspath $(MICRO_CONFIG))" MICRO_TOPOLOGY_DIR="$(abspath $(MICRO_TOPO_DIR))"

.PHONY: micro-config micro-topology micro-check libsys-rv32-check micro micro-test micro-qemu
micro-config: $(MICRO_CONFIG)
# Every Kconfig file: a symbol added to any of them (config/limits/Kconfig.limits) must reach
# micro.config, or azos_limits refuses the stale file in micro-tests.
$(MICRO_CONFIG): config/defconfigs/generic-embedded-riscv64-dev+board-generic+micro.config $(KCONFIG_FILES)
	@mkdir -p $(@D)
	cp config/defconfigs/generic-embedded-riscv64-dev+board-generic+micro.config $@
	KCONFIG_CONFIG="$@" $(PYTHON) -m olddefconfig
	@echo "[CONFIG] micro = config/defconfigs/generic-embedded-riscv64-dev+board-generic+micro.config"

micro-topology: $(MICRO_TOPO_DIR)/CAPS.SIG
$(MICRO_TOPO_DIR)/CAPS.SIG: micro/topology/CAPS.in micro/topology/SCHED.TOM tools/build/micro_topology.py tools/sign/gen_config_sig.py $(MICRO_PRIV) | $(MICRO_CONFIG)
	$(call require_named_priv,MICRO,$(MICRO_PRIV),$(MICRO_QEMU_DEV),MICRO_PRIV)
	python3 tools/build/micro_topology.py $(MICRO_TOPO_DIR) --priv $(MICRO_PRIV)

micro-check: $(MICRO_CONFIG) $(MICRO_TOPO_DIR)/CAPS.SIG
	cd micro && CARGO_TARGET_DIR="$(OUT_TGT)/micro" $(MICRO_ENV) $(CARGO) check --release --features "$(MICRO_FEATURES)" --lib --bins

# The typed libsys API on riscv32: the same caps/domain/mem/sched/time
# modules as on the 64-bit ISAs, over the rv32 word layer (crates/core/libsys/src/rv32.rs).
libsys-rv32-check: $(MICRO_CONFIG)
	cd micro && CARGO_TARGET_DIR="$(OUT_TGT)/micro" $(MICRO_ENV) $(CARGO) check --release -p azos_libsys

micro: $(MICRO_ELF)
# Cargo decides whether the image is stale: it links crates from all over the
# tree (azos_topology and what it reaches), and a list of them here would let
# an ELF built before a change in one of them pass for a fresh build.
$(MICRO_ELF): $(MICRO_CONFIG) $(MICRO_TOPO_DIR)/CAPS.SIG FORCE
	cd micro && CARGO_TARGET_DIR="$(OUT_TGT)/micro" $(MICRO_ENV) $(BUILDQ_BIN) $(CARGO) build --release --features "$(MICRO_FEATURES)" --bin azos_micro
	@mkdir -p $(@D)
	cp $(OUT_TGT)/micro/riscv32imac-unknown-none-elf/release/azos_micro $@
	@echo "[MICRO] $@ ($$(wc -c < $@) bytes)"

micro-test: $(MICRO_CONFIG)
	cd tests/host/micro-tests && CARGO_TARGET_DIR="$(OUT_TGT)/tests/host/micro-tests" $(MICRO_ENV) $(CARGO) test --release

micro-qemu: $(MICRO_ELF)
	qemu-system-riscv32 -machine virt -cpu rv32 -bios none -nographic -serial mon:stdio -kernel $(MICRO_ELF)

