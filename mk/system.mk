# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# The configured system: the selection of ring-3 images and the system volume
# `make build` and `make qemu` use, one per ISA.
# Included by the top-level Makefile; the order of the includes there is part of the contract.

# The images the .config enables (USER_ON, mk/vars.mk) and those the digest
# tables bind (TABLE_ON), written only when one of the two selections changes,
# so the tables and the volumes follow Kconfig and not only the ELFs' timestamps.
$(USER_ON_STAMP): FORCE
	@mkdir -p $(OUT_BUILD)
	@printf '%s\n' "$(foreach e,$(IMAGE_ELFS_ON),$(firstword $(subst =, ,$(e))))" "$(foreach e,$(IMAGE_ELFS_BOUND),$(firstword $(subst =, ,$(e))))" > $@.tmp \
	  && { cmp -s $@.tmp $@ && rm -f $@.tmp || mv -f $@.tmp $@; }

$(USER_ON_STAMP_X86_64): FORCE
	@mkdir -p $(@D)
	@printf '%s\n' "$(foreach e,$(IMAGE_ELFS_X86_64_BOUND),$(firstword $(subst =, ,$(e))))" > $@.tmp \
	  && { cmp -s $@.tmp $@ && rm -f $@.tmp || mv -f $@.tmp $@; }

$(VOLUME_ON_STAMP_X86_64): $(X86_64_KCONFIG) FORCE
	@mkdir -p $(@D)
	@printf '%s\n' '$(x86_64_volume_on)' > $@.tmp; cmp -s $@.tmp $@ || mv -f $@.tmp $@

# Kconfig SYSIMAGE_STATIC: those programs keep the static, LTO link.
# COMPMGR.ELF always (tools/build/sysimage_link.py ALWAYS_STATIC): recovery runs without the image.
SYSIMG_STATIC_NAMES := COMPMGR.ELF $(subst $(comma), ,$(subst ",,$(shell sed -n 's/^CONFIG_SYSIMAGE_STATIC=//p' '$(KCONFIG_CONFIG)' 2>/dev/null)))
sysimg_static_paths = $(foreach e,$(1),$(if $(filter $(firstword $(subst =, ,$(e))),$(SYSIMG_STATIC_NAMES)),$(lastword $(subst =, ,$(e)))))
SYSIMG_STATIC_PATHS := $(call sysimg_static_paths,$(IMAGE_ELFS) $(IMAGE_ELFS_AARCH64) $(IMAGE_ELFS_X86_64))
ifneq ($(SYSIMG_STATIC_PATHS),)
$(SYSIMG_STATIC_PATHS): SYSIMG_CLIENT :=
endif

# The ring-3 link mode (Kconfig SHARED_SYSIMAGE), rewritten only when it changes.
$(SYSIMG_MODE): FORCE
	@mkdir -p $(OUT_BUILD)
	@printf '%s\n' '$(SYSIMG_MODE_WORD)' > $@.tmp \
	  && { cmp -s $@.tmp $@ && rm -f $@.tmp || mv -f $@.tmp $@; }

# A system volume carries exactly the images of its selection (SYS_ELFS) and
# the data files its kernel reads. The scenario volumes of the gate
# (mk/images.mk) carry fixed sets for their rows and are not built from this.
# BEHAVIOR.MBL and POLICY.* are the ML service's model files; they are copied
# whatever the selection, as the kernel's behavior task looks for them.
# SYS_KIB is the FAT32 volume's size; the TAIL_SECTORS (mk/vars.mk) after it are the reserved tail.
SYS_KIB := 32768
# A recipe line of its own: make runs every line of a define that has a `+` line, under `make -n` too.
define system_board_models
	$(if $(system_on_qemu),,$(call require_board_priv,DISK))
	$(if $(system_on_qemu),,+@$(MAKE) --no-print-directory $(BOARD_DIR)/behavior.mbl $(BOARD_DIR)/policy.sig)
endef
define system_volume_recipe
	@mkdir -p $(OUT_BUILD)
	dd if=/dev/zero of=$@ bs=1024 count=$(SYS_KIB)
	dd if=/dev/zero of=$@ bs=512 count=$(TAIL_SECTORS) seek=$$((2 * $(SYS_KIB))) conv=notrunc
	mkfs.fat -F 32 -n "ROBTOS" $@ $(SYS_KIB)
	$(volume_notices)
	@$(PYTHON) tools/lint/spdx_headers.py --image-notices $@.notice.txt $@.crates.txt \
	    $(foreach e,$(SYS_ELFS),$(firstword $(subst =, ,$(e))))
	mcopy -o -i $@ $@.notice.txt ::NOTICE.TXT
	mcopy -o -i $@ $@.crates.txt ::THIRDPTY.TXT
	@printf "Hello from AzOS FAT32!\n" > $@.tmp_hello.txt
	@printf "$(SYS_INI)autorun=\n" > $@.tmp_config.ini
	@printf "format=1\nfactory=1\nactive_slot=a\nboot_count=0\nlast_good=a\nfw_version_a=0\nfw_version_b=0\n" > $@.tmp_bootmeta
	mcopy -i $@ $@.tmp_hello.txt ::HELLO.TXT
	$(if $(filter PKGD PKG,$(USER_ON)),mmd -i $@ ::PKG)
	$(if $(filter AUDREF,$(USER_ON)),mmd -i $@ ::AUDIT)
	$(if $(filter LOGD,$(USER_ON)),mmd -i $@ ::LOG)
	$(foreach e,$(SYS_ELFS),mcopy -i $@ $(lastword $(subst =, ,$(e))) ::$(firstword $(subst =, ,$(e)));)
	$(if $(SYS_SYSIMG),mcopy -i $@ $(SYS_SYSIMG) ::SYSIMG.ELF)
	$(if $(SYS_SYSIMG),if [ -f $(call std_image,$(SYS_SYSIMG)) ]; then mcopy -i $@ $(call std_image,$(SYS_SYSIMG)) ::STDIMG.ELF; fi)
	mcopy -i $@ $(system_models)/behavior.mbl ::BEHAVIOR.MBL
	mcopy -i $@ $(OUT_BUILD)/policy.gguf ::POLICY.GGF
	mcopy -i $@ $(system_models)/policy.sig ::POLICY.SIG
	$(call provision_and_sign_config,$@.tmp_config.ini,$@.tmp_config.sig,$(if $(system_on_qemu),,$(BOARD_SIGN_PRIV)),$(SYSTEM_KCONFIG_$(SYS_ISA)))
	mcopy -i $@ $@.tmp_config.ini ::CONFIG.INI
	mcopy -i $@ $@.tmp_config.sig ::CONFIG.SIG
	$(if $(call topo_signed,$(SYSTEM_KCONFIG_$(SYS_ISA))),$(call topo_bind,$(SYS_ISA),$(SYSTEM_KCONFIG_$(SYS_ISA)),$(SYSTEM_SELECT_$(SYS_ISA)),$(OUT_BUILD)/topo/sys-$(SYS_ISA),$@,$(if $(system_on_qemu),$(TOPO_PRIV),$(BOARD_SIGN_PRIV))))
	mcopy -i $@ $@.tmp_bootmeta ::BOOTMETA
	@rm -f $@.tmp_hello.txt $@.tmp_config.ini $@.tmp_config.sig $@.tmp_bootmeta
	@echo "[DISK] $(SYS_ISA) FAT32 image: $@ ($(words $(SYS_ELFS)) ring-3 images from $(KCONFIG_CONFIG))"
endef

SYSTEM_VOLUME_BASE_riscv64 = $(OUT_BUILD)/disk-system.img
SYSTEM_VOLUME_BASE_aarch64 = $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-system.img
SYSTEM_VOLUME_BASE_x86_64  = $(OUT_BUILD)/disk-x86_64-system.img

SYSTEM_DATA = $(OUT_BUILD)/policy.gguf $(OUT_BUILD)/policy.sig $(OUT_BUILD)/behavior.mbl \
              $(TEST_PRIV_KEY) $(CONFIG_SIG_TOOLS) $(USER_ON_STAMP) $(VOLUME_NOTICES)

# A configuration that halts without the signed topology (Kconfig TOPOLOGY_SOURCE_SIGNED_REQUIRED: a board, or QEMU from
# Separation up) gets its system volume with the set its kernel builds in, bound to the volume's device. The kernel
# selection is the one `make build` uses for that ISA.
# The TEST key signs for an emulated board alone (tools/sign/gen_config_sig.py refuses it for another): on QEMU the set is
# signed with TOPO_PRIV; the set, CONFIG.INI and the model files of any other machine with TOPOLOGY_PRIVKEY_PATH, the
# private half of TOPOLOGY_PUBKEY_PATH, and without that key the volume is not made.
SYSTEM_SELECT_riscv64 = $(RISCV64_SELECT)
SYSTEM_SELECT_aarch64 = $(AARCH64_SELECT)
SYSTEM_SELECT_x86_64  = $(X86_64_SELECT)
topo_required = $(shell grep -qsx 'CONFIG_TOPOLOGY_SOURCE_SIGNED_REQUIRED=y' '$(1)' && echo y)
# Packages are admitted against a signed topology only, so a development image with a package volume carries the set too:
# it names the TEST key as a signer. A release for QEMU carries none, as its kernel takes nothing the TEST key signed.
topo_packages = $(shell for o in PKG_VOLUME BUILD_TYPE_DEV BOARD_QEMU TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN; do grep -qsx "CONFIG_$$o=y" '$(1)' || exit 0; done; echo y)
topo_signed = $(or $(call topo_required,$(1)),$(call topo_packages,$(1)))
system_on_qemu = $(shell grep -qsx 'CONFIG_BOARD_QEMU=y' '$(SYSTEM_KCONFIG_$(SYS_ISA))' && echo y)
system_models = $(if $(system_on_qemu),$(OUT_BUILD),$(BOARD_DIR))
system_topo_deps = $(SYSTEM_KCONFIG_$(1)) $(BOARD_PRIV_STAMP) $(if $(call topo_signed,$(SYSTEM_KCONFIG_$(1))),$(call topo_image_hashes,$(1)) $(TOPO_EMIT_DEPS) $(TOPO_PRIV))

$(SYSTEM_VOLUME_BASE_riscv64): SYS_ISA := riscv64
$(SYSTEM_VOLUME_BASE_riscv64): SYS_INI := $(DISK_INI_riscv64)
$(SYSTEM_VOLUME_BASE_riscv64): SYS_ELFS = $(IMAGE_ELFS_ON)
$(SYSTEM_VOLUME_BASE_riscv64): SYS_SYSIMG = $(if $(SYSIMG_ON),$(SYSIMG_ELF))
$(SYSTEM_VOLUME_BASE_riscv64): $(IMAGE_ELF_PATHS_ON) $(SYSTEM_DATA) $(call system_topo_deps,riscv64) $(if $(SYSIMG_ON),$(SYSIMG_ELF))
	$(system_board_models)
	$(system_volume_recipe)

$(SYSTEM_VOLUME_BASE_aarch64): SYS_ISA := aarch64
$(SYSTEM_VOLUME_BASE_aarch64): SYS_INI := $(DISK_INI_aarch64)
$(SYSTEM_VOLUME_BASE_aarch64): SYS_ELFS = $(IMAGE_ELFS_AARCH64_ON)
$(SYSTEM_VOLUME_BASE_aarch64): SYS_SYSIMG = $(if $(SYSIMG_ON),$(SYSIMG_ELF_AARCH64))
$(SYSTEM_VOLUME_BASE_aarch64): $(IMAGE_ELF_PATHS_AARCH64_ON) $(SYSTEM_DATA) $(call system_topo_deps,aarch64) $(if $(SYSIMG_ON),$(SYSIMG_ELF_AARCH64))
	$(system_board_models)
	$(system_volume_recipe)

# With X86_BOOT_EFI the volume is the EFI system partition too, and carries the kernel twice (BOOTX64.EFI and slot A), and
# once more in the recovery slot where signatures are enforced. Then it also has room for what a repair (BLK_REPAIR_TARGET)
# writes before it replaces anything: the set of the idle slot, that slot's kernel and the next application.
X86_SYS_KIB = $(if $(filter y,$(call QEMU_CONFIG,X86_BOOT_EFI)),$(if $(filter y,$(call QEMU_CONFIG,SECURE_BOOT_ENFORCED)),196608,65536),32768)
X86_SYS_KIB_STAMP := $(OUT_BUILD)/disk-x86_64-system.kib
$(X86_SYS_KIB_STAMP): FORCE
	@mkdir -p $(OUT_BUILD)
	@printf '%s\n' '$(X86_SYS_KIB)' > $@.tmp; cmp -s $@.tmp $@ || mv -f $@.tmp $@

$(SYSTEM_VOLUME_BASE_x86_64): $(X86_SYS_KIB_STAMP)
$(SYSTEM_VOLUME_BASE_x86_64): SYS_KIB = $(X86_SYS_KIB)
$(SYSTEM_VOLUME_BASE_x86_64): SYS_ISA := x86_64
$(SYSTEM_VOLUME_BASE_x86_64): SYS_INI := $(DISK_INI_x86_64)
$(SYSTEM_VOLUME_BASE_x86_64): SYS_ELFS = $(IMAGE_ELFS_X86_64_VOLUME)
$(SYSTEM_VOLUME_BASE_x86_64): SYS_SYSIMG = $(if $(SYSIMG_ON),$(SYSIMG_ELF_X86_64))
$(SYSTEM_VOLUME_BASE_x86_64): $(call elf_paths,$(IMAGE_ELFS_X86_64_VOLUME)) $(VOLUME_ON_STAMP_X86_64) $(SYSTEM_DATA) $(call system_topo_deps,x86_64) $(if $(SYSIMG_ON),$(SYSIMG_ELF_X86_64))
	$(system_board_models)
	$(system_volume_recipe)
