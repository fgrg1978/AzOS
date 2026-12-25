# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Images: the image-hash tables, FAT32 disk images, secure-boot fixtures, the
# board volumes and the signed topology files.
# Included by the top-level Makefile; the order of the includes there is part of the contract.

# What every volume carries for the code on it (NOTICE): the licence texts, NOTICE
# and the notices of the third-party crates. A volume made by `cp` of another inherits them.
LICENSE_TEXTS   := $(wildcard LICENSES/*.txt)
THIRD_PARTY_TXT := $(OUT_BUILD)/THIRD-PARTY.txt
VOLUME_NOTICES  := $(LICENSE_TEXTS) NOTICE $(THIRD_PARTY_TXT)
$(THIRD_PARTY_TXT): tools/lint/spdx_headers.py tools/lint/image_crates.py REUSE.toml third_party/VENDOR_PIN Cargo.lock \
                    $(wildcard userspace/*/*/Cargo.lock)
	@mkdir -p $(OUT_BUILD)
	$(PYTHON) tools/lint/spdx_headers.py --notices $@.tmp && mv -f $@.tmp $@
define volume_notices
	@[ -n "$(LICENSE_TEXTS)" ] || { echo "no LICENSES/*.txt: every volume carries the licence texts"; exit 1; }
	mmd -i $@ ::LICENSES
	mcopy -i $@ $(LICENSE_TEXTS) ::LICENSES
	mcopy -i $@ NOTICE ::NOTICE.TXT
	mcopy -i $@ $(THIRD_PARTY_TXT) ::THIRDPTY.TXT
endef
# A volume with a zig/musl static binary also carries the musl and compiler-rt notice.
C_RUNTIME_TXT   := $(OUT_BUILD)/CRUNTIME.TXT
$(C_RUNTIME_TXT): tools/lint/spdx_headers.py LICENSES/MIT.txt
	@mkdir -p $(OUT_BUILD)
	$(PYTHON) tools/lint/spdx_headers.py --c-runtime-notice $@.tmp && mv -f $@.tmp $@
define volume_c_runtime
	mcopy -i $@ $(C_RUNTIME_TXT) ::CRUNTIME.TXT
endef

$(IMAGE_HASHES_BOARD): userspace/image_hashes.py $(if $(LXRT_NEED),$(LXRT_ELF)) \
               $(HELLO_ELF) $(SYSTEST_ELF) $(GPIO_DRV_ELF) $(MLSRV_ELF_BOARD) \
               $(UHELLO_ELF) $(REFLEX_ELF) $(COMPCLI_ELF) $(CAPTEST_ELF) \
               $(LATBENCH_ELF) $(ABITEST_ELF) $(IPCTEST_ELF) $(MEMPRESS_ELF) $(STRESS_ELF) $(ACCEL_ELF) $(VSBENCH_ELF) \
               $(EPSRV_ELF) $(ABICHILD_ELF) $(VSSRV_ELF) $(BUZZ_DRV_ELF) $(INA_DRV_ELF) \
               $(SH_ELF) $(TERMD_ELF) $(NAMESD_ELF) $(COMPMGR_ELF) $(TOOLBOX_ELF) $(COREUTIL_ELF) $(EXT4D_ELF) $(POWER_ELF) $(TRACECTL_ELF) $(DECISD_ELF) $(ACPID_ELF) $(INPUTD_ELF) $(COMPSRV_ELF) $(LOGD_ELF) $(WHY_ELF) $(RG_ELF) $(FD_ELF) $(KIBI_ELF) $(INSTALL_ELF) $(PKGD_ELF_BOARD) $(PKG_ELF) $(RPCSRV_ELF) $(ZENOHD_ELF) $(VMMD_ELF) $(PTPD_ELF) $(NTPD_ELF) $(AUDIOD_ELF) $(RPCQUIC_ELF) $(MCPD_ELF) $(SSHD_ELF) $(LOGIND_ELF) $(AUDREF_ELF) $(PRESSD_ELF) $(FAM_ELFS) $(LXSRV_ELF) $(LXHELLO_ELF)
	@mkdir -p $(BOARD_DIR)
	python3 userspace/image_hashes.py $@ $(IMAGE_ELFS_BOARD) $(if $(LXRT_NEED),--runtime=$(LXRT_ELF))

# Kconfig SHARED_SYSIMAGE: the sealed system image of each ISA, linked from
# the recorded links of the selected images, which it packs in place as its
# clients (tools/build/sysimage_link.py). Made after every image and before the
# table that binds their digests, which then also names SYSIMG.ELF's.
# The same step writes the image of the programs on `std` beside it, STDIMG.ELF,
# when the selection has two of them, and removes it when it has not.
std_image = $(dir $(1))STDIMG.ELF
SYSIMG_ELF         := $(OUT_BUILD)/SYSIMG.ELF
SYSIMG_ELF_AARCH64 := $(AARCH64_DIR)/SYSIMG.ELF
SYSIMG_ELF_X86_64  := $(X86_64_DIR)/SYSIMG.ELF
sysimg_conf = $(shell sed -n 's/^CONFIG_$(1)=//p' '$(KCONFIG_CONFIG)' 2>/dev/null)
SYSIMG_TOOLS := tools/build/sysimage_link.py tools/image/sysimage_pack.py tools/build/sysimage_ld.py
# $(call sysimage_link,<isa>,<NAME=path ...>,<page size>,<work dir>)
define sysimage_link
	python3 tools/build/sysimage_link.py --isa $(1) --records $(SYSIMG_RECORDS) --work $(4) --out $@ --std-out $(call std_image,$@) \
	    --window-kib $(call sysimg_conf,SYSIMAGE_WINDOW_KIB) --page $(3) \
	    $(if $(filter y,$(call sysimg_conf,SYSIMAGE_CRYPTO)),,--no-crypto) \
	    $(if $(filter y,$(call sysimg_conf,SYSIMAGE_LX_CORE)),--lx-core) \
	    --static='$(call sysimg_conf,SYSIMAGE_STATIC)' $(2)
endef
$(SYSIMG_ELF): $(SYSIMG_TOOLS) $(IMAGE_ELF_PATHS_ON) $(USER_ON_STAMP) $(KCONFIG_CONFIG)
	$(call sysimage_link,riscv64,$(IMAGE_ELFS_ON),4096,$(OUT_BUILD)/sysimg/riscv64)
$(SYSIMG_ELF_AARCH64): $(SYSIMG_TOOLS) $(IMAGE_ELF_PATHS_AARCH64_ON) $(USER_ON_STAMP) $(KCONFIG_CONFIG)
	$(call sysimage_link,aarch64,$(IMAGE_ELFS_AARCH64_ON),$(AARCH64_PAGE_SIZE),$(OUT_BUILD)/sysimg/aarch64$(AARCH64_PG_SUFFIX))
$(SYSIMG_ELF_X86_64): $(SYSIMG_TOOLS) $(IMAGE_ELF_PATHS_X86_64_ON) $(USER_ON_STAMP) $(KCONFIG_CONFIG)
	$(call sysimage_link,x86_64,$(IMAGE_ELFS_X86_64_ON),4096,$(OUT_BUILD)/sysimg/x86_64)

# Every image the tables bind is relocatable: ET_DYN, relative relocations
# only (tools/lint/elf_relocs.py --pie; the Linux image is not held to it).
$(IMAGE_HASHES): userspace/image_hashes.py $(IMAGE_ELF_PATHS_BOUND) $(USER_ON_STAMP) \
               $(if $(LXRT_NEED),$(LXRT_ELF)) $(if $(LXVDSO_NEED),$(LXVDSO_SO)) $(if $(SYSIMG_ON),$(SYSIMG_ELF))
	@mkdir -p $(OUT_BUILD)
	$(if $(filter-out $(LXHELLO_ELF),$(IMAGE_ELF_PATHS_BOUND)),python3 tools/lint/elf_relocs.py --pie $(filter-out $(LXHELLO_ELF),$(IMAGE_ELF_PATHS_BOUND)))
	python3 userspace/image_hashes.py $@ $(IMAGE_ELFS_BOUND) $(if $(LXRT_NEED),--runtime=$(LXRT_ELF)) $(if $(SYSIMG_ON),--sysimage=$(SYSIMG_ELF) --stdimage=$(call std_image,$(SYSIMG_ELF)))
	python3 userspace/image_hashes.py --const THIRDPARTY_SHA256 --skip-missing $(THIRDPARTY_HASHES) $(THIRDPARTY_ELFS_RISCV64)

# The image table and uhello.elf the host suites that bind images compile in
# (tests/host/syscall-tests image_binding, seccomp-tests): the table lists the
# images the .config enables, so they are made from the gate's configuration,
# which asks for all of them, whatever KCONFIG_CONFIG the caller has. Then every
# ring-3 program on the three ISAs, the ones only an option builds included, is
# type-checked (tools/build/userspace_check.sh), so no landing leaves one broken.
# PROGRAMS_CHECK=0 leaves that out: the host suites' tier passes it, as the row
# "userspace: every program compiles" runs the same check.
PROGRAMS_CHECK ?= 1
HOST_TABLE_KCONFIG := $(OUT_BUILD)/host-image-table.config
.PHONY: host-image-table
host-image-table:
	@mkdir -p $(OUT_BUILD)
	@{ cat config/defconfigs/generic-sbc-riscv64-dev+qemu+linux+gui.config; $(PYTHON) tools/build/gen_userspace_kconfig.py --all-on; } > $(HOST_TABLE_KCONFIG).tmp
	@KCONFIG_CONFIG=$(HOST_TABLE_KCONFIG).tmp $(PYTHON) -m olddefconfig >/dev/null
	@if cmp -s $(HOST_TABLE_KCONFIG).tmp $(HOST_TABLE_KCONFIG); then rm -f $(HOST_TABLE_KCONFIG).tmp; else mv -f $(HOST_TABLE_KCONFIG).tmp $(HOST_TABLE_KCONFIG); fi
	KCONFIG_CONFIG=$(HOST_TABLE_KCONFIG) $(MAKE) --no-print-directory $(IMAGE_HASHES)
	$(if $(filter 1,$(PROGRAMS_CHECK)),AZOS_OUT='$(AZOS_OUT)' bash tools/build/userspace_check.sh riscv64 aarch64 x86_64)

$(OUT_BUILD)/disk-lxthr.img: $(OUT_BUILD)/disk-lxabi.img $(wildcard $(LXTHR_ELF_RISCV64)) $(C_RUNTIME_TXT)
	@[ -f "$(LXTHR_ELF_RISCV64)" ] || { echo "no $(LXTHR_ELF_RISCV64): run make lxthreads"; exit 1; }
	cp $(OUT_BUILD)/disk-lxabi.img $@
	mcopy -i $@ "$(LXTHR_ELF_RISCV64)" ::LXTHR.ELF
	$(volume_c_runtime)
	@echo "[DISK] FAT32 image: $@ (user shell, LXHELLO.ELF, LXTHR.ELF)"

$(OUT_BUILD)/disk-aarch64-lxthr.img: $(OUT_BUILD)/disk-aarch64-lxabi.img $(wildcard $(LXTHR_ELF_AARCH64)) $(C_RUNTIME_TXT)
	@[ -f "$(LXTHR_ELF_AARCH64)" ] || { echo "no $(LXTHR_ELF_AARCH64): run make lxthreads"; exit 1; }
	cp $(OUT_BUILD)/disk-aarch64-lxabi.img $@
	mcopy -i $@ "$(LXTHR_ELF_AARCH64)" ::LXTHR.ELF
	$(volume_c_runtime)
	@echo "[DISK] aarch64 FAT32 image: $@ (user shell, LXHELLO.ELF, LXTHR.ELF)"

# $(call relibc_volume,<isa>): the first prerequisite plus the C hello of that ISA.
define relibc_volume
	@[ -f "$(RELIBC_HELLO_ELF_$(1))" ] || { echo "no $(RELIBC_HELLO_ELF_$(1)): run make relibc-one ISA=$(1)"; exit 1; }
	cp $< $@
	mcopy -i $@ "$(RELIBC_HELLO_ELF_$(1))" ::HELLOC.ELF
	@echo "[DISK] $(1) FAT32 image: $@ (user shell, relibc HELLOC.ELF)"
endef
$(OUT_BUILD)/disk-relibc.img: $(OUT_BUILD)/disk-sh.img $(wildcard $(RELIBC_HELLO_ELF_riscv64))
	$(call relibc_volume,riscv64)
$(OUT_BUILD)/disk-aarch64-relibc.img: $(OUT_BUILD)/disk-aarch64-sh.img $(wildcard $(RELIBC_HELLO_ELF_aarch64))
	$(call relibc_volume,aarch64)
$(OUT_BUILD)/disk-x86_64-relibc.img: $(OUT_BUILD)/disk-x86_64.img $(wildcard $(RELIBC_HELLO_ELF_x86_64))
	$(call relibc_volume,x86_64)

$(IMAGE_HASHES_AARCH64): userspace/image_hashes.py $(IMAGE_ELF_PATHS_AARCH64_BOUND) $(USER_ON_STAMP) \
               $(if $(LXRT_NEED),$(LXRT_ELF_AARCH64)) $(if $(LXVDSO_NEED),$(LXVDSO_SO_AARCH64)) $(if $(SYSIMG_ON),$(SYSIMG_ELF_AARCH64)) \
               $(wildcard $(RELIBC_HELLO_ELF_aarch64))
	@mkdir -p $(OUT_BUILD)
	$(if $(filter-out $(LXHELLO_ELF_AARCH64),$(IMAGE_ELF_PATHS_AARCH64_BOUND)),python3 tools/lint/elf_relocs.py --pie $(filter-out $(LXHELLO_ELF_AARCH64),$(IMAGE_ELF_PATHS_AARCH64_BOUND)))
	python3 userspace/image_hashes.py $@ $(IMAGE_ELFS_AARCH64_BOUND) $(if $(LXRT_NEED),--runtime=$(LXRT_ELF_AARCH64)) $(if $(SYSIMG_ON),--sysimage=$(SYSIMG_ELF_AARCH64) --stdimage=$(call std_image,$(SYSIMG_ELF_AARCH64)))
	python3 userspace/image_hashes.py --const THIRDPARTY_SHA256 --skip-missing $(THIRDPARTY_HASHES_AARCH64) $(THIRDPARTY_ELFS_AARCH64)

# Two disk images from one recipe, differing only in which ELF `autorun` starts.
# disk.img runs COMPCLI, the robot's behaviour engine and companion link, a
# long-lived ring-3 program that serves no endpoint (the autorun loader refuses
# an image whose row serves one: a server is a component manager row; on a
# build without the drivetrain it exits at once, refusing to run without its
# motor capabilities); disk-systest.img runs the
# syscall test, which was built and copied onto the disk for months without
# anything ever invoking it.
$(OUT_BUILD)/disk.img:         AUTORUN_ELF := /fat/COMPCLI.ELF
$(OUT_BUILD)/disk-systest.img: AUTORUN_ELF := /fat/SYSTEST.ELF
$(OUT_BUILD)/disk-uhello.img:  AUTORUN_ELF := /fat/UHELLO.ELF
$(OUT_BUILD)/disk-reflex.img:  AUTORUN_ELF := /fat/REFLEX.ELF
$(OUT_BUILD)/disk-compcli.img: AUTORUN_ELF := /fat/COMPCLI.ELF
# companion_client is the robot's one companion link, an encrypted (Noise) session
# once the image carries a key (`disk-compcli-linkkey.img`).
# `companion_client_rekey_secs=10` shortens companion_client's wall-clock rekey so one
# 40 s boot sees a client REKEY; the key can only shorten the interval.
$(OUT_BUILD)/disk-compcli.img: CFG_EXTRA := companion_client_rekey_secs=10\n
# The robot images start the inference service (MLSRV.ELF, a `start` row) through
# the component manager: without one the engine's L1 never gets a verdict and
# holds a stop.
COMPANION_DISKS := $(OUT_BUILD)/disk.img $(OUT_BUILD)/disk-compcli.img $(OUT_BUILD)/disk-companionlies.img $(OUT_BUILD)/disk-companionrec.img $(OUT_BUILD)/disk-companionestop.img $(OUT_BUILD)/disk-estopgpio.img
$(COMPANION_DISKS): DISK_EXTRA := $(COMPMGR_ELF)=COMPMGR.ELF
$(COMPANION_DISKS): $(COMPMGR_ELF)
$(OUT_BUILD)/disk-captest.img: AUTORUN_ELF := /fat/CAPTEST.ELF
# The records rows boot this volume and wait for logd's two periods on it.
$(OUT_BUILD)/disk-captest.img: DISK_EXTRA := $(LOGD_ELF)=LOGD.ELF
$(OUT_BUILD)/disk-captest.img: $(LOGD_ELF)
$(OUT_BUILD)/disk-latbench.img: AUTORUN_ELF := /fat/LATBENCH.ELF
$(OUT_BUILD)/disk-abitest.img: AUTORUN_ELF := /fat/ABITEST.ELF
$(OUT_BUILD)/disk-ntest.img: AUTORUN_ELF := /fat/NTEST.ELF
$(OUT_BUILD)/disk-sdktestbase.img: AUTORUN_ELF := /fat/SDKTEST.ELF
# The envelope scenario runs no ring-3 program: it exercises the kernel's own
# actuation chokepoint and then reads the flight-recorder file back. An autorun
# here would just compete with the RT control loop for CPU.
$(OUT_BUILD)/disk-envelope.img: AUTORUN_ELF :=
$(OUT_BUILD)/disk-ipctest.img: AUTORUN_ELF := /fat/IPCTEST.ELF
$(OUT_BUILD)/disk-vsbench.img: AUTORUN_ELF := /fat/VSBENCH.ELF
# Vsbench's `spawn+wait` lane starts TOOLBOX.ELF (as `true`), so the
# bench volume carries it; no other image of this recipe does.
$(OUT_BUILD)/disk-vsbench.img: DISK_EXTRA := $(TOOLBOX_ELF)=TOOLBOX.ELF
$(OUT_BUILD)/disk-vsbench.img: $(TOOLBOX_ELF)

# The "companion lies" scenario: the behaviour engine (COMPCLI, as on disk.img)
# runs the companion link, so the lying frames reach its dispatch and, for the
# ones that ask for authority, the kernel's handler. The link is a Noise
# session, so the image is in `KEYED_DISKS`, and the peer runs the companion side
# with the key it reads out of the image.
$(OUT_BUILD)/disk-companionlies.img: AUTORUN_ELF := /fat/COMPCLI.ELF

# Same recipe again for the RECORD half of that scenario, which boots a kernel
# built with `companion-lies-smoke` and reads SAFETY_UNKNOWN_PKT back off the log.
# Its own image rather than a reuse: the probe scans LOG00000.BIN, so a
# previous run's records on a shared image would let it pass without this boot
# writing anything.
$(OUT_BUILD)/disk-companionrec.img: AUTORUN_ELF := /fat/COMPCLI.ELF

# And again for the TCP e-stop: `PKT_ESTOP` reaches the behaviour engine, which
# hands it to the kernel (`endpoint.authority`); without the key the link
# closes and the frame never reaches it.
# Its own image name because the Makefile needs an explicit rule per name; a
# missing one yields no image and a silent boot that reads as a kernel fault.
$(OUT_BUILD)/disk-companionestop.img: AUTORUN_ELF := /fat/COMPCLI.ELF

# The PHYSICAL kill switch. Same shape as the image above — the wheels have to
# be turning before the switch is pressed, and the companion link is what turns
# them. `estop_gpio_pin` is deliberately NOT set here: the pin has to be driven
# high before the poll can see it, which a config line cannot promise. See
# `estop_gpio_smoke_task`.
$(OUT_BUILD)/disk-estopgpio.img: AUTORUN_ELF := /fat/COMPCLI.ELF

# The base of the ring-3 drivers disk (`build/disk-drv.img`,
# after this recipe). No autorun: the drivers are the only ring-3 tasks.
$(OUT_BUILD)/disk-drvbase.img: AUTORUN_ELF :=
# L1, the Linux comparison (`make lx-compare`): LXSRV.ELF as the
# autorun, because a `bench-minimal` kernel parks the topology launcher with
# every other boot task, so the server runs alone, as /init does on Linux.
$(OUT_BUILD)/disk-lxbench-base.img: AUTORUN_ELF := /fat/LXSRV.ELF

# The optional third argument is the signing key (default: the TEST key; the
# board volume passes BOARD_SIGN_PRIV).
# CONFIG.SIG v2: a signed CONFIG.INI names ONE
# device and a counter. Each image gets a fresh random device id in its
# reserved tail (`tools/sign/device_provision.py`, sector 2, floor 0) and its
# CONFIG.INI is signed for that id at counter 1. Usage, in a recipe whose image
# is already formatted: $(call provision_and_sign_config,<ini>,<sig-out>). The
# optional fourth argument is the image's .config: its size limit and its board
# (only QEMU's may be signed with the TEST key) are checked.
CONFIG_SIG_TOOLS := tools/sign/gen_config_sig.py tools/sign/device_provision.py
PIN_TOOL := tools/sign/companion_pin_provision.py

# The behaviour model bundle (see its rule, below). The engine's client names it
# by the first eight bytes of its manifest's digest (`BEHAVIOR_MODEL_REF`), and
# the build fails until that constant says what the bundle is.
BEHAVIOR_MBL_SRC  := userspace/services/companion_client/src/ml.rs
BEHAVIOR_MBL_ARGS := --name behavior-mlp --in-bytes 16 --out-bytes 12 \
	--variant gguf:1:$(OUT_BUILD)/policy.gguf:1000:20:4096 \
	--expect-ref-from $(BEHAVIOR_MBL_SRC):BEHAVIOR_MODEL_REF

# Images whose kernel companion link must come up (the link is always a Noise
# session, so it needs the board seed): a random 32-byte board seed, as a seed
# record (`tools/sign/companion_pin_provision.py`), in the reserved tail sector 0 the
# kernel reads (`reserved_tail::LINK_KEY`, unaddressable over the USB export),
# and the robot's static public key in ::ROBOT.PIN for the host
# peer (`tools/gate/fake_companion.py --image`). Same
# mechanism as `build/disk-linkkey.img` below.
KEYED_DISKS := $(OUT_BUILD)/disk-companionlies.img $(OUT_BUILD)/disk-companionrec.img \
	$(OUT_BUILD)/disk-companionestop.img $(OUT_BUILD)/disk-estopgpio.img
provision_link_key = dd if=/dev/urandom of=$@.tmp_seed bs=32 count=1 2>/dev/null && \
	python3 tools/sign/companion_pin_provision.py $@ $@.tmp_seed --robot-pin-out $@.tmp_robotpin && \
	mcopy -i $@ $@.tmp_robotpin ::ROBOT.PIN && \
	rm -f $@.tmp_seed $@.tmp_robotpin
provision_and_sign_config = python3 tools/sign/device_provision.py $@ >/dev/null && \
	python3 tools/sign/gen_config_sig.py $(1) --config-sidecar --counter 1 --image $@ --priv $(or $(3),$(TEST_PRIV_KEY)) $(if $(4),--kconfig $(4) )--out $(2)

# Temporaries live next to their target (`$@.tmp_*`), not in fixed /tmp paths:
# two disk builds at once (parallel fronts in separate worktrees, or `make -j`)
# used to share /tmp/_robtos_config.ini and ship each other's CONFIG.INI.
$(OUT_BUILD)/disk.img $(OUT_BUILD)/disk-systest.img $(OUT_BUILD)/disk-uhello.img \
$(OUT_BUILD)/disk-reflex.img $(OUT_BUILD)/disk-compcli.img $(OUT_BUILD)/disk-captest.img \
$(OUT_BUILD)/disk-latbench.img $(OUT_BUILD)/disk-abitest.img $(OUT_BUILD)/disk-ntest.img $(OUT_BUILD)/disk-ipctest.img $(OUT_BUILD)/disk-vsbench.img \
$(OUT_BUILD)/disk-envelope.img $(OUT_BUILD)/disk-companionlies.img \
		$(OUT_BUILD)/disk-companionrec.img $(OUT_BUILD)/disk-companionestop.img \
		$(OUT_BUILD)/disk-estopgpio.img $(OUT_BUILD)/disk-drvbase.img $(OUT_BUILD)/disk-sdktestbase.img $(OUT_BUILD)/disk-lxbench-base.img: \
		$(HELLO_ELF) $(SYSTEST_ELF) $(GPIO_DRV_ELF) $(MLSRV_ELF) $(UHELLO_ELF) \
		$(EPSRV_ELF) $(ABICHILD_ELF) $(VSSRV_ELF) \
		$(REFLEX_ELF) $(COMPCLI_ELF) $(CAPTEST_ELF) $(LATBENCH_ELF) $(ABITEST_ELF) $(NTEST_ELF) \
		$(VSBENCH_ELF) \
		$(IPCTEST_ELF) $(MEMPRESS_ELF) $(STRESS_ELF) $(ACCEL_ELF) \
		$(OUT_BUILD)/policy.gguf $(OUT_BUILD)/policy.sig $(OUT_BUILD)/behavior.mbl \
		$(TEST_PRIV_KEY) $(CONFIG_SIG_TOOLS) $(PIN_TOOL) $(VOLUME_NOTICES)
	@mkdir -p $(OUT_BUILD)
	dd if=/dev/zero of=$@ bs=1M count=32
	# U06-9/#30: extend the raw image by
	# TAIL_SECTORS (16 sectors = 8 KiB) and format ONLY the
	# first 32768 1-KiB blocks (32 MiB) as FAT32, leaving the tail
	# reserved -- see `kernel/src/reserved_tail.rs::TAIL_SECTORS`.
	# Without this the reserved region LINK.KEY/the entropy seed file live
	# in does not exist on this image (`reserved_tail::read`/`write` then
	# fail closed -- safe, but the key/seed never load). 65536 sectors x
	# 512 B = 32 MiB = 32768 KiB, the mkfs.fat BLOCKS unit.
	dd if=/dev/zero of=$@ bs=512 count=$(TAIL_SECTORS) seek=65536 conv=notrunc
	mkfs.fat -F 32 -n "ROBTOS" $@ 32768
	$(volume_notices)
	@printf "Hello from AzOS FAT32!\n" > $@.tmp_hello.txt
	@printf "AzOS Phase 18 — Persistent configuration + dynamic model loading\n" > $@.tmp_readme.txt
	@printf "$(DISK_INI_riscv64)autorun=$(AUTORUN_ELF)\n" \
		> $@.tmp_config.ini
	@printf "$(CFG_EXTRA)" >> $@.tmp_config.ini
	@printf "format=1\nfactory=1\nactive_slot=a\nboot_count=0\nlast_good=a\nfw_version_a=0\nfw_version_b=0\n" \
		> $@.tmp_bootmeta
	# W2-B5: every image from this recipe ships CONFIG.SIG, signed with
	# the same dev/test key `crates/core/topology::TRUSTED_PUBKEY` embeds; without it
	# the kernel takes cfg_load_verified's fail-closed branch (autorun refused).
	# CONFIG.SIG v2 is bound to the device id in the image's reserved
	# tail (a fresh random one per image) and to counter 1.
	$(call provision_and_sign_config,$@.tmp_config.ini,$@.tmp_config.sig)
	mcopy -i $@ $@.tmp_hello.txt ::HELLO.TXT
	mcopy -i $@ $@.tmp_readme.txt ::README.TXT
	mcopy -i $@ $(HELLO_ELF) ::HELLO.ELF
	mcopy -i $@ $(SYSTEST_ELF) ::SYSTEST.ELF
	mcopy -i $@ $(GPIO_DRV_ELF) ::GPIODRV.ELF
	mcopy -i $@ $(MLSRV_ELF) ::MLSRV.ELF
	mcopy -i $@ $(UHELLO_ELF) ::UHELLO.ELF
	mcopy -i $@ $(EPSRV_ELF) ::EPSRV.ELF
	mcopy -i $@ $(ABICHILD_ELF) ::ABICHILD.ELF
	mcopy -i $@ $(VSSRV_ELF) ::VSSRV.ELF
	mcopy -i $@ $(REFLEX_ELF) ::REFLEX.ELF
	mcopy -i $@ $(COMPCLI_ELF) ::COMPCLI.ELF
	mcopy -i $@ $(CAPTEST_ELF) ::CAPTEST.ELF
	mcopy -i $@ $(LATBENCH_ELF) ::LATBENCH.ELF
	mcopy -i $@ $(ABITEST_ELF) ::ABITEST.ELF
	mcopy -i $@ $(NTEST_ELF) ::NTEST.ELF
	mcopy -i $@ $(IPCTEST_ELF) ::IPCTEST.ELF
	mcopy -i $@ $(MEMPRESS_ELF) ::MEMPRESS.ELF
	mcopy -i $@ $(STRESS_ELF) ::STRESS.ELF
	mcopy -i $@ $(ACCEL_ELF) ::ACCEL.ELF
	mcopy -i $@ $(VSBENCH_ELF) ::VSBENCH.ELF
	$(foreach f,$(DISK_EXTRA),mcopy -i $@ $(word 1,$(subst =, ,$(f))) ::$(word 2,$(subst =, ,$(f)));)
	# 8.3 names, as the FAT32 driver matches no other (`tests/host/fs-tests`).
	mcopy -i $@ $(OUT_BUILD)/behavior.mbl ::BEHAVIOR.MBL
	mcopy -i $@ $(OUT_BUILD)/policy.gguf ::POLICY.GGF
	mcopy -i $@ $(OUT_BUILD)/policy.sig ::POLICY.SIG
	mcopy -i $@ $@.tmp_config.ini ::CONFIG.INI
	mcopy -i $@ $@.tmp_config.sig ::CONFIG.SIG
	mcopy -i $@ $@.tmp_bootmeta ::BOOTMETA
	$(if $(filter $@,$(KEYED_DISKS)),$(call provision_link_key))
	@rm -f $@.tmp_hello.txt $@.tmp_readme.txt $@.tmp_config.ini $@.tmp_config.sig $@.tmp_bootmeta
	@echo "[DISK] FAT32 image: $@ (autorun=$(AUTORUN_ELF))"

# The ring-3 drivers disk — the base above plus the two driver
# images, the only riscv64 gate image that carries them. A `qemu` kernel
# starts every topology row with `start = true` whose image is on the volume
# (through COMPMGR.ELF, the component manager, which carries the rows since
# the kernel stopped starting them), so this is the one gate disk that starts
# BUZZDRV.ELF and INADRV.ELF; no other scenario gains their tasks.
$(OUT_BUILD)/disk-drv.img: $(OUT_BUILD)/disk-drvbase.img $(BUZZ_DRV_ELF) $(INA_DRV_ELF) $(RNG_DRV_ELF) $(RTC_DRV_ELF) $(HID_DRV_ELF) $(COMPMGR_ELF) $(INA219_AZ_RV64)
	cp $(OUT_BUILD)/disk-drvbase.img $@
	mcopy -i $@ $(BUZZ_DRV_ELF) ::BUZZDRV.ELF
	mcopy -i $@ $(INA_DRV_ELF) ::INADRV.ELF
	$(if $(INA219_AZ_RV64),mcopy -i $@ $(INA219_AZ_RV64) ::INA219.AZ)
	mcopy -i $@ $(RNG_DRV_ELF) ::RNGDRV.ELF
	mcopy -i $@ $(RTC_DRV_ELF) ::RTCDRV.ELF
	mcopy -i $@ $(HID_DRV_ELF) ::HIDDRV.ELF
	mcopy -i $@ $(COMPMGR_ELF) ::COMPMGR.ELF
	@echo "[DISK] FAT32 image: $@ (ring-3 drivers BUZZDRV.ELF, INADRV.ELF, RNGDRV.ELF, RTCDRV.ELF, and COMPMGR.ELF, which starts them)"

# The user-shell disk — the drivers base (no autorun) plus
# SH.ELF, TOOLBOX.ELF and POWER.ELF. The only gate image that carries them: on every
# other volume `/fat/SH.ELF` is absent, so the kernel console is the recovery
# console at once, as before, and no scenario gains a task.
$(OUT_BUILD)/disk-sh.img: $(OUT_BUILD)/disk-drvbase.img $(SH_ELF) $(TERMD_ELF) $(NAMESD_ELF) $(COMPMGR_ELF) $(TOOLBOX_ELF) $(COREUTIL_ELF) $(EXT4D_ELF) $(POWER_ELF) $(FAM_ELFS) $(TRACECTL_ELF) $(DECISD_ELF) $(call image_if,ACPID,$(ACPID_ELF)) $(INPUTD_ELF) $(COMPSRV_ELF) $(LOGD_ELF) $(WHY_ELF) $(call image_if,RG,$(RG_ELF)) $(call image_if,FD,$(FD_ELF)) $(call image_if,KIBI,$(KIBI_ELF)) $(INSTALL_ELF) $(PKGD_ELF) $(PKG_ELF) $(RPCSRV_ELF) $(ZENOHD_ELF) $(VMMD_ELF) $(PTPD_ELF) $(NTPD_ELF) $(AUDIOD_ELF) $(RPCQUIC_ELF) $(MCPD_ELF) $(SSHD_ELF) $(LOGIND_ELF) $(AUDREF_ELF) $(PRESSD_ELF)
	cp $(OUT_BUILD)/disk-drvbase.img $@
	mmd -i $@ ::PKG
	mmd -i $@ ::AUDIT
	mmd -i $@ ::LOG
	mcopy -i $@ $(SH_ELF) ::SH.ELF
	mcopy -i $@ $(TERMD_ELF) ::TERMD.ELF
	mcopy -i $@ $(NAMESD_ELF) ::NAMESD.ELF
	mcopy -i $@ $(COMPMGR_ELF) ::COMPMGR.ELF
	mcopy -i $@ $(TOOLBOX_ELF) ::TOOLBOX.ELF
	mcopy -i $@ $(COREUTIL_ELF) ::COREUTIL.ELF
	mcopy -i $@ $(EXT4D_ELF) ::EXT4D.ELF
	mcopy -i $@ $(POWER_ELF) ::POWER.ELF
	mcopy -i $@ $(FLIGHT_ELF) ::FLIGHT.ELF
	mcopy -i $@ $(BEHAVIOR_ELF) ::BEHAVIOR.ELF
	mcopy -i $@ $(CONFIG_ELF) ::CONFIG.ELF
	mcopy -i $@ $(OTA_ELF) ::OTA.ELF
	mcopy -i $@ $(TRACECTL_ELF) ::TRACECTL.ELF
	mcopy -i $@ $(DECISD_ELF) ::DECISD.ELF
	$(call image_if,ACPID,mcopy -i $@ $(ACPID_ELF) ::ACPID.ELF)
	mcopy -i $@ $(INPUTD_ELF) ::INPUTD.ELF
	mcopy -i $@ $(COMPSRV_ELF) ::COMPSRV.ELF
	mcopy -i $@ $(LOGD_ELF) ::LOGD.ELF
	mcopy -i $@ $(WHY_ELF) ::WHY.ELF
	$(call image_if,RG,mcopy -i $@ $(RG_ELF) ::RG.ELF)
	$(call image_if,FD,mcopy -i $@ $(FD_ELF) ::FD.ELF)
	$(call image_if,KIBI,mcopy -i $@ $(KIBI_ELF) ::KIBI.ELF)
	mcopy -i $@ $(INSTALL_ELF) ::INSTALL.ELF
	mcopy -i $@ $(PKGD_ELF) ::PKGD.ELF
	mcopy -i $@ $(PKG_ELF) ::AZPKG.ELF
	mcopy -i $@ $(RPCSRV_ELF) ::RPCSRV.ELF
	mcopy -i $@ $(ZENOHD_ELF) ::ZENOHD.ELF
	mcopy -i $@ $(PTPD_ELF) ::PTPD.ELF
	mcopy -i $@ $(NTPD_ELF) ::NTPD.ELF
	mcopy -i $@ $(AUDIOD_ELF) ::AUDIOD.ELF
	mcopy -i $@ $(RPCQUIC_ELF) ::RPCQUIC.ELF
	mcopy -i $@ $(MCPD_ELF) ::MCPD.ELF
	mcopy -i $@ $(SSHD_ELF) ::SSHD.ELF
	mcopy -i $@ $(LOGIND_ELF) ::LOGIND.ELF
	mcopy -i $@ $(AUDREF_ELF) ::AUDREF.ELF
	mcopy -i $@ $(PRESSD_ELF) ::PRESSD.ELF
	mcopy -i $@ $(VMMD_ELF) ::VMMD.ELF
	@echo "[DISK] FAT32 image: $@ (user shell SH.ELF with its terminal server TERMD.ELF and name server NAMESD.ELF, TOOLBOX.ELF, POWER.ELF, FLIGHT/BEHAVIOR/CONFIG/OTA.ELF, TRACECTL.ELF, DECISD.ELF, LOGD.ELF, WHY.ELF, PKGD.ELF, AZPKG.ELF, RPCSRV.ELF, ZENOHD.ELF, PTPD.ELF, NTPD.ELF, RPCQUIC.ELF, MCPD.ELF, SSHD.ELF)"

# The Linux-server disk -- the drivers base (no autorun) plus
# LXSRV.ELF and its test module. The only gate image that carries them; a
# kernel built with `lx-server` starts LXSRV.ELF from its topology row
# (`start = true`), and every other volume lacks the image, so no other
# scenario gains a task. The module is copied under its 8.3 name, which is
# also its key in `build/module_hashes.rs`. When `make
# lx-kbuild` has built them, the Kbuild modules LXBASE.KO and XZ_DEC.KO and
# the fixture XZTEST.XZ go on too (the only volumes that ever carry a
# Linux-compiled object). LXLICENS.TXT, written from the finished volume, lists
# its modules and the source offer (tools/build/lx_licences.py).
$(OUT_BUILD)/disk-lx.img: $(OUT_BUILD)/disk-drvbase.img $(LXSRV_ELF) $(COMPMGR_ELF) $(LXTEST_KO) $(LX_KO_RV) $(LX_XZTEST) tools/build/lx_licences.py
	cp $(OUT_BUILD)/disk-drvbase.img $@
	mcopy -i $@ $(LXSRV_ELF) ::LXSRV.ELF
	mcopy -i $@ $(COMPMGR_ELF) ::COMPMGR.ELF
	mcopy -i $@ $(OUT_BUILD)/lx/lxtest-riscv64.ko ::LXTEST.KO
	@if [ -f $(LX_KBUILD_DIR)/riscv64/xz_dec.ko ]; then \
		mcopy -i $@ $(LX_KBUILD_DIR)/riscv64/lxbase.ko ::LXBASE.KO && \
		mcopy -i $@ $(LX_KBUILD_DIR)/riscv64/xz_dec.ko ::XZ_DEC.KO && \
		mcopy -i $@ $(LX_KBUILD_DIR)/XZTEST.XZ ::XZTEST.XZ && \
		echo "[DISK] $@: + Kbuild modules LXBASE.KO, XZ_DEC.KO, fixture XZTEST.XZ"; fi
	python3 tools/build/lx_licences.py --write $@
	@echo "[DISK] FAT32 image: $@ (Linux server skeleton LXSRV.ELF, test module LXTEST.KO)"

# The user-shell disk plus LXHELLO.ELF, the static Linux
# test binary the `linux:` gate rows start from the shell. Only a kernel
# built with `linux-abi-test` has a row for it.
$(OUT_BUILD)/disk-lxabi.img: $(OUT_BUILD)/disk-sh.img $(LXHELLO_ELF)
	cp $(OUT_BUILD)/disk-sh.img $@
	mcopy -i $@ $(LXHELLO_ELF) ::LXHELLO.ELF
	@echo "[DISK] FAT32 image: $@ (user shell + static Linux LXHELLO.ELF)"

# ── Board volume: ELFs the TOPOLOGY declares ─────────────────────
# The set of ELFs above (IMAGE_ELFS) predates the
# generic-hybrid pivot and is a hand-maintained, robot-shaped list — every
# disk-*.img target above ships all thirteen regardless of what it tests.
# The rule now: an ELF ships on a BOARD's FAT32 volume iff the topology
# declares a service that ELF provides. Nothing above this comment changes —
# every disk-*.img target keeps shipping the full IMAGE_ELFS set, unchanged,
# because those are gate scenarios (`tools/gate/ci_check.sh`), not deployments.
# `build/disk-board.img` below is the actual board artifact: no existing
# target here plays that role today (`vf2`/`k1`/`flash-vf2`/`flash-k1`,
# further down, build and flash `kernel.bin` only — no FAT32 data volume at
# all), so this is additive, not a rewrite of something already shipping.
#
# The single source of truth is `crates/core/topology/src/builder.rs`'s board
# service registry (the `TASK_GPIODRV_IMAGE` block comment there): every
# unconditional `TaskSpec` row whose name ends `.ELF`. `board_elfs`
# (`tests/host/topology-tests/src/bin/board_elfs.rs`) queries it, built with NO
# topology feature on — a board build turns on none of
# `cap-refusal-canary`/`ipc-endpoint-canary`/`profile-actuation` (see that
# crate's own Cargo.toml), so the crate's default feature set already IS a
# board build. `tools/image/gen_board_manifest.py` then resolves each declared
# name to the build path IMAGE_ELFS already knows (failing loudly — ORPHAN
# SERVICE — if the topology names an ELF nothing here builds), and
# `tools/image/check_board_disk.py` reads the FINISHED image back with `mdir` and
# fails — ORPHAN ELF / ORPHAN SERVICE — if what actually landed on the FAT32
# volume and what the topology declared disagree. Two independent checks,
# pre- and post-build, so drift cannot survive either a bad generator run or
# a hand-edited recipe.
# A small board (CONFIG_HWCLASS_EMBEDDED) ships, of the declared images, only
# those its topology starts or its .config names (gen_userspace_kconfig.py).
$(OUT_BUILD)/board_elfs.list: $(IMAGE_HASHES) tests/host/topology-tests/src/bin/board_elfs.rs \
		$(TOPOLOGY_SRCS) \
		tests/host/topology-tests/Cargo.toml
	@mkdir -p $(OUT_BUILD)
	cd tests/host/topology-tests && CARGO_TARGET_DIR="$(OUT_TGT)/tests/host/topology-tests" $(CARGO) run -q --bin board_elfs > "$(OUT_BUILD)/board_elfs.list.tmp"
	mv $(OUT_BUILD)/board_elfs.list.tmp $@

$(OUT_BUILD)/board_manifest.txt: $(OUT_BUILD)/board_elfs.list tools/image/gen_board_manifest.py $(MLSRV_ELF_BOARD) $(PKGD_ELF_BOARD)
	@mkdir -p $(OUT_BUILD)
	python3 tools/image/gen_board_manifest.py $(OUT_BUILD)/board_elfs.list $(IMAGE_ELFS_BOARD) > $@

# The inference service's model files for the board volume: the same bytes as
# the QEMU disks' BEHAVIOR.MBL and POLICY.GGF, signed with the board key (never
# the test key).
$(BOARD_DIR)/behavior.mbl: $(OUT_BUILD)/policy.gguf tools/image/make_mbl.py tools/sign/sigalg.py $(BEHAVIOR_MBL_SRC) $(BOARD_PRIV_STAMP)
	$(call require_board_priv,BOARD-SIG)
	@mkdir -p $(BOARD_DIR)
	python3 tools/image/make_mbl.py $(BEHAVIOR_MBL_ARGS) --priv "$(BOARD_SIGN_PRIV)" --out $@

$(BOARD_DIR)/policy.sig: $(OUT_BUILD)/policy.gguf tools/sign/gen_config_sig.py $(BOARD_PRIV_STAMP)
	$(call require_board_priv,BOARD-SIG)
	@mkdir -p $(BOARD_DIR)
	python3 tools/sign/gen_config_sig.py $(OUT_BUILD)/policy.gguf --priv "$(BOARD_SIGN_PRIV)" --out $@

# Every product image path ships
# its FAT volume, because a product kernel defaults to
# TOPOLOGY_SOURCE_SIGNED_REQUIRED and halts without the signed topology. One
# volume per product profile, same recipe; only the topology differs (emitted
# for that profile's .config and features, bound to the volume's device id,
# signed with the board key):
#   build/disk-board.img        VF2 (`make vf2`; the name predates the others)
#   build/disk-board-k1.img     K1  (`make k1`)
#   build/disk-board-fleet.img  the fleet profile (`make build-fleet`)
# No board key, no volume: `require_board_priv` refuses with a message rather
# than ship an unsigned topology.
$(VF2_DISK):                BOARD_VOL_KCONFIG := $(VF2_KCONFIG)
$(OUT_BUILD)/disk-board-k1.img:    BOARD_VOL_KCONFIG := $(OUT_BUILD)/k1.config
$(OUT_BUILD)/disk-board-fleet.img: BOARD_VOL_KCONFIG := $(OUT_BUILD)/fleet.config
# No autorun on a board: its programs are component manager rows.
$(VF2_DISK) $(OUT_BUILD)/disk-board-k1.img $(OUT_BUILD)/disk-board-fleet.img: AUTORUN_ELF :=
$(VF2_DISK) $(OUT_BUILD)/disk-board-k1.img $(OUT_BUILD)/disk-board-fleet.img: \
		$(OUT_BUILD)/board_manifest.txt tools/image/check_board_disk.py \
		tools/sign/check_board_keys.py $(IMAGE_HASHES_BOARD) $(BOARD_DIR)/behavior.mbl $(BOARD_DIR)/policy.sig \
		$(BOARD_PRIV_STAMP) \
		$(HELLO_ELF) $(SYSTEST_ELF) $(GPIO_DRV_ELF) $(MLSRV_ELF_BOARD) $(PKGD_ELF_BOARD) $(PKG_ELF) $(UHELLO_ELF) \
		$(EPSRV_ELF) $(ABICHILD_ELF) $(VSSRV_ELF) $(REFLEX_ELF) $(COMPCLI_ELF) \
		$(CAPTEST_ELF) $(LATBENCH_ELF) $(ABITEST_ELF) $(IPCTEST_ELF) $(MEMPRESS_ELF) $(STRESS_ELF) $(ACCEL_ELF) \
		$(VSBENCH_ELF) $(BUZZ_DRV_ELF) $(INA_DRV_ELF) $(OUT_BUILD)/policy.gguf \
		$(CONFIG_SIG_TOOLS) $(TOPO_EMIT_DEPS) $(VF2_KCONFIG) $(OUT_BUILD)/k1.config $(OUT_BUILD)/fleet.config $(VOLUME_NOTICES)
	$(call require_board_key,BOARD)
	$(call require_board_priv,BOARD)
	$(call require_board_kconfig,BOARD,$(BOARD_VOL_KCONFIG))
	@mkdir -p $(OUT_BUILD)
	dd if=/dev/zero of=$@ bs=1M count=32
	# U06-9/#30: extend the raw image by
	# TAIL_SECTORS (16 sectors = 8 KiB) and format ONLY the
	# first 32768 1-KiB blocks (32 MiB) as FAT32, leaving the tail
	# reserved -- see `kernel/src/reserved_tail.rs::TAIL_SECTORS`.
	# Without this the reserved region LINK.KEY/the entropy seed file live
	# in does not exist on this image (`reserved_tail::read`/`write` then
	# fail closed -- safe, but the key/seed never load). 65536 sectors x
	# 512 B = 32 MiB = 32768 KiB, the mkfs.fat BLOCKS unit.
	dd if=/dev/zero of=$@ bs=512 count=$(TAIL_SECTORS) seek=65536 conv=notrunc
	mkfs.fat -F 32 -n "ROBTOS" $@ 32768
	$(volume_notices)
	@printf "$(DISK_INI_riscv64)autorun=$(AUTORUN_ELF)\n" \
		> $@.tmp_board_config.ini
	@printf "format=1\nfactory=1\nactive_slot=a\nboot_count=0\nlast_good=a\nfw_version_a=0\nfw_version_b=0\n" \
		> $@.tmp_board_bootmeta
	$(call provision_and_sign_config,$@.tmp_board_config.ini,$@.tmp_board_config.sig,$(BOARD_SIGN_PRIV))
	mcopy -i $@ $(BOARD_DIR)/behavior.mbl ::BEHAVIOR.MBL
	mcopy -i $@ $(OUT_BUILD)/policy.gguf ::POLICY.GGF
	mcopy -i $@ $(BOARD_DIR)/policy.sig ::POLICY.SIG
	mcopy -i $@ $@.tmp_board_config.ini ::CONFIG.INI
	mcopy -i $@ $@.tmp_board_config.sig ::CONFIG.SIG
	mcopy -i $@ $@.tmp_board_bootmeta ::BOOTMETA
	# The board kernel's topology as signed files (TOPOLOGY_SOURCE),
	# bound to this volume's device id, signed with the board key.
	$(call topo_bind,riscv64,$(BOARD_VOL_KCONFIG),board-image,$(BOARD_DIR)/topo-$(basename $(notdir $@)),$@,$(BOARD_SIGN_PRIV))
	# The topology's images plus the ones this volume's .config selects
	# under "Userspace programs" (`make config`).
	# The images this volume's topology declares, from its own .config (the
	# shared board_elfs.list is the workspace config's: the gate's generic one
	# has the input server and the compositor, a board's may not).
	cd tests/host/topology-tests && KCONFIG_CONFIG="$(BOARD_VOL_KCONFIG)" CARGO_TARGET_DIR="$(OUT_TGT)/tests/host/topology-tests-board" $(CARGO) run -q --features azos_topology/board-image --bin board_elfs > "$@.elfs"
	python3 tools/image/gen_board_manifest.py $@.elfs --config $(BOARD_VOL_KCONFIG) $(IMAGE_ELFS_BOARD) > $@.manifest
	# The package installer stages under /fat/PKG: its tree grant cannot create
	# the directory it is rooted at, so the volume carries it.
	mmd -i $@ ::PKG
	mmd -i $@ ::AUDIT
	mmd -i $@ ::LOG
	@while IFS='=' read -r name path; do \
		[ -z "$$name" ] && continue; \
		mcopy -i $@ "$$path" "::$$name" || exit 1; \
	done < $@.manifest
	@rm -f $@.tmp_board_config.ini $@.tmp_board_bootmeta
	python3 tools/image/check_board_disk.py $@ $@.manifest
	$(BOARD_KEYCHECK) disk $@ $(IMAGE_HASHES_BOARD) $(if $(call image_test_key,$(SDK_KCONFIG_riscv64),$(IMAGE_NAMED_KEY)),$(MLSRV_ELF),/dev/null) tools/keys/test_pub.bin
	$(BOARD_KEYCHECK) disk $@ $(IMAGE_HASHES_BOARD) $(if $(call image_test_key,$(SDK_KCONFIG_riscv64),$(IMAGE_NAMED_KEY)),$(PKGD_ELF),/dev/null) tools/keys/test_pub.bin PKGD.ELF
	python3 tools/sign/check_board_keys.py sigs $@ "$(BOARD_TOPOLOGY_KEY)"
	@echo "[DISK] Board FAT32 image (topology-derived, signed topology for $(BOARD_VOL_KCONFIG)): $@ (autorun=$(AUTORUN_ELF))"

.PHONY: board-elfs
board-elfs: $(OUT_BUILD)/board_elfs.list
	@cat $(OUT_BUILD)/board_elfs.list

# ── aarch64 disk images (Phase 6 — userspace on aarch64) ─────────────────────
#
# `AARCH64_PAGE_SIZE=16384|65536` (see `TARGET_AARCH64` above) names every
# image below `build/disk-aarch64-16k*.img` / `-64k*` and fills it from that
# granule's ELFs; the default names and contents are the 4 KiB ones.
#
# Same recipe shape as the riscv64 images above, own variable (not a
# parameterized rule: `make`'s pattern rules cannot vary the ELF set the way
# `AUTORUN_ELF`/`CFG_EXTRA` vary a single name), carrying the aarch64 ELFs
# from `userspace-aarch64` instead. BEHAVIOR.MBL and POLICY.GGF too:
# the ring-3 ML service the behavior task spawns on this ISA as on riscv64
# reads both (weights, and the GGUF policy self-test) when it starts.
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX).img:         AUTORUN_ELF_AARCH64 := /fat/HELLO.ELF
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-systest.img: AUTORUN_ELF_AARCH64 := /fat/SYSTEST.ELF
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-uhello.img: AUTORUN_ELF_AARCH64 := /fat/UHELLO.ELF
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-abitest.img: AUTORUN_ELF_AARCH64 := /fat/ABITEST.ELF
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-ntest.img: AUTORUN_ELF_AARCH64 := /fat/NTEST.ELF
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-sdktestbase.img: AUTORUN_ELF_AARCH64 := /fat/SDKTEST.ELF
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-ipctest.img: AUTORUN_ELF_AARCH64 := /fat/IPCTEST.ELF
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-captest.img: AUTORUN_ELF_AARCH64 := /fat/CAPTEST.ELF
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-captest.img: DISK_EXTRA := $(LOGD_ELF_AARCH64)=LOGD.ELF
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-captest.img: $(LOGD_ELF_AARCH64)
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-vsbench.img: AUTORUN_ELF_AARCH64 := /fat/VSBENCH.ELF
# See `build/disk-vsbench.img`'s DISK_EXTRA.
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-vsbench.img: DISK_EXTRA := $(TOOLBOX_ELF_AARCH64)=TOOLBOX.ELF
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-vsbench.img: $(TOOLBOX_ELF_AARCH64)
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-reflex.img:  AUTORUN_ELF_AARCH64 := /fat/REFLEX.ELF
# aarch64 parity (this task): the network round-trip scenario. Needs
# `net_ip`/`net_gateway`/`net_mask`/`behavior_server_ip`/`behavior_server_port`
# in CONFIG.INI, which the other aarch64 images below do not — those lines
# are harmless on them too (nothing on this ISA reads `behavior_server_*`
# without a `behavior` task, which `kernel_main` does not create here), so
# they are written for every aarch64 image rather than carrying a second
# CONFIG.INI recipe for one name. Same host peer as riscv64's own
# `disk-compcli.img`: `tools/gate/fake_companion.py` on 10.0.2.2:9000 (QEMU SLIRP's
# gateway address maps to the host).
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-compcli.img: AUTORUN_ELF_AARCH64 := /fat/COMPCLI.ELF
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-compcli.img: DISK_EXTRA := $(COMPMGR_ELF_AARCH64)=COMPMGR.ELF
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-compcli.img: $(COMPMGR_ELF_AARCH64)
# The base of `build/disk-aarch64$(AARCH64_PG_SUFFIX)-drv.img`; see `build/disk-drv.img`.
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-drvbase.img: AUTORUN_ELF_AARCH64 :=
$(OUT_BUILD)/disk-aarch64-lxbench-base.img: AUTORUN_ELF_AARCH64 := /fat/LXSRV.ELF
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX).img $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-systest.img $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-abitest.img $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-ntest.img \
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-uhello.img $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-ipctest.img $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-captest.img $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-vsbench.img \
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-reflex.img $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-compcli.img \
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-drvbase.img $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-sdktestbase.img $(OUT_BUILD)/disk-aarch64-lxbench-base.img: \
		$(HELLO_ELF_AARCH64) $(SYSTEST_ELF_AARCH64) $(GPIO_DRV_ELF_AARCH64) $(MLSRV_ELF_AARCH64) \
		$(UHELLO_ELF_AARCH64) $(EPSRV_ELF_AARCH64) $(ABICHILD_ELF_AARCH64) $(VSSRV_ELF_AARCH64) \
		$(REFLEX_ELF_AARCH64) $(COMPCLI_ELF_AARCH64) $(CAPTEST_ELF_AARCH64) \
		$(LATBENCH_ELF_AARCH64) $(ABITEST_ELF_AARCH64) $(NTEST_ELF_AARCH64) $(IPCTEST_ELF_AARCH64) $(MEMPRESS_ELF_AARCH64) $(STRESS_ELF_AARCH64) $(ACCEL_ELF_AARCH64) \
		$(VSBENCH_ELF_AARCH64) $(OUT_BUILD)/policy.gguf $(OUT_BUILD)/policy.sig $(OUT_BUILD)/behavior.mbl \
		tools/keys/test_priv.bin $(CONFIG_SIG_TOOLS) $(VOLUME_NOTICES)
	@mkdir -p $(OUT_BUILD)
	dd if=/dev/zero of=$@ bs=1M count=32
	# U06-9/#30: extend the raw image by
	# TAIL_SECTORS (16 sectors = 8 KiB) and format ONLY the
	# first 32768 1-KiB blocks (32 MiB) as FAT32, leaving the tail
	# reserved -- see `kernel/src/reserved_tail.rs::TAIL_SECTORS`.
	# Without this the reserved region LINK.KEY/the entropy seed file live
	# in does not exist on this image (`reserved_tail::read`/`write` then
	# fail closed -- safe, but the key/seed never load). 65536 sectors x
	# 512 B = 32 MiB = 32768 KiB, the mkfs.fat BLOCKS unit.
	dd if=/dev/zero of=$@ bs=512 count=$(TAIL_SECTORS) seek=65536 conv=notrunc
	mkfs.fat -F 32 -n "ROBTOS" $@ 32768
	$(volume_notices)
	@printf "Hello from AzOS FAT32!\n" > $@.tmp_hello_aarch64.txt
	@printf "$(DISK_INI_aarch64)autorun=$(AUTORUN_ELF_AARCH64)\n" > $@.tmp_config_aarch64.ini
	@printf "format=1\nfactory=1\nactive_slot=a\nboot_count=0\nlast_good=a\nfw_version_a=0\nfw_version_b=0\n" \
		> $@.tmp_bootmeta_aarch64
	mcopy -i $@ $@.tmp_hello_aarch64.txt ::HELLO.TXT
	mcopy -i $@ $(HELLO_ELF_AARCH64) ::HELLO.ELF
	mcopy -i $@ $(SYSTEST_ELF_AARCH64) ::SYSTEST.ELF
	mcopy -i $@ $(GPIO_DRV_ELF_AARCH64) ::GPIODRV.ELF
	mcopy -i $@ $(MLSRV_ELF_AARCH64) ::MLSRV.ELF
	mcopy -i $@ $(UHELLO_ELF_AARCH64) ::UHELLO.ELF
	mcopy -i $@ $(EPSRV_ELF_AARCH64) ::EPSRV.ELF
	mcopy -i $@ $(ABICHILD_ELF_AARCH64) ::ABICHILD.ELF
	mcopy -i $@ $(VSSRV_ELF_AARCH64) ::VSSRV.ELF
	mcopy -i $@ $(REFLEX_ELF_AARCH64) ::REFLEX.ELF
	mcopy -i $@ $(COMPCLI_ELF_AARCH64) ::COMPCLI.ELF
	mcopy -i $@ $(CAPTEST_ELF_AARCH64) ::CAPTEST.ELF
	mcopy -i $@ $(LATBENCH_ELF_AARCH64) ::LATBENCH.ELF
	mcopy -i $@ $(ABITEST_ELF_AARCH64) ::ABITEST.ELF
	mcopy -i $@ $(NTEST_ELF_AARCH64) ::NTEST.ELF
	mcopy -i $@ $(IPCTEST_ELF_AARCH64) ::IPCTEST.ELF
	mcopy -i $@ $(MEMPRESS_ELF_AARCH64) ::MEMPRESS.ELF
	mcopy -i $@ $(STRESS_ELF_AARCH64) ::STRESS.ELF
	mcopy -i $@ $(ACCEL_ELF_AARCH64) ::ACCEL.ELF
	mcopy -i $@ $(VSBENCH_ELF_AARCH64) ::VSBENCH.ELF
	$(foreach f,$(DISK_EXTRA),mcopy -i $@ $(word 1,$(subst =, ,$(f))) ::$(word 2,$(subst =, ,$(f)));)
	# 8.3 names, as the FAT32 driver matches no other (`tests/host/fs-tests`).
	mcopy -i $@ $(OUT_BUILD)/behavior.mbl ::BEHAVIOR.MBL
	mcopy -i $@ $(OUT_BUILD)/policy.gguf ::POLICY.GGF
	mcopy -i $@ $(OUT_BUILD)/policy.sig ::POLICY.SIG
	$(call provision_and_sign_config,$@.tmp_config_aarch64.ini,$@.tmp_config_aarch64.sig)
	mcopy -i $@ $@.tmp_config_aarch64.ini ::CONFIG.INI
	mcopy -i $@ $@.tmp_config_aarch64.sig ::CONFIG.SIG
	mcopy -i $@ $@.tmp_bootmeta_aarch64 ::BOOTMETA
	@rm -f $@.tmp_config_aarch64.ini $@.tmp_config_aarch64.sig $@.tmp_hello_aarch64.txt $@.tmp_bootmeta_aarch64
	@echo "[DISK] aarch64 FAT32 image: $@ (autorun=$(AUTORUN_ELF_AARCH64))"

# See `build/disk-drv.img`.
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-drv.img: $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-drvbase.img $(BUZZ_DRV_ELF_AARCH64) $(INA_DRV_ELF_AARCH64) $(RNG_DRV_ELF_AARCH64) $(RTC_DRV_ELF_AARCH64) $(HID_DRV_ELF_AARCH64) $(COMPMGR_ELF_AARCH64) $(INA219_AZ_AARCH64)
	cp $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-drvbase.img $@
	mcopy -i $@ $(BUZZ_DRV_ELF_AARCH64) ::BUZZDRV.ELF
	mcopy -i $@ $(INA_DRV_ELF_AARCH64) ::INADRV.ELF
	$(if $(INA219_AZ_AARCH64),mcopy -i $@ $(INA219_AZ_AARCH64) ::INA219.AZ)
	mcopy -i $@ $(RNG_DRV_ELF_AARCH64) ::RNGDRV.ELF
	mcopy -i $@ $(RTC_DRV_ELF_AARCH64) ::RTCDRV.ELF
	mcopy -i $@ $(HID_DRV_ELF_AARCH64) ::HIDDRV.ELF
	mcopy -i $@ $(COMPMGR_ELF_AARCH64) ::COMPMGR.ELF
	@echo "[DISK] aarch64 FAT32 image: $@ (ring-3 drivers BUZZDRV.ELF, INADRV.ELF, RNGDRV.ELF, RTCDRV.ELF, and COMPMGR.ELF, which starts them)"

# See `build/disk-sh.img`.
$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-sh.img: $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-drvbase.img $(SH_ELF_AARCH64) $(TERMD_ELF_AARCH64) $(NAMESD_ELF_AARCH64) $(COMPMGR_ELF_AARCH64) $(TOOLBOX_ELF_AARCH64) $(COREUTIL_ELF_AARCH64) $(EXT4D_ELF_AARCH64) $(POWER_ELF_AARCH64) $(FAM_ELFS_AARCH64) $(TRACECTL_ELF_AARCH64) $(DECISD_ELF_AARCH64) $(call image_if,ACPID,$(ACPID_ELF_AARCH64)) $(INPUTD_ELF_AARCH64) $(COMPSRV_ELF_AARCH64) $(LOGD_ELF_AARCH64) $(WHY_ELF_AARCH64) $(call image_if,RG,$(RG_ELF_AARCH64)) $(call image_if,FD,$(FD_ELF_AARCH64)) $(call image_if,KIBI,$(KIBI_ELF_AARCH64)) $(INSTALL_ELF_AARCH64) $(PKGD_ELF_AARCH64) $(PKG_ELF_AARCH64) $(RPCSRV_ELF_AARCH64) $(ZENOHD_ELF_AARCH64) $(VMMD_ELF_AARCH64) $(PTPD_ELF_AARCH64) $(NTPD_ELF_AARCH64) $(AUDIOD_ELF_AARCH64) $(RPCQUIC_ELF_AARCH64) $(MCPD_ELF_AARCH64) $(SSHD_ELF_AARCH64) $(LOGIND_ELF_AARCH64) $(AUDREF_ELF_AARCH64) $(PRESSD_ELF_AARCH64)
	cp $< $@
	mmd -i $@ ::PKG
	mmd -i $@ ::AUDIT
	mmd -i $@ ::LOG
	mcopy -i $@ $(SH_ELF_AARCH64) ::SH.ELF
	mcopy -i $@ $(TERMD_ELF_AARCH64) ::TERMD.ELF
	mcopy -i $@ $(NAMESD_ELF_AARCH64) ::NAMESD.ELF
	mcopy -i $@ $(COMPMGR_ELF_AARCH64) ::COMPMGR.ELF
	mcopy -i $@ $(TOOLBOX_ELF_AARCH64) ::TOOLBOX.ELF
	mcopy -i $@ $(COREUTIL_ELF_AARCH64) ::COREUTIL.ELF
	mcopy -i $@ $(EXT4D_ELF_AARCH64) ::EXT4D.ELF
	mcopy -i $@ $(POWER_ELF_AARCH64) ::POWER.ELF
	mcopy -i $@ $(FLIGHT_ELF_AARCH64) ::FLIGHT.ELF
	mcopy -i $@ $(BEHAVIOR_ELF_AARCH64) ::BEHAVIOR.ELF
	mcopy -i $@ $(CONFIG_ELF_AARCH64) ::CONFIG.ELF
	mcopy -i $@ $(OTA_ELF_AARCH64) ::OTA.ELF
	mcopy -i $@ $(TRACECTL_ELF_AARCH64) ::TRACECTL.ELF
	mcopy -i $@ $(DECISD_ELF_AARCH64) ::DECISD.ELF
	$(call image_if,ACPID,mcopy -i $@ $(ACPID_ELF_AARCH64) ::ACPID.ELF)
	mcopy -i $@ $(INPUTD_ELF_AARCH64) ::INPUTD.ELF
	mcopy -i $@ $(COMPSRV_ELF_AARCH64) ::COMPSRV.ELF
	mcopy -i $@ $(LOGD_ELF_AARCH64) ::LOGD.ELF
	mcopy -i $@ $(WHY_ELF_AARCH64) ::WHY.ELF
	$(call image_if,RG,mcopy -i $@ $(RG_ELF_AARCH64) ::RG.ELF)
	$(call image_if,FD,mcopy -i $@ $(FD_ELF_AARCH64) ::FD.ELF)
	$(call image_if,KIBI,mcopy -i $@ $(KIBI_ELF_AARCH64) ::KIBI.ELF)
	mcopy -i $@ $(INSTALL_ELF_AARCH64) ::INSTALL.ELF
	mcopy -i $@ $(PKGD_ELF_AARCH64) ::PKGD.ELF
	mcopy -i $@ $(PKG_ELF_AARCH64) ::AZPKG.ELF
	mcopy -i $@ $(RPCSRV_ELF_AARCH64) ::RPCSRV.ELF
	mcopy -i $@ $(ZENOHD_ELF_AARCH64) ::ZENOHD.ELF
	mcopy -i $@ $(PTPD_ELF_AARCH64) ::PTPD.ELF
	mcopy -i $@ $(NTPD_ELF_AARCH64) ::NTPD.ELF
	mcopy -i $@ $(AUDIOD_ELF_AARCH64) ::AUDIOD.ELF
	mcopy -i $@ $(RPCQUIC_ELF_AARCH64) ::RPCQUIC.ELF
	mcopy -i $@ $(MCPD_ELF_AARCH64) ::MCPD.ELF
	mcopy -i $@ $(SSHD_ELF_AARCH64) ::SSHD.ELF
	mcopy -i $@ $(LOGIND_ELF_AARCH64) ::LOGIND.ELF
	mcopy -i $@ $(AUDREF_ELF_AARCH64) ::AUDREF.ELF
	mcopy -i $@ $(PRESSD_ELF_AARCH64) ::PRESSD.ELF
	mcopy -i $@ $(VMMD_ELF_AARCH64) ::VMMD.ELF
	@echo "[DISK] aarch64 FAT32 image: $@ (user shell SH.ELF, TOOLBOX.ELF, POWER.ELF, FLIGHT/BEHAVIOR/CONFIG/OTA.ELF, TRACECTL.ELF, DECISD.ELF, LOGD.ELF, WHY.ELF, PKGD.ELF, AZPKG.ELF, RPCSRV.ELF, ZENOHD.ELF, PTPD.ELF, NTPD.ELF, RPCQUIC.ELF, MCPD.ELF, SSHD.ELF)"

# The ring-3 ext4 rows (Kconfig FS_EXT4_RING3, tools/gate/ci_check.sh
# `ext4_ring3_rows`): the ext4 volume they read, made by the host's mke2fs
# (tools/image/make_ext4_fixture.py for its tree), and the shell volume with
# EXT4D.ELF on it (every shell volume carries it) as the first partition of a GPT medium whose second is that
# volume. `--id ext4` gives it the GUID of `FS_EXT4_RING3_PARTITION`'s default.
EXT4_FIXTURE := $(OUT_BUILD)/ext4-fixture.img
$(EXT4_FIXTURE): tools/image/make_ext4_fixture.py
	@mkdir -p $(OUT_BUILD)
	python3 tools/image/make_ext4_fixture.py $@

$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-ext4.img: $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-sh.img $(EXT4D_ELF_AARCH64) \
		$(EXT4_FIXTURE) tools/image/make_parted_disk.py tools/image/azos_records.py
	cp $< $@.vol
	python3 tools/image/make_parted_disk.py --gpt --id ext4 --vol $(EXT4_FIXTURE) $@.vol $@
	@rm -f $@.vol
	@echo "[DISK] aarch64 ext4 medium: $@ (the shell volume with EXT4D.ELF, and an ext4 partition)"

# See `build/disk-lx.img`.
$(OUT_BUILD)/disk-aarch64-lx.img: $(OUT_BUILD)/disk-aarch64-drvbase.img $(LXSRV_ELF_AARCH64) $(COMPMGR_ELF_AARCH64) $(LXTEST_KO_AARCH64) $(LX_KO_A64) $(LX_XZTEST) tools/build/lx_licences.py
	cp $(OUT_BUILD)/disk-aarch64-drvbase.img $@
	mcopy -i $@ $(LXSRV_ELF_AARCH64) ::LXSRV.ELF
	mcopy -i $@ $(COMPMGR_ELF_AARCH64) ::COMPMGR.ELF
	mcopy -i $@ $(OUT_BUILD)/lx/lxtest-aarch64.ko ::LXTEST.KO
	@if [ -f $(LX_KBUILD_DIR)/aarch64/xz_dec.ko ]; then \
		mcopy -i $@ $(LX_KBUILD_DIR)/aarch64/lxbase.ko ::LXBASE.KO && \
		mcopy -i $@ $(LX_KBUILD_DIR)/aarch64/xz_dec.ko ::XZ_DEC.KO && \
		mcopy -i $@ $(LX_KBUILD_DIR)/XZTEST.XZ ::XZTEST.XZ && \
		echo "[DISK] $@: + Kbuild modules LXBASE.KO, XZ_DEC.KO, fixture XZTEST.XZ"; fi
	python3 tools/build/lx_licences.py --write $@
	@echo "[DISK] aarch64 FAT32 image: $@ (Linux server skeleton LXSRV.ELF, test module LXTEST.KO)"

# The comparison volumes (`make lx-compare`): the lx disk's
# files (taken from that disk, so each image keeps ONE recipe line that copies
# it, which tests/host/seccomp-tests checks against IMAGE_ELFS) on a volume
# whose CONFIG.INI autoruns LXSRV.ELF.
LX_BENCH_FILES := LXSRV.ELF LXTEST.KO LXBASE.KO XZ_DEC.KO XZTEST.XZ LXLICENS.TXT
$(OUT_BUILD)/disk-lxbench.img: $(OUT_BUILD)/disk-lxbench-base.img $(OUT_BUILD)/disk-lx.img
	rm -rf $(OUT_BUILD)/lx/bench-rv && mkdir -p $(OUT_BUILD)/lx/bench-rv
	for f in $(LX_BENCH_FILES); do mcopy -i $(OUT_BUILD)/disk-lx.img ::$$f $(OUT_BUILD)/lx/bench-rv/$$f || exit 1; done
	cp $(OUT_BUILD)/disk-lxbench-base.img $@
	for f in $(LX_BENCH_FILES); do mcopy -i $@ $(OUT_BUILD)/lx/bench-rv/$$f ::$$f || exit 1; done

$(OUT_BUILD)/disk-aarch64-lxbench.img: $(OUT_BUILD)/disk-aarch64-lxbench-base.img $(OUT_BUILD)/disk-aarch64-lx.img
	rm -rf $(OUT_BUILD)/lx/bench-a64 && mkdir -p $(OUT_BUILD)/lx/bench-a64
	for f in $(LX_BENCH_FILES); do mcopy -i $(OUT_BUILD)/disk-aarch64-lx.img ::$$f $(OUT_BUILD)/lx/bench-a64/$$f || exit 1; done
	cp $(OUT_BUILD)/disk-aarch64-lxbench-base.img $@
	for f in $(LX_BENCH_FILES); do mcopy -i $@ $(OUT_BUILD)/lx/bench-a64/$$f ::$$f || exit 1; done

# See `build/disk-lxabi.img`.
$(OUT_BUILD)/disk-aarch64-lxabi.img: $(OUT_BUILD)/disk-aarch64-sh.img $(LXHELLO_ELF_AARCH64)
	cp $(OUT_BUILD)/disk-aarch64-sh.img $@
	mcopy -i $@ $(LXHELLO_ELF_AARCH64) ::LXHELLO.ELF
	@echo "[DISK] aarch64 FAT32 image: $@ (user shell + static Linux LXHELLO.ELF)"

# ── aarch64 secure-boot fixtures (Ed25519 accept / reject / recover) ─────────
#
# The SAME three fixtures as riscv64's `disk-signed`/`disk-badsig`/
# `disk-recovery` above, over the aarch64 base image. The payloads and
# signatures are reused VERBATIM (`build/KERN_A.BIN`, `KERN_A.SIG`,
# `KERN_BAD.SIG`, `KERN_R.BIN`, `KERN_R.SIG`) and deliberately NOT
# regenerated per ISA: `crates/core/ota::secure_boot` verifies FILES read off the
# FAT volume, never the running kernel image, so an Ed25519 signature over
# `KERN_A.BIN` means exactly the same thing to an aarch64 kernel as to a
# riscv64 one. Regenerating them here would fork the fixtures and let the two
# ISAs' rows drift apart while both stayed green.
#
# `build/disk-aarch64.img` carries BOOTMETA (added above, for parity with
# riscv64's `disk.img`) and no KERN_A.* — so on its own it is the CONTROL:
# slot A answers SignatureAbsent before any crypto runs.
$(OUT_BUILD)/disk-aarch64-signed.img: $(OUT_BUILD)/disk-aarch64.img $(OUT_BUILD)/KERN_A.BIN $(OUT_BUILD)/KERN_A.SIG
	cp $(OUT_BUILD)/disk-aarch64.img $@
	mcopy -o -i $@ $(OUT_BUILD)/KERN_A.BIN ::KERN_A.BIN
	mcopy -o -i $@ $(OUT_BUILD)/KERN_A.SIG ::KERN_A.SIG
	@echo "[DISK] aarch64 FAT32 image with signed slot A: $@"

# The same over the aarch64 shell volume (see `disk-sh-signed.img`).
$(OUT_BUILD)/disk-aarch64-sh-signed.img: $(OUT_BUILD)/disk-aarch64-sh.img $(OUT_BUILD)/KERN_A.BIN $(OUT_BUILD)/KERN_A.SIG
	cp $(OUT_BUILD)/disk-aarch64-sh.img $@
	mcopy -o -i $@ $(OUT_BUILD)/KERN_A.BIN ::KERN_A.BIN
	mcopy -o -i $@ $(OUT_BUILD)/KERN_A.SIG ::KERN_A.SIG
	@echo "[DISK] aarch64 FAT32 shell image with signed slot A: $@"

$(OUT_BUILD)/disk-aarch64-badsig.img: $(OUT_BUILD)/disk-aarch64-signed.img $(OUT_BUILD)/KERN_BAD.SIG
	cp $(OUT_BUILD)/disk-aarch64-signed.img $@
	mcopy -o -i $@ $(OUT_BUILD)/KERN_BAD.SIG ::KERN_A.SIG
	@echo "[DISK] aarch64 FAT32 image with CORRUPTED slot A signature: $@"

# Slot A unsigned (inherited from the base image), slot R signed — the
# one-file delta that turns the control's refusal into the
# fall to recovery. On aarch64 the reset at the end of that fall is PSCI
# `SYSTEM_RESET` (`arch-api`'s `Boot::reboot`), not SBI.
$(OUT_BUILD)/disk-aarch64-recovery.img: $(OUT_BUILD)/disk-aarch64.img $(OUT_BUILD)/KERN_R.BIN $(OUT_BUILD)/KERN_R.SIG
	cp $(OUT_BUILD)/disk-aarch64.img $@
	mcopy -o -i $@ $(OUT_BUILD)/KERN_R.BIN ::KERN_R.BIN
	mcopy -o -i $@ $(OUT_BUILD)/KERN_R.SIG ::KERN_R.SIG
	@echo "[DISK] aarch64 FAT32 image with unsigned slot A and a SIGNED recovery slot: $@"

# Seccomp image binding (crates/core/caps/src/seccomp.rs): a profile follows the
# BYTES of an image, never the name they are copied under.
#
# RENAMED: the ABITEST image with uhello's bytes copied over ABITEST.ELF.
# Autorun opens /fat/ABITEST.ELF, the digest is uhello's, so uhello runs under
# UHELLO.ELF's profile and its getpid is refused. Bound by name, it would run
# under ABITEST.ELF's wider row, which allows getpid.
# Gate row: the captest volume inside partition 0 of a GPT medium, with a
# 64-sector raw partition after it. `disk-part-row` grants both by the GUIDs
# `--id disk-part` gives them.
# See tools/image/make_parted_disk.py for the layout.
$(OUT_BUILD)/disk-parted.img: $(OUT_BUILD)/disk-captest.img tools/image/make_parted_disk.py tools/image/azos_records.py
	python3 tools/image/make_parted_disk.py --gpt --id disk-part --raw 64 $(OUT_BUILD)/disk-captest.img $@

# Gate row `riscv64: GPT records partition`: disk.img's FAT32 volume inside
# partition 0 of a GPT medium laid out to its end, disk.img's reserved tail
# (the device record) in the AzOS records partition. See
# tools/image/make_parted_disk.py for the layout.
$(OUT_BUILD)/disk-gpt.img: $(OUT_BUILD)/disk.img tools/image/make_parted_disk.py tools/image/azos_records.py
	python3 tools/image/make_parted_disk.py --gpt $(OUT_BUILD)/disk.img $@

$(OUT_BUILD)/disk-seccomp-renamed.img: $(OUT_BUILD)/disk-abitest.img $(UHELLO_ELF)
	cp $(OUT_BUILD)/disk-abitest.img $@
	mcopy -o -i $@ $(UHELLO_ELF) ::ABITEST.ELF
	@echo "[DISK] FAT32 image: $@ (ABITEST.ELF carries uhello's bytes)"

# REPLACED: the UHELLO image with UHELLO.ELF one byte longer. Still a loadable
# ELF (the byte lands after the section header table, which ends the file), and
# its digest matches no shipped ELF, so the kernel refuses to exec it.
$(OUT_BUILD)/disk-seccomp-replaced.img: $(OUT_BUILD)/disk-uhello.img $(UHELLO_ELF)
	cp $(OUT_BUILD)/disk-uhello.img $@
	cp $(UHELLO_ELF) $(OUT_BUILD)/uhello-replaced.elf
	printf '\n' >> $(OUT_BUILD)/uhello-replaced.elf
	mcopy -o -i $@ $(OUT_BUILD)/uhello-replaced.elf ::UHELLO.ELF
	@echo "[DISK] FAT32 image: $@ (UHELLO.ELF is one byte longer than the shipped ELF)"

# Same image, provisioned with a board seed, used to prove the `link-provisioning-enforced`
# seed gate ACCEPTS a valid seed. A gate exercised only by its negative test is
# indistinguishable from a gate that always refuses, so CI runs both halves.
$(OUT_BUILD)/disk-linkkey.img: $(OUT_BUILD)/disk.img $(PIN_TOOL)
	cp $(OUT_BUILD)/disk.img $@
	@dd if=/dev/urandom of=$@.tmp_seed bs=32 count=1 2>/dev/null
	# The kernel reads the seed from reserved tail sector 0 (`reserved_tail::LINK_KEY`),
	# which the USB MSC export cannot address; the only FAT copy is the robot's static
	# public key (the `Noise_IK` pin), for the PEER tools (`tools/gate/link_peer.py --image`, mtools).
	python3 tools/sign/companion_pin_provision.py $@ $@.tmp_seed --robot-pin-out $@.tmp_robotpin
	mcopy -i $@ $@.tmp_robotpin ::ROBOT.PIN
	@rm -f $@.tmp_seed $@.tmp_robotpin
	@echo "[DISK] FAT32 image with a board seed and ROBOT.PIN: $@"

# W2-B5: same image, CONFIG.SIG flipped by one bit — boots into the fail-closed
# state (`[CFG] WARNING ... fell back to factory defaults`). One flipped bit,
# not a missing file, so Ed25519 verification actually runs and rejects: byte
# 32, the first byte of the v2 sidecar's signature (bytes 0-31 are its magic,
# version, device id and counter, which would be refused before the curve).
$(OUT_BUILD)/disk-configtamper.img: $(OUT_BUILD)/disk.img
	cp $< $@
	mcopy -n -i $@ ::CONFIG.SIG $@.tmp_tamper.sig
	python3 -c "d = bytearray(open('$@.tmp_tamper.sig', 'rb').read()); d[32] ^= 0x01; open('$@.tmp_tamper.sig', 'wb').write(d)"
	mcopy -o -i $@ $@.tmp_tamper.sig ::CONFIG.SIG
	@rm -f $@.tmp_tamper.sig
	@echo "[DISK] FAT32 image: $@ (CONFIG.SIG tampered — boots into fail-closed state)"

# W2-A4: COMPCLI autorun + the board seed. companion_client refuses
# to start without one, and the peer (`fake_companion.py --robot-pin`) needs the seed's
# robot pin, left at build/compcli_robotpin.txt.
#
# The seed sits in reserved tail sector 0 (`reserved_tail::LINK_KEY`,
# unaddressable over the USB MSC export), as for `build/disk-linkkey.img` above.
# This recipe has no peer that needs a FAT copy: `fake_companion.py --robot-pin`
# reads build/compcli_robotpin.txt directly on the host.
$(OUT_BUILD)/disk-compcli-linkkey.img: $(OUT_BUILD)/disk-compcli.img $(PIN_TOOL)
	@cp $< $@
	@dd if=/dev/urandom of=$@.tmp_seed bs=32 count=1 2>/dev/null
	python3 tools/sign/companion_pin_provision.py $@ $@.tmp_seed --robot-pin-out $(OUT_BUILD)/compcli_robotpin.txt
	@rm -f $@.tmp_seed
	@echo "[DISK] FAT32 image with COMPCLI autorun + reserved-sector board seed: $@"

# ── Secure-boot fixtures (Ed25519 accept / reject) ───────────────────────────
#
# `build/disk.img` carries no KERN_A.BIN and no KERN_A.SIG, so the only
# secure-boot scenario it can support is "signature file absent" — which
# `secure_boot_verify_slot_detailed()` answers before touching any crypto.
# These two images add the missing halves: one with a VALID signature (the
# Ed25519 verifier must run and accept) and one whose signature is
# mathematically wrong (the verifier must run and reject). Same argument as
# `build/disk-linkkey.img` above: a gate only ever observed refusing is
# indistinguishable from a gate wired to always refuse.
#
# The signing key is a TEST pair generated on demand into tools/keys/ and
# never committed — see tools/sign/gen_test_key.py for why generating beats
# shipping a fixed pair. `tools/keys/.gitignore` already excludes both halves.
TEST_PRIV_KEY := tools/keys/test_priv.bin
TEST_PUB_KEY  := tools/keys/test_pub.bin
# The test module key (native .az modules), made by the same run.
TEST_MODULE_PRIV_KEY := tools/keys/test_module_priv.bin
TEST_MODULE_PUB_KEY  := tools/keys/test_module_pub.bin

# One recipe, two outputs. gen_test_key.py is idempotent (keeps an intact
# private key, always re-derives the public half), so make invoking it once per
# target is harmless.
$(TEST_PRIV_KEY) $(TEST_PUB_KEY) $(TEST_MODULE_PRIV_KEY) $(TEST_MODULE_PUB_KEY): tools/sign/gen_test_key.py
	python3 tools/sign/gen_test_key.py

# The GGUF policy file's Ed25519 sidecar: a bare 64-byte signature over the
# exact bytes, the CONFIG.SIG format and key (`gen_config_sig.py`), which the
# inference service always verifies before its start-up self-test parses the
# file. 8.3 name on the volume: POLICY.SIG.
$(OUT_BUILD)/policy.sig: $(OUT_BUILD)/policy.gguf tools/sign/gen_config_sig.py $(TEST_PRIV_KEY)
	python3 tools/sign/gen_config_sig.py $(OUT_BUILD)/policy.gguf --priv $(TEST_PRIV_KEY) --out $@

# The behaviour model: the MLP of policy.gguf as a signed `.MBL` bundle, one
# `gguf` variant (`tools/image/make_mbl.py`), which the inference service
# (MLSRV.ELF) loads and serves through the Infer interface. 16 bytes in (4 x f32), 12 out
# (3 x f32); the cost table is the figures the broker admits a call on: a run
# measured in tens of microseconds is signed at 1 ms, inside the 10 ms the loop
# gives a call. The file is found by its extension, so the name is free.
$(OUT_BUILD)/behavior.mbl: $(OUT_BUILD)/policy.gguf tools/image/make_mbl.py tools/sign/sigalg.py $(BEHAVIOR_MBL_SRC) $(TEST_PRIV_KEY)
	python3 tools/image/make_mbl.py $(BEHAVIOR_MBL_ARGS) --priv $(TEST_PRIV_KEY) --out $@

# The signed slot payload. Content is arbitrary as far as Ed25519 cares, so it
# is generated rather than pulled from a build artifact: no dependency on
# riscv64-unknown-elf-objcopy (not installed everywhere), and no risk of the
# fixture changing size under us. Deterministic seed so a rebuild produces
# byte-identical output and cargo/make stay quiet.
#
# 256 KiB is chosen, not arbitrary: it is comfortably under both
# SECURE_BOOT_MAX_IMAGE_SIZE and MAX_VERIFY_SIZE (2 MiB each — exceeding either
# yields ImageTooLargeToVerify or a bogus SignatureInvalid), while spanning 64
# SECURE_BOOT_READ_CHUNK_SIZE reads, so the chunked `read_slot_image()` loop is
# exercised rather than short-circuited by a single-chunk file.
$(OUT_BUILD)/KERN_A.BIN:
	@mkdir -p $(OUT_BUILD)
	python3 -c "import random; random.seed(0x52424F53); open('$(OUT_BUILD)/KERN_A.BIN','wb').write(random.randbytes(262144))"
	@echo "[SECBOOT] slot payload: $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(OUT_BUILD)/KERN_A.SIG: $(OUT_BUILD)/KERN_A.BIN $(TEST_PRIV_KEY)
	python3 tools/sign/sign_ota.py $(OUT_BUILD)/KERN_A.BIN --fw-version 1 --priv $(TEST_PRIV_KEY) --out $@

# Bad signature: well-formed RSIG header, trusted public key, wrong scalar.
# Anything cruder (missing file, broken magic, foreign key) is rejected before
# sig_verify is ever called. See tools/sign/corrupt_sig.py.
$(OUT_BUILD)/KERN_BAD.SIG: $(OUT_BUILD)/KERN_A.SIG tools/sign/corrupt_sig.py
	python3 tools/sign/corrupt_sig.py $(OUT_BUILD)/KERN_A.SIG $@

# ACCEPT fixture: image + matching signature at the FAT volume ROOT. Root, not
# a /fat subdirectory — `secure_boot.rs` reaches the FAT32 driver directly
# rather than through the VFS mount point, and U-Boot's `fatload` (tools/image/boot.cmd)
# can only produce the root layout anyway.
$(OUT_BUILD)/disk-signed.img: $(OUT_BUILD)/disk.img $(OUT_BUILD)/KERN_A.BIN $(OUT_BUILD)/KERN_A.SIG
	cp $(OUT_BUILD)/disk.img $@
	mcopy -o -i $@ $(OUT_BUILD)/KERN_A.BIN ::KERN_A.BIN
	mcopy -o -i $@ $(OUT_BUILD)/KERN_A.SIG ::KERN_A.SIG
	@echo "[DISK] FAT32 image with signed slot A: $@"

# The shell volume with the signed slot A: the QEMU volume of the whole-system
# update rows that stage a bundle over the network (`azpkg fetch-update`, then
# `ota switch`), which need the installer, `azpkg` and `ota` (the shell image)
# and a slot A that verifies under the test key (the secure-boot kernel).
$(OUT_BUILD)/disk-sh-signed.img: $(OUT_BUILD)/disk-sh.img $(OUT_BUILD)/KERN_A.BIN $(OUT_BUILD)/KERN_A.SIG
	cp $(OUT_BUILD)/disk-sh.img $@
	mcopy -o -i $@ $(OUT_BUILD)/KERN_A.BIN ::KERN_A.BIN
	mcopy -o -i $@ $(OUT_BUILD)/KERN_A.SIG ::KERN_A.SIG
	@echo "[DISK] FAT32 shell image with signed slot A: $@"

# The system volume of a development build that enforces secure boot
# (SECBOOT_SUFFIX, mk/vars.mk): any volume plus the slot image and its
# signature by the TEST key, which that build's kernel embeds. The payload is
# the fixture above: QEMU loads the kernel with -kernel, so the slot file is
# what secure boot verifies, not what runs.
$(OUT_BUILD)/%-signed.img: $(OUT_BUILD)/%.img $(OUT_BUILD)/KERN_A.BIN $(OUT_BUILD)/KERN_A.SIG
	cp $< $@
	mcopy -o -i $@ $(OUT_BUILD)/KERN_A.BIN ::KERN_A.BIN
	mcopy -o -i $@ $(OUT_BUILD)/KERN_A.SIG ::KERN_A.SIG
	@echo "[DISK] FAT32 image: $@ (the volume plus a slot image signed with the TEST key)"

# REJECT fixture: identical, except KERN_A.SIG has one flipped bit in s.
$(OUT_BUILD)/disk-badsig.img: $(OUT_BUILD)/disk-signed.img $(OUT_BUILD)/KERN_BAD.SIG
	cp $(OUT_BUILD)/disk-signed.img $@
	mcopy -o -i $@ $(OUT_BUILD)/KERN_BAD.SIG ::KERN_A.SIG
	@echo "[DISK] FAT32 image with CORRUPTED slot A signature: $@"

# RECOVERY fixture: slot A unsigned, slot R signed.
#
# `build/disk.img` already lacks KERN_A.SIG, so slot A answers
# SignatureAbsent — the same refusal the "rejects unsigned" control asserts.
# The ONLY difference here is that a signed KERN_R.BIN exists, so the enforced
# kernel must steer BOOTMETA at R and reset instead of halting. That one-file
# delta is what makes the pair discriminating: same kernel, same slot-A
# verdict, opposite outcome.
#
# Distinct content from KERN_A.BIN (different seed) so that a bug which
# verified A's bytes while claiming to verify R would fail the signature
# rather than pass by coincidence.
$(OUT_BUILD)/KERN_R.BIN:
	@mkdir -p $(OUT_BUILD)
	python3 -c "import random; random.seed(0x5245434F); open('$(OUT_BUILD)/KERN_R.BIN','wb').write(random.randbytes(262144))"
	@echo "[SECBOOT] recovery payload: $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(OUT_BUILD)/KERN_R.SIG: $(OUT_BUILD)/KERN_R.BIN $(TEST_PRIV_KEY)
	python3 tools/sign/sign_ota.py $(OUT_BUILD)/KERN_R.BIN --fw-version 1 --priv $(TEST_PRIV_KEY) --out $@

# UNFIT-SLOT fixture: slot A signed and bootable,
# slot B present with a mathematically wrong signature.
#
# This is the shape of the attack the `bad_slots` record exists for: the board
# keeps running A (which verifies), while B holds an image that could be
# selected by a rollback. The boot gate must verify B even though it is not
# booting it, and write the verdict down.
#
# Corrupt, not absent: an absent .SIG answers `Unverified`, which is also what
# an *uninstalled* slot looks like, and the kernel deliberately does not brand
# that. Only `Failed` condemns a slot, so the fixture has to produce `Failed`.
$(OUT_BUILD)/KERN_B.BIN:
	@mkdir -p $(OUT_BUILD)
	python3 -c "import random; random.seed(0x4B45524E); open('$(OUT_BUILD)/KERN_B.BIN','wb').write(random.randbytes(262144))"
	@echo "[SECBOOT] slot B payload: $@ ($$(wc -c < $@ | tr -d ' ') bytes)"

$(OUT_BUILD)/KERN_B.SIG: $(OUT_BUILD)/KERN_B.BIN $(TEST_PRIV_KEY)
	python3 tools/sign/sign_ota.py $(OUT_BUILD)/KERN_B.BIN --fw-version 1 --priv $(TEST_PRIV_KEY) --out $@

$(OUT_BUILD)/KERN_B_BAD.SIG: $(OUT_BUILD)/KERN_B.SIG tools/sign/corrupt_sig.py
	python3 tools/sign/corrupt_sig.py $(OUT_BUILD)/KERN_B.SIG $@

$(OUT_BUILD)/disk-badslotb.img: $(OUT_BUILD)/disk-signed.img $(OUT_BUILD)/KERN_B.BIN $(OUT_BUILD)/KERN_B_BAD.SIG
	cp $(OUT_BUILD)/disk-signed.img $@
	mcopy -o -i $@ $(OUT_BUILD)/KERN_B.BIN ::KERN_B.BIN
	mcopy -o -i $@ $(OUT_BUILD)/KERN_B_BAD.SIG ::KERN_B.SIG
	@echo "[DISK] FAT32 image with signed slot A and an UNFIT slot B: $@"

$(OUT_BUILD)/disk-recovery.img: $(OUT_BUILD)/disk.img $(OUT_BUILD)/KERN_R.BIN $(OUT_BUILD)/KERN_R.SIG
	cp $(OUT_BUILD)/disk.img $@
	mcopy -o -i $@ $(OUT_BUILD)/KERN_R.BIN ::KERN_R.BIN
	mcopy -o -i $@ $(OUT_BUILD)/KERN_R.SIG ::KERN_R.SIG
	@echo "[DISK] FAT32 image with unsigned slot A and a SIGNED recovery slot: $@"


# The third-party table (each ELF that was built, empty
# otherwise) is a target of its own, so an output tree whose image table is
# already current still gets it.
$(IMAGE_HASHES_X86_64): userspace/image_hashes.py $(IMAGE_ELF_PATHS_X86_64_BOUND) $(USER_ON_STAMP) \
               $(if $(LXRT_NEED_X86_64),$(LXRT_ELF_X86_64)) $(if $(LXVDSO_NEED_X86_64),$(LXVDSO_SO_X86_64)) $(THIRDPARTY_HASHES_X86_64) $(if $(SYSIMG_ON),$(SYSIMG_ELF_X86_64))
	@mkdir -p $(OUT_BUILD)
	$(if $(or $(SYSIMG_ON),$(filter-out $(LXHELLO_ELF_X86_64),$(IMAGE_ELF_PATHS_X86_64_BOUND))),python3 tools/lint/user_entry_lint.py --image $(if $(SYSIMG_ON),--sysimage=$(SYSIMG_ELF_X86_64) --sysimage=$(call std_image,$(SYSIMG_ELF_X86_64))) $(filter-out $(LXHELLO_ELF_X86_64),$(IMAGE_ELF_PATHS_X86_64_BOUND)))
	$(if $(filter-out $(LXHELLO_ELF_X86_64),$(IMAGE_ELF_PATHS_X86_64_BOUND)),python3 tools/lint/elf_relocs.py --pie $(filter-out $(LXHELLO_ELF_X86_64),$(IMAGE_ELF_PATHS_X86_64_BOUND)))
	python3 userspace/image_hashes.py $@ $(IMAGE_ELFS_X86_64_BOUND) $(if $(LXRT_NEED_X86_64),--runtime=$(LXRT_ELF_X86_64)) $(if $(SYSIMG_ON),--sysimage=$(SYSIMG_ELF_X86_64) --stdimage=$(call std_image,$(SYSIMG_ELF_X86_64)))

$(THIRDPARTY_HASHES_X86_64): userspace/image_hashes.py $(wildcard $(RELIBC_HELLO_ELF_x86_64))
	@mkdir -p $(OUT_BUILD)
	python3 userspace/image_hashes.py --const THIRDPARTY_SHA256 --skip-missing $@ $(THIRDPARTY_ELFS_X86_64)

# ── x86_64 disk images ──────────────────────────────────────────────────────
#
# The aarch64 images' recipe with the x86_64 ELFs: a 32 MiB FAT32 volume and
# its reserved tail, CONFIG.INI signed with the test key, the ML service's
# weights. `disk-x86_64.img` names no autorun image (the console program,
# Kconfig CONSOLE_PROGRAM, is the first user task); the others autorun one
# test. QEMU attaches it as a virtio-blk-device on microvm's virtio-mmio
# window (`make qemu`).
$(OUT_BUILD)/disk-x86_64.img:         AUTORUN_ELF_X86_64 :=
$(OUT_BUILD)/disk-x86_64-abitest.img: AUTORUN_ELF_X86_64 := /fat/ABITEST.ELF
$(OUT_BUILD)/disk-x86_64-ntest.img: AUTORUN_ELF_X86_64 := /fat/NTEST.ELF
$(OUT_BUILD)/disk-x86_64-ipctest.img: AUTORUN_ELF_X86_64 := /fat/IPCTEST.ELF
$(OUT_BUILD)/disk-x86_64-systest.img: AUTORUN_ELF_X86_64 := /fat/SYSTEST.ELF
$(OUT_BUILD)/disk-x86_64-uhello.img: AUTORUN_ELF_X86_64 := /fat/UHELLO.ELF
$(OUT_BUILD)/disk-x86_64-captest.img: AUTORUN_ELF_X86_64 := /fat/CAPTEST.ELF
$(OUT_BUILD)/disk-x86_64-latbench.img: AUTORUN_ELF_X86_64 := /fat/LATBENCH.ELF
$(OUT_BUILD)/disk-x86_64-sdktestbase.img: AUTORUN_ELF_X86_64 := /fat/SDKTEST.ELF
# vsbench (tools/bench/vsbench_x86_64.sh); its `spawn+wait` lane starts TOOLBOX.ELF,
# which every x86_64 image carries.
$(OUT_BUILD)/disk-x86_64-vsbench.img: AUTORUN_ELF_X86_64 := /fat/VSBENCH.ELF
$(OUT_BUILD)/disk-x86_64.img $(OUT_BUILD)/disk-x86_64-abitest.img $(OUT_BUILD)/disk-x86_64-ntest.img $(OUT_BUILD)/disk-x86_64-ipctest.img $(OUT_BUILD)/disk-x86_64-vsbench.img \
$(OUT_BUILD)/disk-x86_64-uhello.img $(OUT_BUILD)/disk-x86_64-systest.img $(OUT_BUILD)/disk-x86_64-captest.img $(OUT_BUILD)/disk-x86_64-latbench.img $(OUT_BUILD)/disk-x86_64-sdktestbase.img: \
		$(IMAGE_ELF_PATHS_X86_64) $(OUT_BUILD)/policy.gguf $(OUT_BUILD)/policy.sig $(OUT_BUILD)/behavior.mbl \
		tools/keys/test_priv.bin $(CONFIG_SIG_TOOLS) $(INA219_AZ_X86_64) $(VOLUME_NOTICES)
	@mkdir -p $(OUT_BUILD)
	dd if=/dev/zero of=$@ bs=1M count=32
	dd if=/dev/zero of=$@ bs=512 count=$(TAIL_SECTORS) seek=65536 conv=notrunc
	mkfs.fat -F 32 -n "ROBTOS" $@ 32768
	$(volume_notices)
	@printf "Hello from AzOS FAT32!\n" > $@.tmp_hello.txt
	@printf "$(DISK_INI_x86_64)autorun=$(AUTORUN_ELF_X86_64)\n" > $@.tmp_config.ini
	@printf "format=1\nfactory=1\nactive_slot=a\nboot_count=0\nlast_good=a\nfw_version_a=0\nfw_version_b=0\n" > $@.tmp_bootmeta
	mcopy -i $@ $@.tmp_hello.txt ::HELLO.TXT
	mcopy -i $@ $(HELLO_ELF_X86_64) ::HELLO.ELF
	mcopy -i $@ $(SYSTEST_ELF_X86_64) ::SYSTEST.ELF
	mcopy -i $@ $(UHELLO_ELF_X86_64) ::UHELLO.ELF
	mcopy -i $@ $(EPSRV_ELF_X86_64) ::EPSRV.ELF
	mcopy -i $@ $(ABICHILD_ELF_X86_64) ::ABICHILD.ELF
	mcopy -i $@ $(REFLEX_ELF_X86_64) ::REFLEX.ELF
	mcopy -i $@ $(COMPCLI_ELF_X86_64) ::COMPCLI.ELF
	mcopy -i $@ $(ABITEST_ELF_X86_64) ::ABITEST.ELF
	mcopy -i $@ $(NTEST_ELF_X86_64) ::NTEST.ELF
	mcopy -i $@ $(IPCTEST_ELF_X86_64) ::IPCTEST.ELF
	mcopy -i $@ $(MEMPRESS_ELF_X86_64) ::MEMPRESS.ELF
	mcopy -i $@ $(STRESS_ELF_X86_64) ::STRESS.ELF
	mcopy -i $@ $(ACCEL_ELF_X86_64) ::ACCEL.ELF
	mcopy -i $@ $(CAPTEST_ELF_X86_64) ::CAPTEST.ELF
	mcopy -i $@ $(LATBENCH_ELF_X86_64) ::LATBENCH.ELF
	mcopy -i $@ $(GPIO_DRV_ELF_X86_64) ::GPIODRV.ELF
	mcopy -i $@ $(BUZZ_DRV_ELF_X86_64) ::BUZZDRV.ELF
	mcopy -i $@ $(INA_DRV_ELF_X86_64) ::INADRV.ELF
	$(if $(INA219_AZ_X86_64),mcopy -i $@ $(INA219_AZ_X86_64) ::INA219.AZ)
	mcopy -i $@ $(RNG_DRV_ELF_X86_64) ::RNGDRV.ELF
	mcopy -i $@ $(HID_DRV_ELF_X86_64) ::HIDDRV.ELF
	mcopy -i $@ $(MLSRV_ELF_X86_64) ::MLSRV.ELF
	mmd -i $@ ::PKG
	mmd -i $@ ::AUDIT
	mmd -i $@ ::LOG
	mcopy -i $@ $(SH_ELF_X86_64) ::SH.ELF
	mcopy -i $@ $(TERMD_ELF_X86_64) ::TERMD.ELF
	mcopy -i $@ $(NAMESD_ELF_X86_64) ::NAMESD.ELF
	mcopy -i $@ $(COMPMGR_ELF_X86_64) ::COMPMGR.ELF
	mcopy -i $@ $(TOOLBOX_ELF_X86_64) ::TOOLBOX.ELF
	mcopy -i $@ $(COREUTIL_ELF_X86_64) ::COREUTIL.ELF
	mcopy -i $@ $(EXT4D_ELF_X86_64) ::EXT4D.ELF
	mcopy -i $@ $(POWER_ELF_X86_64) ::POWER.ELF
	mcopy -i $@ $(TRACECTL_ELF_X86_64) ::TRACECTL.ELF
	mcopy -i $@ $(DECISD_ELF_X86_64) ::DECISD.ELF
	$(call image_if,ACPID,mcopy -i $@ $(ACPID_ELF_X86_64) ::ACPID.ELF)
	mcopy -i $@ $(INPUTD_ELF_X86_64) ::INPUTD.ELF
	mcopy -i $@ $(COMPSRV_ELF_X86_64) ::COMPSRV.ELF
	mcopy -i $@ $(LOGD_ELF_X86_64) ::LOGD.ELF
	mcopy -i $@ $(WHY_ELF_X86_64) ::WHY.ELF
	$(call image_if,RG,mcopy -i $@ $(RG_ELF_X86_64) ::RG.ELF)
	$(call image_if,FD,mcopy -i $@ $(FD_ELF_X86_64) ::FD.ELF)
	$(call image_if,KIBI,mcopy -i $@ $(KIBI_ELF_X86_64) ::KIBI.ELF)
	mcopy -i $@ $(INSTALL_ELF_X86_64) ::INSTALL.ELF
	mcopy -i $@ $(PKGD_ELF_X86_64) ::PKGD.ELF
	mcopy -i $@ $(PKG_ELF_X86_64) ::AZPKG.ELF
	mcopy -i $@ $(RPCSRV_ELF_X86_64) ::RPCSRV.ELF
	mcopy -i $@ $(ZENOHD_ELF_X86_64) ::ZENOHD.ELF
	mcopy -i $@ $(PTPD_ELF_X86_64) ::PTPD.ELF
	mcopy -i $@ $(NTPD_ELF_X86_64) ::NTPD.ELF
	mcopy -i $@ $(AUDIOD_ELF_X86_64) ::AUDIOD.ELF
	mcopy -i $@ $(RPCQUIC_ELF_X86_64) ::RPCQUIC.ELF
	mcopy -i $@ $(MCPD_ELF_X86_64) ::MCPD.ELF
	mcopy -i $@ $(SSHD_ELF_X86_64) ::SSHD.ELF
	mcopy -i $@ $(LOGIND_ELF_X86_64) ::LOGIND.ELF
	mcopy -i $@ $(AUDREF_ELF_X86_64) ::AUDREF.ELF
	mcopy -i $@ $(PRESSD_ELF_X86_64) ::PRESSD.ELF
	mcopy -i $@ $(VMMD_ELF_X86_64) ::VMMD.ELF
	mcopy -i $@ $(FLIGHT_ELF_X86_64) ::FLIGHT.ELF
	mcopy -i $@ $(BEHAVIOR_ELF_X86_64) ::BEHAVIOR.ELF
	mcopy -i $@ $(CONFIG_ELF_X86_64) ::CONFIG.ELF
	mcopy -i $@ $(OTA_ELF_X86_64) ::OTA.ELF
	mcopy -i $@ $(VSBENCH_ELF_X86_64) ::VSBENCH.ELF
	mcopy -i $@ $(VSSRV_ELF_X86_64) ::VSSRV.ELF
	mcopy -i $@ $(LXSRV_ELF_X86_64) ::LXSRV.ELF
	mcopy -i $@ $(LXHELLO_ELF_X86_64) ::LXHELLO.ELF
	mcopy -i $@ $(OUT_BUILD)/behavior.mbl ::BEHAVIOR.MBL
	mcopy -i $@ $(OUT_BUILD)/policy.gguf ::POLICY.GGF
	mcopy -i $@ $(OUT_BUILD)/policy.sig ::POLICY.SIG
	$(call provision_and_sign_config,$@.tmp_config.ini,$@.tmp_config.sig)
	mcopy -i $@ $@.tmp_config.ini ::CONFIG.INI
	mcopy -i $@ $@.tmp_config.sig ::CONFIG.SIG
	mcopy -i $@ $@.tmp_bootmeta ::BOOTMETA
	@rm -f $@.tmp_hello.txt $@.tmp_config.ini $@.tmp_config.sig $@.tmp_bootmeta
	@echo "[DISK] x86_64 FAT32 image: $@ (autorun=$(AUTORUN_ELF_X86_64))"

# ── Signed capability topology files ─────────────────────
#
# Kconfig TOPOLOGY_SOURCE: a kernel installs /fat/CAPS.TOM + CAPS.SIG and
# /fat/SCHED.TOM when they verify, are bound to this device and counter, parse
# and are admitted. ONE signature: CAPS.TOM (format 4) carries
# `sched_sha256`, the SHA-256 of SCHED.TOM, plus `device` (the image's device
# record, the id CONFIG.SIG v2 is bound to) and `counter` (TOPO_COUNTER); the
# kernel refuses a counter below the floor it keeps in reserved tail sector
# TOPOLOGY_FLOOR_SECTOR. SCHED.SIG is retired and never written.
#
# These targets write the BUILT-IN topology (crates/core/topology/src/
# builder.rs) as those files, so a volume can carry exactly what a kernel would
# build:
#
#   make topo-volume TOPO_IMAGE=<img>   bind to <img>'s device, sign, copy on
#   make build/disk-topo.img            build/disk.img + the riscv64 set
#   make build/disk-aarch64-topo.img    build/disk-aarch64.img + aarch64's
#   make build/disk-x86_64-topo.img     build/disk-x86_64.img + x86_64's
#   make topology-files                 every ISA's files, unbound unless
#                                       TOPO_DEVICE is given (inspection)
#
# The topology depends on the .config (row budgets, limits) and on the
# kernel's features (canary rows, profiles), so the emitter
# (tests/host/topology-tests/src/bin/topo_emit.rs) is built with the same
# KCONFIG_CONFIG and with the azos_topology features those kernel features
# turn on, as `cargo tree` resolves them; `emit-target-<isa>` adds the rows
# only a kernel of that ISA declares. It parses its own output back and exits
# 1 unless the result equals the built-in topology field by field.
#
#   TOPO_SELECT            the selection the kernel that boots the files was
#                          built with beyond its .config (tools/build/kconfig_to_cargo.py
#                          --select; default none)
#   TOPO_KCONFIG_RISCV64   its .config (default $(RV_USER_KCONFIG): the development
#                          configuration with a riscv64 .config, else a riscv64 expansion)
#   TOPO_KCONFIG_AARCH64   (default $(AARCH64_KCONFIG))
#   TOPO_KCONFIG_X86_64    (default $(X86_64_KCONFIG))
#   TOPO_ISA               topo-volume's ISA (riscv64 | aarch64 | x86_64)
#   TOPO_COUNTER           the signed counter (default 1: the gate rows pin it)
#   TOPO_DEVICE            32 hex digits, instead of the image's own id
#   TOPO_PRIV              topo-volume's signing key (default the TEST key:
#                          refused for a .config that is not a QEMU board's;
#                          board volumes sign with TOPOLOGY_PRIVKEY_PATH, below)
#
# Only the dedicated -topo images carry the files, not build/disk.img itself:
# one gate disk is booted by kernels whose built-in topologies differ (every
# canary and smoke feature adds or changes rows), and under the QEMU default
# TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN a signed default topology on the shared
# disk would replace each of them.
TOPO_SELECT ?=
TOPO_KCONFIG_RISCV64 ?= $(RV_USER_KCONFIG)
TOPO_KCONFIG_AARCH64 ?= $(AARCH64_KCONFIG)
TOPO_KCONFIG_X86_64 ?= $(X86_64_KCONFIG)
TOPO_ISA ?= riscv64
TOPO_COUNTER ?= 1
TOPO_DEVICE ?=
TOPO_PRIV ?= $(TEST_PRIV_KEY)
TOPO_DIR_RISCV64 := $(OUT_BUILD)/topo/riscv64
TOPO_DIR_AARCH64 := $(OUT_BUILD)/topo/aarch64
TOPO_DIR_X86_64 := $(OUT_BUILD)/topo/x86_64
# The .config of an ISA's files.
topo_kconfig = $(TOPO_KCONFIG_$(call topo_isa_var,$(1)))
topo_isa_var = $(if $(filter aarch64,$(1)),AARCH64,$(if $(filter x86_64,$(1)),X86_64,RISCV64))
topo_image_hashes = $(if $(filter riscv64,$(1)),$(if $(filter board-image,$(TOPO_SELECT)),$(IMAGE_HASHES_BOARD),$(IMAGE_HASHES)),$(IMAGE_HASHES_$(call topo_isa_var,$(1))))
topo_set = $(1)/CAPS.TOM $(1)/CAPS.SIG $(1)/SCHED.TOM

# The azos_topology features the kernel of .config $(1) built with selection
# $(2) turns on, as `--features` arguments: the kernel's features are the
# configuration's with the selection applied (copy $(3)), as its build has them.
# pkgd takes the features of the signed-file parser alone. Its trust key is selected separately.
pkgd_parser_features := cap-refusal-canary|profile-actuation|foreign-drivers-lx|effect-leases|effect-freshness|energy
topo_features = $$(args=$$(python3 tools/build/kconfig_to_cargo.py $(if $(3),--select '$(2)' --out '$(3)') '$(1)') && \
	resolved=$$($(CARGO) tree -q -p azos_kernel -e features -i azos_topology --prefix none $$args) && \
	printf '%s\n' "$$resolved" | sed -n 's/^azos_topology feature "\(.*\)"$$/\1/p' | \
	$(if $(filter pkgd,$(4)),sed -nE '/^($(pkgd_parser_features))$$/p',sed '/^default$$/d;s|^|azos_topology/|') | sort -u | tr '\n' ' ')

# $(call topo_emit,<riscv64|aarch64|x86_64>,<.config>,<kernel selection>,<out dir>,<extra topo_emit args>)
define topo_emit
	@mkdir -p $(4)
	feats="emit-target-$(1) $(call topo_features,$(2),$(3),$(4).kconfig)" && \
	cd tests/host/topology-tests && KCONFIG_CONFIG="$(abspath $(4).kconfig)" CARGO_TARGET_DIR="$(OUT_TGT)/tests/host/topology-tests/emit-$(1)" \
		$(CARGO) run -q --release --bin topo_emit --features "$$feats" -- "$(4)/CAPS.TOM" "$(4)/SCHED.TOM" $(5)
endef

# $(call topo_bind,<isa>,<.config>,<kernel selection>,<out dir>,<image>,<priv key>):
# emit bound to <image>'s device id (or TOPO_DEVICE) and TOPO_COUNTER, sign
# CAPS.TOM with <priv key> (the TEST key only for a QEMU board, or a board image of
# BUILD_TYPE=DEV), put the three files on <image> (and drop a stale SCHED.SIG).
# The image must already carry its device record.
define topo_bind
	@mkdir -p $(dir $(4)); dev="$(or $(TOPO_DEVICE),$$(python3 tools/sign/device_provision.py --show --id-only $(5)))"; \
	case "$$dev" in [0-9a-f][0-9a-f]*) ;; *) echo "[TOPO] $(5): no device record (tools/sign/device_provision.py) to bind the topology to"; exit 1;; esac; \
	echo "$$dev" > $(4).device
	$(call topo_emit,$(1),$(2),$(3),$(4),--device $$(cat "$(4).device") --counter $(TOPO_COUNTER))
	python3 tools/sign/gen_config_sig.py $(4)/CAPS.TOM --kconfig $(4).kconfig $(if $(BOARD_DEV),--allow-test )--priv "$(6)" --out $(4)/CAPS.SIG
	for f in CAPS.TOM CAPS.SIG SCHED.TOM; do mcopy -o -i $(5) $(4)/$$f ::$$f || exit 1; done
	@mdel -i $(5) ::SCHED.SIG >/dev/null 2>&1 || true
endef

.PHONY: topo-volume
topo-volume: $(call topo_image_hashes,$(TOPO_ISA)) $(TOPO_EMIT_DEPS) $(call topo_kconfig,$(TOPO_ISA)) $(TEST_PRIV_KEY)
	@[ -n "$(TOPO_IMAGE)" ] && [ -f "$(TOPO_IMAGE)" ] || { echo "[TOPO] topo-volume needs TOPO_IMAGE=<an existing image>"; exit 1; }
	$(call topo_bind,$(TOPO_ISA),$(call topo_kconfig,$(TOPO_ISA)),$(TOPO_SELECT),$(OUT_BUILD)/topo/vol-$(TOPO_ISA),$(TOPO_IMAGE),$(TOPO_PRIV))
	@echo "[TOPO] $(TOPO_IMAGE): signed topology bound to device $$(cat $(OUT_BUILD)/topo/vol-$(TOPO_ISA).device), counter $(TOPO_COUNTER)"

# What the inspection files were emitted for: rewritten only when it changes.
$(TOPO_DIR_RISCV64)/inputs $(TOPO_DIR_AARCH64)/inputs $(TOPO_DIR_X86_64)/inputs: FORCE
	@mkdir -p $(@D)
	@printf '%s\n' "$(TOPO_SELECT) $(TOPO_DEVICE) $(TOPO_COUNTER) $(abspath $(call topo_kconfig,$(notdir $(@D))))" > $@.tmp
	@cmp -s $@.tmp $@ || mv $@.tmp $@; rm -f $@.tmp

topo_emit_args = $(if $(TOPO_DEVICE),--device $(TOPO_DEVICE)) --counter $(TOPO_COUNTER)
$(TOPO_DIR_RISCV64)/CAPS.TOM: $(call topo_image_hashes,riscv64) $(TOPO_EMIT_DEPS) $(TOPO_KCONFIG_RISCV64) $(TOPO_DIR_RISCV64)/inputs
	$(call topo_emit,riscv64,$(TOPO_KCONFIG_RISCV64),$(TOPO_SELECT),$(TOPO_DIR_RISCV64),$(topo_emit_args))
$(TOPO_DIR_AARCH64)/CAPS.TOM: $(IMAGE_HASHES_AARCH64) $(TOPO_EMIT_DEPS) $(TOPO_KCONFIG_AARCH64) $(TOPO_DIR_AARCH64)/inputs
	$(call topo_emit,aarch64,$(TOPO_KCONFIG_AARCH64),$(TOPO_SELECT),$(TOPO_DIR_AARCH64),$(topo_emit_args))
$(TOPO_DIR_X86_64)/CAPS.TOM: $(IMAGE_HASHES_X86_64) $(TOPO_EMIT_DEPS) $(TOPO_KCONFIG_X86_64) $(TOPO_DIR_X86_64)/inputs
	$(call topo_emit,x86_64,$(TOPO_KCONFIG_X86_64),$(TOPO_SELECT),$(TOPO_DIR_X86_64),$(topo_emit_args))
# Written by the same run, after CAPS.TOM.
$(TOPO_DIR_RISCV64)/SCHED.TOM: $(TOPO_DIR_RISCV64)/CAPS.TOM ; @true
$(TOPO_DIR_AARCH64)/SCHED.TOM: $(TOPO_DIR_AARCH64)/CAPS.TOM ; @true
$(TOPO_DIR_X86_64)/SCHED.TOM: $(TOPO_DIR_X86_64)/CAPS.TOM ; @true
# A bare 64-byte Ed25519 signature over CAPS.TOM (the CAPS.SIG format), TEST
# key: these are QEMU fixtures.
$(OUT_BUILD)/topo/riscv64/CAPS.SIG: $(TOPO_DIR_RISCV64)/CAPS.TOM $(TEST_PRIV_KEY) tools/sign/gen_config_sig.py
	python3 tools/sign/gen_config_sig.py $< --kconfig $(@D).kconfig --priv $(TEST_PRIV_KEY) --out $@
$(OUT_BUILD)/topo/aarch64/CAPS.SIG: $(TOPO_DIR_AARCH64)/CAPS.TOM $(TEST_PRIV_KEY) tools/sign/gen_config_sig.py
	python3 tools/sign/gen_config_sig.py $< --kconfig $(@D).kconfig --priv $(TEST_PRIV_KEY) --out $@
$(OUT_BUILD)/topo/x86_64/CAPS.SIG: $(TOPO_DIR_X86_64)/CAPS.TOM $(TEST_PRIV_KEY) tools/sign/gen_config_sig.py
	python3 tools/sign/gen_config_sig.py $< --kconfig $(@D).kconfig --priv $(TEST_PRIV_KEY) --out $@

# Parse the emitter's files in a separate build with pkgd's features and limits.
.PHONY: test-pkg-base-riscv64 test-pkg-base-aarch64 test-pkg-base-x86_64
test-pkg-base-riscv64 test-pkg-base-aarch64 test-pkg-base-x86_64: test-pkg-base-%: $(OUT_BUILD)/topo/%/CAPS.TOM $(OUT_BUILD)/topo/%/SCHED.TOM
	$(call pkgd_features,$(SDK_KCONFIG_$*),$(IMAGE_NAMED_KEY)) && \
	cd tests/host/pkg-tests && $(call image_env,$(SDK_KCONFIG_$*),$(IMAGE_NAMED_KEY)) CARGO_TARGET_DIR="$(OUT_TGT)/tests/host/pkg-tests/base-$*" AZOS_TEST_TOPOLOGY="$(abspath $(OUT_BUILD)/topo/$*)" \
	    $(CARGO) test --release --no-default-features --features "azos_topology/emit-target-$* $$feats" --test shipped_base -- --ignored shipped_base_admits_package

.PHONY: topology-files
topology-files: $(call topo_set,$(TOPO_DIR_RISCV64)) $(call topo_set,$(TOPO_DIR_AARCH64)) $(call topo_set,$(TOPO_DIR_X86_64))
	@ls -l $^

$(OUT_BUILD)/disk-topo.img: $(OUT_BUILD)/disk.img $(TOPO_EMIT_DEPS) $(TOPO_KCONFIG_RISCV64) $(TEST_PRIV_KEY)
	cp $(OUT_BUILD)/disk.img $@
	$(call topo_bind,riscv64,$(TOPO_KCONFIG_RISCV64),$(TOPO_SELECT),$(OUT_BUILD)/topo/img-riscv64,$@,$(TEST_PRIV_KEY))
	@echo "[DISK] FAT32 image with the signed topology (test key, counter $(TOPO_COUNTER)): $@"

$(OUT_BUILD)/disk-aarch64-topo.img: $(OUT_BUILD)/disk-aarch64.img $(TOPO_EMIT_DEPS) $(TOPO_KCONFIG_AARCH64) $(TEST_PRIV_KEY)
	cp $(OUT_BUILD)/disk-aarch64.img $@
	$(call topo_bind,aarch64,$(TOPO_KCONFIG_AARCH64),$(TOPO_SELECT),$(OUT_BUILD)/topo/img-aarch64,$@,$(TEST_PRIV_KEY))
	@echo "[DISK] FAT32 image with the signed topology (test key, counter $(TOPO_COUNTER)): $@"

$(OUT_BUILD)/disk-x86_64-topo.img: $(OUT_BUILD)/disk-x86_64.img $(TOPO_EMIT_DEPS) $(TOPO_KCONFIG_X86_64) $(TEST_PRIV_KEY)
	cp $(OUT_BUILD)/disk-x86_64.img $@
	$(call topo_bind,x86_64,$(TOPO_KCONFIG_X86_64),$(TOPO_SELECT),$(OUT_BUILD)/topo/img-x86_64,$@,$(TEST_PRIV_KEY))
	@echo "[DISK] FAT32 image with the signed topology (test key, counter $(TOPO_COUNTER)): $@"

# The board volumes' sets: each product profile's topology (BOARD_VOL_KCONFIG
# with the `board-image` selection the board kernels build with), bound to the
# volume's own device record and signed with the board key
# (`require_board_priv`), never the test key. Used inside the
# build/disk-board*.img recipe, after the volume is provisioned.


# ── AzOS inside AzOS (hypervisor guest) ──────────────────────────────────────
#
#   make azos-guest [ARCH=riscv64|aarch64]
#
# Builds, for one ISA, the two halves of the nested boot and joins them:
#   host.kernel   the hypervisor kernel (config/defconfigs/robot-sbc-riscv64-dev+qemu+linux+hv-host+hv-example-guest.config and its
#                 aarch64 sibling: VIRT on, Kconfig HV_EXAMPLE_GUEST, so its
#                 built-in topology declares `[guest.azos]`),
#   KERNEL.ELF    the guest kernel (config/defconfigs/generic-sbc-riscv64-dev+qemu+hv-guest.config and siblings:
#                 no hypervisor inside, small RAM) as the ELF VMMD.ELF loads at
#                 start-up (`ctl::DEFAULT_IMAGE`): each PT_LOAD at its physical
#                 address in guest RAM, entered at the ELF entry
#                 (userspace/services/vmmd/src/loader.rs). On aarch64 that is the
#                 ELF of the build, not its Image;
#   DISK.IMG      the guest's virtio-blk disk, AZOS_GUEST_DISK_MIB of zeroes,
#   host-volume.img  the host's shell volume (build/disk*-sh.img: it carries
#                 VMMD.ELF) with VM/KERNEL.ELF and VM/DISK.IMG added (VMMD.ELF's
#                 `/fat/VM` tree).
# All of it under $(OUT_BUILD)/azos-guest/<isa>/. `tools/dev/run_guest.sh <isa>` runs
# it under QEMU with nested virtualisation and waits for the guest's banner.
# The userspace images of the volume are built from the workspace .config, as
# every image of the tree is.
# x86_64 has no guest entry yet: a PC kernel is entered through its PVH note (or a
# flat image's real-mode/long-mode stub), and this target builds neither.
# The target refuses the ISA rather than leave a KERNEL.ELF that cannot start; the
# x86_64 defconfig pair and the run line come with the entry.
ifneq ($(and $(filter azos-guest,$(MAKECMDGOALS)),$(filter x86_64,$(ARCH))),)
$(error azos-guest: no x86_64 guest entry yet (see mk/images.mk); use ARCH=riscv64 or ARCH=aarch64)
endif
AZOS_GUEST_DIR := $(OUT_BUILD)/azos-guest/$(ARCH)
AZOS_GUEST_DISK_MIB ?= 4

AZOS_GUEST_DEFCONFIG_riscv64 := config/defconfigs/generic-sbc-riscv64-dev+qemu+hv-guest.config
AZOS_GUEST_DEFCONFIG_aarch64 := config/defconfigs/generic-sbc-aarch64-dev+qemu+hv-guest.config
AZOS_HOST_DEFCONFIG_riscv64  := config/defconfigs/robot-sbc-riscv64-dev+qemu+linux+hv-host+hv-example-guest.config
AZOS_HOST_DEFCONFIG_aarch64  := config/defconfigs/robot-sbc-aarch64-dev+qemu+linux+hv-host+hv-example-guest.config
AZOS_HOST_VOLUME_riscv64     := $(OUT_BUILD)/disk-sh.img
AZOS_HOST_VOLUME_aarch64     := $(OUT_BUILD)/disk-aarch64-sh.img
AZOS_HASHES_riscv64          := $(IMAGE_HASHES)
AZOS_HASHES_aarch64          := $(IMAGE_HASHES_AARCH64)

# One kernel build: `$(call azos_kernel_<isa>,<defconfig>,<name>)` expands the
# defconfig into $(AZOS_GUEST_DIR)/<name>.config, builds it in a cargo target
# directory of its own and leaves what QEMU loads in <name>.kernel (the ELF on
# riscv64, the arm64 Image on aarch64).
# The cargo features are the whole list the expanded config derives
# (tools/build/kconfig_to_cargo.py, as the aarch64 build does): `make build`'s `--base`
# subset leaves out `hv`.
define azos_kernel_riscv64
@mkdir -p $(AZOS_GUEST_DIR)
cp $(1) $(AZOS_GUEST_DIR)/$(2).config
KCONFIG_CONFIG=$(AZOS_GUEST_DIR)/$(2).config $(PYTHON) -m olddefconfig
rf="$$(python3 tools/build/kconfig_to_cargo.py --rustflags --toml --skip-base $(AZOS_GUEST_DIR)/$(2).config)"; \
	isa=""; [ -z "$$rf" ] || isa="target.$(RISCV64_TARGET).rustflags=[$$rf]"; \
	env KCONFIG_CONFIG=$(AZOS_GUEST_DIR)/$(2).config CARGO_TARGET_DIR=$(OUT_TARGET)/azos-guest-$(ARCH)-$(2) \
	    $(BUILDQ_BIN) $(CARGO) build --release -p azos_kernel $${isa:+--config "$$isa"} \
	    $$(python3 tools/build/kconfig_to_cargo.py $(AZOS_GUEST_DIR)/$(2).config | tr -s ' ')
$(EMBED_IMAGE_ID) $(OUT_TARGET)/azos-guest-$(ARCH)-$(2)/$(RISCV64_TARGET)/release/kernel
cp $(OUT_TARGET)/azos-guest-$(ARCH)-$(2)/$(RISCV64_TARGET)/release/kernel $(AZOS_GUEST_DIR)/$(2).kernel
endef

define azos_kernel_aarch64
@mkdir -p $(AZOS_GUEST_DIR)
$(MAKE) --no-print-directory kernel-aarch64 AARCH64_DEFCONFIG=$(1) AARCH64_KCONFIG=$(AZOS_GUEST_DIR)/$(2).config \
	AARCH64_KTARGET_ENV='CARGO_TARGET_DIR=$(OUT_TARGET)/azos-guest-$(ARCH)-$(2)' \
	AARCH64_ELF=$(OUT_TARGET)/azos-guest-$(ARCH)-$(2)/$(AARCH64_TARGET)/release/kernel AARCH64_IMG=$(AZOS_GUEST_DIR)/$(2).kernel
endef

# The guest kernel's ELF: riscv64's <name>.kernel is it, aarch64's is the Image
# made from it. Copied stripped: the release profile keeps debug info (tens of
# MiB the host volume has no room for), and the monitor reads only the program
# headers and the segments.
AZOS_GUEST_ELF_riscv64 := $(AZOS_GUEST_DIR)/guest.kernel
AZOS_GUEST_ELF_aarch64 := $(OUT_TARGET)/azos-guest-aarch64-guest/$(AARCH64_TARGET)/release/kernel

# Both kernels are rebuilt by cargo whenever a source changed (FORCE), the files
# built from them whenever one of them did.
$(AZOS_GUEST_DIR)/guest.kernel: $(AZOS_GUEST_DEFCONFIG_$(ARCH)) $(AZOS_HASHES_$(ARCH)) FORCE
	$(call azos_kernel_$(ARCH),$(AZOS_GUEST_DEFCONFIG_$(ARCH)),guest)

$(AZOS_GUEST_DIR)/host.kernel: $(AZOS_HOST_DEFCONFIG_$(ARCH)) $(AZOS_HASHES_$(ARCH)) FORCE
	$(call azos_kernel_$(ARCH),$(AZOS_HOST_DEFCONFIG_$(ARCH)),host)

$(AZOS_GUEST_DIR)/KERNEL.ELF: $(AZOS_GUEST_DIR)/guest.kernel
	"$(AARCH64_OBJCOPY)" --strip-all $(AZOS_GUEST_ELF_$(ARCH)) $@
	@echo "[AZOS-GUEST] $@: $$(wc -c < $@) bytes"

$(AZOS_GUEST_DIR)/DISK.IMG:
	@mkdir -p $(AZOS_GUEST_DIR)
	dd if=/dev/zero of=$@ bs=1048576 count=$(AZOS_GUEST_DISK_MIB) 2>/dev/null

$(AZOS_GUEST_DIR)/host-volume.img: $(AZOS_HOST_VOLUME_$(ARCH)) $(AZOS_GUEST_DIR)/KERNEL.ELF $(AZOS_GUEST_DIR)/DISK.IMG
	cp $(AZOS_HOST_VOLUME_$(ARCH)) $@
	mmd -i $@ ::VM
	mcopy -i $@ $(AZOS_GUEST_DIR)/KERNEL.ELF ::VM/KERNEL.ELF
	mcopy -i $@ $(AZOS_GUEST_DIR)/DISK.IMG ::VM/DISK.IMG
	@echo "[AZOS-GUEST] host volume $@ (VMMD.ELF, VM/KERNEL.ELF, VM/DISK.IMG)"

.PHONY: azos-guest
azos-guest: $(AZOS_GUEST_DIR)/host.kernel $(AZOS_GUEST_DIR)/host-volume.img
	@echo "[AZOS-GUEST] $(ARCH): host kernel $(AZOS_GUEST_DIR)/host.kernel, volume $(AZOS_GUEST_DIR)/host-volume.img; boot with tools/dev/run_guest.sh $(ARCH)"

# ── The SDK's own test (userspace/tests/sdktest) as the autorun program ──────
#
# The base volume of each ISA with `/fat/SDKTEST.ELF` as its autorun image, and
# the std program copied onto it: the base recipes name no std program (the
# SDK is not built for them), as `disk-drv.img` adds the ring-3 drivers to
# `disk-drvbase.img`. Gate rows `<isa>: sdktest boots`.
$(OUT_BUILD)/disk-sdktest.img: $(OUT_BUILD)/disk-sdktestbase.img $(SDKTEST_ELF)
	cp $(OUT_BUILD)/disk-sdktestbase.img $@
	mcopy -i $@ $(SDKTEST_ELF) ::SDKTEST.ELF
	@echo "[DISK] FAT32 image: $@ (autorun=/fat/SDKTEST.ELF)"

$(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-sdktest.img: $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-sdktestbase.img $(SDKTEST_ELF_AARCH64)
	cp $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-sdktestbase.img $@
	mcopy -i $@ $(SDKTEST_ELF_AARCH64) ::SDKTEST.ELF
	@echo "[DISK] aarch64 FAT32 image: $@ (autorun=/fat/SDKTEST.ELF)"

$(OUT_BUILD)/disk-x86_64-sdktest.img: $(OUT_BUILD)/disk-x86_64-sdktestbase.img $(SDKTEST_ELF_X86_64)
	cp $(OUT_BUILD)/disk-x86_64-sdktestbase.img $@
	mcopy -i $@ $(SDKTEST_ELF_X86_64) ::SDKTEST.ELF
	@echo "[DISK] x86_64 FAT32 image: $@ (autorun=/fat/SDKTEST.ELF)"
