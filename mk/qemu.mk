# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# QEMU: `make qemu` (the configured system), the riscv64 variants, the PCI
# and PC boots, and the smoke runs.
# Included by the top-level Makefile; the order of the includes there is part of the contract.

# The volume a boot writes to: a copy of the built one. A configuration that asks for the board's secret (the code of the
# first user, the companion link) gets one per copy, as each device has its own, and the text of its label is printed.
# QEMU_KEEP_VOLUME=1 boots the volume an earlier boot left (the next boot of the same machine); there must be one.
# QEMU_EXTRA is added to the machine's command line (a second disk, a sound device, a USB stick).
define qemu_volume
$(if $(QEMU_KEEP_VOLUME),test -f $(QEMU_VOLUME),cp $(QEMU_MEDIUM) $(QEMU_VOLUME))
	@if [ -z "$(QEMU_KEEP_VOLUME)" ] && grep -qsxE 'CONFIG_(CONSOLE_FIRST_USER|LINK_PROVISIONING_ENFORCED)=y' '$(SYSTEM_KCONFIG)'; then \
		code="$$(python3 $(PIN_TOOL) $(QEMU_VOLUME) random --user-code-out -)" && \
		echo "[QEMU] this device's label, asked of its first user: $$code"; fi
endef

# The system `make build` built, for the ISA $(KCONFIG_CONFIG) selects, with
# its system volume (mk/vars.mk, "The configured system").
qemu: build
	$(qemu_volume)
	@$(if $(filter y,$(call QEMU_CONFIG,X86_BOOT_EFI)),test -z "$(QEMU_CMDLINE)$(QEMU_X86_64_UCODE)" || { echo "[EFI] cmdline and initrd are unsupported"; exit 1; },:)
	@$(if $(filter y,$(call QEMU_CONFIG,X86_BOOT_EFI)),test "$(call QEMU_CONFIG,DRV_NVME)" = y || { echo "[EFI] the system volume is on NVMe: set DRV_NVME"; exit 1; },:)
	@$(if $(filter y,$(call QEMU_CONFIG,X86_BOOT_EFI)),test -f "$(OVMF_CODE)" -a -f "$(OVMF_VARS)" || { echo "[EFI] set OVMF_CODE and OVMF_VARS"; exit 1; },:)
	$(if $(filter y,$(call QEMU_CONFIG,X86_BOOT_EFI)),cp "$(OVMF_VARS)" $(X86_EFI_VARS))
	$(QEMU_SYSTEM_$(KCONFIG_ISA)) $(QEMU_EXTRA) $(if $(QEMU_CMDLINE),-append "$(QEMU_CMDLINE)")

# Gate 4: native PCI enumeration on QEMU `virt`.
# `disable-legacy=on` on every virtio-*-pci device matters: without it QEMU's
# device is "transitional" and lets a driver that never negotiates
# VIRTIO_F_VERSION_1 limp along on the legacy path, which would hide the same
# bug class U05-12 was about. `nvme` gives the enumeration line something
# non-virtio to print; the NVMe driver (Kconfig DRV_NVME) is not built here —
# `make qemu-nvme` boots the FAT32 image from it.
#
# NOT included here: `-machine virt,aia=aplic-imsic`. Tried it this session —
# it FAULTS at PLIC init (`[EXCEPTION] Store/AMO access fault`, `stval:
# 0xc00000X`, i.e. right at the PLIC's own base): enabling AIA replaces the
# PLIC the kernel's IRQ init still targets, and there is no APLIC/IMSIC driver
# in this tree yet (stage 1a, not done — `grep -rn "imsic\|aplic" crates/
# kernel/` is empty). Add it back to QEMU_PCI_ARGS once that driver lands;
# until then it turns "boots and enumerates" into "does not boot" for no
# purpose (MSI-X isn't delivered either way without that driver).
QEMU_PCI_ARGS := -device virtio-blk-pci,disable-legacy=on,drive=pciblk0 \
                 -drive file=$(OUT_BUILD)/pci-blk0.img,if=none,format=raw,id=pciblk0 \
                 -device virtio-net-pci,disable-legacy=on,netdev=pcinet0 \
                 -netdev user,id=pcinet0 \
                 -device nvme,serial=deadbeef,drive=pcinvme0 \
                 -drive file=$(OUT_BUILD)/pci-nvme0.img,if=none,format=raw,id=pcinvme0

$(OUT_BUILD)/pci-blk0.img $(OUT_BUILD)/pci-nvme0.img:
	@mkdir -p $(OUT_BUILD)
	dd if=/dev/zero of=$@ bs=1M count=8 2>/dev/null

# NOTE: depends on `build-pci`, not plain `build` — the latter's
# configuration alone does not compile in `crates/drivers/pci`/`virtio/pci.rs`
# at all (they're behind the `pci` feature), so a kernel built via `build`
# would boot but never print a `[PCI]` line.
build-pci: $(IMAGE_HASHES) .config $(QEMU_DEV_KCONFIG)
	$(call kernel_select,$(QEMU_DEV_KCONFIG),pci,$(OUT_BUILD)/qemu-dev-pci.config); \
	KCONFIG_CONFIG="$(OUT_BUILD)/qemu-dev-pci.config" $(BUILDQ_BIN) $(CARGO) build $(CARGO_FLAGS) -p azos_kernel $$args
	$(EMBED_IMAGE_ID) $(RISCV64_KERNEL_ELF)

qemu-pci: build-pci $(OUT_BUILD)/pci-blk0.img $(OUT_BUILD)/pci-nvme0.img
	$(QEMU) $(QEMU_FLAGS) $(QEMU_PCI_ARGS) -kernel $(RISCV64_KERNEL_ELF)

# Boot from an NVMe SSD (Kconfig DRV_NVME): the gate's disk image as the
# controller's namespace, MSI-X through the AIA IMSIC (a PLIC machine boots
# too, polled). The disk is the repo's `build/disk.img`.
build-nvme: $(IMAGE_HASHES) .config $(QEMU_DEV_KCONFIG)
	$(call kernel_select,$(QEMU_DEV_KCONFIG),pci$(comma)nvme,$(OUT_BUILD)/qemu-dev-nvme.config); \
	KCONFIG_CONFIG="$(OUT_BUILD)/qemu-dev-nvme.config" $(BUILDQ_BIN) $(CARGO) build $(CARGO_FLAGS) -p azos_kernel $$args
	$(EMBED_IMAGE_ID) $(RISCV64_KERNEL_ELF)

qemu-nvme: build-nvme $(OUT_BUILD)/disk.img
	$(QEMU) -machine virt,aia=aplic-imsic -nographic -bios default -smp 1 -m 256M -kernel $(RISCV64_KERNEL_ELF) \
		-drive file=$(OUT_BUILD)/disk.img,if=none,format=raw,id=nv -device nvme,serial=x,drive=nv

# aarch64 counterpart. `iommu=smmuv3` IS safe to enable here (unlike riscv64's
# `aia`): SMMUv3 defaults to bypass for any stream with no table entry, so a
# kernel with no SMMUv3 driver still boots identically — the flag only
# matters once stage 1b's IOMMU driver programs a stream table entry. ECAM
# base for this machine: 0x40_1000_0000 (verified via `-machine
# virt,dumpdtb=`, NOT the unchecked `0x3f00_0000` from the design notes).
#
# Boots the flat Image, not the ELF: QEMU hands a DTB pointer in x0 only to an
# Image, and the kernel reads the host bridge (ECAM, mem32 window) from it
# (`[PCI] host bridge: ... (dtb)`). The ELF boots with x0 = 0 and falls back to
# the built-in constants. Build the kernel with DRV_PCI on (`make build` from an
# aarch64 configuration with CONFIG_DRV_PCI=y) first.
AARCH64_PCI_IMG := $(OUT_BUILD)/kernel-aarch64-pci.img
qemu-pci-aarch64: $(OUT_BUILD)/pci-blk0.img $(OUT_BUILD)/pci-nvme0.img
	@test -f $(AARCH64_ELF) || { echo "build the aarch64 kernel with CONFIG_DRV_PCI=y first: $(AARCH64_ELF)"; exit 1; }
	@mkdir -p $(OUT_BUILD)
	"$(AARCH64_OBJCOPY)" -O binary $(AARCH64_ELF) $(AARCH64_PCI_IMG)
	qemu-system-aarch64 -M virt,gic-version=3,iommu=smmuv3 -cpu max,pauth=on -nographic \
		$(QEMU_PCI_ARGS) -kernel $(AARCH64_PCI_IMG)

# 4 CPUs (SMP testing)
qemu-smp: build
	$(QEMU) $(QEMU_FLAGS) -smp 4 -kernel $(RISCV64_KERNEL_ELF)

# Full: SMP + disk + network
qemu-full-smp: build userspace $(OUT_BUILD)/disk.img
	$(QEMU) $(QEMU_FLAGS) -kernel $(RISCV64_KERNEL_ELF) \
		-smp 4 \
		-global virtio-mmio.force-legacy=false \
		-drive file=$(OUT_BUILD)/disk.img,if=none,format=raw,id=hd0 \
		-device virtio-blk-device,drive=hd0 \
		-netdev user,id=net0,hostfwd=udp:127.0.0.1:5555-:5555,hostfwd=tcp:127.0.0.1:8080-:8080 \
		-device virtio-net-device,netdev=net0

# Boot with a disk whose CONFIG.INI autoruns SYSTEST.ELF instead of the GPIO
# driver, so the syscall test actually executes. It exercises the ring-3 path
# end to end: ELF load from FAT32, exec, getpid/write/brk/exit via ecall.
# Prints `[SYSCALL_TEST] ALL PASSED!` or `FAILED!`.
qemu-systest: build userspace $(OUT_BUILD)/disk-systest.img
	$(QEMU) $(QEMU_FLAGS) -kernel $(RISCV64_KERNEL_ELF) \
		-smp 4 \
		-global virtio-mmio.force-legacy=false \
		-drive file=$(OUT_BUILD)/disk-systest.img,if=none,format=raw,id=hd0 \
		-device virtio-blk-device,drive=hd0

# DHCP against QEMU's built-in user-mode server. Asserts we reach Bound and
# end up with an address from the 10.0.2.x pool, not just that the call
# returned. Prints `[DHCPSMOKE] PASS ...` or `FAIL <reason>`.
qemu-dhcp-smoke: $(QEMU_DEV_KCONFIG)
	$(call kernel_select,$(QEMU_DEV_KCONFIG),dhcp-smoke,$(OUT_BUILD)/qemu-dev-dhcp-smoke.config); \
	KCONFIG_CONFIG="$(OUT_BUILD)/qemu-dev-dhcp-smoke.config" $(BUILDQ_BIN) $(CARGO) build --release -p azos_kernel $$args
	$(EMBED_IMAGE_ID) $(OUT_TARGET)/$(RISCV64_TARGET)/release/kernel
	$(QEMU) $(QEMU_FLAGS) -kernel $(RISCV64_KERNEL_ELF) \
		-netdev user,id=net0 -device virtio-net-device,netdev=net0

# RVV: single CPU with Vector extension
qemu-rvv: build-rvv
	$(QEMU) $(QEMU_FLAGS) -cpu $(QEMU_RVV_CPU) -kernel $(RISCV64_KERNEL_ELF)

# RVV: 4 CPUs + disk + network + Vector extension
qemu-full-smp-rvv: build-rvv userspace $(OUT_BUILD)/disk.img
	$(QEMU) $(QEMU_FLAGS) -cpu $(QEMU_RVV_CPU) \
		-smp 4 \
		-global virtio-mmio.force-legacy=false \
		-drive file=$(OUT_BUILD)/disk.img,if=none,format=raw,id=hd0 \
		-device virtio-blk-device,drive=hd0 \
		-netdev user,id=net0,hostfwd=udp:127.0.0.1:5555-:5555,hostfwd=tcp:127.0.0.1:8080-:8080 \
		-device virtio-net-device,netdev=net0 \
		-kernel $(RISCV64_KERNEL_ELF)

# `make qemu` with QEMU's gdbstub on 127.0.0.1:DEBUG_PORT and the CPUs stopped
# at reset, under the accelerator `make qemu` picks (HVF answers at reset,
# single-steps and stops at a breakpoint after `azos-slide`; the gate's
# `debug: aarch64` row runs it). The debugger script of the kernel ELF
# `make build` made (tools/dev/debug_script.py) is written first, and so is
# the command of the debugger that serves this ISA. The script also loads the
# `az-*` commands of tools/dev/gdb. `make qemu-gdb` is this target under its
# Linux-kernel-debugging name.
DEBUG_PORT ?= 1234
.PHONY: debug qemu-gdb
qemu-gdb: debug
debug: build
	@cmd="$$(python3 tools/dev/debug_script.py $(KCONFIG_ISA) $(KERNEL_ELF) --port $(DEBUG_PORT) --out-dir $(OUT_BUILD) --config $(KCONFIG_CONFIG))" || exit 1; \
	echo "[DEBUG] stopped at reset, gdbstub on 127.0.0.1:$(DEBUG_PORT); attach with:"; echo "[DEBUG]   $$cmd"; \
	echo "[DEBUG] a slid kernel: azos-slide 0x<base> from the console's '[KASLR] image slid to 0x<base>'"; \
	echo "[DEBUG] then: az-tasks, az-cpus, az-caps <tid>, az-dmesg [n], az-config [pattern] (Documentation/debugging.md)"
	$(qemu_volume)
	$(QEMU_SYSTEM_$(KCONFIG_ISA)) -gdb tcp:127.0.0.1:$(DEBUG_PORT) -S

# `make qemu` under the stall watcher (tools/dev/stall_attach.py): the console goes
# to $(OUT_BUILD)/stall-<isa>/console.log, QEMU gets a monitor and a gdbstub socket
# there, and 20 s of console silence before STALL_MARKER (an ERE; the console
# program's prompt by default) leaves two state dumps next to the log. The
# accelerator is `make qemu`'s: the monitor and the gdbstub were exercised under
# HVF on arm (registers and memory read, dumps taken). Exit status 1 on a stall.
# STALL_LIMIT is the run's length in seconds.
STALL_MARKER ?= azos[$$] 
STALL_LIMIT ?= 300
.PHONY: stall
stall: build
	$(qemu_volume)
	python3 tools/dev/stall_attach.py run --isa $(KCONFIG_ISA) --elf $(KERNEL_ELF) --marker '$(STALL_MARKER)' \
		--out-dir $(OUT_BUILD)/stall-$(KCONFIG_ISA) --limit $(STALL_LIMIT) -- $(QEMU_SYSTEM_$(KCONFIG_ISA))

# ── Two-node network smoke (DEV01.5) ─────────────────────────────────────────
# Boots two kernel instances wired by QEMU's `socket` net backend and asserts a
# 256-byte TCP payload round-trips byte-for-byte. Both ends are our kernel, so
# it covers TCP handshake + RX checksum validation in both directions.
# Fails the build on FAIL, panic, or timeout.
qemu-net-pair: $(QEMU_DEV_KCONFIG)
	$(call kernel_select,$(QEMU_DEV_KCONFIG),net-smoke,$(OUT_BUILD)/qemu-dev-net-smoke.config); \
	KCONFIG_CONFIG="$(OUT_BUILD)/qemu-dev-net-smoke.config" $(BUILDQ_BIN) $(CARGO) build --release -p azos_kernel $$args
	$(EMBED_IMAGE_ID) $(OUT_TARGET)/$(RISCV64_TARGET)/release/kernel
	QEMU=$(QEMU) bash tools/gate/net_pair_smoke.sh

# The signed microcode image as the PVH boot module of an x86_64 `make qemu`
# (`make ucode`, mk/firmware.mk; Kconfig X86_UCODE_LOAD). QEMU ignores the MSR
# write: the boot log shows the image verified, the patch chosen and the
# revision read back unchanged.
QEMU_X86_64_UCODE ?=

# PCI on x86_64: the same kernel with Kconfig DRV_PCI and DRV_NVME, in its own
# Kconfig expansion, cargo target directory and image. microvm has no PCI bus
# unless started with `pcie=on` (the gate's plain microvm row keeps none).
# The NVMe disk holds the FAT32 image, so the boot disk is the controller.
X86_64_PCI_IMG := $(OUT_BUILD)/kernel-x86_64-pci.elf

.PHONY: x86_64-pci qemu-pci-x86_64
x86_64-pci:
	$(MAKE) kernel-x86_64 X86_64_DEFCONFIG=config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+pci.config \
	    X86_64_KCONFIG=$(OUT_BUILD)/x86_64-pci.config \
	    X86_64_TARGET_DIR=$(OUT_TARGET)/x86_64-pci \
	    X86_64_IMG=$(X86_64_PCI_IMG)

QEMU_X86_64_PCI_DISK ?= $(OUT_BUILD)/disk-x86_64.img
qemu-pci-x86_64: x86_64-pci $(QEMU_X86_64_PCI_DISK)
	qemu-system-x86_64 $(subst microvm,microvm$(comma)pcie=on,$(QEMU_X86_64_FLAGS)) -m 128M -kernel $(X86_64_PCI_IMG) \
	    -drive file=$(QEMU_X86_64_PCI_DISK)$(comma)if=none$(comma)format=raw$(comma)id=pcinvme0 \
	    -device nvme$(comma)serial=deadbeef$(comma)drive=pcinvme0 \
	    -device virtio-net-pci$(comma)disable-legacy=on$(comma)netdev=pcinet0 -netdev user$(comma)id=pcinet0

# ── x86_64 PC: the Limine boot protocol (Kconfig X86_BOOT_LIMINE) ───────────
# `make x86_64-limine` builds the same kernel with the 64-bit Limine entry and
# arch/x86_64/boot/linker-x86_64-limine.ld (a higher-half ELF with `.limine_requests`):
# its own Kconfig expansion, cargo target directory and image, the PVH build
# untouched. `make run-x86-pc` stages an EFI system partition (Limine's
# BOOTX64.EFI, limine.conf, the kernel) and boots it on QEMU q35 under OVMF.
# Limine is the gitlink third_party/limine (a release's `vX.Y-binary` tag,
# .gitmodules), fetched by `tools/build/third_party_fetch.sh limine`; make never
# downloads it. LIMINE_DIR points at another Limine binary release.
# Boot-tested with v10.x-binary (base revision 3); the userspace images of
# the x86_64 build read the workspace `.config`, so a fresh tree needs one
# first (`cp build/x86_64-limine.config .config` after a failed first
# `make x86_64-limine`, or any `make defconfig-*`).
X86_64_LIMINE_IMG := $(OUT_BUILD)/kernel-x86_64-limine.elf

.PHONY: x86_64-limine
x86_64-limine:
	$(MAKE) kernel-x86_64 X86_64_DEFCONFIG=config/defconfigs/robot-sbc-x86_64-dev+qemu+linux+limine.config \
	    X86_64_KCONFIG=$(OUT_BUILD)/x86_64-limine.config \
	    X86_64_LINKER=arch/x86_64/boot/linker-x86_64-limine.ld \
	    X86_64_TARGET_DIR=$(OUT_TARGET)/x86_64-limine \
	    X86_64_IMG=$(X86_64_LIMINE_IMG)

LIMINE_DIR ?= $(CURDIR)/third_party/limine
# UEFI firmware: the edk2 build in QEMU's own data dirs, or the distro's; the vars file is
# the matching template (copied, so the run never writes the original).
OVMF_CODE ?= $(firstword $(wildcard \
    $(addsuffix /edk2-x86_64-code.fd,$(shell qemu-system-x86_64 -L help 2>/dev/null)) \
    /usr/share/OVMF/OVMF_CODE.fd))
# The aarch64 build of the same firmware, for BOOTAA64.EFI (Kconfig A64_EFI_ENTRY).
A64_EFI_CODE ?= $(firstword $(wildcard \
    $(addsuffix /edk2-aarch64-code.fd,$(shell qemu-system-aarch64 -L help 2>/dev/null)) \
    /usr/share/AAVMF/AAVMF_CODE.fd))
# The riscv64 one, for BOOTRISCV64.EFI (Kconfig RV_EFI_ENTRY); its vars template is beside it.
RV_EFI_CODE ?= $(firstword $(wildcard \
    $(addsuffix /edk2-riscv-code.fd,$(shell qemu-system-riscv64 -L help 2>/dev/null)) \
    /usr/share/qemu-efi-riscv64/RISCV_VIRT_CODE.fd))
OVMF_VARS ?= $(firstword $(wildcard $(dir $(OVMF_CODE))edk2-i386-vars.fd $(dir $(OVMF_CODE))OVMF_VARS.fd))
# Own EFI: the PE32+ application already contains the measured kernel. It is on the disk the system's files are on.
X86_EFI_QEMU_ARGS = -M q35 -cpu $(QEMU_X86_64_CPU) -m $(QEMU_RAM) -smp $(QEMU_SMP) -display none -no-reboot \
    -serial stdio -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -drive if=pflash,format=raw,unit=0,readonly=on,file=$(OVMF_CODE) \
    -drive if=pflash,format=raw,unit=1,file=$(X86_EFI_VARS) \
    -drive file=$(QEMU_VOLUME),format=raw,if=none,id=efi-nvme -device nvme,serial=azos-efi,drive=efi-nvme,bootindex=1 \
    $(subst virtio-net-device,virtio-net-pci$(comma)disable-legacy=on,$(QEMU_NIC))

X86_PC_ESP := $(OUT_BUILD)/x86-pc-esp
X86_PC_VARS := $(OUT_BUILD)/x86-pc-vars.fd
QEMU_X86_PC_FLAGS := -M q35 -cpu $(QEMU_X86_64_CPU) -m 256M -display none -no-reboot \
	-serial stdio -device isa-debug-exit,iobase=0xf4,iosize=0x04

# The QEMU command line of the PC (everything after the program name), with
# the ESP, the OVMF vars copy and the CPU model it was asked for: `run-x86-pc`
# runs it, and the gate's q35 CPU-model rows (tools/gate/ci_check.sh `x86_pc_row`)
# print it with `make -s x86-pc-qemu-args QEMU_X86_64_CPU=<model>`.
X86_PC_QEMU_ARGS = $(QEMU_X86_PC_FLAGS) \
	-drive if=pflash,format=raw,unit=0,readonly=on,file=$(OVMF_CODE) \
	-drive if=pflash,format=raw,unit=1,file=$(X86_PC_VARS) \
	-drive file=fat:rw:$(X86_PC_ESP),format=raw,if=none,id=esp \
	-device ide-hd,drive=esp

.PHONY: x86-pc-prereq x86-pc-esp x86-pc-qemu-args run-x86-pc
# Limine (when not fetched) and the UEFI firmware: say which is missing.
x86-pc-prereq:
	@missing=""; \
	test -n "$(LIMINE_DIR)" -a -f "$(LIMINE_DIR)/BOOTX64.EFI" || missing="$$missing\n  \$$(LIMINE_DIR)/BOOTX64.EFI   (tools/build/third_party_fetch.sh limine, or set LIMINE_DIR to a Limine release; BIOS boot is not used here)"; \
	test -n "$(LIMINE_DIR)" -a -f "$(LIMINE_DIR)/LICENSE" || missing="$$missing\n  \$$(LIMINE_DIR)/LICENSE   (Limine's licence, which the ESP carries with BOOTX64.EFI)"; \
	test -n "$(LIMINE_DIR)" -a -f "$(LIMINE_DIR)/limine.c" || missing="$$missing\n  \$$(LIMINE_DIR)/limine.c   (the host tool that enrolls limine.conf's hash into BOOTX64.EFI)"; \
	test -n "$(OVMF_CODE)" -a -f "$(OVMF_CODE)" || missing="$$missing\n  OVMF_CODE (edk2-x86_64-code.fd from QEMU's share directory, or OVMF_CODE.fd)"; \
	test -n "$(OVMF_VARS)" -a -f "$(OVMF_VARS)" || missing="$$missing\n  OVMF_VARS (edk2-i386-vars.fd, or OVMF_VARS.fd, next to the code file)"; \
	if [ -n "$$missing" ]; then printf "[X86-PC] cannot boot, missing:$$missing\n"; exit 1; fi

# The ESP directory (Limine and its licence, its configuration, the kernel, the
# notices every volume carries) and the OVMF variable store, for one boot.
# limine.conf names the kernel (and the module) with its BLAKE2B and its own
# BLAKE2B is enrolled in BOOTX64.EFI (tools/gate/netboot/stage_x86.sh), so the
# firmware's PCR 4 measurement of BOOTX64.EFI covers the kernel (Kconfig
# KEYSTORE_TPM_CHAIN).
# X86_PC_UCODE: the signed microcode image (`make ucode`) as /UCODE.BIN, a boot
# module Limine loads (Kconfig X86_UCODE_LOAD).
X86_PC_UCODE ?=
x86-pc-esp: x86_64-limine x86-pc-prereq $(X86_PC_UCODE) $(VOLUME_NOTICES)
	$(if $(X86_PC_UCODE),mkdir -p $(X86_PC_ESP).mod && cp $(X86_PC_UCODE) $(X86_PC_ESP).mod/UCODE.BIN)
	LIMINE_DIR="$(LIMINE_DIR)" bash tools/gate/netboot/stage_x86.sh $(X86_64_LIMINE_IMG) $(X86_PC_ESP) \
		$(if $(X86_PC_UCODE),--module $(X86_PC_ESP).mod/UCODE.BIN) >/dev/null
	mkdir -p $(X86_PC_ESP)/EFI/BOOT $(X86_PC_ESP)/LICENSES
	mv $(X86_PC_ESP)/BOOTX64.EFI $(X86_PC_ESP)/EFI/BOOT/BOOTX64.EFI
	cp "$(LIMINE_DIR)/LICENSE" $(X86_PC_ESP)/LIMINE.TXT
	cp $(LICENSE_TEXTS) $(X86_PC_ESP)/LICENSES/
	cp NOTICE $(X86_PC_ESP)/NOTICE.TXT
	cp $(THIRD_PARTY_TXT) $(X86_PC_ESP)/THIRDPTY.TXT
	cp "$(OVMF_VARS)" $(X86_PC_VARS)

x86-pc-qemu-args:
	@echo '$(X86_PC_QEMU_ARGS)'

run-x86-pc: x86-pc-esp
	qemu-system-x86_64 $(X86_PC_QEMU_ARGS)

# Entered at EL2, the way U-Boot / TF-A hand over on real boards: exercises the
# EL2->EL1 trampoline and SMC-conduit PSCI (`make qemu` enters at EL1: QEMU
# `virt` without virtualization has no EL2).
.PHONY: qemu-aarch64-el2
qemu-aarch64-el2:
	@$(MAKE) --no-print-directory qemu QEMU_AARCH64_MACHINE=virt,gic-version=3,virtualization=on


# ── Network boot: nothing on a disk (tools/gate/netboot, Documentation/building.md) ─
# `make netboot-row NETBOOT_CASE=<case>` builds the kernel image the case's ISA
# fetches (tools/gate/netboot/kernel_image.sh) and boots QEMU with no disk, the
# firmware fetching AzOS over the network; the exit status is the verdict. The
# cases and what each judges are listed at the top of tools/gate/netboot/row.sh
# (`x86-pxe`, `x86-http`, `riscv64-tftp`, and for each a canary that
# sabotages the fetch and must be refused). `make netboot-uboot` builds the
# U-Boot the riscv64 cases boot, from the pinned third_party/u-boot, under
# $(AZOS_OUT)/netboot (never in the checkout).
NETBOOT_CASE ?= x86-pxe

.PHONY: netboot-uboot netboot-row
netboot-uboot:
	@bash tools/gate/netboot/uboot_build.sh

netboot-row:
	@case "$(NETBOOT_CASE)" in \
	    x86-*) isa=x86_64 ;; riscv64-*) isa=riscv64 ;; \
	    *) echo "[NETBOOT] NETBOOT_CASE=$(NETBOOT_CASE): see the case list in tools/gate/netboot/row.sh"; exit 2 ;; \
	esac; \
	img="$$(bash tools/gate/netboot/kernel_image.sh $$isa)" && bash tools/gate/netboot/row.sh "$(NETBOOT_CASE)" "$$img"
