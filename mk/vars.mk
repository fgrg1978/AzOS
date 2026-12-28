# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Variables: output roots, toolchains, every ELF/image name and path, the board and
# BUILD_TYPE settings, the per-ISA image tables. Nothing here is a rule, so it is
# read first; a variable that a rule lists as a prerequisite is defined here or in
# an earlier include (see the order in the Makefile).
# Included by the top-level Makefile; the order of the includes there is part of the contract.


# `make check` alone sets AZOS_TYPECHECK, on its cargo line: it lets a program that is not built take a stand-in budget.
# An image or a kernel built with it would carry them, so no target runs with it in the environment.
ifneq ($(origin AZOS_TYPECHECK),undefined)
$(error AZOS_TYPECHECK is set in the environment: only the type-check targets set it, for their own cargo command)
endif

# Output root. Every build output and every image QEMU loads lives under it,
# never in the checkout (tools/lib/out_dir.py computes the default, once, for the
# Makefile and the shell/Python tools alike): one root per checkout, so two
# worktrees never share outputs. Rust sources `include!` their tables from
# `$AZOS_OUT/build` (env!("AZOS_OUT")), so it is exported to every command.
#   OUT_BUILD   generated configs, hash tables, ELFs, disk images, kernel images
#   OUT_TARGET  the root cargo workspace's target dir (also CARGO_TARGET_DIR)
#   OUT_TGT     one target dir per standalone crate: $(OUT_TGT)/<repo-relative dir>,
#               except the ring-3 images: one shared dir per ISA (UTGT_*, below)
# In comments below, `build/` and `target/` mean $(OUT_BUILD)/ and $(OUT_TARGET)/.
AZOS_OUT ?= $(shell python3 "$(CURDIR)/tools/lib/out_dir.py")
AZOS_OUT := $(AZOS_OUT)
export AZOS_OUT
# Sectors of the kernel record store past the filesystem (`kernel/src/reserved_tail.rs`).
TAIL_SECTORS := 16
OUT_BUILD  := $(AZOS_OUT)/build
OUT_TARGET := $(AZOS_OUT)/target
OUT_TGT    := $(AZOS_OUT)/tgt
export CARGO_TARGET_DIR := $(OUT_TARGET)

# The ring-3 images (userspace/services, drivers, tests, bench) share one cargo
# target dir per ISA, so build-std's core/alloc/compiler_builtins and the common
# crates (libsys, ...) are built once per (ISA, profile, rustflags) and every
# image links the same units; cargo keeps differing feature sets and profiles
# apart by hash. The image's ELF is at <dir>/<triple>/release/<bin>; a rule
# copies it out in the same recipe that built it, because two crates (or one
# crate with other features: MLSRV, LXRT_FEATURES, VSBENCH_FEATURES) must not
# share a <bin>. No two images in these dirs have the same bin name. The std
# programs (pkgd, rpcquic, sshd, why, sdktest) go through tools/build/sdk_cargo.py
# and have their own dirs. aarch64's has the granule suffix: its link flag
# changes every unit, and the 4k/16k/64k builds must not meet in one <bin>.
UTGT_RV64   := $(OUT_TGT)/user-riscv64
UTGT_X86_64 := $(OUT_TGT)/user-x86_64

# The configuration (`make config` writes it) and the ISA it selects
# (config/arch/Kconfig.isa, the ARCH choice): `make build` builds that ISA and
# `make qemu` boots it ("The configured system", at the end of this file).
# Without a configuration it is riscv64, the ISA of the defconfig the
# `$(KCONFIG_CONFIG)` rule (mk/kernel.mk) falls back to.
KCONFIG_CONFIG ?= .config
KCONFIG_ISA := $(or $(shell sed -n -E 's/^CONFIG_ARCH_(RISCV64|AARCH64|X86_64)=y$$/\1/p' '$(KCONFIG_CONFIG)' 2>/dev/null | tr '[:upper:]' '[:lower:]'),riscv64)
# The ISA of `make check`, `make doc` and `make azos-guest`: the configuration's,
# or the one named (`make check ARCH=aarch64`).
ARCH ?= $(KCONFIG_ISA)

QEMU  := qemu-system-riscv64
# QEMU's default riscv64 hart has no Zkr and its device tree no kaslr-seed: the image would run
# unslid and the pool would have no CPU source, as on no other ISA. The Zkr hart is the default;
# `make qemu QEMU_RISCV64_UNSLID=1` boots the stock one.
QEMU_RV_ZKR := zkr=on
QEMU_RV_CPU_FLAG := -cpu rv64,$(QEMU_RV_ZKR)
QEMU_FLAGS := -machine virt -nographic -bios default $(if $(QEMU_RISCV64_UNSLID),,$(QEMU_RV_CPU_FLAG))
# `$(CARGO)` is tools/build/cargo_lto.sh: the cargo below, with the kernel's LTO mode from Kconfig KERNEL_LTO.
export AZOS_REAL_CARGO := $(shell command -v cargo 2>/dev/null || echo $(HOME)/.cargo/bin/cargo)
CARGO := $(CURDIR)/tools/build/cargo_lto.sh
# `make AZOS_SCCACHE=1 ...`: sccache in front of every rustc when it is on PATH
# (tools/lib/rustc_cache.sh).
RUSTC_CACHE_ENV := $(shell AZOS_SCCACHE='$(AZOS_SCCACHE)' sh -c '. "$(CURDIR)/tools/lib/rustc_cache.sh" && rustc_cache_env')
$(foreach kv,$(RUSTC_CACHE_ENV),$(eval export $(kv)))
# The heavy builds (kernels, images, ring-3 ELFs) wait for a host-wide build slot
# (tools/dev/buildq: one slot for the landing queue, BUILDQ_CLASS=land, and the rest
# of the cores in 2-job slots for the fronts); a build already
# inside a slot (the gate's tiers) runs directly. `make BUILDQ=0 ...` skips the queue.
# So does the type-check (`make check`).
BUILDQ ?= 1
BUILDQ_BIN := $(if $(filter 0,$(BUILDQ)),,"$(CURDIR)/tools/dev/buildq")

# The riscv64 kernel's cargo output (the configured build, the boards,
# size-kernel): its triple, its profile's directory and its ELF.
RISCV64_TARGET := riscv64imac-unknown-none-elf
PROFILE ?= release
ifeq ($(PROFILE),release)
    CARGO_FLAGS := --release
    RISCV64_TARGET_DIR := $(OUT_TARGET)/$(RISCV64_TARGET)/release
else
    CARGO_FLAGS :=
    RISCV64_TARGET_DIR := $(OUT_TARGET)/$(RISCV64_TARGET)/debug
endif

RISCV64_KERNEL_ELF := $(RISCV64_TARGET_DIR)/kernel
RV_EFI_ESP         := $(OUT_BUILD)/rv-efi-esp

# The ring-3 images' target on each ISA: the one spec per ISA in sdk/targets,
# no_std and std alike. It carries the whole layout (image base, page size,
# entry, a static position-independent executable): no image has a linker
# script (tools/lint/user_entry_lint.py). Cargo names the output directory after it.
USER_SPECS          := $(CURDIR)/sdk/targets
# riscv64 has two, one per calling convention (Kconfig RV_USER_LP64D of RV_USER_KCONFIG). Read when a recipe
# runs, as RV_USER_ISA is: the configuration may be made after the makefiles are read.
TARGET_RISCV64_USER_LP64 := riscv64imac-unknown-azos
TARGET_RISCV64_USER = $(if $(shell grep -qsx 'CONFIG_RV_USER_LP64D=y' '$(RV_USER_KCONFIG)' && echo y),riscv64gc-unknown-azos,$(TARGET_RISCV64_USER_LP64))

# User-space toolchain
RISCV_AS  := riscv64-unknown-elf-as
HELLO_DIR     := userspace/tests/hello
HELLO_ELF     := $(OUT_BUILD)/hello.elf
# A static Linux binary built from our own C (no C library), run
# under the Linux personality. Built with any Linux-targeting clang and
# rustc's own rust-lld; see the `$(LXHELLO_ELF)` rule.
LXHELLO_DIR   := userspace/tests/lxhello
LXHELLO_ELF   := $(OUT_BUILD)/lxhello.elf
SYSTEST_DIR   := userspace/tests/syscall_test
SYSTEST_ELF   := $(OUT_BUILD)/syscall_test.elf
# The ring-3 GPIO device host (Rust no_std ELF, built standalone).
GPIO_DRV_DIR  := userspace/drivers/gpio_drv
GPIO_DRV_BUILT= $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/gpio_drv
GPIO_DRV_ELF  := $(OUT_BUILD)/gpio_drv.elf
# The ring-3 ML inference service the behavior task spawns
# (`kernel/src/behavior_ml.rs`). Same standalone shape as gpio_drv.
MLSRV_DIR     := userspace/services/infsrv
MLSRV_BUILT   = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/infsrv
MLSRV_ELF     := $(OUT_BUILD)/mlsrv.elf

# The ring-3 buzzer and INA219 drivers.
# Started by the kernel from their `start = true` topology rows, not by
# autorun. Shipped only on the drivers disks below (and the board volume).
BUZZ_DRV_DIR  := userspace/drivers/buzz_drv
BUZZ_DRV_BUILT= $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/buzz_drv
BUZZ_DRV_ELF  := $(OUT_BUILD)/buzz_drv.elf
INA_DRV_DIR   := userspace/drivers/ina_drv
INA_DRV_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/ina_drv
INA_DRV_ELF   := $(OUT_BUILD)/ina_drv.elf
# The ring-3 virtio-rng driver (Kconfig DRV_VIRTIO_RNG_PLACEMENT = ring3).
HID_DRV_DIR   := userspace/drivers/hid_drv
HID_DRV_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/hid_drv
HID_DRV_ELF   := $(OUT_BUILD)/hid_drv.elf

RNG_DRV_DIR   := userspace/drivers/rng_drv
RNG_DRV_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/rng_drv
RNG_DRV_ELF   := $(OUT_BUILD)/rng_drv.elf
# The ring-3 RTC driver (Kconfig DRV_RTC_PLACEMENT = ring3; riscv64 and aarch64).
RTC_DRV_DIR   := userspace/drivers/rtc_drv
RTC_DRV_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/rtc_drv
RTC_DRV_ELF   := $(OUT_BUILD)/rtc_drv.elf
# The user shell and its multicall tool image.
SH_DIR        := userspace/services/sh
SH_BUILT      = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/sh
SH_ELF        := $(OUT_BUILD)/sh.elf
# The Terminal object (interface + codec) the shell and its server share, and
# the terminal server (the console program of the native shell session).
# The Names object (interface + view codec): the name server and its clients.
# The Login object (interface and credential): the terminal server, the login
# service and the component manager's table of contracts.
# The native basic utilities (cp, grep, sort, ...): COREUTIL.ELF runs them, the
# shell and the SSH server route to them by name, the toolbox takes its path type.
TERMD_DIR     := userspace/services/termd
TERMD_BUILT   = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/termd
TERMD_ELF     := $(OUT_BUILD)/termd.elf
NAMESD_DIR     := userspace/services/namesd
NAMESD_BUILT   = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/namesd
NAMESD_ELF     := $(OUT_BUILD)/namesd.elf
COMPMGR_DIR   := userspace/services/compmgr
COMPMGR_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/compmgr
COMPMGR_ELF   := $(OUT_BUILD)/compmgr.elf
TOOLBOX_DIR   := userspace/services/toolbox
TOOLBOX_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/toolbox
TOOLBOX_ELF   := $(OUT_BUILD)/toolbox.elf
COREUTIL_DIR   := userspace/services/coreutil
COREUTIL_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/coreutil
COREUTIL_ELF   := $(OUT_BUILD)/coreutil.elf
# The ring-3 ext4 server (Kconfig FS_EXT4_RING3) and its read-only parser.
EXT4D_DIR     := userspace/services/ext4d
EXT4D_BUILT   = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/ext4d
EXT4D_ELF     := $(OUT_BUILD)/ext4d.elf
# The power tool (the kernel-hosted `power` endpoint).
POWER_DIR     := userspace/services/power
POWER_BUILT   = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/power
POWER_ELF     := $(OUT_BUILD)/power.elf
# The kernel tracer's reader (`Cap<Trace>`, the tracer's ops).
TRACECTL_DIR  := userspace/services/tracectl
TRACECTL_BUILT= $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/tracectl
TRACECTL_ELF  := $(OUT_BUILD)/tracectl.elf
# The decision query: the server (`Decisions` on `endpoint.decisions`, from
# the introspection tree's admin records) and `why`, its client tool; both over
# `userspace/lib/decisions`.
DECISD_DIR := userspace/services/decisd
DECISD_BUILT= $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/decisd
DECISD_ELF := $(OUT_BUILD)/decisd.elf
# The ACPI service (Kconfig X86_ACPI_SERVICE): the firmware's AML in ring 3.
ACPID_DIR := userspace/services/acpid
ACPID_BUILT:= $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/acpid
ACPID_ELF := $(OUT_BUILD)/acpid.elf
INPUTD_DIR := userspace/services/inputd
INPUTD_BUILT= $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/inputd
INPUTD_ELF := $(OUT_BUILD)/inputd.elf
# The compositor (Kconfig COMPOSITOR): the sole holder of the Display interface and
# the Secure Attention Key's trusted surface. It links the pixel engine and the
# protocol library, and includes the framebuffer console's font.
COMPSRV_DIR := userspace/services/compositor
COMPSRV_BUILT= $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/compositor
COMPSRV_ELF := $(OUT_BUILD)/compsrv.elf
# The kernel log's sink (Kconfig KLOG): drains `MemObj klog.ring` into KLOGn.TXT;
# it shares the ring's wire with the kernel and the toolbox's `log`.
LOGD_DIR   := userspace/services/logd
LOGD_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/logd
LOGD_ELF   := $(OUT_BUILD)/logd.elf
WHY_DIR       := userspace/services/why
WHY_ELF       := $(OUT_BUILD)/why.elf
INSTALL_DIR   := userspace/services/install
INSTALL_ELF   := $(OUT_BUILD)/install.elf
# The ported programs (third_party/ports; `make ports`, mk/userspace.mk): one directory per ISA.
RG_ELF        := $(OUT_BUILD)/ports/riscv64/rg.elf
FD_ELF        := $(OUT_BUILD)/ports/riscv64/fd.elf
KIBI_ELF      := $(OUT_BUILD)/ports/riscv64/kibi.elf
CAT_ELF       := $(OUT_BUILD)/ports/riscv64/cat.elf
TRUE_ELF      := $(OUT_BUILD)/ports/riscv64/true.elf
FALSE_ELF     := $(OUT_BUILD)/ports/riscv64/false.elf
PWD_ELF       := $(OUT_BUILD)/ports/riscv64/pwd.elf
BASENAME_ELF  := $(OUT_BUILD)/ports/riscv64/basename.elf
DIRNAME_ELF   := $(OUT_BUILD)/ports/riscv64/dirname.elf
UUTILS_ELF    := $(OUT_BUILD)/ports/riscv64/uutils.elf
# Signed application packages: the installer (`Packages` on
# `endpoint.packages`) and `azpkg`, its client tool, over `userspace/lib/packages`
# and the format/verification/admission in `crates/core/pkg`. The installer
# verifies the signed topology with the topology key, so it is built twice like
# the ML service: `build/pkgd.elf` for the QEMU disks, `build/board/pkgd.elf` for a
# board. Its features, limits and key follow its kernel's (image_env, mk/userspace.mk).
PKGD_DIR      := userspace/services/pkgd
PKGD_ELF      := $(OUT_BUILD)/pkgd.elf
PKG_DIR       := userspace/services/azpkg
PKG_BUILT     = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/azpkg
PKG_ELF       := $(OUT_BUILD)/azpkg.elf
RPCSRV_DIR    := userspace/services/rpcsrv
RPCSRV_BUILT  = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/rpcsrv
RPCSRV_ELF    := $(OUT_BUILD)/rpcsrv.elf
# The Zenoh gateway (Kconfig ZENOH_GW) over the in-tree Zenoh codec.
ZENOHD_DIR    := userspace/services/zenohd
ZENOHD_BUILT  = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/zenohd
ZENOHD_ELF    := $(OUT_BUILD)/zenohd.elf
# The relay of the QUIC link (Kconfig RPC_QUIC): a std program (userspace/lib/quic), its recipes with the SDK's.
RPCQUIC_ELF   := $(OUT_BUILD)/rpcquic.elf
# The PTP daemon (Kconfig PTPD).
PTPD_DIR    := userspace/services/ptpd
PTPD_BUILT  = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/ptpd
PTPD_ELF    := $(OUT_BUILD)/ptpd.elf
# The NTP daemon (Kconfig NTPD).
NTPD_DIR    := userspace/services/ntpd
NTPD_BUILT  := $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/ntpd
NTPD_ELF    := $(OUT_BUILD)/ntpd.elf

# The audio server (Kconfig AUDIOD).
AUDIOD_DIR   := userspace/services/audiod
AUDIOD_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/audiod
AUDIOD_ELF   := $(OUT_BUILD)/audiod.elf
# The MCP bridge (Kconfig MCP_BRIDGE) over the in-tree MCP codec and the RPC
# transport's warrant token.
MCPD_DIR      := userspace/services/mcpd
MCPD_BUILT    = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/mcpd
MCPD_ELF      := $(OUT_BUILD)/mcpd.elf
# The SSH server (Kconfig SSHD), a std program. It pulls in the terminal
# server's line discipline and the shell's path and spawn-request modules with
# #[path], so their files are among its sources.
SSHD_DIR      := userspace/services/sshd
SSHD_ELF      := $(OUT_BUILD)/sshd.elf
# The login service (Kconfig CONSOLE_LOGIN, default n): the Login object's
# server. The interface (`LOGIN_LIB_SRC`, above) is a library of its own.
AUDREF_DIR    := userspace/services/audref
AUDREF_BUILT  = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/audref
AUDREF_ELF    := $(OUT_BUILD)/audref.elf
PRESSD_DIR    := userspace/services/pressd
PRESSD_BUILT  := $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/pressd
PRESSD_ELF    := $(OUT_BUILD)/pressd.elf
LOGIND_DIR    := userspace/services/logind
LOGIND_BUILT  = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/logind
LOGIND_ELF    := $(OUT_BUILD)/logind.elf
# Hypervisor H1: the ring-3 virtual-machine monitor (the device models of a guest).
VMMD_DIR      := userspace/services/vmmd
VMMD_BUILT    = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/vmmd
VMMD_ELF      := $(OUT_BUILD)/vmmd.elf
# Kconfig PERSONALITY_LINUX_RUNTIME: the ring-3 half of the Linux personality
# (userspace/lib/linux_rt behind userspace/services/lxrt). Not a disk image:
# the kernel embeds it (`include_bytes!` in kernel/src/boot/seams.rs) and maps
# it into every Linux process at spawn. Built only when the .config asks.
LXRT_DIR      := userspace/services/lxrt
LXRT_BUILT    := $(UTGT_RV64)/$(TARGET_RISCV64_USER_LP64)/release/lxrt
LXRT_ELF      := $(OUT_BUILD)/linux_rt.elf
LXRT_TARGET_AARCH64 := aarch64-unknown-none-softfloat
# rustc's own soft-float x86_64 target (no SSE: see lxrt/build.rs).
LXRT_TARGET_X86_64 := x86_64-unknown-none
# The runtime on those two: the layout from lxrt/build.rs, the small code model,
# and on x86_64 a static executable (the target's default is a PIE in the
# kernel code model) the kernel maps unrelocated.
# riscv64: the native soft-float target, whatever RV_USER_LP64D says: it runs in the middle of the
# Linux program and must not touch the FP registers.
LXRT_UFLAGS_RISCV64 = --target $(USER_SPECS)/$(TARGET_RISCV64_USER_LP64).json \
	--config 'target.$(TARGET_RISCV64_USER_LP64).rustflags=["--cfg=azos_stable_metadata_$(USPACE_METADATA_TAG)"$(SYSIMG_RUSTFLAG)$(if $(RV_USER_ISA),$(comma)$(RV_USER_ISA))]'
LXRT_UFLAGS_AARCH64 = --target $(LXRT_TARGET_AARCH64) \
	--config 'target.$(LXRT_TARGET_AARCH64).rustflags=["--cfg=azos_stable_metadata_$(USPACE_METADATA_TAG)","-C","code-model=small"]'
LXRT_UFLAGS_X86_64 = --target $(LXRT_TARGET_X86_64) \
	--config 'target.$(LXRT_TARGET_X86_64).rustflags=["--cfg=azos_stable_metadata_$(USPACE_METADATA_TAG)","-C","code-model=small","-C","relocation-model=static"]'
# `yes` when the .config asks for PERSONALITY_LINUX_RUNTIME: the runtime ELF then joins the
# prerequisites of the image-hash tables every kernel build depends on, as the
# embedded runtime's `include_bytes!` needs it to exist.
# `LXRT_FEATURES=canary-no-lseek` (gate canaries, `userspace/lib/linux_rt`):
# the runtime is built with the feature and rebuilt on every make, since the
# ELF path is the one the kernel embeds. `LXRT_REBUILD=1` puts the plain one back.
LXRT_FEATURE_FLAGS = $(if $(LXRT_FEATURES),--features $(LXRT_FEATURES))
LXRT_FORCE         = $(if $(or $(LXRT_FEATURES),$(LXRT_REBUILD)),FORCE)
LXRT_NEED     = $(shell grep -qs '^CONFIG_PERSONALITY_LINUX_RUNTIME=y' $(or $(KCONFIG_CONFIG),.config) </dev/null && echo yes)
# Kconfig PERSONALITY_LINUX: the Linux personality's vDSO, one shared object per ISA
# (crates/core/linux-vdso/object over crates/core/linux-vdso). Not a disk image: the kernel
# embeds it (`include_bytes!` in kernel/src/boot/seams.rs), so it joins the prerequisites of
# the image-hash tables like the runtime above.
LXVDSO_DIR  := crates/core/linux-vdso/object
LXVDSO_SO   := $(OUT_BUILD)/linux-vdso-riscv64.so
LXVDSO_TARGET_RISCV64 := riscv64imac-unknown-none-elf
LXVDSO_TARGET_AARCH64 := aarch64-unknown-none-softfloat
LXVDSO_TARGET_X86_64  := x86_64-unknown-none
# Position-independent code, the code model that suits each ISA's loader, and on x86_64 calls
# through the PLT (no GOT entry to relocate).
# The root .cargo/config.toml names rustflags for this very target (the kernel's linker script), and
# `--config` rustflags merge into them: RUSTFLAGS replaces them, so riscv64 passes its set that way.
LXVDSO_RUSTFLAGS_RISCV64 = --cfg=azos_stable_metadata_$(USPACE_METADATA_TAG) -C relocation-model=pic -C code-model=medium
LXVDSO_UFLAGS_RISCV64 = --target $(LXVDSO_TARGET_RISCV64)
LXVDSO_UFLAGS_AARCH64 = --target $(LXVDSO_TARGET_AARCH64) \
	--config 'target.$(LXVDSO_TARGET_AARCH64).rustflags=["--cfg=azos_stable_metadata_$(USPACE_METADATA_TAG)","-C","relocation-model=pic","-C","code-model=small"]'
LXVDSO_UFLAGS_X86_64 = --target $(LXVDSO_TARGET_X86_64) \
	--config 'target.$(LXVDSO_TARGET_X86_64).rustflags=["--cfg=azos_stable_metadata_$(USPACE_METADATA_TAG)","-C","relocation-model=pic","-C","code-model=small","-Zplt=yes"]'
LXVDSO_NEED = $(shell grep -qs '^CONFIG_PERSONALITY_LINUX=y' $(or $(KCONFIG_CONFIG),.config) </dev/null && echo yes)
# The other privileged families' tools, one crate with one binary
# each (`FLIGHT.ELF`, `BEHAVIOR.ELF`, `CONFIG.ELF`, `OTA.ELF`).
FAMTOOLS_DIR  := userspace/services/famtools
FAMTOOLS_OUT  = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release
FLIGHT_ELF    := $(OUT_BUILD)/flight.elf
BEHAVIOR_ELF  := $(OUT_BUILD)/behavior.elf
CONFIG_ELF    := $(OUT_BUILD)/config.elf
OTA_ELF       := $(OUT_BUILD)/ota.elf
FAM_ELFS      := $(FLIGHT_ELF) $(BEHAVIOR_ELF) $(CONFIG_ELF) $(OTA_ELF)
# Every Kconfig file (the root, config/Kconfig, the topic files under
# config/*/, the generated config/Kconfig.userspace and the ones config/Kconfig
# sources from beside their code): an expanded config depends on all of them.
# iCloud's "NAME 2" duplicates are not sources.
KCONFIG_FILES := Kconfig $(shell find config -name 'Kconfig*' -not -name '* [0-9]*' | sort) \
                 $(filter-out config/%,$(shell sed -n 's/^source "\(.*\)"$$/\1/p' config/Kconfig))
# The hardened ring-3 allocator (userspace/lib/ualloc, Kconfig USER_ALLOC_*):
# its knobs reach the program through azos_limits, so the configuration is an
# input of the programs that link it (KCONFIG_CONFIG is defined further down).
UALLOC_SRC    := $(wildcard userspace/lib/ualloc/src/*.rs) userspace/lib/ualloc/Cargo.toml \
                 $(or $(KCONFIG_CONFIG),.config)
# Three more standalone Rust ring-3 ELFs. They compiled and were never once
# executed: nothing built them (they are absent from the `userspace:` target
# below), so nothing copied them to a disk image and nothing could exec them.
# Same shape of hole SYSTEST.ELF sat in for months.
UHELLO_DIR    := userspace/tests/uhello
UHELLO_BUILT  = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/uhello
UHELLO_ELF    := $(OUT_BUILD)/uhello.elf
# The server half of `endpoint.demo`. A separate
# image from uhello because a ring-3 program's role on an endpoint is its
# capability permission, and permissions come from the topology row looked up
# by IMAGE NAME: one image, one row, one role. See userspace/tests/epsrv/src/main.rs.
VSSRV_DIR     := userspace/bench/vssrv
VSSRV_BUILT   = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/vssrv
VSSRV_ELF     := $(OUT_BUILD)/vssrv.elf
EPSRV_DIR     := userspace/tests/epsrv
EPSRV_BUILT   = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/epsrv
EPSRV_ELF     := $(OUT_BUILD)/epsrv.elf
ABICHILD_DIR   := userspace/tests/abichild
ABICHILD_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/abichild
ABICHILD_ELF   := $(OUT_BUILD)/abichild.elf
REFLEX_DIR    := userspace/services/reflex
REFLEX_BUILT  = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/reflex
REFLEX_ELF    := $(OUT_BUILD)/reflex.elf
COMPCLI_DIR  := userspace/services/companion_client
COMPCLI_BUILT= $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/companion_client
COMPCLI_ELF  := $(OUT_BUILD)/companion_client.elf
# captest — ring-3 capability test (positive AND negative halves).
CAPTEST_DIR   := userspace/tests/captest
CAPTEST_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/captest
CAPTEST_ELF   := $(OUT_BUILD)/captest.elf
# latbench — ring-3 syscall latency microbenchmark.
# vsbench - the same ring-3 work, measured on Azos and on Linux/riscv64.
# The Linux side is NOT built here: it needs a different target and its own
# toolchain.
VSBENCH_DIR   := userspace/bench/vsbench
VSBENCH_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/vsbench
VSBENCH_ELF   := $(OUT_BUILD)/vsbench.elf

LATBENCH_DIR  := userspace/bench/latbench
LATBENCH_BUILT= $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/latbench
LATBENCH_ELF  := $(OUT_BUILD)/latbench.elf
# abitest - syscall ABI conformance from ring 3.
ABITEST_DIR   := userspace/tests/abitest
ABITEST_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/abitest
ABITEST_ELF   := $(OUT_BUILD)/abitest.elf
# ntest - the native system from ring 3, one module per kernel area.
NTEST_DIR     := userspace/tests/ntest
NTEST_BUILT   := $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/ntest
NTEST_ELF     := $(OUT_BUILD)/ntest.elf
# ntfiles - the children of its file and stream checks, a second image of the crate.
NTFILES_BUILT := $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/ntfiles
NTFILES_ELF   := $(OUT_BUILD)/ntfiles.elf
# ipctest - ring-3 IPC probe: fast-path round trip, server impersonation, and
# the shm/port/io_ring ownership gates.
IPCTEST_DIR   := userspace/tests/ipctest
IPCTEST_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/ipctest
IPCTEST_ELF   := $(OUT_BUILD)/ipctest.elf
# mempress - ring-3 memory pressure driver of the reclaim rows.
MEMPRESS_DIR   := userspace/tests/mempress
STRESS_DIR     := userspace/tests/stress
ACCEL_DIR   := userspace/tests/accel
MEMPRESS_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/mempress
STRESS_BUILT   := $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/stress
ACCEL_BUILT = $(UTGT_RV64)/$(TARGET_RISCV64_USER)/release/accel
MEMPRESS_ELF   := $(OUT_BUILD)/mempress.elf
STRESS_ELF     := $(OUT_BUILD)/stress.elf
ACCEL_ELF   := $(OUT_BUILD)/accel.elf
SDKTEST_ELF    := $(OUT_BUILD)/sdktest.elf
SDKDIR_ELF    := $(OUT_BUILD)/sdkdir.elf

# ── aarch64 userspace parity (phase 6 prep) ──────────────────────────────────
#
# Same 13 programs, built for `aarch64-unknown-azos` (sdk/targets, hard-float; the level is
# Kconfig AARCH64_LEVEL, AARCH64_USER_ISA below) into `build/aarch64/` instead of `build/`, so
# they never collide with the RISC-V names `IMAGE_ELFS`/`image_hashes.py`
# bind seccomp profiles to. **No aarch64 kernel exec path exists yet** — these
# targets exist to prove the toolchain (rust-lld, page-aligned segments,
# `x8`/`svc #0` — see `crates/core/abi/src/syscall_nr.rs`'s "Register convention")
# out ahead of it, not to ship on a board.
#
# `hello`/`syscall_test`'s RISC-V originals are hand-assembled (`hello.S`,
# `test.S`); no aarch64 GNU cross-assembler is available on this host, so
# their aarch64 counterparts are small Rust crates instead (see
# `userspace/tests/hello/Cargo.toml`).
TARGET_AARCH64 := aarch64-unknown-azos
comma := ,
# ── aarch64 translation granule of the user images ──────────────────────────
# config/arch/Kconfig.isa AARCH64_PAGE_* picks the kernel's granule. One user image
# runs on every one: the target spec links it for the largest (`-z max-page-size`
# of 64 KiB: lld starts each segment on a page of its own at that size), and the
# program reads the page size from the running kernel (`azos_rt_core::page`).
# A granule other than 4096 is another configuration, so its images go into their
# own directories and digest table, which the kernel of that configuration binds
# (crates/core/caps/src/seccomp.rs):
#   make AARCH64_PAGE_SIZE=16384 build/image_hashes_aarch64_16k.rs  -> build/aarch64-16k/*.elf
#   make AARCH64_PAGE_SIZE=16384 kernel-aarch64                            -> build/kernel-aarch64-16k.img
# With an aarch64 configuration it is the configuration's (CONFIG_PAGE_SHIFT).
ifeq ($(KCONFIG_ISA),aarch64)
KCONFIG_PAGE_SHIFT := $(shell sed -n 's/^CONFIG_PAGE_SHIFT=//p' '$(KCONFIG_CONFIG)')
AARCH64_PAGE_SIZE ?= $(if $(filter 14,$(KCONFIG_PAGE_SHIFT)),16384,$(if $(filter 16,$(KCONFIG_PAGE_SHIFT)),65536,4096))
endif
AARCH64_PAGE_SIZE ?= 4096
# ── aarch64 baseline of the user images ─────────────────────────────────────
# The Kconfig level and `require`d extensions (config/arch/Kconfig.isa-aarch64
# AARCH64_LEVEL, A64_*) as user codegen flags, from the expanded config the
# kernel is built from (tools/build/kconfig_to_cargo.py --user-rustflags). Armv8.0
# with nothing required (QEMU's default) emits nothing, so the default images
# and their digests are what this Makefile always built. A board's images:
#   make AARCH64_USER_KCONFIG=build/rpi5.config userspace-aarch64
AARCH64_USER_KCONFIG_DEFAULT := $(OUT_BUILD)/aarch64$(if $(filter 16384,$(AARCH64_PAGE_SIZE)),-16k,$(if $(filter 65536,$(AARCH64_PAGE_SIZE)),-64k)).config
AARCH64_USER_KCONFIG ?= $(AARCH64_USER_KCONFIG_DEFAULT)
# Read when a recipe runs, as RV_USER_ISA is.
AARCH64_USER_ISA = $(if $(wildcard $(AARCH64_USER_KCONFIG)),$(shell python3 tools/build/kconfig_to_cargo.py --user-rustflags --toml $(AARCH64_USER_KCONFIG)))
ifeq ($(AARCH64_PAGE_SIZE),4096)
AARCH64_PG_SUFFIX :=
else
ifeq ($(AARCH64_PAGE_SIZE),16384)
AARCH64_PG_SUFFIX := -16k
else ifeq ($(AARCH64_PAGE_SIZE),65536)
AARCH64_PG_SUFFIX := -64k
else
$(error AARCH64_PAGE_SIZE must be 4096, 16384 or 65536 (an aarch64 translation granule))
endif
endif
AARCH64_PG_TABLE  := $(subst -,_,$(AARCH64_PG_SUFFIX))
UTGT_AARCH64      := $(OUT_TGT)/user-aarch64$(AARCH64_PG_SUFFIX)
AARCH64_UFLAGS     = --target $(USER_SPECS)/$(TARGET_AARCH64).json \
	--config 'target.$(TARGET_AARCH64).rustflags=["--cfg=azos_stable_metadata_$(USPACE_METADATA_TAG)"$(SYSIMG_RUSTFLAG)$(if $(AARCH64_USER_ISA),$(comma)$(AARCH64_USER_ISA))]'
AARCH64_DIR    := $(OUT_BUILD)/aarch64$(AARCH64_PG_SUFFIX)
HELLO_ELF_AARCH64     := $(AARCH64_DIR)/hello.elf
LXHELLO_ELF_AARCH64   := $(AARCH64_DIR)/lxhello.elf
SYSTEST_ELF_AARCH64   := $(AARCH64_DIR)/syscall_test.elf
GPIO_DRV_ELF_AARCH64  := $(AARCH64_DIR)/gpio_drv.elf
MLSRV_ELF_AARCH64     := $(AARCH64_DIR)/mlsrv.elf
BUZZ_DRV_ELF_AARCH64  := $(AARCH64_DIR)/buzz_drv.elf
INA_DRV_ELF_AARCH64   := $(AARCH64_DIR)/ina_drv.elf
RNG_DRV_ELF_AARCH64   := $(AARCH64_DIR)/rng_drv.elf
RTC_DRV_ELF_AARCH64   := $(AARCH64_DIR)/rtc_drv.elf
HID_DRV_ELF_AARCH64   := $(AARCH64_DIR)/hid_drv.elf
SH_ELF_AARCH64        := $(AARCH64_DIR)/sh.elf
TERMD_ELF_AARCH64     := $(AARCH64_DIR)/termd.elf
NAMESD_ELF_AARCH64    := $(AARCH64_DIR)/namesd.elf
COMPMGR_ELF_AARCH64   := $(AARCH64_DIR)/compmgr.elf
TOOLBOX_ELF_AARCH64   := $(AARCH64_DIR)/toolbox.elf
COREUTIL_ELF_AARCH64  := $(AARCH64_DIR)/coreutil.elf
EXT4D_ELF_AARCH64     := $(AARCH64_DIR)/ext4d.elf
POWER_ELF_AARCH64     := $(AARCH64_DIR)/power.elf
TRACECTL_ELF_AARCH64  := $(AARCH64_DIR)/tracectl.elf
DECISD_ELF_AARCH64 := $(AARCH64_DIR)/decisd.elf
ACPID_ELF_AARCH64 := $(AARCH64_DIR)/acpid.elf
INPUTD_ELF_AARCH64 := $(AARCH64_DIR)/inputd.elf
COMPSRV_ELF_AARCH64 := $(AARCH64_DIR)/compsrv.elf
LOGD_ELF_AARCH64      := $(AARCH64_DIR)/logd.elf
WHY_ELF_AARCH64       := $(AARCH64_DIR)/why.elf
INSTALL_ELF_AARCH64   := $(AARCH64_DIR)/install.elf
RG_ELF_AARCH64        := $(OUT_BUILD)/ports/aarch64$(AARCH64_PG_SUFFIX)/rg.elf
FD_ELF_AARCH64        := $(OUT_BUILD)/ports/aarch64$(AARCH64_PG_SUFFIX)/fd.elf
KIBI_ELF_AARCH64      := $(OUT_BUILD)/ports/aarch64$(AARCH64_PG_SUFFIX)/kibi.elf
CAT_ELF_AARCH64       := $(OUT_BUILD)/ports/aarch64$(AARCH64_PG_SUFFIX)/cat.elf
TRUE_ELF_AARCH64      := $(OUT_BUILD)/ports/aarch64$(AARCH64_PG_SUFFIX)/true.elf
FALSE_ELF_AARCH64     := $(OUT_BUILD)/ports/aarch64$(AARCH64_PG_SUFFIX)/false.elf
PWD_ELF_AARCH64       := $(OUT_BUILD)/ports/aarch64$(AARCH64_PG_SUFFIX)/pwd.elf
BASENAME_ELF_AARCH64  := $(OUT_BUILD)/ports/aarch64$(AARCH64_PG_SUFFIX)/basename.elf
DIRNAME_ELF_AARCH64   := $(OUT_BUILD)/ports/aarch64$(AARCH64_PG_SUFFIX)/dirname.elf
UUTILS_ELF_AARCH64    := $(OUT_BUILD)/ports/aarch64$(AARCH64_PG_SUFFIX)/uutils.elf
PKGD_ELF_AARCH64      := $(AARCH64_DIR)/pkgd.elf
PKG_ELF_AARCH64       := $(AARCH64_DIR)/azpkg.elf
RPCSRV_ELF_AARCH64    := $(AARCH64_DIR)/rpcsrv.elf
ZENOHD_ELF_AARCH64    := $(AARCH64_DIR)/zenohd.elf
PTPD_ELF_AARCH64    := $(AARCH64_DIR)/ptpd.elf
NTPD_ELF_AARCH64    := $(AARCH64_DIR)/ntpd.elf
AUDIOD_ELF_AARCH64  := $(AARCH64_DIR)/audiod.elf
RPCQUIC_ELF_AARCH64   := $(AARCH64_DIR)/rpcquic.elf
MCPD_ELF_AARCH64      := $(AARCH64_DIR)/mcpd.elf
SSHD_ELF_AARCH64      := $(AARCH64_DIR)/sshd.elf
LOGIND_ELF_AARCH64    := $(AARCH64_DIR)/logind.elf
AUDREF_ELF_AARCH64    := $(AARCH64_DIR)/audref.elf
PRESSD_ELF_AARCH64    := $(AARCH64_DIR)/pressd.elf
VMMD_ELF_AARCH64      := $(AARCH64_DIR)/vmmd.elf
LXRT_ELF_AARCH64      := $(AARCH64_DIR)/linux_rt.elf
LXVDSO_SO_AARCH64    := $(AARCH64_DIR)/linux-vdso-aarch64.so
FLIGHT_ELF_AARCH64    := $(AARCH64_DIR)/flight.elf
BEHAVIOR_ELF_AARCH64  := $(AARCH64_DIR)/behavior.elf
CONFIG_ELF_AARCH64    := $(AARCH64_DIR)/config.elf
OTA_ELF_AARCH64       := $(AARCH64_DIR)/ota.elf
FAM_ELFS_AARCH64      := $(FLIGHT_ELF_AARCH64) $(BEHAVIOR_ELF_AARCH64) $(CONFIG_ELF_AARCH64) $(OTA_ELF_AARCH64)
UHELLO_ELF_AARCH64    := $(AARCH64_DIR)/uhello.elf
EPSRV_ELF_AARCH64     := $(AARCH64_DIR)/epsrv.elf
ABICHILD_ELF_AARCH64  := $(AARCH64_DIR)/abichild.elf
VSSRV_ELF_AARCH64     := $(AARCH64_DIR)/vssrv.elf
REFLEX_ELF_AARCH64    := $(AARCH64_DIR)/reflex.elf
COMPCLI_ELF_AARCH64  := $(AARCH64_DIR)/companion_client.elf
CAPTEST_ELF_AARCH64   := $(AARCH64_DIR)/captest.elf
LATBENCH_ELF_AARCH64  := $(AARCH64_DIR)/latbench.elf
ABITEST_ELF_AARCH64   := $(AARCH64_DIR)/abitest.elf
NTEST_ELF_AARCH64     := $(AARCH64_DIR)/ntest.elf
NTFILES_ELF_AARCH64   := $(AARCH64_DIR)/ntfiles.elf
IPCTEST_ELF_AARCH64   := $(AARCH64_DIR)/ipctest.elf
MEMPRESS_ELF_AARCH64  := $(AARCH64_DIR)/mempress.elf
STRESS_ELF_AARCH64    := $(AARCH64_DIR)/stress.elf
ACCEL_ELF_AARCH64  := $(AARCH64_DIR)/accel.elf
SDKTEST_ELF_AARCH64   := $(AARCH64_DIR)/sdktest.elf
SDKDIR_ELF_AARCH64   := $(AARCH64_DIR)/sdkdir.elf
VSBENCH_ELF_AARCH64   := $(AARCH64_DIR)/vsbench.elf

USER_LTO_TABLE := tools/build/user_lto_class.tsv
USER_LTO_SH := $(CURDIR)/tools/build/user_lto.sh
# The wrapper resolves the profile during recipe expansion, so make -n shows
# the same Cargo environment as a real build.
USER_LTO_ENV = CARGO_PROFILE_RELEASE_LTO=$(or $(shell sh $(USER_LTO_SH) '$(@F)' '$(KCONFIG_CONFIG)' '$(USER_LTO_TABLE)' '$(1)'),$(error No user LTO profile for $@))

# Every Rust ring-3 program links crates/core/libsys. Cargo tracks that path
# dependency, but only if make invokes cargo at all: without libsys listed as a
# prerequisite make declares the ELF up to date and the disk images ship a
# binary built against an older libsys. Seen once: build/reflex.elf
# dated Aug 24 against a libsys dated Aug 31.
# lib.rs is named explicitly as well as wildcarded: a wildcard that expands to
# nothing (wrong path, moved crate) is silent, and would reopen this same hole
# somewhere new. hello and syscall_test are pure assembly and link no libsys,
# so they are deliberately not covered here.
# iCloud sync leaves a conflicting file as "name N.ext" or "name N"
# (seen at the repo root: `.config 2` .. `.config 5`). A bare $(wildcard) or
# `find` returns that duplicate as its own whitespace-separated word, and
# `make` then treats it as a SEPARATE prerequisite — "No rule to make target
# ....../lib 2.rs" aborts every ELF rule that shares this list, not just the
# one that would have matched the duplicate. `-not -name '* [0-9]*'` drops
# any name with a space then a digit, the shape every one of these
# duplicates takes; it does nothing when no duplicate exists.
# Kconfig SHARED_SYSIMAGE: every ring-3 Rust image is linked without LTO
# through tools/build/sysimage_ld.py, which records the link for the system
# image step (mk/images.mk, tools/build/sysimage_link.py). Off, nothing here
# changes the build.
SYSIMG_ON := $(shell sed -n 's/^CONFIG_SHARED_SYSIMAGE=y$$/y/p' '$(KCONFIG_CONFIG)' 2>/dev/null)
SYSIMG_RECORDS := $(OUT_BUILD)/sysimg/link
# A program Kconfig SYSIMAGE_STATIC names is built as with the option off
# (`SYSIMG_CLIENT :=` on its targets, mk/system.mk).
SYSIMG_CLIENT = $(SYSIMG_ON)
SYSIMG_ENV = $(call USER_LTO_ENV,$(SYSIMG_CLIENT)) $(if $(SYSIMG_CLIENT),CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 AZOS_SYSIMG_RECORD='$(SYSIMG_RECORDS)' )
SYSIMG_RUSTFLAG = $(if $(SYSIMG_CLIENT),$(comma)"-C"$(comma)"linker=$(CURDIR)/tools/build/sysimage_ld.py")
# The ring-3 Cargo builds depend on this stamp so a change to the link modes
# invokes Cargo again even when the program's sources have not changed.
SYSIMG_MODE := $(OUT_BUILD)/sysimage.mode
SYSIMG_MODE_WORD := $(if $(SYSIMG_ON),no-lto cgu=1 sysimage_ld static=$(subst ",,$(shell sed -n 's/^CONFIG_SYSIMAGE_STATIC=//p' '$(KCONFIG_CONFIG)' 2>/dev/null))) \
    $(shell sed -n '/^CONFIG_USER_LTO_.*=y$$/p' '$(KCONFIG_CONFIG)' 2>/dev/null)
LIBSYS_DIR := crates/core/libsys
# The ring-3 server runtime (userspace/lib/srv), for the images built on it.
CRNG_SRC := crates/core/crypto/crng/Cargo.toml $(shell find crates/core/crypto/crng/src -name '*.rs' -not -name '* [0-9]*')
# (libsys takes `azos_abi` from the root workspace manifest, so the abi
# sources and that manifest are prerequisites of every ring-3 ELF as well, and
# so is the rustc wrapper below, which decides their bytes.)

# How every ring-3 Rust ELF is built: through `userspace/rustc_stable_metadata.py`,
# so its bytes depend on source and toolchain only, never on WHERE the tree is.
# Each userspace crate is its own workspace, and `crates/core/libsys` is a path
# dependency outside it; for such a package cargo hashes the absolute source path
# into `-C metadata`, rustc turns that into the crate disambiguator, and items
# are ordered by names that carry it. The same companion_client sources built in two
# directories differed in `.strtab`, and with symbols stripped in 2975 bytes of
# `.text` (measured, after gate 40 refused a companion_client rebuilt in
# its snapshot directory). The kernel binds each image profile to these bytes.
# With the wrapper the two directories give identical ELFs, symbols included.
# `tests/host/seccomp-tests` checks every recipe goes through here.
#
# The `--cfg` carries a digest of the wrapper because cargo does not rebuild when
# only `RUSTC_WRAPPER` changes: switching to the wrapper recompiled nothing and
# left artifacts with the old path-derived metadata in place (measured). The
# rustflags array is part of cargo's fingerprint, so a changed wrapper rebuilds
# every userspace crate, build-std's included.
USPACE_METADATA_TAG := $(shell python3 -c 'import hashlib; print(hashlib.sha256(open("userspace/rustc_stable_metadata.py", "rb").read()).hexdigest()[:12])')
# The riscv64 user images' codegen beyond the target triple: the Kconfig
# extensions set to `require` (config/arch/Kconfig.isa-riscv64 RV_ZBA/ZBB/ZBS; nothing on
# QEMU's default, so the default images and digests do not move). A board's
# images: `make RV_USER_KCONFIG=build/k1.config userspace`.
# With a riscv64 .config it is the development configuration; with another ISA's
# it is an expansion of RISCV64_USER_DEFCONFIG (mk/kernel.mk), so `make check
# ARCH=riscv64` takes none of the .config's codegen flags (as AARCH64_KCONFIG
# and X86_64_KCONFIG do for their ISAs).
RV_USER_KCONFIG_DEFAULT := $(OUT_BUILD)/$(if $(filter riscv64,$(KCONFIG_ISA)),qemu-dev,riscv64).config
RISCV64_USER_DEFCONFIG ?= config/defconfigs/generic-sbc-riscv64-dev+qemu.config
RV_USER_KCONFIG ?= $(RV_USER_KCONFIG_DEFAULT)
# Only a riscv64 expansion gives them: the development configuration follows the
# ISA of .config, and in an out dir last built for another ISA it still holds
# that ISA's flags when `make azos-guest` reads it. It is read when a recipe
# runs, not when the makefiles are read: the development configuration is made
# (mk/kernel.mk) after they are, and a flag read from the copy an earlier make
# left is another configuration's.
RV_USER_ISA = $(if $(shell grep -qs '^CONFIG_ARCH_RISCV64=y$$' '$(RV_USER_KCONFIG)' && echo y),$(shell python3 tools/build/kconfig_to_cargo.py --user-rustflags --toml --skip-base $(RV_USER_KCONFIG)))
# Cargo hashes the target spec's contents into every artifact's fingerprint,
# so an edit of sdk/targets/*.json relinks every image; a crate's build.rs (the
# stack an image asks for, `-z stack-size`) is tracked by cargo itself.
# The dated toolchain of rust-toolchain.toml, for every explicit `cargo +<channel>`.
RUST_CHANNEL := $(shell sh tools/lib/rust_channel.sh)
USPACE_BUILD = $(SYSIMG_ENV)RUSTC_WRAPPER='$(CURDIR)/userspace/rustc_stable_metadata.py' $(BUILDQ_BIN) $(CARGO) +$(RUST_CHANNEL) build --release -Zjson-target-spec
# Each ISA's target and rustflags: the wrapper's digest (above) and the Kconfig
# codegen flags. A recipe adds exactly one of RV_UFLAGS, AARCH64_UFLAGS and
# X86_64_UFLAGS after $(USPACE_BUILD).
RV_UFLAGS = --target $(USER_SPECS)/$(TARGET_RISCV64_USER).json \
	--config 'target.$(TARGET_RISCV64_USER).rustflags=["--cfg=azos_stable_metadata_$(USPACE_METADATA_TAG)"$(SYSIMG_RUSTFLAG)$(if $(RV_USER_ISA),$(comma)$(RV_USER_ISA))]'

# ── The native SDK (plan phase 6, item 2) ───────────────────────────────────
# A Rust `std` program for `<isa>-unknown-azos` (sdk/targets): `std` is built
# from the pinned toolchain's library source plus the port in sdk/std, which
# calls crates/core/stdrt (tools/build/sdk_std.py assembles that tree). The program
# is built by tools/build/sdk_cargo.py, which takes the ISA baseline and the runtime's
# knobs (the ring-3 allocator, the default thread stack) from the expanded
# Kconfig named here and nothing else, and goes through the metadata wrapper
# above like every ring-3 ELF. One target directory per ISA (and granule) holds
# the std build every SDK program shares.
#   make sdk                    the SDK of the .config's ISA, into $AZOS_OUT/sdk/<isa>
#   make sdk-check              stdrt type-checks on the three ISAs; its host tests
SDK_TARGET_DIR := $(OUT_BUILD)/sdk/target
SDK_SRC := $(shell find sdk -type f -not -name '* [0-9]*') tools/build/sdk_std.py tools/build/sdk_cargo.py tools/build/sdk_build.py \
           crates/core/stdrt/Cargo.toml $(shell find crates/core/stdrt/src -name '*.rs' -not -name '* [0-9]*') \
           crates/core/rt-core/Cargo.toml $(shell find crates/core/rt-core/src -name '*.rs' -not -name '* [0-9]*') \
           tools/build/kconfig_to_cargo.py $(addprefix crates/core/libsys/src/,pure.rs rand.rs caps.rs domain.rs lock.rs mem.rs pipe.rs spawn.rs) \
           crates/core/bytepipe/Cargo.toml crates/core/rings/Cargo.toml \
           $(shell find crates/core/bytepipe/src crates/core/rings/src -name '*.rs' -not -name '* [0-9]*') \
           $(CRNG_SRC) crates/core/abi/Cargo.toml \
           $(shell find crates/core/abi/src -name '*.rs' -not -name '* [0-9]*') \
           userspace/lib/ualloc/Cargo.toml $(shell find userspace/lib/ualloc/src -name '*.rs' -not -name '* [0-9]*') \
           userspace/rustc_stable_metadata.py third_party/VENDOR_PIN
# The SDK of each ISA, built by `make sdk` (tools/build/sdk_build.py) into $AZOS_OUT/sdk/<isa>:
# the sysroot and a `key` file. A std program is built against it, and waits for its key.
# A configuration other than the ISA's default (a gate row's own X86_64_KCONFIG) has an SDK of its own,
# $AZOS_OUT/sdk/<isa>-<its file name>: two configurations never take turns in one folder.
sdk_dir = $(AZOS_OUT)/sdk/$(1)$(if $(filter-out $(abspath $(2)),$(abspath $(3))),-$(basename $(notdir $(3))))
SDK_DIR_riscv64     = $(call sdk_dir,riscv64,$(RV_USER_KCONFIG_DEFAULT),$(RV_USER_KCONFIG))
SDK_DIR_aarch64     = $(call sdk_dir,aarch64$(AARCH64_PG_SUFFIX),$(AARCH64_USER_KCONFIG_DEFAULT),$(AARCH64_USER_KCONFIG))
SDK_DIR_x86_64      = $(call sdk_dir,x86_64,$(X86_64_KCONFIG_DEFAULT),$(X86_64_KCONFIG))
SDK_KEY_riscv64     = $(SDK_DIR_riscv64)/key
SDK_KEY_aarch64     = $(SDK_DIR_aarch64)/key
SDK_KEY_x86_64      = $(SDK_DIR_x86_64)/key
# What the SDK takes from its configuration (tools/build/sdk_cargo.py --inputs), as last asked for.
SDK_INPUTS_riscv64  = $(SDK_DIR_riscv64)/config.inputs
SDK_INPUTS_aarch64  = $(SDK_DIR_aarch64)/config.inputs
SDK_INPUTS_x86_64   = $(SDK_DIR_x86_64)/config.inputs
SDK_KCONFIG_riscv64 = $(RV_USER_KCONFIG)
SDK_KCONFIG_aarch64 = $(AARCH64_USER_KCONFIG)
SDK_KCONFIG_x86_64  = $(X86_64_KCONFIG)
# Kconfig SHARED_SYSIMAGE: the SDK holds machine code too, STDIMG.ELF is linked from it, and
# each program's link is recorded like any other ring-3 one (`SYSIMG_ENV`).
SDK_SHARED := $(if $(SYSIMG_ON),--shared)
SDK_CARGO_riscv64   = $(if $(filter %.elf,$@),$(SYSIMG_ENV))$(PYTHON) tools/build/sdk_cargo.py --isa riscv64 --kconfig $(SDK_KCONFIG_riscv64) --sdk $(SDK_DIR_riscv64) $(SDK_SHARED)
SDK_CARGO_aarch64   = $(if $(filter %.elf,$@),$(SYSIMG_ENV))$(PYTHON) tools/build/sdk_cargo.py --isa aarch64 --kconfig $(SDK_KCONFIG_aarch64) --sdk $(SDK_DIR_aarch64) $(SDK_SHARED)
SDK_CARGO_x86_64    = $(if $(filter %.elf,$@),$(SYSIMG_ENV))$(PYTHON) tools/build/sdk_cargo.py --isa x86_64 --kconfig $(SDK_KCONFIG_x86_64) --sdk $(SDK_DIR_x86_64) $(SDK_SHARED)
SDK_BUILD_riscv64   = $(SDK_CARGO_riscv64) --target-dir $(SDK_TARGET_DIR) -- build --release
SDK_BUILD_aarch64   = $(SDK_CARGO_aarch64) --target-dir $(SDK_TARGET_DIR)$(AARCH64_PG_SUFFIX) -- build --release
SDK_BUILD_x86_64    = $(SDK_CARGO_x86_64) --target-dir $(SDK_TARGET_DIR) -- build --release
SDK_OUT_riscv64     = $(SDK_TARGET_DIR)/$(TARGET_RISCV64_USER)/release
SDK_OUT_aarch64     = $(SDK_TARGET_DIR)$(AARCH64_PG_SUFFIX)/aarch64-unknown-azos/release
SDK_OUT_x86_64      = $(SDK_TARGET_DIR)/x86_64-unknown-azos/release
# The SDK's own test and the TLS probe are std programs no volume carries; they
# are built with the system when the configuration asks (Kconfig SDK_TEST_PROGRAMS).
SDK_TEST_ON := $(shell grep -qs '^CONFIG_SDK_TEST_PROGRAMS=y' '$(KCONFIG_CONFIG)' && echo y)

# VisionFive 2 configuration (Phase 10)
# Override these from the command line as needed:
#   make vf2 VF2_SERIAL=/dev/tty.usbserial-XXXX
#   make flash-vf2 VF2_SD=/dev/disk4
VF2_SERIAL  ?= /dev/ttyUSB0
VF2_SD      ?= /dev/sdb       # SD card device on Linux; use diskN on macOS
VF2_BAUD    ?= 115200

# VF2 kernel ELF: the riscv64 linker script at the defconfig's RISCV_DRAM_BASE.
VF2_LINKER   := arch/riscv/boot/linker.ld
VF2_RUSTFLAGS := -C link-arg=-T$(VF2_LINKER)
VF2_ELF      := $(OUT_TARGET)/$(RISCV64_TARGET)/release/kernel-vf2
VF2_BIN      = $(OUT_BUILD)/kernel-vf2$(VF2_SUFFIX).bin
# Where cargo builds the board kernel. The farm's targets use target/farm: a
# board kernel built with other features must not replace the `release/kernel`
# the gate's QEMU rows boot.
VF2_TARGET_DIR ?= $(OUT_TARGET)

# SpacemiT K1 (BananaPi BPI-F3) configuration (Phase B)
# Override from command line as needed:
#   make k1 K1_SERIAL=/dev/tty.usbserial-XXXX
#   make flash-k1 K1_SD=/dev/disk5
K1_SERIAL  ?= /dev/ttyUSB0
K1_SD      ?= /dev/sdb       # SD card device on Linux; use diskN on macOS
K1_BAUD    ?= 115200

# K1 kernel ELF: the riscv64 linker script at the defconfig's RISCV_DRAM_BASE.
# K1 has native RVV 1.0 (VLEN=256): its RV64GCV level enables the RVV code paths.
K1_LINKER   := arch/riscv/boot/linker.ld
# ISA extensions the K1 has and the VF2 does not.
#
# The SpacemiT X60 is an RVA22 part (`config/defconfigs/robot-sbc-riscv64+k1.config`: rv64gcv), and RVA22
# mandates Zba, Zbb and Zbs. So the compiler may use them everywhere in a K1
# build — address arithmetic, bit counting, the scheduler's ready-bitmap pick —
# not only in hand-written `asm!`.
#
# **Only the K1.** The VF2's JH7110 is rv64gc (SiFive U74, `config/defconfigs/robot-sbc-riscv64+vf2.config`):
# it has none of these, and a binary carrying them dies with an illegal
# instruction on its first one. Both binaries are called `kernel`, so nothing but
# a check stops one reaching the wrong board — `tools/gate/ci_check.sh` disassembles
# the VF2 and QEMU kernels and fails if any of these instructions is present.
#
# NOT the way to reach an extension that only SOME target has: that is a runtime
# probe with a scalar fallback (`arch/riscv/src/cache.rs` for Zicboz). This
# is for extensions the board is known to have at build time.
#
# The flags come from the Kconfig (config/arch/Kconfig.isa-riscv64: the K1's RV_ZBA/ZBB/ZBS
# default to `require`) through tools/build/kconfig_to_cargo.py --rustflags, the one
# emitter every kernel rule uses; crates/core/limits/build.rs refuses a kernel
# build whose target features disagree with its Kconfig.
K1_RUSTFLAGS := -C link-arg=-T$(K1_LINKER)
K1_BIN      := $(OUT_BUILD)/kernel-k1.bin

# RVV: QEMU CPU model with Vector 1.0 extension (VLEN=128).
# Used by qemu-rvv and qemu-full-smp-rvv targets.
# K1 uses VLEN=256 natively (not QEMU emulated).
QEMU_RVV_CPU := rv64,v=true,vlen=128,vext_spec=v1.0$(if $(QEMU_RISCV64_UNSLID),,$(comma)$(QEMU_RV_ZKR))

# Fleet profile: gateway boards with ≥ 1 GiB RAM.
# Static tables + 256 MiB heap don't fit the default 8 MiB linker.
# linker-fleet.ld carves a 1022 MiB RAM region above OpenSBI.
FLEET_LINKER   := arch/riscv/boot/linker-fleet.ld
FLEET_RUSTFLAGS := -C link-arg=-T$(FLEET_LINKER)

# The SHA-256 of every ELF the disk image ships, keyed by the name it is copied
# under. `crates/core/caps/src/seccomp.rs` `include!`s it: each seccomp image
# profile is bound to the digest of those exact bytes, and the kernel refuses to
# exec an image that matches none. Every kernel build target depends on it, so
# the table follows the ELFs; `tests/host/seccomp-tests` re-hashes build/*.elf and
# fails on a stale one, and a missing one fails the kernel build.
# IMAGE_ELFS must list exactly the `mcopy -i $@ $(..) ::NAME` lines of the
# disk-image recipe below, in the same order (checked by tests/host/seccomp-tests).
IMAGE_ELFS := HELLO.ELF=$(HELLO_ELF) SYSTEST.ELF=$(SYSTEST_ELF) \
              GPIODRV.ELF=$(GPIO_DRV_ELF) MLSRV.ELF=$(MLSRV_ELF) UHELLO.ELF=$(UHELLO_ELF) \
              EPSRV.ELF=$(EPSRV_ELF) ABICHILD.ELF=$(ABICHILD_ELF) VSSRV.ELF=$(VSSRV_ELF) \
              REFLEX.ELF=$(REFLEX_ELF) COMPCLI.ELF=$(COMPCLI_ELF) \
              CAPTEST.ELF=$(CAPTEST_ELF) LATBENCH.ELF=$(LATBENCH_ELF) \
              ABITEST.ELF=$(ABITEST_ELF) NTEST.ELF=$(NTEST_ELF) NTFILES.ELF=$(NTFILES_ELF) IPCTEST.ELF=$(IPCTEST_ELF) MEMPRESS.ELF=$(MEMPRESS_ELF) STRESS.ELF=$(STRESS_ELF) ACCEL.ELF=$(ACCEL_ELF) \
              VSBENCH.ELF=$(VSBENCH_ELF) \
              BUZZDRV.ELF=$(BUZZ_DRV_ELF) INADRV.ELF=$(INA_DRV_ELF) RNGDRV.ELF=$(RNG_DRV_ELF) RTCDRV.ELF=$(RTC_DRV_ELF) HIDDRV.ELF=$(HID_DRV_ELF) \
              COMPMGR.ELF=$(COMPMGR_ELF) SH.ELF=$(SH_ELF) TERMD.ELF=$(TERMD_ELF) NAMESD.ELF=$(NAMESD_ELF) TOOLBOX.ELF=$(TOOLBOX_ELF) COREUTIL.ELF=$(COREUTIL_ELF) EXT4D.ELF=$(EXT4D_ELF) POWER.ELF=$(POWER_ELF) \
              FLIGHT.ELF=$(FLIGHT_ELF) BEHAVIOR.ELF=$(BEHAVIOR_ELF) \
              CONFIG.ELF=$(CONFIG_ELF) OTA.ELF=$(OTA_ELF) \
              TRACECTL.ELF=$(TRACECTL_ELF) DECISD.ELF=$(DECISD_ELF) ACPID.ELF=$(ACPID_ELF) INPUTD.ELF=$(INPUTD_ELF) COMPSRV.ELF=$(COMPSRV_ELF) LOGD.ELF=$(LOGD_ELF) WHY.ELF=$(WHY_ELF) RG.ELF=$(RG_ELF) FD.ELF=$(FD_ELF) KIBI.ELF=$(KIBI_ELF) CAT.ELF=$(CAT_ELF) TRUE.ELF=$(TRUE_ELF) FALSE.ELF=$(FALSE_ELF) PWD.ELF=$(PWD_ELF) BASENAME.ELF=$(BASENAME_ELF) DIRNAME.ELF=$(DIRNAME_ELF) UUTILS.ELF=$(UUTILS_ELF) INSTALL.ELF=$(INSTALL_ELF) \
              PKGD.ELF=$(PKGD_ELF) AZPKG.ELF=$(PKG_ELF) RPCSRV.ELF=$(RPCSRV_ELF) ZENOHD.ELF=$(ZENOHD_ELF) PTPD.ELF=$(PTPD_ELF) NTPD.ELF=$(NTPD_ELF) AUDIOD.ELF=$(AUDIOD_ELF) RPCQUIC.ELF=$(RPCQUIC_ELF) MCPD.ELF=$(MCPD_ELF) SSHD.ELF=$(SSHD_ELF) LOGIND.ELF=$(LOGIND_ELF) AUDREF.ELF=$(AUDREF_ELF) PRESSD.ELF=$(PRESSD_ELF) VMMD.ELF=$(VMMD_ELF) \
              LXHELLO.ELF=$(LXHELLO_ELF) SDKTEST.ELF=$(SDKTEST_ELF) SDKDIR.ELF=$(SDKDIR_ELF)
IMAGE_HASHES := $(OUT_BUILD)/image_hashes.rs

# The BOARD volume's ML service, and the image-hash table its kernel binds
# (the key rule is image_test_key, mk/userspace.mk). Only the
# MLSRV.ELF row differs from IMAGE_ELFS: the board table lists the digest of
# the named-key service, never of the QEMU test-key one, so a board kernel
# refuses to run a QEMU-built `mlsrv`. `build/disk-board.img`'s manifest
# resolves its names through IMAGE_ELFS_BOARD, and `vf2`/`k1`/`build-fleet`
# build their kernel with `--features board-image` (azos_sched), which
# `include!`s IMAGE_HASHES_BOARD instead of IMAGE_HASHES.
BOARD_DIR := $(OUT_BUILD)/board
# What the signed-topology emitter reads (its targets are
# near the end of this file, with the rest of the topology rules).
TOPOLOGY_SRCS := $(shell find crates/core/topology/src -name '* [0-9]*' -prune -o -name '*.rs' -print)
TOPO_EMIT_DEPS := tests/host/topology-tests/src/bin/topo_emit.rs tests/host/topology-tests/Cargo.toml \
	crates/core/topology/build.rs crates/core/topology/Cargo.toml kernel/Cargo.toml config/subsys/Kconfig.drivers \
	$(TOPOLOGY_SRCS) kernel/build/folders.rs crates/core/caps/src/seeded_trees.rs
MLSRV_ELF_BOARD := $(BOARD_DIR)/mlsrv.elf
PKGD_ELF_BOARD := $(BOARD_DIR)/pkgd.elf
# A board has no virtio device: the ring-3 virtio-rng driver is not on its volume. Nor is the
# ring-3 RTC driver, which drives the QEMU `virt` chips only.
IMAGE_ELFS_BOARD := $(filter-out RNGDRV.ELF=% RTCDRV.ELF=%,$(patsubst PKGD.ELF=%,PKGD.ELF=$(PKGD_ELF_BOARD),$(patsubst MLSRV.ELF=%,MLSRV.ELF=$(MLSRV_ELF_BOARD),$(IMAGE_ELFS))))
# The riscv64 user images, whose flags (RV_USER_ISA) are read from RV_USER_KCONFIG
# when their recipe runs. user-isa.flags (mk/kernel.mk) rebuilds them when those change.
RV_USER_ELFS := $(foreach e,$(IMAGE_ELFS_BOARD) $(IMAGE_ELFS),$(word 2,$(subst =, ,$(e))))
IMAGE_HASHES_BOARD := $(BOARD_DIR)/image_hashes.rs

# The .config decides the kernel's features: Kconfig is the
# only source. A kernel recipe builds `-p azos_kernel` with what
# tools/build/kconfig_to_cargo.py prints for its configuration; what a target builds
# beyond it (a smoke, a driver) is a selection, `--select` (`kernel_select`
# below), applied to a copy of the configuration that the build then reads, so
# the constants azos_limits generates agree with the features. No recipe names
# a feature itself (tools/lint/feature_source_lint.py). `-p azos_kernel`, here and
# in every kernel recipe below: without it cargo builds every workspace
# member, and a Generic build then compiled the robot crates anyway
# (crates/domains/robot/*, as members), with none of the features the kernel would
# have given them.
#
# The development QEMU kernels (`build`, `build-rvv`, `build-pci` and the
# `qemu-*` smoke targets) build from `$(QEMU_DEV_KCONFIG)`: the `.config`
# with the kernel log level set to QEMU_LOG_LEVEL, debug by default, so a
# dev boot prints every line (its rule is next to the Kconfig targets). A
# product build (`vf2`, `k1`, `build-fleet`, the profiles' defconfigs) keeps
# its profile's level, warn. `make qemu QEMU_LOG_LEVEL=warn` boots what ships.
QEMU_DEV_KCONFIG := $(OUT_BUILD)/qemu-dev.config
QEMU_DEV_ENV      = KCONFIG_CONFIG="$(QEMU_DEV_KCONFIG)"
QEMU_DEV_ARGS     = $$(python3 tools/build/kconfig_to_cargo.py $(QEMU_DEV_KCONFIG))
# `$(call kernel_select,<config>,<selection>,<copy>)`: a recipe line that
# writes <copy> (<config> with the selection applied) and leaves its cargo
# arguments in `$$args`; the build that follows reads KCONFIG_CONFIG=<copy>.
kernel_select = args="$$(python3 tools/build/kconfig_to_cargo.py --select '$(2)' --out '$(3)' '$(1)')" || exit 1
#
# `QEMU_DEV_ISA`: the Kconfig's riscv64 codegen beyond .cargo/config.toml's
# baseline (RV_ZBA/ZBB/ZBS set to `require`), merged into the target's
# rustflags; empty on the default config.
QEMU_DEV_ISA = rf="$$(python3 tools/build/kconfig_to_cargo.py --rustflags --toml --skip-base $(QEMU_DEV_KCONFIG))"; \
	isa=""; [ -z "$$rf" ] || isa="target.$(RISCV64_TARGET).rustflags=[$$rf]";
# BUILD_TYPE for the vf2 targets (the farm's board image): `make vf2
# BUILD_TYPE=DEV` is a development image. Unset or RELEASE is the product
# build, byte for byte what it was: no test key, the fleet key required.
# DEV builds from a vf2 config with CONFIG_BUILD_TYPE_DEV=y (Kconfig BUILD_TYPE:
# crates/core/topology/build.rs then accepts the TEST key, and KTEST may be
# on), signs the board volume with the TEST pair unless TOPOLOGY_PUBKEY_PATH /
# TOPOLOGY_PRIVKEY_PATH name another, and tools/sign/check_board_keys.py runs with
# --allow-test. Nothing else changes: the TEST key is a build-type decision,
# never a fallback. DEV is refused for every goal but the vf2 ones and `rpi5`
# (`make rpi5 BUILD_TYPE=DEV`: the bring-up image, see mk/kernel.mk).
#   VF2_TEST=ktest   (`make vf2-ktest`)   DEV + CONFIG_KTEST: the farm's test kernel
#   VF2_TEST=pstore  (`make vf2-pstore`)  DEV + a pstore region + the pstore smoke
# Each variant has its own expanded config, kernel and volume
# (build/vf2-<variant>.config, kernel-vf2-<variant>.bin, disk-board-<variant>.img).
BUILD_TYPE ?=
ifneq ($(filter-out DEV RELEASE,$(BUILD_TYPE)),)
$(error BUILD_TYPE is DEV or RELEASE (unset is RELEASE), got "$(BUILD_TYPE)")
endif
BOARD_DEV := $(filter DEV,$(BUILD_TYPE))
VF2_GOALS := vf2 vf2-ktest vf2-pstore flash-vf2
DEV_GOALS := $(VF2_GOALS) rpi5 rpi5-image
VF2_TEST ?=
ifneq ($(filter-out ktest pstore,$(VF2_TEST)),)
$(error VF2_TEST is ktest or pstore (make vf2-ktest / vf2-pstore), got "$(VF2_TEST)")
endif
ifneq ($(VF2_TEST),)
ifeq ($(BOARD_DEV),)
$(error VF2_TEST=$(VF2_TEST) needs BUILD_TYPE=DEV)
endif
endif
ifneq ($(BOARD_DEV),)
ifneq ($(filter-out $(DEV_GOALS),$(or $(MAKECMDGOALS),all)),)
$(error BUILD_TYPE=DEV is for the board targets $(DEV_GOALS) only, not: $(filter-out $(DEV_GOALS),$(or $(MAKECMDGOALS),all)))
endif
TOPOLOGY_PUBKEY_PATH ?= tools/keys/test_pub.bin
TOPOLOGY_PRIVKEY_PATH ?= tools/keys/test_priv.bin
endif
VF2_VARIANT := $(if $(BOARD_DEV),$(or $(VF2_TEST),dev))
VF2_SUFFIX := $(if $(VF2_VARIANT),-$(VF2_VARIANT))
VF2_KCONFIG := $(OUT_BUILD)/vf2$(VF2_SUFFIX).config
VF2_DISK := $(OUT_BUILD)/disk-board$(VF2_SUFFIX).img
# The board this make builds. $(BOARD_DIR) holds one installer and one image table, made for this configuration.
BOARD_KCONFIG := $(OUT_BUILD)/$(or $(if $(filter k1 flash-k1 %disk-board-k1.img,$(MAKECMDGOALS)),k1.config),$(if $(filter build-fleet %disk-board-fleet.img,$(MAKECMDGOALS)),fleet.config),vf2$(VF2_SUFFIX).config)
define require_board_kconfig
	@[ "$(2)" = "$(BOARD_KCONFIG)" ] || { echo "[$(1)] refusing: this make builds the installer and the image table of $(BOARD_KCONFIG), not of $(2). Build one board per make."; exit 1; }
endef
BOARD_KEYCHECK := python3 tools/sign/check_board_keys.py$(if $(BOARD_DEV), --allow-test)

# A board image names its topology/config key: `vf2`/`k1`/`build-fleet` and
# `build/disk-board.img` refuse without TOPOLOGY_PUBKEY_PATH (the fleet's
# 32-byte Ed25519 public key). There is no test-key escape hatch any more:
# `DEV_KEYS=1` is refused for a board, and so is a TOPOLOGY_PUBKEY_PATH whose
# bytes equal tools/keys/test_pub.bin.
# abspath through python: make's $(abspath) splits a path at its spaces.
BOARD_TOPOLOGY_KEY := $(if $(TOPOLOGY_PUBKEY_PATH),$(shell python3 -c 'import os,sys; print(os.path.abspath(sys.argv[1]))' '$(TOPOLOGY_PUBKEY_PATH)'))
define require_board_key
	@[ -n "$(BOARD_TOPOLOGY_KEY)" ] || { echo "[$(1)] refusing: no topology/config key. Set TOPOLOGY_PUBKEY_PATH to the fleet's 32-byte Ed25519 public key. A board image never carries the test key (DEV_KEYS=1 is for QEMU disks only)."; exit 1; }
	@[ -f "$(BOARD_TOPOLOGY_KEY)" ] || { echo "[$(1)] refusing: TOPOLOGY_PUBKEY_PATH=$(BOARD_TOPOLOGY_KEY) does not exist."; exit 1; }
	@$(BOARD_KEYCHECK) key "$(BOARD_TOPOLOGY_KEY)" tools/keys/test_pub.bin || { echo "[$(1)] refusing: a board image is a BUILD_TYPE_RELEASE build and BUILD_TYPE_RELEASE refuses the TEST signing key; TOPOLOGY_PUBKEY_PATH names the TEST key (tools/keys/test_pub.bin or a copy of it). Name the fleet's own public key, or build the vf2 development image with BUILD_TYPE=DEV."; exit 1; }
endef

# A release board kernel trusts the fleet's update key (crates/core/ota/build.rs
# embeds PROD_PUBKEY_PATH, default tools/keys/prod_pub.bin): it must be there,
# 32 bytes and not zero (tools/sign/check_prod_key.sh), or the image would trust
# nothing without saying so. A development image (BUILD_TYPE=DEV) is not asked.
# With KEY_ROTATION (on in every release build with slots) the rotation root is asked
# the same way, by crates/core/ota/build.rs: ROOT_PUBKEY_PATH, default tools/keys/root_pub.bin.
# The fleet's topology key (TOPOLOGY_PUBKEY_PATH) is refused too when it equals any
# tools/keys/*_pub.bin but prod_pub.bin (crates/core/ota/release_key.rs): a fleet key
# kept in tools/keys must be prod_pub.bin, or live outside that directory.
define require_prod_key
	$(if $(BOARD_DEV),,@bash tools/sign/check_prod_key.sh "$(or $(PROD_PUBKEY_PATH),tools/keys/prod_pub.bin)" >/dev/null || { echo "[$(1)] refusing: no usable fleet update key (PROD_PUBKEY_PATH, default tools/keys/prod_pub.bin); build the development image with BUILD_TYPE=DEV."; exit 1; })
endef

# The board volume is SIGNED, so it also needs the private half:
# TOPOLOGY_PRIVKEY_PATH (a 32-byte Ed25519 seed). It signs CONFIG.SIG and the
# ML data files' .SIG sidecars. Refused when it is missing, is not the private
# half of TOPOLOGY_PUBKEY_PATH, or is tools/keys/test_priv.bin. The kernel
# targets (`vf2`/`k1`/`build-fleet`) embed only the public key; they check the
# pair only when a private key is given, so a build host need not hold it.
# $(call require_named_priv,<label>,<key>,<qemu>,<variable>): a signing key for a target that is not QEMU's is named,
# and is not the test key.
define require_named_priv
	@[ -n "$(2)" ] || { echo "[$(1)] refusing: no signing key. The test key signs only for QEMU's board; name the private half in $(4)."; exit 1; }
	@[ -n "$(3)" ] || ! cmp -s "$(2)" tools/keys/test_priv.bin || { echo "[$(1)] refusing: $(4) is the test key, which signs only for QEMU's board."; exit 1; }
endef
BOARD_SIGN_PRIV := $(if $(TOPOLOGY_PRIVKEY_PATH),$(shell python3 -c 'import os,sys; print(os.path.abspath(sys.argv[1]))' '$(TOPOLOGY_PRIVKEY_PATH)'))
define require_board_priv
	@[ -n "$(BOARD_SIGN_PRIV)" ] || { echo "[$(1)] refusing: no signing key. Set TOPOLOGY_PRIVKEY_PATH to the private half (32-byte seed) of TOPOLOGY_PUBKEY_PATH; the board volume is never signed with the test key."; exit 1; }
	@[ -f "$(BOARD_SIGN_PRIV)" ] || { echo "[$(1)] refusing: TOPOLOGY_PRIVKEY_PATH=$(BOARD_SIGN_PRIV) does not exist."; exit 1; }
	@$(BOARD_KEYCHECK) pair "$(BOARD_SIGN_PRIV)" "$(BOARD_TOPOLOGY_KEY)" tools/keys/test_priv.bin tools/keys/test_pub.bin || { echo "[$(1)] refusing: TOPOLOGY_PRIVKEY_PATH does not match TOPOLOGY_PUBKEY_PATH, or is the test key."; exit 1; }
endef
define check_board_priv_if_given
	@[ -z "$(BOARD_SIGN_PRIV)" ] || $(BOARD_KEYCHECK) pair "$(BOARD_SIGN_PRIV)" "$(BOARD_TOPOLOGY_KEY)" tools/keys/test_priv.bin tools/keys/test_pub.bin || { echo "[$(1)] refusing: TOPOLOGY_PRIVKEY_PATH does not match TOPOLOGY_PUBKEY_PATH, or is the test key."; exit 1; }
endef

# ── aarch64 userspace parity (phase 6 prep) ──────────────────────────────────
#
# Same recipe shape as the RISC-V rules above, through the same
# $(USPACE_BUILD) (path-independent `-C metadata`, `tests/host/seccomp-tests`
# checks every recipe uses it) with an explicit `--target $(TARGET_AARCH64)`
# added — each crate's `.cargo/config.toml` keeps `[build] target` at the
# RISC-V triple, so every OTHER invocation is unaffected. hello/syscall_test
# need no `--target` flag: their own `.cargo/config.toml` (a Rust crate, not
# hello.S/test.S — see the note above `TARGET_AARCH64`) already defaults to
# aarch64-unknown-none.
#
# Phase 6 (userspace on aarch64): the exec path now exists, so these ELFs
# need the same digest binding riscv64's `IMAGE_ELFS`/`IMAGE_HASHES` give
# theirs — a separate table (`build/image_hashes_aarch64.rs`,
# `crates/core/caps/src/seccomp.rs` cfg-selects it), not a merged one; see that
# `include!` site's own comment for why. Order does not matter here the way
# it does for `IMAGE_ELFS` (nothing checks it against a disk-image recipe
# order for this table yet), but is kept matching `userspace-aarch64` below
# for readability.
IMAGE_ELFS_AARCH64 := HELLO.ELF=$(HELLO_ELF_AARCH64) SYSTEST.ELF=$(SYSTEST_ELF_AARCH64) \
              GPIODRV.ELF=$(GPIO_DRV_ELF_AARCH64) MLSRV.ELF=$(MLSRV_ELF_AARCH64) UHELLO.ELF=$(UHELLO_ELF_AARCH64) \
              EPSRV.ELF=$(EPSRV_ELF_AARCH64) ABICHILD.ELF=$(ABICHILD_ELF_AARCH64) VSSRV.ELF=$(VSSRV_ELF_AARCH64) \
              REFLEX.ELF=$(REFLEX_ELF_AARCH64) COMPCLI.ELF=$(COMPCLI_ELF_AARCH64) \
              CAPTEST.ELF=$(CAPTEST_ELF_AARCH64) LATBENCH.ELF=$(LATBENCH_ELF_AARCH64) \
              ABITEST.ELF=$(ABITEST_ELF_AARCH64) NTEST.ELF=$(NTEST_ELF_AARCH64) NTFILES.ELF=$(NTFILES_ELF_AARCH64) IPCTEST.ELF=$(IPCTEST_ELF_AARCH64) MEMPRESS.ELF=$(MEMPRESS_ELF_AARCH64) STRESS.ELF=$(STRESS_ELF_AARCH64) ACCEL.ELF=$(ACCEL_ELF_AARCH64) \
              VSBENCH.ELF=$(VSBENCH_ELF_AARCH64) \
              BUZZDRV.ELF=$(BUZZ_DRV_ELF_AARCH64) INADRV.ELF=$(INA_DRV_ELF_AARCH64) RNGDRV.ELF=$(RNG_DRV_ELF_AARCH64) RTCDRV.ELF=$(RTC_DRV_ELF_AARCH64) HIDDRV.ELF=$(HID_DRV_ELF_AARCH64) \
              COMPMGR.ELF=$(COMPMGR_ELF_AARCH64) SH.ELF=$(SH_ELF_AARCH64) TERMD.ELF=$(TERMD_ELF_AARCH64) NAMESD.ELF=$(NAMESD_ELF_AARCH64) TOOLBOX.ELF=$(TOOLBOX_ELF_AARCH64) COREUTIL.ELF=$(COREUTIL_ELF_AARCH64) EXT4D.ELF=$(EXT4D_ELF_AARCH64) POWER.ELF=$(POWER_ELF_AARCH64) \
              FLIGHT.ELF=$(FLIGHT_ELF_AARCH64) BEHAVIOR.ELF=$(BEHAVIOR_ELF_AARCH64) \
              CONFIG.ELF=$(CONFIG_ELF_AARCH64) OTA.ELF=$(OTA_ELF_AARCH64) \
              TRACECTL.ELF=$(TRACECTL_ELF_AARCH64) DECISD.ELF=$(DECISD_ELF_AARCH64) ACPID.ELF=$(ACPID_ELF_AARCH64) INPUTD.ELF=$(INPUTD_ELF_AARCH64) COMPSRV.ELF=$(COMPSRV_ELF_AARCH64) LOGD.ELF=$(LOGD_ELF_AARCH64) WHY.ELF=$(WHY_ELF_AARCH64) RG.ELF=$(RG_ELF_AARCH64) FD.ELF=$(FD_ELF_AARCH64) KIBI.ELF=$(KIBI_ELF_AARCH64) CAT.ELF=$(CAT_ELF_AARCH64) TRUE.ELF=$(TRUE_ELF_AARCH64) FALSE.ELF=$(FALSE_ELF_AARCH64) PWD.ELF=$(PWD_ELF_AARCH64) BASENAME.ELF=$(BASENAME_ELF_AARCH64) DIRNAME.ELF=$(DIRNAME_ELF_AARCH64) UUTILS.ELF=$(UUTILS_ELF_AARCH64) INSTALL.ELF=$(INSTALL_ELF_AARCH64) \
              PKGD.ELF=$(PKGD_ELF_AARCH64) AZPKG.ELF=$(PKG_ELF_AARCH64) RPCSRV.ELF=$(RPCSRV_ELF_AARCH64) ZENOHD.ELF=$(ZENOHD_ELF_AARCH64) PTPD.ELF=$(PTPD_ELF_AARCH64) NTPD.ELF=$(NTPD_ELF_AARCH64) AUDIOD.ELF=$(AUDIOD_ELF_AARCH64) RPCQUIC.ELF=$(RPCQUIC_ELF_AARCH64) MCPD.ELF=$(MCPD_ELF_AARCH64) SSHD.ELF=$(SSHD_ELF_AARCH64) LOGIND.ELF=$(LOGIND_ELF_AARCH64) AUDREF.ELF=$(AUDREF_ELF_AARCH64) PRESSD.ELF=$(PRESSD_ELF_AARCH64) VMMD.ELF=$(VMMD_ELF_AARCH64) \
              LXHELLO.ELF=$(LXHELLO_ELF_AARCH64) SDKTEST.ELF=$(SDKTEST_ELF_AARCH64) SDKDIR.ELF=$(SDKDIR_ELF_AARCH64)
IMAGE_HASHES_AARCH64 := $(OUT_BUILD)/image_hashes_aarch64$(AARCH64_PG_TABLE).rs
AARCH64_USER_ELFS := $(foreach e,$(IMAGE_ELFS_AARCH64),$(word 2,$(subst =, ,$(e))))

# ── aarch64 kernel (QEMU virt) ───────────────────────────────────────────────
# The aarch64 kernel `make build` builds with an aarch64 configuration (the
# internal `kernel-aarch64` target). Three things differ from RISC-V, and each is
# here on purpose:
#
#  * Its own expanded configuration. AARCH64_DEFCONFIG (the .config at
#    QEMU_LOG_LEVEL with an aarch64 .config, else config/defconfigs/robot-sbc-aarch64-dev+qemu+linux+gui.config)
#    is expanded by olddefconfig into build/aarch64.config and handed to the
#    build via KCONFIG_CONFIG; the user images read the same file.
#  * The linker script goes on the command line, as `make vf2` / `make k1` do,
#    NOT in .cargo/config.toml like RISC-V's: cargo merges that file into every
#    config below it, and the aarch64 userspace builds carry their own `-T`
#    for the same triple — they would
#    receive a second script and stop linking.
#  * The output is an arm64 `Image` (header in kernel/src/entry/aarch64/asm/
#    boot.S), not the ELF: for an ELF, QEMU passes x0 = 0 and puts no DTB in
#    RAM (measured); for an Image it passes the DTB in x0, which is
#    also the protocol U-Boot `booti` uses on real boards.
#  * Soft-float target: the kernel names no FP/SIMD register outside the
#    lazy user-FP save/restore (kernel/src/entry/aarch64/fp_lazy.rs,
#    tools/lint/aarch64_fp_free_check.sh). Userspace stays `aarch64-unknown-none`
#    (TARGET_AARCH64 above).
AARCH64_TARGET   := aarch64-unknown-none-softfloat
AARCH64_LINKER   := arch/aarch64/boot/linker-aarch64.ld
AARCH64_KCONFIG  := $(OUT_BUILD)/aarch64$(AARCH64_PG_SUFFIX).config
# `make kernel-aarch64 AARCH64_DEFCONFIG=<file> AARCH64_KCONFIG=<expanded> AARCH64_IMG=<image> ...` builds another
# configuration beside the default one (`make azos-guest`, the x86_64 `X86_64_DEFCONFIG` shape).
# With an aarch64 configuration it is that configuration (`make build`).
ifeq ($(KCONFIG_ISA),aarch64)
AARCH64_DEFCONFIG ?= $(QEMU_DEV_KCONFIG)
endif
AARCH64_DEFCONFIG ?= config/defconfigs/generic-sbc-aarch64-dev+qemu.config
# A non-default granule builds in its own target directory: switching granule
# rebuilds every crate (azos_arch_api's PAGE_SIZE is a feature), and the
# 4 KiB kernel's artifacts should survive it.
ifeq ($(AARCH64_PAGE_SIZE),4096)
AARCH64_KTARGET_ENV :=
AARCH64_ELF      := $(OUT_TARGET)/$(AARCH64_TARGET)/release/kernel
else
AARCH64_KTARGET_ENV := CARGO_TARGET_DIR="$(OUT_TARGET)/aarch64$(AARCH64_PG_SUFFIX)"
AARCH64_ELF      := $(OUT_TARGET)/aarch64$(AARCH64_PG_SUFFIX)/$(AARCH64_TARGET)/release/kernel
endif
AARCH64_IMG      := $(OUT_BUILD)/kernel-aarch64$(AARCH64_PG_SUFFIX).img
A64_EFI_IMG      := $(AARCH64_IMG:.img=.efi)
A64_EFI_TARGET_DIR := $(OUT_TARGET)/efi-aarch64$(AARCH64_PG_SUFFIX)
A64_EFI_ESP      := $(OUT_BUILD)/a64-efi-esp$(AARCH64_PG_SUFFIX)
# rustc's own llvm-objcopy (rustup component llvm-tools), the one the gate uses.
AARCH64_OBJCOPY   = $(shell rustc --print sysroot)/lib/rustlib/$(shell rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy

# ── x86_64: build and boot (QEMU microvm, PVH) ─────────────────────────────
# With an x86_64 configuration `make build` builds the kernel ELF (the internal
# `kernel-x86_64` target) and `make qemu` boots it on `-M microvm` (PVH entry via
# -kernel, COM1 on stdio, isa-debug-exit so a stop ends QEMU with a status).
# X86_64_SELECT is a selection on the configuration (`make x86_64
# X86_64_SELECT=ktest`, tools/build/kconfig_to_cargo.py --select).
# X86_64_DEFCONFIG / X86_64_KCONFIG (a path relative to the tree) build from
# another configuration into its own expanded file, so the default one never
# goes stale under it (a build from a configuration of its own).
X86_64_SELECT ?=
# With an x86_64 configuration it is that configuration (`make build`).
ifeq ($(KCONFIG_ISA),x86_64)
X86_64_DEFCONFIG ?= $(QEMU_DEV_KCONFIG)
endif
X86_64_DEFCONFIG ?= config/defconfigs/generic-sbc-x86_64-dev+qemu.config
X86_64_KCONFIG_DEFAULT := $(OUT_BUILD)/x86_64.config
X86_64_KCONFIG ?= $(X86_64_KCONFIG_DEFAULT)
# Where cargo builds this kernel: the Limine variant has its own directory so
# the two never rebuild each other (RUSTFLAGS differ in the linker script).
X86_64_TARGET_DIR ?= $(OUT_TARGET)
X86_64_TARGET  := x86_64-unknown-none
X86_64_ELF     := $(X86_64_TARGET_DIR)/$(X86_64_TARGET)/release/kernel
X86_64_IMG     := $(OUT_BUILD)/kernel-x86_64.elf
X86_64_LINKER  := arch/x86_64/boot/linker-x86_64.ld
X86_EFI_IMG    := $(OUT_BUILD)/kernel-x86_64.efi
X86_EFI_PAYLOAD := $(OUT_BUILD)/kernel-x86_64-efi.payload
X86_EFI_TARGET_DIR := $(OUT_TARGET)/efi-x86_64
X86_EFI_ESP    := $(OUT_BUILD)/x86-efi-esp
X86_EFI_DISK   := $(OUT_BUILD)/x86-efi-disk.img
# The swap partition of that disk in a build that swaps to one (Kconfig MM_SWAP_BACKEND_PARTITION): 32 MiB.
X86_EFI_SWAP_SECTORS ?= 65536
# Or, in a build with the installer (Kconfig USERSPACE_INSTALL), a second copy of the system for INSTALL.ELF to put on a disk: the
# medium's own partition is mounted and changes as it runs. `--id install` gives that copy the GUID of INSTALL_IMAGE_PARTITION's default.
X86_EFI_SECOND  = $(if $(filter y,$(call QEMU_CONFIG,USERSPACE_INSTALL)),--id install --vol $(X86_EFI_DISK).vol,$(if $(filter y,$(call QEMU_CONFIG,MM_SWAP_BACKEND_PARTITION)),--swap $(X86_EFI_SWAP_SECTORS)))
X86_EFI_VARS   := $(OUT_BUILD)/x86-efi-vars.fd
# curve25519-dalek picks its AVX2 "simd" backend on x86_64; the kernel is
# soft-float (no SSE/AVX state at CPL0), so it takes the portable one. So do
# the ring-3 images (X86_64_UFLAGS), as on riscv64 and aarch64: the AVX2
# double-base multiply of a signature check reserves 3,696 B realigned to 32
# bytes, and put sshd's deepest chain at 17,000 B of its 16 KiB stack
# (tools/lint/stack_frames.py reads realigned frames).
X86_64_DALEK   := --cfg curve25519_dalek_backend=\"serial\"
# -cpu max: the default model (qemu64) is below the x86-64-v2 baseline, and the
# kernel refuses it (the canary: `make qemu QEMU_X86_64_CPU=qemu64`, x86_64 configured).
QEMU_X86_64_CPU ?= max
QEMU_X86_64_FLAGS := -M microvm -cpu $(QEMU_X86_64_CPU) -nographic -no-reboot \
	-device isa-debug-exit,iobase=0xf4,iosize=0x04

# ── x86_64 userspace ────────────────────────────────────────────────────────
#
# The ring-3 programs for `sdk/targets/x86_64-unknown-azos.json`, into
# `build/x86_64/`, bound by their own digest table
# (`build/image_hashes_x86_64.rs`, which crates/core/caps/src/seccomp.rs
# `include!`s on x86_64), exactly as the aarch64 set is. The target is
# the hard-float System V ABI (SSE/SSE2, as every x86-64 CPU has; the kernel
# alone is soft-float) in the small code model: a JSON spec, because rustc's
# `x86_64-unknown-none` is soft-float. The spec carries the layout and the
# entry (`_azos_entry`, libsys: it realigns the stack and calls `_start`); the
# baseline (Kconfig X86_64_LEVEL and every `require`d extension, the SIMD ones
# included) comes from the kernel's own expanded config through
# `kconfig_to_cargo.py --user-rustflags`, at recipe time, so an image is
# always built for the level the kernel refuses CPUs below.
#
# HELLO.ELF is `userspace/tests/hello`, the Rust stand-in aarch64 also uses
# for riscv64's hand-assembled `hello.S` (its binary keeps the crate's
# `hello_aarch64` name). Not in the set yet: syscall_test (aarch64-only),
# latbench (it reads the raw counter and converts it at the vDSO's
# TIMER_FREQ; on x86_64 that counter is the TSC, at its own rate) and
# captest (board RTC/IRQ fixtures).
TARGET_X86_64 := x86_64-unknown-azos
X86_64_DIR    := $(OUT_BUILD)/x86_64
X86_64_UFLAGS  = --target $(USER_SPECS)/$(TARGET_X86_64).json \
	--config 'target.$(TARGET_X86_64).rustflags=["--cfg=azos_stable_metadata_$(USPACE_METADATA_TAG)"$(SYSIMG_RUSTFLAG),"--cfg=curve25519_dalek_backend=\"serial\"",'"$$(python3 $(CURDIR)/tools/build/kconfig_to_cargo.py --user-rustflags --toml $(X86_64_KCONFIG))"']'
X86_64_UBUILT := $(TARGET_X86_64)/release
HELLO_ELF_X86_64     := $(X86_64_DIR)/hello.elf
SYSTEST_ELF_X86_64   := $(X86_64_DIR)/syscall_test.elf
UHELLO_ELF_X86_64    := $(X86_64_DIR)/uhello.elf
EPSRV_ELF_X86_64     := $(X86_64_DIR)/epsrv.elf
ABICHILD_ELF_X86_64  := $(X86_64_DIR)/abichild.elf
REFLEX_ELF_X86_64    := $(X86_64_DIR)/reflex.elf
COMPCLI_ELF_X86_64  := $(X86_64_DIR)/companion_client.elf
ABITEST_ELF_X86_64   := $(X86_64_DIR)/abitest.elf
NTEST_ELF_X86_64     := $(X86_64_DIR)/ntest.elf
NTFILES_ELF_X86_64   := $(X86_64_DIR)/ntfiles.elf
IPCTEST_ELF_X86_64   := $(X86_64_DIR)/ipctest.elf
MEMPRESS_ELF_X86_64  := $(X86_64_DIR)/mempress.elf
STRESS_ELF_X86_64    := $(X86_64_DIR)/stress.elf
ACCEL_ELF_X86_64  := $(X86_64_DIR)/accel.elf
SDKTEST_ELF_X86_64   := $(X86_64_DIR)/sdktest.elf
SDKDIR_ELF_X86_64   := $(X86_64_DIR)/sdkdir.elf
CAPTEST_ELF_X86_64   := $(X86_64_DIR)/captest.elf
LATBENCH_ELF_X86_64  := $(X86_64_DIR)/latbench.elf
GPIO_DRV_ELF_X86_64  := $(X86_64_DIR)/gpio_drv.elf
BUZZ_DRV_ELF_X86_64  := $(X86_64_DIR)/buzz_drv.elf
INA_DRV_ELF_X86_64   := $(X86_64_DIR)/ina_drv.elf
RNG_DRV_ELF_X86_64   := $(X86_64_DIR)/rng_drv.elf
HID_DRV_ELF_X86_64   := $(X86_64_DIR)/hid_drv.elf
MLSRV_ELF_X86_64     := $(X86_64_DIR)/mlsrv.elf
SH_ELF_X86_64        := $(X86_64_DIR)/sh.elf
TERMD_ELF_X86_64     := $(X86_64_DIR)/termd.elf
NAMESD_ELF_X86_64    := $(X86_64_DIR)/namesd.elf
COMPMGR_ELF_X86_64   := $(X86_64_DIR)/compmgr.elf
TOOLBOX_ELF_X86_64   := $(X86_64_DIR)/toolbox.elf
COREUTIL_ELF_X86_64  := $(X86_64_DIR)/coreutil.elf
EXT4D_ELF_X86_64     := $(X86_64_DIR)/ext4d.elf
POWER_ELF_X86_64     := $(X86_64_DIR)/power.elf
TRACECTL_ELF_X86_64  := $(X86_64_DIR)/tracectl.elf
DECISD_ELF_X86_64 := $(X86_64_DIR)/decisd.elf
ACPID_ELF_X86_64 := $(X86_64_DIR)/acpid.elf
INPUTD_ELF_X86_64 := $(X86_64_DIR)/inputd.elf
COMPSRV_ELF_X86_64 := $(X86_64_DIR)/compsrv.elf
LOGD_ELF_X86_64      := $(X86_64_DIR)/logd.elf
WHY_ELF_X86_64       := $(X86_64_DIR)/why.elf
INSTALL_ELF_X86_64   := $(X86_64_DIR)/install.elf
RG_ELF_X86_64        := $(OUT_BUILD)/ports/x86_64/rg.elf
FD_ELF_X86_64        := $(OUT_BUILD)/ports/x86_64/fd.elf
KIBI_ELF_X86_64      := $(OUT_BUILD)/ports/x86_64/kibi.elf
CAT_ELF_X86_64       := $(OUT_BUILD)/ports/x86_64/cat.elf
TRUE_ELF_X86_64      := $(OUT_BUILD)/ports/x86_64/true.elf
FALSE_ELF_X86_64     := $(OUT_BUILD)/ports/x86_64/false.elf
PWD_ELF_X86_64       := $(OUT_BUILD)/ports/x86_64/pwd.elf
BASENAME_ELF_X86_64  := $(OUT_BUILD)/ports/x86_64/basename.elf
DIRNAME_ELF_X86_64   := $(OUT_BUILD)/ports/x86_64/dirname.elf
UUTILS_ELF_X86_64    := $(OUT_BUILD)/ports/x86_64/uutils.elf
PKGD_ELF_X86_64      := $(X86_64_DIR)/pkgd.elf
PKG_ELF_X86_64       := $(X86_64_DIR)/azpkg.elf
RPCSRV_ELF_X86_64    := $(X86_64_DIR)/rpcsrv.elf
ZENOHD_ELF_X86_64    := $(X86_64_DIR)/zenohd.elf
PTPD_ELF_X86_64    := $(X86_64_DIR)/ptpd.elf
NTPD_ELF_X86_64    := $(X86_64_DIR)/ntpd.elf
AUDIOD_ELF_X86_64  := $(X86_64_DIR)/audiod.elf
RPCQUIC_ELF_X86_64   := $(X86_64_DIR)/rpcquic.elf
MCPD_ELF_X86_64      := $(X86_64_DIR)/mcpd.elf
SSHD_ELF_X86_64      := $(X86_64_DIR)/sshd.elf
LOGIND_ELF_X86_64    := $(X86_64_DIR)/logind.elf
AUDREF_ELF_X86_64    := $(X86_64_DIR)/audref.elf
PRESSD_ELF_X86_64    := $(X86_64_DIR)/pressd.elf
VMMD_ELF_X86_64      := $(X86_64_DIR)/vmmd.elf
FLIGHT_ELF_X86_64    := $(X86_64_DIR)/flight.elf
BEHAVIOR_ELF_X86_64  := $(X86_64_DIR)/behavior.elf
CONFIG_ELF_X86_64    := $(X86_64_DIR)/config.elf
OTA_ELF_X86_64       := $(X86_64_DIR)/ota.elf
VSBENCH_ELF_X86_64   := $(X86_64_DIR)/vsbench.elf
VSSRV_ELF_X86_64     := $(X86_64_DIR)/vssrv.elf
LXHELLO_ELF_X86_64   := $(X86_64_DIR)/lxhello.elf
# The Linux runtime the x86_64 kernel embeds (Kconfig PERSONALITY_LINUX_RUNTIME), as
# LXRT_ELF is for riscv64: a prerequisite of the image-hash table, not a disk
# image. `yes` when the x86_64 configuration asks for it (the generated
# configuration may not exist yet when this is read: its defconfig counts too).
LXRT_ELF_X86_64      := $(X86_64_DIR)/linux_rt.elf
LXVDSO_SO_X86_64      := $(X86_64_DIR)/linux-vdso-x86_64.so
LXRT_NEED_X86_64      = $(shell grep -qs '^CONFIG_PERSONALITY_LINUX_RUNTIME=y' $(X86_64_KCONFIG) $(X86_64_DEFCONFIG) </dev/null && echo yes)
LXVDSO_NEED_X86_64    = $(shell grep -qs '^CONFIG_PERSONALITY_LINUX=y' $(X86_64_KCONFIG) $(X86_64_DEFCONFIG) </dev/null && echo yes)
IMAGE_ELFS_X86_64 := HELLO.ELF=$(HELLO_ELF_X86_64) SYSTEST.ELF=$(SYSTEST_ELF_X86_64) UHELLO.ELF=$(UHELLO_ELF_X86_64) EPSRV.ELF=$(EPSRV_ELF_X86_64) ABICHILD.ELF=$(ABICHILD_ELF_X86_64) \
              REFLEX.ELF=$(REFLEX_ELF_X86_64) COMPCLI.ELF=$(COMPCLI_ELF_X86_64) \
              ABITEST.ELF=$(ABITEST_ELF_X86_64) NTEST.ELF=$(NTEST_ELF_X86_64) NTFILES.ELF=$(NTFILES_ELF_X86_64) IPCTEST.ELF=$(IPCTEST_ELF_X86_64) MEMPRESS.ELF=$(MEMPRESS_ELF_X86_64) STRESS.ELF=$(STRESS_ELF_X86_64) ACCEL.ELF=$(ACCEL_ELF_X86_64) \
              CAPTEST.ELF=$(CAPTEST_ELF_X86_64) LATBENCH.ELF=$(LATBENCH_ELF_X86_64) \
              GPIODRV.ELF=$(GPIO_DRV_ELF_X86_64) BUZZDRV.ELF=$(BUZZ_DRV_ELF_X86_64) INADRV.ELF=$(INA_DRV_ELF_X86_64) RNGDRV.ELF=$(RNG_DRV_ELF_X86_64) HIDDRV.ELF=$(HID_DRV_ELF_X86_64) \
              MLSRV.ELF=$(MLSRV_ELF_X86_64) \
              SH.ELF=$(SH_ELF_X86_64) TERMD.ELF=$(TERMD_ELF_X86_64) NAMESD.ELF=$(NAMESD_ELF_X86_64) COMPMGR.ELF=$(COMPMGR_ELF_X86_64) TOOLBOX.ELF=$(TOOLBOX_ELF_X86_64) COREUTIL.ELF=$(COREUTIL_ELF_X86_64) EXT4D.ELF=$(EXT4D_ELF_X86_64) POWER.ELF=$(POWER_ELF_X86_64) \
              TRACECTL.ELF=$(TRACECTL_ELF_X86_64) DECISD.ELF=$(DECISD_ELF_X86_64) ACPID.ELF=$(ACPID_ELF_X86_64) INPUTD.ELF=$(INPUTD_ELF_X86_64) COMPSRV.ELF=$(COMPSRV_ELF_X86_64) LOGD.ELF=$(LOGD_ELF_X86_64) WHY.ELF=$(WHY_ELF_X86_64) RG.ELF=$(RG_ELF_X86_64) FD.ELF=$(FD_ELF_X86_64) KIBI.ELF=$(KIBI_ELF_X86_64) CAT.ELF=$(CAT_ELF_X86_64) TRUE.ELF=$(TRUE_ELF_X86_64) FALSE.ELF=$(FALSE_ELF_X86_64) PWD.ELF=$(PWD_ELF_X86_64) BASENAME.ELF=$(BASENAME_ELF_X86_64) DIRNAME.ELF=$(DIRNAME_ELF_X86_64) UUTILS.ELF=$(UUTILS_ELF_X86_64) INSTALL.ELF=$(INSTALL_ELF_X86_64) \
              PKGD.ELF=$(PKGD_ELF_X86_64) AZPKG.ELF=$(PKG_ELF_X86_64) RPCSRV.ELF=$(RPCSRV_ELF_X86_64) ZENOHD.ELF=$(ZENOHD_ELF_X86_64) PTPD.ELF=$(PTPD_ELF_X86_64) NTPD.ELF=$(NTPD_ELF_X86_64) AUDIOD.ELF=$(AUDIOD_ELF_X86_64) RPCQUIC.ELF=$(RPCQUIC_ELF_X86_64) MCPD.ELF=$(MCPD_ELF_X86_64) SSHD.ELF=$(SSHD_ELF_X86_64) LOGIND.ELF=$(LOGIND_ELF_X86_64) AUDREF.ELF=$(AUDREF_ELF_X86_64) PRESSD.ELF=$(PRESSD_ELF_X86_64) VMMD.ELF=$(VMMD_ELF_X86_64) \
              FLIGHT.ELF=$(FLIGHT_ELF_X86_64) BEHAVIOR.ELF=$(BEHAVIOR_ELF_X86_64) \
              CONFIG.ELF=$(CONFIG_ELF_X86_64) OTA.ELF=$(OTA_ELF_X86_64) \
              VSBENCH.ELF=$(VSBENCH_ELF_X86_64) VSSRV.ELF=$(VSSRV_ELF_X86_64) \
              LXHELLO.ELF=$(LXHELLO_ELF_X86_64) SDKTEST.ELF=$(SDKTEST_ELF_X86_64) SDKDIR.ELF=$(SDKDIR_ELF_X86_64)
IMAGE_ELF_PATHS_X86_64 := $(foreach e,$(IMAGE_ELFS_X86_64),$(lastword $(subst =, ,$(e))))
IMAGE_HASHES_X86_64 := $(OUT_BUILD)/image_hashes_x86_64.rs

# ── The images the .config builds ───────────────────────────────────────────
# Kconfig USERSPACE_<NAME> (config/Kconfig.userspace, generated from the
# programs' metadata) decides which of the programs above the build makes, the
# digest tables bind and the system volume carries. The IMAGE_ELFS lists stay
# the catalogue of everything this tree can build: the board manifest and the
# scenario volumes read them whole. The selection is read from $(KCONFIG_CONFIG)
# on every ISA; the x86_64 table adds its kernel's own (X86_64_ON), and the x86_64 volumes carry that one's.
USER_ON := $(shell sed -n -E 's/^CONFIG_USERSPACE_([A-Z0-9_]+)=y$$/\1/p' '$(KCONFIG_CONFIG)' 2>/dev/null)
# The kernels built in one out dir include the same digest tables. An out dir that builds kernels of two configurations
# (the gate: generic and robot) names itself in TABLE_KCONFIG_OUT and every such .config in TABLE_KCONFIG_ALSO:
# its tables bind the programs of all, whichever one a make has. A volume still carries what $(KCONFIG_CONFIG) enables.
TABLE_ON := $(USER_ON) $(if $(TABLE_KCONFIG_OUT),$(if $(filter $(TABLE_KCONFIG_OUT),$(AZOS_OUT)),$(shell sed -n -E 's/^CONFIG_USERSPACE_([A-Z0-9_]+)=y$$/\1/p' $(foreach c,$(TABLE_KCONFIG_ALSO),'$(c)'))))
# An x86_64 kernel is built from X86_64_KCONFIG, whichever ISA $(KCONFIG_CONFIG) selects, and refuses a table without a
# program that configuration starts. X86_64_ON is what it held when make read this file, $(x86_64_on) what it holds now.
x86_64_on = $(shell sed -n -E 's/^CONFIG_USERSPACE_([A-Z0-9_]+)=y$$/\1/p' '$(X86_64_KCONFIG)' 2>/dev/null)
X86_64_ON := $(x86_64_on)
# What an x86_64 volume carries: the programs of the configuration its kernel is built from. An x86_64 $(KCONFIG_CONFIG) is
# that one, and newer than its expansion after an edit; any other is read when the recipe runs, once it is expanded.
x86_64_volume_on = $(if $(filter $(QEMU_DEV_KCONFIG),$(X86_64_DEFCONFIG)),$(USER_ON),$(x86_64_on))
# $(call image_sel,<NAME=path ...>,<names>): the pairs whose image is one of the names.
# ALL_USER_IMAGES=1 is for a bench or row that boots a program outside the configured system.
image_sel = $(if $(ALL_USER_IMAGES),$(1),$(foreach e,$(1),$(if $(filter $(basename $(firstword $(subst =, ,$(e)))),$(2)),$(e))))
# $(call image_on,<NAME=path ...>): the pairs whose image the configuration enables.
image_on = $(call image_sel,$(1),$(USER_ON))
# $(call image_if,<NAME>,<text>): the text when the configuration enables NAME (a volume's
# copy of an image whose build is itself conditional); ALL_USER_IMAGES=1 as above.
image_if = $(if $(ALL_USER_IMAGES)$(filter $(1),$(USER_ON)),$(2))
image_if_x86_64 = $(if $(ALL_USER_IMAGES)$(filter $(1),$(x86_64_volume_on)),$(2))
elf_paths = $(foreach e,$(1),$(lastword $(subst =, ,$(e))))
IMAGE_ELFS_ON         := $(call image_on,$(IMAGE_ELFS))
IMAGE_ELFS_AARCH64_ON := $(call image_on,$(IMAGE_ELFS_AARCH64))
IMAGE_ELFS_X86_64_ON  := $(call image_on,$(IMAGE_ELFS_X86_64))
# Of a configuration not expanded yet nothing is known: the system volume then has the programs of $(KCONFIG_CONFIG).
IMAGE_ELFS_X86_64_VOLUME := $(call image_sel,$(IMAGE_ELFS_X86_64),$(or $(x86_64_volume_on),$(USER_ON)))
IMAGE_ELF_PATHS_ON         := $(call elf_paths,$(IMAGE_ELFS_ON))
IMAGE_ELF_PATHS_AARCH64_ON := $(call elf_paths,$(IMAGE_ELFS_AARCH64_ON))
IMAGE_ELF_PATHS_X86_64_ON  := $(call elf_paths,$(IMAGE_ELFS_X86_64_ON))
# What the digest tables bind.
IMAGE_ELFS_BOUND         := $(call image_sel,$(IMAGE_ELFS),$(TABLE_ON))
IMAGE_ELFS_AARCH64_BOUND := $(call image_sel,$(IMAGE_ELFS_AARCH64),$(TABLE_ON))
IMAGE_ELFS_X86_64_BOUND  := $(call image_sel,$(IMAGE_ELFS_X86_64),$(TABLE_ON) $(X86_64_ON))
IMAGE_ELF_PATHS_BOUND         := $(call elf_paths,$(IMAGE_ELFS_BOUND))
IMAGE_ELF_PATHS_AARCH64_BOUND := $(call elf_paths,$(IMAGE_ELFS_AARCH64_BOUND))
IMAGE_ELF_PATHS_X86_64_BOUND  := $(call elf_paths,$(IMAGE_ELFS_X86_64_BOUND))
# What the selection was when the tables and volumes were last made: they
# depend on it, so a changed selection remakes them though no ELF moved.
USER_ON_STAMP := $(OUT_BUILD)/user-images.on
# The x86_64 table's own and the x86_64 volumes' own, so another X86_64_KCONFIG remakes nothing of another ISA.
USER_ON_STAMP_X86_64 := $(X86_64_DIR)/user-images.on
VOLUME_ON_STAMP_X86_64 := $(X86_64_DIR)/volume-images.on
# CONFIG.INI of the volumes, up to its autorun line (which each recipe adds).
DISK_INI_riscv64 := \# AzOS Configuration\nmotor_max_speed=100\nwatchdog_ms=500\nnet_ip=10.0.2.15\nnet_gateway=10.0.2.2\nnet_mask=255.255.255.0\nbehavior_server_ip=10.0.2.2\nbehavior_server_port=9000\nbehavior_l1_enabled=1\nbehavior_l2_enabled=1\nbehavior_l3_enabled=1\n
DISK_INI_aarch64 := net_ip=10.0.2.15\nnet_gateway=10.0.2.2\nnet_mask=255.255.255.0\nbehavior_server_ip=10.0.2.2\nbehavior_server_port=9000\n
DISK_INI_x86_64  := net_ip=10.0.2.15\nnet_gateway=10.0.2.2\nnet_mask=255.255.255.0\n

# ── The configured system: `make build`, `make qemu` ────────────────────────
# `make build` builds the ISA $(KCONFIG_CONFIG) selects (KCONFIG_ISA, at the
# top): the kernel, the ring-3 images and the system volume, from the
# configuration expanded at QEMU_LOG_LEVEL (QEMU_DEV_KCONFIG, then the ISA's
# own expansion), and prints where they are. `make qemu` boots that kernel.
#   SYSTEM_KCONFIG  the expanded configuration the kernel and the images read
#   SYSTEM_KERNEL   the internal target that builds the kernel (mk/kernel.mk)
#   SYSTEM_VOLUME   the system volume: the shell volume plus the ring-3 drivers,
#                   which carries the console program (Kconfig CONSOLE_PROGRAM)
#                   and every image the topology starts, and names no autorun image
#   TARGET          the kernel's target triple
#   USER_TARGET     the ring-3 images' and the SDK's (sdk/targets/<it>.json)
#   KERNEL_ELF      the kernel ELF cargo writes
#   KERNEL_IMAGE    what QEMU loads: the ELF, or on aarch64 the arm64 Image
#   SDK_BUILD       how a std program is built for it (sdk/README.md)
SYSTEM_KCONFIG_riscv64 := $(QEMU_DEV_KCONFIG)
SYSTEM_KCONFIG_aarch64 := $(AARCH64_KCONFIG)
SYSTEM_KCONFIG_x86_64  := $(X86_64_KCONFIG)
SYSTEM_VOLUME_riscv64  = $(OUT_BUILD)/disk-system$(SECBOOT_SUFFIX).img
SYSTEM_VOLUME_aarch64  = $(OUT_BUILD)/disk-aarch64$(AARCH64_PG_SUFFIX)-system$(SECBOOT_SUFFIX).img
SYSTEM_VOLUME_x86_64   = $(OUT_BUILD)/disk-x86_64-system$(SECBOOT_SUFFIX).img
TARGET_riscv64         := $(RISCV64_TARGET)
TARGET_aarch64         := $(AARCH64_TARGET)
TARGET_x86_64          := $(X86_64_TARGET)
USER_TARGET_riscv64     = $(TARGET_RISCV64_USER)
USER_TARGET_aarch64    := $(TARGET_AARCH64)
USER_TARGET_x86_64     := $(TARGET_X86_64)
KERNEL_ELF_riscv64     := $(RISCV64_KERNEL_ELF)
KERNEL_ELF_aarch64     := $(AARCH64_ELF)
KERNEL_ELF_x86_64      := $(X86_64_ELF)
KERNEL_IMAGE_riscv64   := $(RISCV64_KERNEL_ELF)
KERNEL_IMAGE_aarch64   := $(AARCH64_IMG)
KERNEL_IMAGE_x86_64    := $(X86_64_IMG)

# A development build for QEMU that enforces secure boot (SECURE_BOOT_ENFORCED, on in every
# posture above General) trusts the TEST key: its kernel embeds it
# (PROD_PUBKEY_PATH, absolute because cargo runs a build script from its crate's
# directory) and its system volume carries a slot image signed with it
# (`%-signed.img`, mk/images.mk). A release or certifiable build is refused the
# TEST key by crates/core/ota/build.rs, and for a board that is not QEMU's nothing
# is signed with it. $(call secboot_dev,<config>) is y for such a configuration.
secboot_dev = $(shell grep -qsx 'CONFIG_BUILD_TYPE_DEV=y' '$(1)' && grep -qsx 'CONFIG_SECURE_BOOT_ENFORCED=y' '$(1)' && grep -qsx 'CONFIG_BOARD_QEMU=y' '$(1)' && echo y)
secboot_key_env = $(if $(call secboot_dev,$(1)),PROD_PUBKEY_PATH=$(CURDIR)/tools/keys/test_pub.bin)
SECBOOT_SUFFIX = $(if $(call secboot_dev,$(SYSTEM_KCONFIG)),-signed)

SYSTEM_KCONFIG := $(SYSTEM_KCONFIG_$(KCONFIG_ISA))
SYSTEM_KERNEL  := kernel-$(KCONFIG_ISA)
SYSTEM_VOLUME   = $(SYSTEM_VOLUME_$(KCONFIG_ISA))
TARGET         := $(TARGET_$(KCONFIG_ISA))
USER_TARGET     = $(USER_TARGET_$(KCONFIG_ISA))
KERNEL_ELF     := $(KERNEL_ELF_$(KCONFIG_ISA))
KERNEL_IMAGE   := $(KERNEL_IMAGE_$(KCONFIG_ISA))
SDK_BUILD       = $(SDK_BUILD_$(KCONFIG_ISA))

# `make qemu`: the machine of each ISA, the gate's (tools/gate/ci_check.sh
# `ushell_row`), with the RAM the configuration expects (Kconfig RAM_SIZE) and
# the system volume on virtio-blk, so boot ends in the console program, not in
# the recovery console. It boots a copy of the volume (QEMU_VOLUME): a boot
# writes to it (BOOTMETA, logs), and each `make qemu` starts from what `make
# build` made. QEMU_AARCH64_MACHINE with `virtualization=on` enters the kernel
# at EL2 (`make qemu-aarch64-el2`). An image that needs the hypervisor extension
# (HV_REQUIRE) is entered at EL2.
QEMU_AARCH64_MACHINE ?= virt,gic-version=3$(if $(shell grep -qsx 'CONFIG_HV_REQUIRE=y' '$(SYSTEM_KCONFIG)' && echo y),$(comma)virtualization=on)
# The aarch64 guest runs natively where this host's QEMU can use HVF, under TCG
# otherwise. HVF has no guest EL2 (QEMU refuses virtualization=on), so a machine
# that enters at EL2 stays on TCG; it has no -icount either, which is why the
# gate's rows name their own accelerator. QEMU_ACCEL=tcg or hvf overrides.
QEMU_ACCEL ?= $(if $(findstring virtualization=on,$(QEMU_AARCH64_MACHINE)),tcg,$(shell tools/dev/qemu_hvf.sh && echo hvf || echo tcg))
QEMU_VOLUME := $(OUT_BUILD)/qemu-$(KCONFIG_ISA).img
# What QEMU_VOLUME is a copy of. A UEFI firmware boots from a disk, so there it is the whole one; so is it with a package
# volume (Kconfig PKG_VOLUME), which is a partition of its own beside the system volume.
QEMU_MEDIUM  = $(if $(filter y,$(call QEMU_CONFIG,X86_BOOT_EFI)),$(X86_EFI_DISK),$(if $(PKG_VOLUME_ON),$(SYSTEM_DISK),$(SYSTEM_VOLUME)))
SYSTEM_DISK    := $(OUT_BUILD)/system-disk-$(KCONFIG_ISA).img
PKG_VOLUME_ON   = $(filter y,$(call QEMU_CONFIG,PKG_VOLUME))
PKG_VOLUME_IMG := $(OUT_BUILD)/pkg-volume-$(KCONFIG_ISA).img
# The rows of the installer's package source and its pins (Documentation/services.md), put on the package volume as SOURCE.CFG.
PKG_SOURCE     ?=
PKG_VOLUME_ARGS = $(if $(PKG_VOLUME_ON),--packages $(subst ",,$(call QEMU_CONFIG,PKG_VOLUME_PARTITION)) $(PKG_VOLUME_IMG))
# The machine follows the configuration: RAM_SIZE, QEMU_SMP, a virtio NIC with the guest's ssh
# port forwarded to QEMU_SSH_PORT on the host for a desktop or server image (USE_DESKTOP,
# USE_SERVER), and a display window with a keyboard and a mouse for an image with a framebuffer
# source (ramfb, or virtio-gpu under FB_GENERIC); the serial console stays on stdio. x86_64 boots a
# microvm (virtio-gpu has no legacy virtio-mmio interface, so its transports are modern there);
# X86_BOOT_EFI selects q35, OVMF and the native NVMe boot disk.
QEMU_CONFIG   = $(shell sed -n 's/^CONFIG_$(1)=//p' '$(SYSTEM_KCONFIG)')
QEMU_RAM      = $(call QEMU_CONFIG,RAM_SIZE)M
QEMU_SMP      = $(call QEMU_CONFIG,QEMU_SMP)
QEMU_SSH_PORT ?= 2222
# QEMU_DISK: the bus of the system volume. virtio is virtio-blk on MMIO; nvme and sata (an ICH9 AHCI host) sit on PCIe and
# bring the machine's IOMMU, which the desktop, server and ia presets need for any PCI driver (DMA_MASTER_NEEDS_IOMMU):
# riscv-iommu-pci first on the bus, SMMUv3, or AMD-Vi on q35 (microvm has none). QEMU_IOMMU=off leaves the unit out.
QEMU_DISK     ?= virtio
QEMU_IOMMU    ?= on
QEMU_DISKS    := virtio nvme sata
ifneq ($(filter-out $(QEMU_DISKS),$(QEMU_DISK))$(filter-out on off,$(QEMU_IOMMU)),)
$(error QEMU_DISK is one of $(QEMU_DISKS) and QEMU_IOMMU on or off, got "$(QEMU_DISK)" and "$(QEMU_IOMMU)")
endif
QEMU_PCI_DISK  = $(filter-out virtio,$(QEMU_DISK))
QEMU_PCI_IOMMU = $(and $(QEMU_PCI_DISK),$(filter on,$(QEMU_IOMMU)))
QEMU_DRIVE    = -drive file=$(QEMU_VOLUME),if=none,format=raw,id=hd0
QEMU_BLK_virtio = $(QEMU_DRIVE) -device virtio-blk-device,drive=hd0
QEMU_BLK_nvme = $(QEMU_DRIVE) -device nvme,serial=azos-disk,drive=hd0
QEMU_BLK_sata = $(QEMU_DRIVE) -device ich9-ahci,id=sata -device ide-hd,drive=hd0,bus=sata.0
QEMU_BLK      = $(QEMU_BLK_$(QEMU_DISK))
QEMU_NIC      = $(if $(or $(filter y,$(call QEMU_CONFIG,USE_DESKTOP)),$(filter y,$(call QEMU_CONFIG,USE_SERVER))),\
	-netdev user$(comma)id=net0$(comma)hostfwd=tcp:127.0.0.1:$(QEMU_SSH_PORT)-:22 -device virtio-net-device$(comma)netdev=net0)
QEMU_SCREEN   = $(if $(filter y,$(call QEMU_CONFIG,DRV_DISPLAY_RAMFB)),-device ramfb,$(if $(filter y,$(call QEMU_CONFIG,FB_GENERIC)),-device virtio-gpu-device))
QEMU_DISPLAY  = $(QEMU_SCREEN)$(if $(and $(QEMU_SCREEN),$(filter y,$(call QEMU_CONFIG,DRV_VIRTIO_INPUT))), -device virtio-keyboard-device -device virtio-mouse-device)
QEMU_NOGRAPHIC = $(if $(QEMU_SCREEN),-serial mon:stdio,-nographic)
# Preserve the CPU selected by QEMU_FLAGS (e.g. tools/dev/qemu.sh hv-riscv64).
QEMU_RISCV64_CPU ?= $(shell printf '%s\n' ' $(QEMU_FLAGS)' | sed -n 's/.* -cpu \([^ ]*\).*/\1/p')
# A selected CPU keeps its properties and gets Zkr on (QEMU_RV_ZKR), unless the boot is unslid by name.
QEMU_RISCV64_CPU_ARG = $(if $(QEMU_RISCV64_UNSLID),$(QEMU_RISCV64_CPU),\
	$(subst $(empty) $(empty),$(comma),$(filter-out zkr=%,$(subst $(comma), ,$(or $(QEMU_RISCV64_CPU),rv64))) $(QEMU_RV_ZKR)))
QEMU_SYSTEM_riscv64 = $(QEMU) -machine virt $(if $(strip $(QEMU_RISCV64_CPU_ARG)),-cpu $(strip $(QEMU_RISCV64_CPU_ARG))) $(QEMU_NOGRAPHIC) -bios default -smp $(QEMU_SMP) -m $(QEMU_RAM) \
	-global virtio-mmio.force-legacy=false $(if $(QEMU_PCI_IOMMU),-device riscv-iommu-pci) $(QEMU_BLK) $(QEMU_NIC) $(QEMU_DISPLAY) -device virtio-rng-device -kernel $(KERNEL_IMAGE)
QEMU_SYSTEM_aarch64 = qemu-system-aarch64 -M $(QEMU_AARCH64_MACHINE)$(if $(QEMU_PCI_IOMMU),$(comma)iommu=smmuv3) -accel $(QEMU_ACCEL) -cpu max,pauth=on -smp $(QEMU_SMP) \
	$(QEMU_NOGRAPHIC) -m $(QEMU_RAM) -global virtio-mmio.force-legacy=false $(QEMU_BLK) $(QEMU_NIC) $(QEMU_DISPLAY) \
	-device virtio-rng-device -kernel $(KERNEL_IMAGE)
QEMU_SYSTEM_x86_64  = $(if $(filter y,$(call QEMU_CONFIG,X86_BOOT_EFI)),qemu-system-x86_64 $(X86_EFI_QEMU_ARGS),\
	$(if $(QEMU_PCI_DISK),qemu-system-x86_64 $(QEMU_X86_64_PCI_FLAGS) -smp $(QEMU_SMP) -m $(QEMU_RAM) $(QEMU_BLK) \
	$(subst virtio-net-device,virtio-net-pci$(comma)disable-legacy=on,$(QEMU_NIC)),\
	qemu-system-x86_64 $(filter-out -nographic,$(QEMU_X86_64_FLAGS)) $(QEMU_NOGRAPHIC) -smp $(QEMU_SMP) -m $(QEMU_RAM) \
	$(if $(QEMU_SCREEN),-global virtio-mmio.force-legacy=false) $(QEMU_BLK) $(QEMU_NIC) $(QEMU_DISPLAY)) -kernel $(KERNEL_IMAGE) \
	$(if $(QEMU_X86_64_UCODE),-initrd $(QEMU_X86_64_UCODE)))
# A PCI disk on x86_64: q35 (AMD-Vi needs it), no default NIC, the unit first. It has no virtio-mmio bus, so no screen either.
QEMU_X86_64_PCI_FLAGS = $(subst -M microvm,-M q35,$(QEMU_X86_64_FLAGS)) -nic none $(if $(QEMU_PCI_IOMMU),-device amd-iommu$(comma)dma-remap=on)

# The goals that build or boot the riscv64 kernel only (the variants of
# `build` and `qemu` above it in `make help`); with another ISA configured they
# would boot a kernel `make build` did not build, so they refuse.
RISCV64_ONLY_GOALS := build-rvv build-pci build-nvme qemu-smp qemu-full-smp qemu-rvv qemu-full-smp-rvv \
	qemu-pci qemu-nvme qemu-systest qemu-dhcp-smoke qemu-net-pair
AARCH64_ONLY_GOALS := qemu-aarch64-el2
ifneq ($(KCONFIG_ISA),riscv64)
ifneq ($(filter $(RISCV64_ONLY_GOALS),$(MAKECMDGOALS)),)
$(error $(filter $(RISCV64_ONLY_GOALS),$(MAKECMDGOALS)): riscv64 only, and $(KCONFIG_CONFIG) selects $(KCONFIG_ISA))
endif
endif
ifneq ($(KCONFIG_ISA),aarch64)
ifneq ($(filter $(AARCH64_ONLY_GOALS),$(MAKECMDGOALS)),)
$(error $(filter $(AARCH64_ONLY_GOALS),$(MAKECMDGOALS)): aarch64 only, and $(KCONFIG_CONFIG) selects $(KCONFIG_ISA))
endif
endif
