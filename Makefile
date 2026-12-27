# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# AzOS (Rust) - Makefile wrapper
# Wraps cargo build + QEMU invocation

# This file holds the includes and the top-level targets. The rest is in mk/:
#   vars.mk       variables (read first; it defines no rule)
#   lock.mk       no make beside a gate in one output directory
#   userspace.mk  ring-3 ELFs, SDK, Linux personality binaries
#   images.mk     image-hash tables, disk images, fixtures, board volumes, topology files
#   system.mk     the images the .config enables and the system volume of each ISA
#   firmware.mk   firmware the kernel loads into the hardware (the x86 microcode image)
#   kernel.mk     kernel builds, boards, Kconfig targets, micro
#   host.mk       host-side tools (OTA, TFTP, weight files, clean)
#   qemu.mk       QEMU boot targets and smoke runs
#   lints.mk      `make check` and the CI tiers
#   fetch.mk      explicit dependency setup and pin maintenance
# The include order matters: prerequisite lists expand when they are read, so a
# variable must be defined before the rule that lists it (images.mk defines the
# TEST key paths that kernel.mk, read after it, uses).

# make splits words on spaces, so a path with one cannot be a target or a
# prerequisite, and every output here is named by its absolute path. An
# output root under such a path stops every goal at parse time; a checkout
# under one (iCloud Drive's "Mobile Documents") refuses the goals that build
# or run, before anything does: builds belong outside iCloud. The
# configuration goals and help name no checkout path in a rule (they read and
# write its own .config, relative) and stay.
empty :=
SPACE_SAFE_GOALS := config menuconfig nconfig oldconfig olddefconfig savedefconfig defconfig defconfigs defconfig-% randconfig help
ifneq ($(findstring $(empty) $(empty),$(AZOS_OUT)),)
$(error build outside iCloud: path has spaces)
endif
ifneq ($(findstring $(empty) $(empty),$(CURDIR)),)
ifneq ($(and $(MAKECMDGOALS),$(if $(filter-out $(SPACE_SAFE_GOALS),$(MAKECMDGOALS)),,y)),y)
$(error build outside iCloud: path has spaces)
endif
endif

# A reference to a symbol no Kconfig file defines is a warning of every kconfiglib tool, and
# check-presets and the Kconfig lint fail on it.
export KCONFIG_WARN_UNDEF := y
# `python3 -m olddefconfig` and every `import kconfiglib` read third_party/kconfiglib.
export PYTHONPATH := $(CURDIR)/third_party/kconfiglib$(if $(PYTHONPATH),:$(PYTHONPATH))

# A recipe that fails removes the file target it changed, so the next make builds it again rather than taking a
# half-made disk, image or table for up to date (tests/host/gate-tools-tests/test_half_made_disk.py).
.DELETE_ON_ERROR:

include mk/vars.mk
include mk/lock.mk

.PHONY: regen check0 check0-nocompanion check1 check-compile check-crate check-contracts check-presets check-neverallow check-kconfig-cost check-fast prune all build build-rvv build-fleet clean qemu qemu-smp qemu-full-smp qemu-net-pair \
        qemu-rvv qemu-full-smp-rvv qemu-systest qemu-dhcp-smoke userspace userspace-aarch64 syscall-test make-gguf \
        vf2 vf2-ktest vf2-pstore flash-vf2 k1 flash-k1 k1-console ci

all: build

include mk/userspace.mk
include mk/images.mk
include mk/system.mk
include mk/firmware.mk
include mk/sign.mk
include mk/kernel.mk
include mk/host.mk
include mk/qemu.mk
include mk/lints.mk
include mk/fetch.mk

print-%:
	@echo '$($*)'

help:
	@cat "$(CURDIR)/tools/build/make_help.txt"
