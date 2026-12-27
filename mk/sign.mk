# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# Keys and signatures by hand. Each target runs the Python tool that owns the format.
#
#   make keys                                           every key a development build signs with, made when missing
#   make sign-key [SIGN_KEY=<prefix>]                   a key pair for packages: <prefix>.priv and <prefix>.pub
#   make sign-pkg PKG=<dir>/package.toml [SIGN_KEY=..]  build, sign and check one package: $(AZOS_OUT)/pkg/<dir>.azpkg
#   make sign-index PKGS="a.azpkg ..." SERIAL=<n>       the signed index of a package source: $(AZOS_OUT)/pkg/INDEX.AZX
#   make sign-kernel KERNEL=<file> VERSION=<n>          <file>.sig
#   make sign-recovery KERNEL=<file> VERSION=<n>        the same for the recovery slot, the only slot that takes it
#   make sign-update FROM=<dir> VERSION=<n> EPOCH=<n>   the update of a whole system: $(AZOS_OUT)/pkg/UPDATE.AZU
#
# SIGN_KEY is outside the tree by default. A device takes a package only from a key that its signed topology names.
# UPDATE_KEY is the development key by default. No target makes or looks for a production key.
SIGN_KEY ?= $(AZOS_OUT)/keys/pkg
PKG_OUT  := $(AZOS_OUT)/pkg
UPDATE_KEY ?= tools/keys/dev_priv.bin
AZPKG    := python3 tools/image/azpkg.py
PKG_FILE  = $(PKG_OUT)/$(notdir $(patsubst %/,%,$(dir $(abspath $(PKG))))).azpkg

.PHONY: keys sign-key sign-pkg sign-index sign-kernel sign-recovery sign-update
keys:
	python3 tools/sign/gen_test_key.py
	python3 tools/sign/gen_dev_key.py
	@test -f "$(SIGN_KEY).priv" || $(MAKE) --no-print-directory sign-key SIGN_KEY=$(SIGN_KEY)
	@echo "[KEYS] packages: $(SIGN_KEY).priv"

sign-key:
	@mkdir -p $(dir $(SIGN_KEY))
	$(AZPKG) keygen $(SIGN_KEY)

sign-pkg:
	@test -n "$(PKG)" || { echo "usage: make sign-pkg PKG=<dir>/package.toml [SIGN_KEY=<prefix>]"; exit 2; }
	@test -f "$(SIGN_KEY).priv" || { echo "no key $(SIGN_KEY).priv: make sign-key makes one"; exit 2; }
	@mkdir -p $(PKG_OUT)
	$(AZPKG) build $(PKG) -o $(PKG_FILE) && $(AZPKG) sign $(PKG_FILE) --key $(SIGN_KEY).priv \
	    && $(AZPKG) verify $(PKG_FILE) --signer `$(AZPKG) keyid $(SIGN_KEY).pub` || { rm -f $(PKG_FILE); exit 1; }

sign-index:
	@test -n "$(PKGS)" && test -n "$(SERIAL)" || { echo 'usage: make sign-index PKGS="a.azpkg ..." SERIAL=<n> [SIGN_KEY=<prefix>]'; exit 2; }
	@test -f "$(SIGN_KEY).priv" || { echo "no key $(SIGN_KEY).priv: make sign-key makes one"; exit 2; }
	@mkdir -p $(PKG_OUT)
	$(AZPKG) index --key $(SIGN_KEY).priv --serial $(SERIAL) -o $(PKG_OUT)/INDEX.AZX $(PKGS)

sign-kernel: SIGN_ROLE =
sign-recovery: SIGN_ROLE = --recovery
sign-kernel sign-recovery:
	@test -n "$(KERNEL)" && test -n "$(VERSION)" || { echo "usage: make $@ KERNEL=<file> VERSION=<n> [UPDATE_KEY=<file>]"; exit 2; }
	@test -f "$(UPDATE_KEY)" || { echo "no key $(UPDATE_KEY): make keys makes the development one"; exit 2; }
	python3 tools/sign/sign_ota.py $(KERNEL) $(SIGN_ROLE) --fw-version $(VERSION) --priv $(UPDATE_KEY) --out $(KERNEL).sig

# FROM has KERN.BIN, CAPS.TOM, CAPS.SIG, SCHED.TOM and CONFIG.INI, and CONFIG.SIG and the programs (*.ELF) when they change.
sign-update:
	@test -n "$(FROM)" && test -n "$(VERSION)" && test -n "$(EPOCH)" || { echo "usage: make sign-update FROM=<dir> VERSION=<n> EPOCH=<n> [UPDATE_KEY=<file>]"; exit 2; }
	@test -f "$(UPDATE_KEY)" || { echo "no key $(UPDATE_KEY): make keys makes the development one"; exit 2; }
	@mkdir -p $(PKG_OUT)
	python3 tools/sign/sign_ota.py bundle $(PKG_OUT)/UPDATE.AZU --epoch $(EPOCH) --fw-version $(VERSION) --priv $(UPDATE_KEY) \
	    --kernel $(FROM)/KERN.BIN --caps $(FROM)/CAPS.TOM --caps-sig $(FROM)/CAPS.SIG --sched $(FROM)/SCHED.TOM --config $(FROM)/CONFIG.INI \
	    $(addprefix --config-sig ,$(wildcard $(FROM)/CONFIG.SIG)) $(addprefix --image ,$(wildcard $(FROM)/*.ELF))
