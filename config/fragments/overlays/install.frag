# config/fragments/overlays/install.frag — An installation medium
# INSTALL.ELF (`install` at the shell) puts the system on another disk of the machine, once the person at it typed the code the
# kernel shows. `make build` of a UEFI machine makes the medium: the system twice, the running one and the one to copy.
CONFIG_BLK_INSTALL_TARGET=y
CONFIG_USERSPACE_INSTALL=y
