# config/fragments/overlays/install.frag — An installation medium
# INSTALL.ELF (`install` at the shell) puts the system on another disk of the machine, once the person at it typed the code the
# kernel shows. `make build` of a UEFI machine makes the medium: the system twice, the running one and the one to copy.
# A USB disk whose medium changed under it is no disk to install on: BLK_INSTALL_TARGET needs it noticed.
CONFIG_USB_MSC_MEDIUM_CHANGE=y
CONFIG_BLK_INSTALL_TARGET=y
CONFIG_USERSPACE_INSTALL=y
