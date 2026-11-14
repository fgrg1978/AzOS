# config/fragments/overlays/vf2.frag — StarFive VisionFive 2 (JH7110): what its device tree does not give yet
# The board (BOARD_VF2: the defaults of what its device tree does not give:
# the StarFive driver set SOC_STARFIVE, RV64GC with no B instruction, the
# timebase, the SoC frameworks); its drivers bind from the device tree.
CONFIG_BOARD_VF2=y
# The PCI host driver.
CONFIG_DRV_PCI=y
