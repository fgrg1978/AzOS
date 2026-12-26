# config/fragments/overlays/k1.frag — SpacemiT K1 / BananaPi BPI-F3: what its device tree does not give yet
# The board (BOARD_K1: the defaults of what its device tree does not give:
# the SpacemiT driver set SOC_SPACEMIT, RV64GCV with Zba/Zbb/Zbs, the
# timebase, the SoC frameworks); its drivers bind from the device tree.
CONFIG_BOARD_K1=y
# The K1 I2C controller moves one byte per service step (crates/drivers/bus/Kconfig.i2c
# I2C_SERVICE_POLL_US): the minimum keeps a 17-byte IMU burst well inside
# I2C_XFER_TIMEOUT_US. Board validation pending.
CONFIG_I2C_SERVICE_POLL_US=50
# Energy model: the K1's clusters take their OPPs and voltages from the device
# tree and the thermal task moves the P1 PMIC's buck with the clock
# (kernel/src/boot/thermal.rs; THERMAL is independent of ENERGY).
# Without ENERGY the K1 watch still reads the zones; the clock and rail remain at their boot settings.
CONFIG_ENERGY=y
