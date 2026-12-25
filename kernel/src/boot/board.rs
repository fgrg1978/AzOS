// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::*;

#[cfg(any(feature = "starfive", feature = "spacemit"))]
fn pwm_state() -> &'static str {
    #[cfg(feature = "board-io")]
    {
        if azos_drv_actuator::pwm::pwm_has_hardware() { "bound" } else { "ABSENT" }
    }
    #[cfg(not(feature = "board-io"))]
    {
        "not built"
    }
}

#[cfg(all(not(feature = "starfive"), any(not(feature = "spacemit"), feature = "i2c-dw")))]
fn pwm_channels() -> usize {
    #[cfg(feature = "board-io")]
    {
        azos_drv_actuator::pwm::PWM_MAX_CHANNELS
    }
    #[cfg(not(feature = "board-io"))]
    {
        0
    }
}

#[cfg(not(any(feature = "i2c-dw", feature = "spacemit")))]
fn no_controller_i2c() -> &'static str {
    if cfg!(feature = "i2c-sim") { "simulated" } else { "without devices (no controller driver)" }
}

/// Does not call `robot_init`. riscv64 runs it after `payload_init`, and both entries call it immediately after this returns.
/// Without `i2c_init` (and Kconfig I2C_SIM), no simulated device is registered and `WHO_AM_I` reads `Io`.
#[inline(always)]
pub(crate) fn install_board_hw() {
    register_sensors();
    // DesignWare I2C (VisionFive 2, Pi 5 RP1). Intel LPSS was bound in the PCI stage.
    #[cfg(feature = "i2c-dw")]
    super::hwbus::bind(&["i2c"]);
    // DesignWare SSI after PCI (the RP1). PL022s were bound before the TPM probe.
    #[cfg(feature = "spi-dw")]
    super::hwbus::bind(&["spi-dw"]);
    #[cfg(feature = "starfive")]
    super::hwbus::bind(&[#[cfg(all(feature = "board-io", not(feature = "spacemit")))] "pwm", "sfctemp"]);
    #[cfg(all(feature = "soc-k1", feature = "thermal"))]
    super::hwbus::bind(&["k1-tsensor"]);
    // VideoCore mailbox: thermal reads temperature and, with ENERGY, moves the ARM clock.
    // arch-only: the Raspberry Pi boards are aarch64; no other ISA has this firmware.
    #[cfg(all(feature = "energy", target_arch = "aarch64"))]
    super::hwbus::bind(&["rpi-mbox"]);
    #[cfg(feature = "gpio-power-key")]
    super::hwbus::bind(&["gpio-pl061"]);
    // K1 I2C and PWM, one node per channel. GPIO was bound in `bind_safety`. The DMA controller has no consumer.
    #[cfg(feature = "spacemit")]
    super::hwbus::bind(&["i2c", #[cfg(feature = "board-io")] "pwm"]);
    // PMIC bus is up. Pin the always-on rails still pending.
    #[cfg(all(feature = "spacemit", feature = "soc-k1"))]
    super::soc::pin_pmic_always_on();
    #[cfg(not(any(feature = "i2c-dw", feature = "spacemit")))]
    azos_drv_bus::i2c::i2c_init();
    #[cfg(all(any(feature = "starfive", feature = "spacemit"), not(any(feature = "i2c-dw", feature = "spacemit"))))]
    kprintln!("[HW] GPIO {}, PWM {}, I2C ({} buses) {}",
        if azos_drv_gpio::gpio::gpio_has_hardware() { "bound" } else { "ABSENT" },
        pwm_state(),
        azos_drv_bus::i2c::I2C_BUS_COUNT,
        no_controller_i2c());
    #[cfg(all(any(feature = "starfive", feature = "spacemit"), any(feature = "i2c-dw", feature = "spacemit")))]
    kprintln!("[HW] GPIO {}, PWM {}, I2C {} of {} buses bound",
        if azos_drv_gpio::gpio::gpio_has_hardware() { "bound" } else { "ABSENT" },
        pwm_state(),
        azos_drv_bus::i2c::i2c_buses_attached(),
        azos_drv_bus::i2c::I2C_BUS_COUNT);
    #[cfg(not(any(feature = "starfive", feature = "spacemit", feature = "i2c-dw")))]
    kprintln!("[HW] GPIO ({} pins), PWM ({} ch), I2C ({} buses) {}",
        azos_drv_gpio::gpio::GPIO_MAX_PINS,
        pwm_channels(),
        azos_drv_bus::i2c::I2C_BUS_COUNT,
        no_controller_i2c());
    // DesignWare I2C off the VisionFive 2 (Pi 5, a PC): GPIO and PWM stay simulated.
    #[cfg(all(feature = "i2c-dw", not(feature = "starfive")))]
    kprintln!("[HW] GPIO ({} pins), PWM ({} ch) simulated, I2C {} of {} buses bound",
        azos_drv_gpio::gpio::GPIO_MAX_PINS,
        pwm_channels(),
        azos_drv_bus::i2c::i2c_buses_attached(),
        azos_drv_bus::i2c::I2C_BUS_COUNT);
}

/// Reserve the topology's `sensor.<n>` numbers before any temperature sensor registers.
fn register_sensors() {
    if azos_drv_base::sensors::reserve_board_block().is_err() {
        panic!("sensors: Kconfig SENSOR_INSTANCES is below the board's own sensors");
    }
    azos_actuation::providers::devices();
    #[cfg(feature = "board-io")]
    if azos_drv_base::sensors::attach_board(azos_devif::sensor::instance::POWER, &azos_drv_sensor::ina219::POWER_SENSOR).is_err() {
        panic!("sensors: the power monitor was refused its instance");
    }
}

/// Publish the boot disk's partition table once the block device is up and before any task exists, so a topology can mint a partition-scoped `Cap<Disk>`.
/// A `mkfs.fat` superfloppy has the FAT32 boot sector at LBA 0, so this publishes nothing. A malformed table publishes nothing either.
pub(crate) fn publish_partitions() {
    use azos_drv_block::partition::{parse, publish, Scheme, SECTOR};
    let cap = azos_drv_block::blkdev::capacity_sectors();
    let mut read = |lba: u64, buf: &mut [u8; SECTOR]| azos_drv_block::blkdev::read(lba, 1, buf);
    match parse(cap, azos_drv_block::blkdev::block_shift(), &mut read) {
        Ok(t) => {
            if publish(&t) {
                azos_drv_block::registry::publish(azos_drv_block::registry::Disk::Boot, &t);
            }
            match t.scheme {
                Scheme::None => kprintln!("[DISK] partitions: none (no table)"),
                Scheme::Mbr | Scheme::Gpt => {
                    kprintln!("[DISK] partitions: {} ({})", t.count,
                        if t.scheme == Scheme::Mbr { "MBR" } else { "GPT" });
                    for (i, p) in t.parts[..t.count].iter().enumerate() {
                        kprintln!("[DISK]   part {}: LBA {} + {}", i, p.start, p.sectors);
                    }
                }
            }
        }
        Err(e) => azos_records::kwarn!("[DISK] partition table refused: {:?}", e),
    }
}

/// The boot has no volume to replay the recorder from. `disk`: there is a disk and its volume did not mount, or the loader
/// named its partition and no one disk could be told to hold it.
pub(crate) fn start_without_recorder(disk: bool) {
    #[cfg(feature = "tpm")]
    let anchor = super::tpm::stop_anchor();
    #[cfg(not(feature = "tpm"))]
    let anchor = azos_actuation::logger::Anchor::None;
    if let Some(replay) = azos_actuation::logger::replay_no_volume(disk, anchor) {
        azos_actuation::boot_latch::apply(replay);
    }
}

/// Call only after `fat32_mount()` or `vfs_mount(b"/fat", ...)` has succeeded. Neither mount happens here.
/// Replay and re-record the latch before `robot_init()` and `install_board_hw()`, while no motor exists, so the next boot sees this verdict.
pub(crate) fn install_flight_recorder() {
    // A missing disk, or one that is not FAT32, must still boot. The kernel supplies the FAT32 seam.
    // A stale handle after a wrap-and-reopen is refused, so a record cannot land in a later file.
    struct KernelLogStorage;
    static LOG_SLOT: azos_sync::SpinLock<
        Option<(u32, azos_fs::Fat32File)>
    > = azos_sync::SpinLock::new(None);
    static LOG_NEXT_HANDLE: core::sync::atomic::AtomicU32 =
        core::sync::atomic::AtomicU32::new(1);

    impl KernelLogStorage {
        /// Stale handle and nothing open are both `Unavailable`.
        fn file(h: azos_actuation::logger::LogHandle)
            -> Result<azos_fs::Fat32File,
                      azos_actuation::logger::LogStorageError>
        {
            let slot = LOG_SLOT.lock();
            match *slot {
                Some((id, f)) if id == h.0 => Ok(f),
                _ => Err(azos_actuation::logger::LogStorageError::Unavailable),
            }
        }
    }

    impl KernelLogStorage {
        /// A handle the volume ended (the log was unlinked, cut or renamed away) is `Gone`: the recorder opens its next file.
        fn ended_or_io(e: azos_fs::FsError) -> azos_actuation::logger::LogStorageError {
            match e {
                azos_fs::FsError::BadHandle => azos_actuation::logger::LogStorageError::Gone,
                _ => azos_actuation::logger::LogStorageError::Io,
            }
        }
    }

    impl azos_actuation::logger::LogStorage for KernelLogStorage {
        fn open(&self, serial: u32)
            -> Result<azos_actuation::logger::LogHandle,
                      azos_actuation::logger::LogStorageError>
        {
            use azos_actuation::logger::LogStorageError as E;
            let vol = azos_fs::fat32_mount_volume().map_err(|_| E::Unavailable)?;
            // The directory usually exists already.
            let _ = azos_fs::fat32_mkdir(vol, b"/LOG");

            let mut path = [0u8; 17];
            azos_actuation::logger::make_log_path(serial, &mut path);
            let flags = azos_fs::open_flags::WRITE
                | azos_fs::open_flags::CREATE
                | azos_fs::open_flags::TRUNCATE;
            let f = azos_fs::fat32_open(vol, &path, flags)
                .map_err(|_| E::Io)?;

            // Close the previous file first. A wrap-reopen would otherwise exhaust the FAT32 open-file table.
            let id = LOG_NEXT_HANDLE
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let mut slot = LOG_SLOT.lock();
            if let Some((_, old)) = slot.take() {
                let _ = azos_fs::fat32_close(old);
            }
            *slot = Some((id, f));
            Ok(azos_actuation::logger::LogHandle(id))
        }

        fn write(&self, h: azos_actuation::logger::LogHandle, buf: &[u8])
            -> Result<usize, azos_actuation::logger::LogStorageError>
        {
            let f = Self::file(h)?;
            azos_fs::fat32_write(f, buf).map_err(Self::ended_or_io)
        }

        fn fsync(&self, h: azos_actuation::logger::LogHandle)
            -> Result<(), azos_actuation::logger::LogStorageError>
        {
            let f = Self::file(h)?;
            azos_fs::fat32_fsync(f).map_err(Self::ended_or_io)
        }

        fn close(&self, h: azos_actuation::logger::LogHandle)
            -> Result<(), azos_actuation::logger::LogStorageError>
        {
            let f = Self::file(h)?;
            *LOG_SLOT.lock() = None;
            azos_fs::fat32_close(f)
                .map_err(|_| azos_actuation::logger::LogStorageError::Io)
        }

        fn write_state(&self, copy: u8, bytes: &[u8])
            -> Result<(), azos_actuation::logger::LogStorageError>
        {
            use azos_actuation::logger::{LogStorageError as E, STOP_STATE_PATHS};
            let vol = azos_fs::fat32_mount_volume().map_err(|_| E::Unavailable)?;
            let path = STOP_STATE_PATHS[(copy & 1) as usize];
            let f = match azos_fs::fat32_open(vol, path, azos_fs::open_flags::WRITE) {
                Ok(f) => f,
                // Both copies are made at full size before the first is written, so a later write needs no cluster. A copy that exists is never cut.
                Err(azos_fs::FsError::NotFound) => {
                    for p in STOP_STATE_PATHS {
                        match azos_fs::fat32_open(vol, p, azos_fs::open_flags::WRITE) {
                            Ok(f) => {
                                let _ = azos_fs::fat32_close(f);
                            }
                            Err(azos_fs::FsError::NotFound) => {
                                let flags = azos_fs::open_flags::WRITE | azos_fs::open_flags::CREATE | azos_fs::open_flags::TRUNCATE;
                                let made = azos_fs::fat32_open(vol, p, flags).map_err(|_| E::Io)?;
                                let filled = azos_fs::fat32_write(made, &[0u8; 512]);
                                let synced = azos_fs::fat32_fsync(made);
                                let _ = azos_fs::fat32_close(made);
                                if !matches!(filled, Ok(512)) || synced.is_err() {
                                    return Err(E::Io);
                                }
                            }
                            Err(_) => return Err(E::Io),
                        }
                    }
                    azos_fs::fat32_open(vol, path, azos_fs::open_flags::WRITE).map_err(|_| E::Io)?
                }
                Err(_) => return Err(E::Io),
            };
            let done = azos_fs::fat32_seek(f, azos_fs::SeekFrom::Start(0))
                .and_then(|_| azos_fs::fat32_write(f, bytes))
                .and_then(|n| if n == bytes.len() { azos_fs::fat32_fsync(f) } else { Err(azos_fs::FsError::Io) });
            let _ = azos_fs::fat32_close(f);
            done.map_err(|_| E::Io)
        }

        #[cfg(feature = "tpm")]
        fn anchor(&self) -> azos_actuation::logger::Anchor {
            super::tpm::stop_anchor()
        }

        #[cfg(feature = "tpm")]
        fn extend_anchor(&self, data: &azos_actuation::logger::Digest) -> bool {
            super::tpm::stop_anchor_extend(data)
        }

        #[cfg(feature = "tpm")]
        fn renew_anchor(&self) -> Option<azos_actuation::logger::Digest> {
            super::tpm::stop_anchor_renew()
        }
    }

    static KERNEL_LOG_STORAGE: KernelLogStorage = KernelLogStorage;
    azos_actuation::logger::logger_set_storage(&KERNEL_LOG_STORAGE);

    // The recorder's own files change only by its own rotation, which does not go through the file layer; the boot record only by the OTA code, which says so.
    fn recorder_names(path: &[u8], op: azos_fs::NameOp) -> bool {
        #[cfg(feature = "boot-slots")]
        if !azos_ota::boot_record_name_admitted(path) {
            return false;
        }
        azos_actuation::logger::recorder_name_admitted(path, op as u8)
    }
    azos_fs::set_name_gate(recorder_names);

    // The last `SAFETY_ESTOP` decides whether this boot starts latched. Read it before `logger_init`, which opens serial 0 with TRUNCATE.
    // No `motor_stop` or `esc_disarm` here. `robot_init` has not run, and `motor_envelope` clamps every write.
    struct FatReplay {
        vol: azos_fs::Volume,
        file: Option<azos_fs::Fat32File>,
    }

    impl azos_actuation::logger::LogReplaySource for FatReplay {
        fn list(&mut self, f: &mut dyn FnMut(u32))
            -> Result<(), azos_actuation::logger::LogStorageError>
        {
            use azos_actuation::logger::LogStorageError as E;
            let mut dir = match azos_fs::fat32_opendir(self.vol, azos_actuation::logger::LOG_DIR_PATH) {
                Ok(dir) => dir,
                // A medium that never had `/LOG` has no session files.
                Err(azos_fs::FsError::NotFound) => return Ok(()),
                Err(_) => return Err(E::Io),
            };
            loop {
                match dir.next() {
                    Ok(Some(e)) if !e.is_dir => {
                        if let Some(serial) = azos_actuation::logger::log_serial_of_name(&e.name[..e.name_len as usize]) {
                            f(serial);
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => return Ok(()),
                    Err(_) => return Err(E::Io),
                }
            }
        }

        fn state(&mut self, copy: u8, buf: &mut [u8; azos_actuation::logger::STOP_STATE_BYTES])
            -> Result<Option<usize>, azos_actuation::logger::LogStorageError>
        {
            use azos_actuation::logger::{LogStorageError as E, STOP_STATE_PATHS};
            let f = match azos_fs::fat32_open(self.vol, STOP_STATE_PATHS[(copy & 1) as usize], azos_fs::open_flags::READ) {
                Ok(f) => f,
                Err(azos_fs::FsError::NotFound) => return Ok(None),
                Err(_) => return Err(E::Io),
            };
            let mut got = 0;
            let done = loop {
                if got == buf.len() {
                    break Ok(Some(got));
                }
                match azos_fs::fat32_read(f, &mut buf[got..]) {
                    Ok(0) => break Ok(Some(got)),
                    Ok(n) => got += n,
                    Err(_) => break Err(E::Io),
                }
            };
            let _ = azos_fs::fat32_close(f);
            done
        }

        #[cfg(feature = "tpm")]
        fn anchor(&mut self) -> azos_actuation::logger::Anchor {
            super::tpm::stop_anchor()
        }

        fn open(&mut self, serial: u32)
            -> Result<(), azos_actuation::logger::LogStorageError>
        {
            let mut path = [0u8; 17];
            azos_actuation::logger::make_log_path(serial, &mut path);
            let f = azos_fs::fat32_open(self.vol, &path, azos_fs::open_flags::READ)
                .map_err(|_| azos_actuation::logger::LogStorageError::Io)?;
            self.file = Some(f);
            Ok(())
        }

        fn read(&mut self, buf: &mut [u8])
            -> Result<usize, azos_actuation::logger::LogStorageError>
        {
            use azos_actuation::logger::LogStorageError as E;
            let f = self.file.ok_or(E::Unavailable)?;
            azos_fs::fat32_read(f, buf).map_err(|_| E::Io)
        }

        fn close(&mut self) {
            if let Some(f) = self.file.take() {
                let _ = azos_fs::fat32_close(f);
            }
        }
    }

    use azos_actuation::logger::BootReplay;
    let boot_replay = match azos_fs::fat32_mount_volume() {
        Ok(vol) => azos_actuation::logger::replay_boot(
            &mut FatReplay { vol, file: None }),
        // Mounted a moment ago and no volume now: the medium is there and cannot be read, which fails safe.
        Err(_) => BootReplay::UNREAD,
    };
    azos_actuation::boot_latch::apply(boot_replay);

    match azos_actuation::logger::logger_init() {
        Ok(())  => kprintln!("[LOG] flight recorder armed (safety events)"),
        Err(_)  => kprintln!("[LOG] flight recorder unavailable — console is the record"),
    }

    if super::boot_unseeded() {
        use azos_actuation::logger::{log_safety_violation_durable, SAFETY_ENTROPY_UNSEEDED_REFUSED};
        match log_safety_violation_durable(SAFETY_ENTROPY_UNSEEDED_REFUSED, 2, u32::from(!super::network_allowed())) {
            Ok(_) => kprintln!("[ENTROPY] unseeded boot recorded durably"),
            Err(e) => azos_records::kwarn!("[ENTROPY] degraded boot record: {:?}", e),
        }
    }
    azos_actuation::boot_latch::record(boot_replay.latch);

    // A durable latching `SAFETY_ESTOP` for the next boot's replay. Action 2 matches `azos_kill_switch`. No GPIO is wired in QEMU.
    #[cfg(feature = "estop-latch-smoke")]
    {
        match azos_actuation::logger::log_safety_violation_durable(
            azos_actuation::logger::SAFETY_ESTOP, 2, 0)
        {
            Ok(n)  => kprintln!("[ESTOPLATCHSMOKE] wrote durable SAFETY_ESTOP record ({} record(s) flushed)", n),
            Err(_) => kprintln!("[ESTOPLATCHSMOKE] FAILED: could not write durable SAFETY_ESTOP record"),
        }
        // Park here. A later flush (`blklogwrites` is cut at the last one) would hide a missing flush.
        kprintln!("[ESTOPLATCHSMOKE] parked: no further disk I/O this boot");
        loop { core::hint::spin_loop(); }
    }
}

