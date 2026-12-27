// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Fixed 32-byte safety records, one queue per CPU, flushed to FAT32 in push order: the e-stop latch, the release floors, an effect's write-ahead record, and the other safety violations. Telemetry (a motor command, a mode change, a skill, a waypoint, an error, a sensor snapshot) is loss-tolerant and goes to its own ring of `azos_records`, which `logd` writes. `/LOG/LOGNNNNN.BIN`, N = session serial (5 digits). Header 16B: `b"RBL1" | version u16 LE | state records u8 | reserved u8 | session serial u32 LE | open_ts low word u32 LE`. Records 32B: see `LogRecord`.
//! Past `LOG_FILE_ROTATE_BYTES` the file is fsynced, closed, and the next serial opened. The header is written with the state records it counts (the e-stop latch, the release nonce floor, the release-key pin, as of the open), so a boot reads the newest file. The serial in the header finds the newest file once names wrap at `LOG_SERIAL_WRAP`. RAM counters, reset at init: `total_distance_mm` (odometry), `mission_duration_ticks` (CLINT ticks since `logger_init`), `battery_mah_used` (INA219, caller feeds microamp-hours), `safety_violations` (per SafetyViolation), `events_dropped` (a full queue refused), `flush_errors` (storage errors on flush).

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use azos_common::hook::{AtomicFn, Install};
use azos_sync::waitqueue::WaitQueue;
use azos_sync::SpinLock;

// The recorder touches a filesystem only through `LogStorage` (open, append, fsync, close). The kernel registers the implementation over `azos_fs` at boot.

/// Opaque handle a [`LogStorage`] issues. The recorder never inspects it and never holds more than one (the current file is closed before the next opens).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogHandle(pub u32);

/// A [`LogStorage`] failure. Not `azos_fs::FsError`: that would couple this crate to `fs`. The recorder only branches on success or failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogStorageError {
    /// No storage registered, the medium is not mounted, or the call was refused (a failed mount, or no file is open).
    Unavailable,
    /// The medium accepted the call and did not finish it (write, fsync, or close).
    Io,
    /// The handle's file ended on the medium (unlinked, cut or renamed away): nothing more goes through it. The recorder opens its next file.
    Gone,
    /// Real-time caller: the record is queued and the flusher woken. Not durable yet.
    Deferred,
}

/// Where the recorder writes: open a session, append, fsync, close. No read, seek, directory listing, or path lookup.
pub trait LogStorage: Sync {
    /// Open (create or truncate) the destination for `serial`. The implementation maps the serial to a path. [`make_log_path`] is this module's on-disk naming. Request TRUNCATE (`open_flags::TRUNCATE`). The same `serial` is opened twice in one boot lineage only at `LOG_SERIAL_WRAP`. The wrap notice
    /// (`SAFETY_LOG_WRAPPED`) exists to make an event rather than a silent
    /// loss. See [`logger_seed_next_serial`]: every other open lands on a serial this lineage has not written, so the truncate writes nothing over.
    fn open(&self, serial: u32) -> Result<LogHandle, LogStorageError>;

    /// Append `buf`. Return the bytes written. A short write is valid, and `logger_flush` retries the remainder.
    fn write(&self, handle: LogHandle, buf: &[u8]) -> Result<usize, LogStorageError>;

    fn fsync(&self, handle: LogHandle) -> Result<(), LogStorageError>;

    /// Close `handle`. This module ignores the result.
    fn close(&self, handle: LogHandle) -> Result<(), LogStorageError>;

    /// Overwrite copy `copy` (0 or 1) of the stop state in place, and sync it. The files are fixed size and exist from the first write, so a full volume still takes it. A medium that keeps no stop state takes the write and keeps nothing.
    fn write_state(&self, copy: u8, bytes: &[u8]) -> Result<(), LogStorageError> {
        let _ = (copy, bytes);
        Ok(())
    }

    /// The index outside the medium that vouches for the stop state ([`Anchor`]). It may take as long as the TPM does, so
    /// only [`stop_state_vouch`] asks, never a write of the state.
    fn anchor(&self) -> Anchor {
        Anchor::None
    }

    /// Extend it with `data`. `false` when it did not say it did.
    fn extend_anchor(&self, data: &Digest) -> bool {
        let _ = data;
        false
    }

    /// Make a [`Anchor::Lost`] index usable again and return its value. Asked only after a release, by [`stop_state_vouch`].
    fn renew_anchor(&self) -> Option<Digest> {
        None
    }
}

/// Registered storage. `None` until [`logger_set_storage`] (once, at boot, before `logger_init`). No storage is [`LogStorageError::Unavailable`]. `SpinLock`: a pointer copy, never held across I/O. `logger_flush` takes this and releases it before `LOG_FILE`. `logger_shutdown` takes this while `LOG_FILE` is held, only for the pointer copy in `current_storage()`, never across the `fsync` and `close` that follow. `LOG_STORAGE` is never held while a caller acquires `LOG_FILE`.
static LOG_STORAGE: SpinLock<Option<&'static dyn LogStorage>> = SpinLock::new(None);

/// Register the storage the recorder writes through. The kernel calls this once at boot.
pub fn logger_set_storage(storage: &'static dyn LogStorage) {
    *LOG_STORAGE.lock() = Some(storage);
}

fn current_storage() -> Result<&'static dyn LogStorage, LogStorageError> {
    LOG_STORAGE.lock().ok_or(LogStorageError::Unavailable)
}

/// Periodic sensor snapshot (~1 Hz).
pub const LOG_EVT_SENSOR_SNAPSHOT: u8 = 0x01;
pub const LOG_EVT_ACTUATOR_CMD: u8 = 0x02;
pub const LOG_EVT_SAFETY_VIOLATION: u8 = 0x03;
/// Mode change (idle / autonomous / teleop / return-to-home).
pub const LOG_EVT_MODE_CHANGE: u8 = 0x04;
pub const LOG_EVT_SKILL_START: u8 = 0x05;
pub const LOG_EVT_SKILL_END: u8 = 0x06;
/// Waypoint reached or updated.
pub const LOG_EVT_WAYPOINT: u8 = 0x07;
pub const LOG_EVT_ERROR: u8 = 0x08;
/// Reserved for the intent-hash record of a once-only effect permit ([`azos_abi::permit`]). Nothing writes it.
pub const LOG_EVT_EFFECT_INTENT: u8 = azos_abi::permit::INTENT_RECORD_KIND;
/// Reserved for which action an effect belongs to, and for what became of it ([`azos_abi::reserved`]). Nothing writes them.
pub const LOG_EVT_EFFECT_ACTION: u8 = azos_abi::reserved::ACTION_RECORD_KIND;
pub const LOG_EVT_EFFECT_STEP: u8 = azos_abi::reserved::STEP_RECORD_KIND;
/// `flags` of a [`LOG_EVT_ACTUATOR_CMD`] write-ahead effect (`effect_gate`), committed before the device op. Payload is the effect's, not `log_actuator_cmd`'s channel values.
pub const LOG_FLAG_EFFECT: u8 = 0x01;
/// `flags` of a [`LOG_EVT_SAFETY_VIOLATION`] latch or release carried into a
/// file whose opening state is newer. Replay does not take the latch from it.
pub const LOG_FLAG_HISTORY: u8 = 0x02;

/// Motor envelope refused a command. `action_code` 0 = clamping began, 1 = back inside bounds. `detail` is `(asked as u16) << 16 | (applied as u16)`.
pub const SAFETY_ENVELOPE_REFUSED: u8 = 0x01;

/// Emergency stop. `action_code`: 0 = companion over TCP, 1 = companion over UART, 2 = the physical GPIO kill switch, 3 = cleared by an operator MODE command, 4 = a refused MODE clear, the refusal ordinal in `detail` (and, in records written before 6 existed, a ring-3 stop), 5 = restored at boot ([`ESTOP_ACTION_RESTORED`]), 6 = ring-3 `motor.estop`, `detail` the latching tid with the top bit set when it re-latched within 10 s of an operator clear (`safety::ring3_estop_record`). 7 is the boot self-check, not a source (`detail = 0xE5700000`). 8 = a geofence breach (`safety::ESTOP_ACTION_GEOFENCE`), `detail` the
/// overshoot in metres. 9 = `sys-wdt`'s stack-canary check
/// (`safety::ESTOP_ACTION_STACK_OVERFLOW`), `detail` the count of overwritten canaries. 10 = `sys-wdt`'s timer-liveness check (`safety::ESTOP_ACTION_TIMER_FROZEN`), `detail` the stall count. 11 = the config authority this device had is gone at boot (`safety::ESTOP_ACTION_CONFIG_AUTHORITY`), `detail` the `azos_config::AuthorityLoss` code. 15 = the hung-task or stuck-CPU detector's safe stop (`safety::ESTOP_ACTION_HANG`), `detail` the task's tid or the CPU's id with the top bit set. 21 = the component manager stays down (`safety::ESTOP_ACTION_MANAGER_LOST`), `detail` 0. 16 = the UART e-stop line did not answer at boot (`safety::ESTOP_ACTION_LINE_DEAD`), `detail` 0. 22 = a timer interrupt found a control loop stalled and latched (`estop::ESTOP_ACTION_LOOP_STALL`), `detail` the loops (1 wheel or enforcement, 2 flight). 24 = an output refused its safe state (`estop::ESTOP_ACTION_SAFE_STATE_REFUSED`), `detail` the device. 27 = a setting the stop or its watcher depends on is there and not in force (`estop::ESTOP_ACTION_STOP_SETTING`), `detail` which. 28 = an unfinished control machine on a real board starts latched for this boot (`estop::ESTOP_ACTION_UNFINISHED`), `detail` 0, never replayed.
pub const SAFETY_ESTOP: u8 = 0x02;

/// Degraded mode entered, changed, or left. `action_code` is the level now in force (0 = full authority), `detail` the companion's reason.
pub const SAFETY_DEGRADE: u8 = 0x03;

/// A call that names its object by number was refused. `action_code` is `CapKind::denial_code` (same number as the typed path). `detail` is the target (pin, channel, id) with the top bit set when the refused access was a write.
pub const SAFETY_CAP_DENIED: u8 = 0x04;

/// The log serial wrapped and an older file was overwritten. `detail` is the serial reused. `make_log_path` takes `serial % 100_000` and opens with TRUNCATE, so the next file reuses the first name. Keeping the newest history is the point. The wrap itself is the record that it happened.
pub const SAFETY_LOG_WRAPPED: u8 = 0x05;

/// The recorder's current file ended under it (`LogStorageError::Gone`) and it went on in the next serial. `action_code` is 0. `detail` is the serial of the file that ended. Queued when the flush rotates, so it lands in the new file with the records that were waiting.
pub const SAFETY_LOG_HANDLE_ENDED: u8 = 0x21;

/// Ring 3 asked for a change to the recorder's own files or directory (`LOGnnnnn.BIN` in `/LOG`) and was refused. `action_code` is the operation (1 open for write or create, 2 truncate, 3 rename, 4 unlink, 5 remove the directory). `detail` is the serial named, [`RECORDER_DIR_NAMED`] for the directory. Recorded for the 1st, 2nd, 4th, 8th ... refusal, so a loop cannot fill the queue with them.
pub const SAFETY_LOG_NAME_REFUSED: u8 = 0x22;

/// The recorder could not open its next file and goes on without one. `detail` is the serial it will keep trying. Queued with the failure, so it is the first of what the next file receives.
pub const SAFETY_LOG_OPEN_FAILED: u8 = 0x23;

/// A file opened again after [`SAFETY_LOG_OPEN_FAILED`]. `action_code` is the failed attempts (at most 255). `detail` is the records lost while no file was open.
pub const SAFETY_LOG_OPEN_RECOVERED: u8 = 0x24;

/// The timer interrupt found a control loop that stood still and held the outputs for it. `action_code` is the loop in bits 0 and 1 (0 wheel, 1 enforcement, 2 flight), bit 2 the e-stop latched, bit 3 the loop's CPU took no timer interrupt either, bit 4 the CPU that judged it. `detail` is the loop's CPU in the high byte and the milliseconds it had stood below. The latch has its own `SAFETY_ESTOP` record.
pub const SAFETY_LOOP_STALL: u8 = 0x25;

/// A change of a key begins or is over ([`KeyChange`]). `action_code` is the act (`azos_decision::numbers::KeyAct`) in the low four bits and the step above them (0 begun, 1 over and made, 2 over and not made). `detail` is the user or the number of the chain's record, `payload[8..16]` the first eight bytes of a SHA-256, little-endian. A file opens with the ones not over.
pub const SAFETY_KEY_CHANGE: u8 = 0x26;

/// Graded degrade level changed. `action_code` is the new level (0 = FULL … 3 = CONTAINED). `detail` is the level replaced. Every change is recorded, CAUTIOUS and SLOW included.
/// `SAFETY_DEGRADE` already records the one-bit arm and clear. Recording only CONTAINED would hide a slow move.
pub const SAFETY_SEMANTIC_LEVEL: u8 = 0x06;

/// A `PKT_SEMANTIC_LEVEL` with no payload byte, treated as CONTAINED.
/// Separate from `SAFETY_SEMANTIC_LEVEL` on purpose. That code says the companion asked for a level. This one says the kernel could not tell and stopped the robot. A truncated packet is a link fault or a hostile sender, not a decision.
pub const SAFETY_SEMANTIC_MALFORMED: u8 = 0x07;

/// A companion packet whose type this build does not act on. `action_code` is the packet type, `detail` the payload length. Includes a type the kernel parses and does not dispatch (`PKT_WAYPOINT` and the three OTA types in `companion_protocol.rs`).
pub const SAFETY_UNKNOWN_PKT: u8 = 0x08;

/// `estop_gpio_pin` names a pin the kernel cannot poll, so the kill switch is not armed. `detail` is the configured value. The poll is `if pin < 64 && gpio_read(pin) == 0`, which skips a bad value in the same silence as no pin.
pub const SAFETY_ESTOP_PIN_INVALID: u8 = 0x09;

/// A typed `Cap<T>` dereference was refused: stale, wrong kind, or missing the permission.
/// Why a second code and not `SAFETY_CAP_DENIED`
/// The two records cannot share a shape. `SAFETY_CAP_DENIED`'s `detail` is the
/// object refused, write bit in bit 31. A typed refusal resolved no object. `detail = 0` would match an untyped Disk read (`handlers::denial_target` is 0). `detail` here is `CapError::code()`.
/// `action_code` is the SAME frozen kind numbering as `SAFETY_CAP_DENIED`.
/// GPIO is 2 on either path (`CapKind::denial_code`). `CapError::Contained` is not recorded. The task holds the capability. Degraded mode is doing its job, and recording it would bury real denials.
pub const SAFETY_CAP_DENIED_TYPED: u8 = 0x0A;

/// Capability denials a task was refused a record for, written as one record.
/// `action_code` is that kind, numbering `SAFETY_CAP_DENIED` and `SAFETY_CAP_DENIED_TYPED` use, or `0xFF`
/// when more than one kind. `detail` is how many. Typed and untyped share one count.
/// Same per-task window, own budget: `SAFETY_SECCOMP_AUDIT`, summarised under `action_code` `0xFE`
/// (`DENIAL_KIND_SECCOMP_AUDIT` in `handlers.rs`), and ring-3
/// `SAFETY_EXEC_REFUSED`, under `0xFD` (`DENIAL_KIND_EXEC_REFUSED`). Each class writes its own summary, so one flood neither silences nor merges with another. `0xFF` is mixed capability kinds.
/// The queue is bounded. A forged-handle loop would crowd out degrade changes, sys-wdt
/// events, `SAFETY_UNKNOWN_PKT`. So `crates/core/syscall` admits a few denial records per task per window (`admit_denial_record` in `handlers.rs`) and counts the rest. Per task, so one flood cannot silence another's. Written when the window closes (next denial, watchdog flush, or task exit), with no TID. The count is the flood.
pub const SAFETY_CAP_DENIED_SUPPRESSED: u8 = 0x0B;

/// A syscall outside the image's seccomp profile was let through. Only `ImageProfile::audit` does that (`crates/core/caps/src/seccomp.rs`: `CAPTEST.ELF` and `ABITEST.ELF`). Every other profile returns `-1` and marks the in-memory trace ring. `action_code` is 0. `detail` is the syscall number, narrowed to the 16 bits the filter compares. Per-task bound (`admit_denial_record` in `crates/core/syscall/src/handlers.rs`), own budget, flushed with the watchdog. At most four per task per window, plus one
/// `SAFETY_CAP_DENIED_SUPPRESSED` summary with `action_code` `0xFE`, cannot push
/// neighbouring records out, and the same task's capability denials cannot silence it.
pub const SAFETY_SECCOMP_AUDIT: u8 = 0x0C;

/// Exec refused: no seccomp image profile matches the image. Each profile is the SHA-256 of the ELF the build copies (`crates/core/caps/src/seccomp.rs`). A replaced, rebuilt, or unprofiled image does not load. `action_code`: 0 = autorun, 1 = shell `exec`, 2 = ring-3 `SYS_SPAWN_EX` or Linux `execve`, 3 = shell `spawn`. `detail` is the first four bytes of the SHA-256, big-endian. 4 = a bound image with no topology row (`crates/core/syscall/src/spawn.rs`, `SPAWN_REFUSED_ACTION_NO_ROW`). 5 = `SYS_SPAWN_EX` without the launch grant. 6 = a streamed image (larger than the exec bounce buffer) whose bytes at load did not hash to the digest it was planned by. 7 = autorun refused to stage (`kernel/src/tasks/loader.rs`): more frames than the Domain's budget, than the allocator forms in one run, or than are free. `detail` is the frames needed, not a digest. 8 = a package installed below its security floor (Kconfig `PKG_SEC_FLOOR_ENFORCE`). 9 = a native image that asks for a dynamic linker (`PT_INTERP`). 10 = a foreign interpreter refusal, with the window count at bytes 8..12. Autorun and the shell write it durably. A ring-3 refusal uses the denial bound on its own budget (summary `action_code` `0xFD`), so a retry loop neither writes per call nor pushes other records out.
pub const SAFETY_EXEC_REFUSED: u8 = 0x0D;

/// A capability the signed topology declares was refused by its minter, so the task started without it. `detail` is the `CapKind` discriminant. Not a kind with no minter. That gap says nothing about this topology. A second server on one endpoint, an exhausted pool, or a target that does not parse is this record.
/// Written durably, and for the same reason `SAFETY_EXEC_REFUSED` is: the
/// consequence shows up later, as an actuation denied or a service that answers nobody. The program never held the capability.
pub const SAFETY_CAP_SEED_REFUSED: u8 = 0x0E;

/// A task was killed because the page allocator was empty on a write to its own copy-on-write page (`action_code` 0) or at the first touch of a page it may use (1). `detail` is the faulting address. `OutOfMemory` from `handle_cow_fault` is the path where the program did nothing wrong. A null dereference, an unmapped address, or a write to a page that is not COW is a program bug.
/// Durable for the reason `SAFETY_EXEC_REFUSED` is: the consequence surfaces
/// later, as a controller that stopped answering.
pub const SAFETY_COW_OOM: u8 = 0x0F;

/// Boot refused to start the first ring-3 program because `azos_robot::motor::set_motor_gate` was not installed. `gate_speed` already returns 0 with no gate (`crates/domains/robot/robot/src/motor.rs`). Boot also refuses to run a user program while that is true. `azos_safety_core::actuation::install()` (`kernel/src/boot/seams.rs`, inside `install_ring3_seams()`) runs before `autorun_task` reaches `exec_user`. The record is for an ordering bug a later change could introduce.
/// `action_code`/`detail` are unused (0): there is exactly one cause, unlike `SAFETY_EXEC_REFUSED`'s three.
pub const SAFETY_ACTUATION_GATE_ABSENT: u8 = 0x10;

/// Durable record of the operator-release nonce floor `safety::verify_operator_release` just advanced to. Not a `SAFETY_ESTOP`
/// variant: `estop_action_latches` filters on `payload[0] ==
/// SAFETY_ESTOP` exactly so the latch replay never has to reason about this
/// record. [`scan_open_log_file_for_boot`] filters this code in the same pass. A `u64` nonce does not fit `detail`. `payload[4..8]` is the low 32 bits (the same offset `detail` uses), `payload[8..12]` the high 32. See [`log_release_nonce_floor_durable`].
pub const SAFETY_RELEASE_NONCE: u8 = 0x11;

/// Fingerprint of the e-stop release key provisioned from the signed topology ([`OperatorPin`]). Every later boot must offer the same key, or a signed change of it (`operator_rotation`). `payload[1..4]` is the sequence of the change that brought it, little-endian, `payload[4..20]` is [`OPERATOR_KEY_FP_BYTES`] bytes of `estop::operator_key_fp`. Written by `estop::operator_key_pin_install` through [`log_operator_key_pin_durable`] on every boot that installs the key, and again into every file a rotation opens ([`KEY_PIN_CARRY`]). Wrap at [`LOG_SERIAL_WRAP`] overwrites the oldest files, so a pin written once would be lost. [`replay_boot`] finds the newest. The carried copy is in the same write as the header, so no file has a header without it.
pub const SAFETY_OPERATOR_KEY: u8 = 0x1D;

/// A recoverable fault of the control task was rolled back (`azos_safety_core::txn`): motors zeroed, task restarted at its entry. `action_code` 0, `detail` the boot's rollback count. Not a latch. The loop runs on.
pub const SAFETY_TXN_ROLLBACK: u8 = 0x1E;

/// Reserved: a task killed because its Domain's limit refused the first touch of a reserved page. Nothing writes it: such a touch is never refused.
pub const SAFETY_MM_QUOTA_FAULT: u8 = 0x1F;

/// A flying drone was asked to land. `action_code` is the cause (`landing::LandCause`, or the `ESTOP_ACTION_*` of the fault, program or companion whose stop is taken once it is down), `detail` what that cause measured. Not a latch: replay does not take one from it.
pub const SAFETY_LANDING: u8 = 0x20;

/// Bytes of a release-key fingerprint: what fits a record's payload after the kind and its three reserved bytes.
pub const OPERATOR_KEY_FP_BYTES: usize = LOG_PAYLOAD_BYTES - 4;

/// The release key a robot obeys, as its records keep it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperatorPin {
    /// `estop::operator_key_fp` of the key.
    pub fp: [u8; OPERATOR_KEY_FP_BYTES],
    /// The change that brought it, 24 bits; 0 for the first key.
    pub sequence: u32,
}

impl OperatorPin {
    fn payload(&self) -> [u8; LOG_PAYLOAD_BYTES] {
        let mut p = [0u8; LOG_PAYLOAD_BYTES];
        p[0] = SAFETY_OPERATOR_KEY;
        p[1..4].copy_from_slice(&self.sequence.to_le_bytes()[..3]);
        p[4..].copy_from_slice(&self.fp);
        p
    }

    fn from_payload(p: &[u8; LOG_PAYLOAD_BYTES]) -> OperatorPin {
        let mut fp = [0u8; OPERATOR_KEY_FP_BYTES];
        fp.copy_from_slice(&p[4..]);
        OperatorPin { fp, sequence: u32::from_le_bytes([p[1], p[2], p[3], 0]) }
    }
}

/// The IMU has been invalid or stale longer than `safety::IMU_INCOHERENT_AFTER_TICKS`. Written once per stretch by `safety::check_common`, not once per tick. `action_code` is 0. `detail` is the elapsed tick count when it latched.
pub const SAFETY_SENSOR_INCOHERENT: u8 = 0x12;

/// A payload command (spray pump, gripper, camera shutter) was refused because the e-stop latch holds. `action_code` is the `PayloadCmd::payload_type` refused. `detail` is 0.
pub const SAFETY_PAYLOAD_REFUSED: u8 = 0x13;

/// Unseeded entropy. Action 1 records a refused ring-3 read with the caller's TID. Action 2 records a degraded boot, with detail 1 for networking off and 0 for allowed.
pub const SAFETY_ENTROPY_UNSEEDED_REFUSED: u8 = 0x14;

/// A ring-3 topology row names a scheduling class this build lacks, so class and priority were not applied. The task keeps its create-time priority. `action_code` 0 = autorun, 1 = `SYS_SPAWN_EX`. `detail` is the TID. Sites 2 (autorun) and 3 (`SYS_SPAWN_EX`): the row was applied but asked for a priority below the ring-3 floor (`RT_PRIORITY_THRESHOLD`, 12) and was raised to it. Site 4: an io_ring `sqpoll` permit refused on a one-hart machine (the poller would share its owner's hart). `detail` is the owner's TID. Site 5: a priority donation to a ring-3 task was raised to the ring-3 floor. The donor was more urgent than ring-3 may run. `detail` is the target's TID, once per target.
pub const SAFETY_TOPO_CLASS_REFUSED: u8 = 0x16;

/// A supervised task was restarted, given up on, or ended under `restart = no` (a kernel host, or a child of the component manager). `action_code` is a `SUP_ACTION_*`. `detail` packs the topology row (high 16, `0xFFFF` for none) and a count (low 16): attempt, spent budget, restarts before, or deaths so far. One code so one driver's supervisor history is one filter.
pub const SAFETY_DRIVER_SUPERVISOR: u8 = 0x17;
/// A successor task was created for a supervised driver that died.
pub const SUP_ACTION_RESTART: u8 = 1;
/// Restart budget spent: everything it held was released, and it stays down.
pub const SUP_ACTION_GAVE_UP: u8 = 2;
/// No successor could be created (task pool full): released and down, as a give-up.
pub const SUP_ACTION_RESPAWN_FAILED: u8 = 3;
/// Ended under `restart = no` (any exit code): released, not restarted. Policy, not a spent budget. Recorded as a give-up is.
pub const SUP_ACTION_NO_RESTART: u8 = 4;
/// A child of the component manager died with its named endpoints held. The restart is `SUP_ACTION_RESTART`. The give-up is `SUP_ACTION_GAVE_UP`.
pub const SUP_ACTION_CHILD_DIED: u8 = 5;

/// The `detail` word of a [`SAFETY_DRIVER_SUPERVISOR`] record.
pub const fn sup_record_detail(row: u16, count: u8) -> u32 {
    (row as u32) << 16 | count as u32
}

/// STOP held through L1 for `ml_link::ABSENT_RECORD_CYCLES` cycles: the ML verdict is missing (never started, dead, or not answering). `action_code` is the cycle's `ml_link::ABSENT_*` outcome. `detail` is the service TID (0: never started). One record per episode, which ends at the next verdict.
pub const SAFETY_ML_ABSENT: u8 = 0x18;

/// rt-motor command watchdog (`crates/domains/robot/safety-core/src/rt_motor.rs`): no command for 500 ms holds SAFE STOP. `action_code` is an `RTWD_ACTION_*`. [`RtWatchdogReports`] records the first SAFE STOP, the first clear, then one [`RTWD_ACTION_REPEATS`] per window that saw more. A quiet window re-arms the first two. At most three records a window.
pub const SAFETY_RT_WATCHDOG: u8 = 0x19;
/// SAFE STOP entered (motors stopped, PID reset). Written durably: a reset often follows. `detail` 0.
pub const RTWD_ACTION_STOP: u8 = 1;
/// SAFE STOP cleared: commands arrive again. `detail` 0.
pub const RTWD_ACTION_CLEAR: u8 = 2;
/// Transitions after the first two. `detail` is [`rtwd_repeats_detail`] (the count, and whether the window ended in SAFE STOP).
pub const RTWD_ACTION_REPEATS: u8 = 3;
/// `detail` bit of an [`RTWD_ACTION_REPEATS`] record: the window ended in SAFE STOP. The low 31 bits are the count.
pub const RTWD_DETAIL_STOPPED: u32 = 1 << 31;

/// The boot did not install the signed capability topology from the volume (Kconfig `TOPOLOGY_SOURCE`, `kernel/src/boot/topology.rs`). Durable, once per boot, before the built-in topology is installed or the boot hart halts. `action_code` is a `TOPO_ACTION_*`. `detail` is `SignedRefusal::code()` for an invalid set (step in bits 28..31, file in 24..27), 0 if missing.
pub const SAFETY_TOPO_SOURCE: u8 = 0x1A;
/// None of the four files on the volume: the built-in topology is installed.
pub const TOPO_ACTION_FALLBACK_MISSING: u8 = 1;
/// The set on the volume was refused: the built-in topology is installed.
pub const TOPO_ACTION_FALLBACK_INVALID: u8 = 2;
/// No set under `TOPOLOGY_SOURCE_SIGNED_REQUIRED`: the boot halts.
pub const TOPO_ACTION_HALT_MISSING: u8 = 3;
/// The set was refused and the policy halts: the boot halts.
pub const TOPO_ACTION_HALT_INVALID: u8 = 4;

/// A refusal through `azos_decision` (Kconfig `DECISION_REFUSALS_DURABLE`): boot deadline, memory admission, the real-time band cap, or `rt::reserve`. Written by [`log_decision_refusal_durable`]. Payload is the decision record, not `action_code`/`detail`. See [`decision_refusal_payload`].
pub const SAFETY_DECISION_REFUSED: u8 = 0x1B;

/// The extension of a [`SAFETY_DECISION_REFUSED`] record (`azos_decision::ProvenanceRecord`): written right after it, only when `image_hash_prefix` or `topology_row_id` is set.
/// Repeats the base's rule, verdict, and subject so a reader can pair them if another record landed between.
pub const SAFETY_DECISION_PROVENANCE: u8 = 0x1C;

// Codes and payload size stay the recorder's. The compact form is also the decoder's.
const _: () = assert!(azos_decision::COMPACT_BASE_CODE == SAFETY_DECISION_REFUSED);
const _: () = assert!(azos_decision::COMPACT_EXT_CODE == SAFETY_DECISION_PROVENANCE);
const _: () = assert!(azos_decision::COMPACT_BYTES == LOG_PAYLOAD_BYTES);
// A receipt (at most `COMPACT_PARTS_MAX` payloads) is admitted one past the ordinary limit, still below the stop's limit.
#[cfg(not(feature = "ring-reserve-canary"))]
const _: () = assert!(
    LOG_QUEUE_CAPACITY - STOP_KEEPS_FREE > ORDINARY_QUEUE_LIMIT + azos_decision::COMPACT_PARTS_MAX
);

/// Serial of the first log file this boot opened, plus one (0: none opened yet). Receipts carry it as `session_id`, naming the boot and its first `/LOG` file after a reset.
static BOOT_SESSION: AtomicU32 = AtomicU32::new(0);

static DECISION_LOST: [AtomicU32; azos_decision::RULES.len()] =
    [const { AtomicU32::new(0) }; azos_decision::RULES.len()];
/// `LIMITED_BY_WINDOW` reports the recorder could not take, by denial kind. Own slots, written again whole. The report is about the bound, not a rule.
static DECISION_LOST_WINDOW: [AtomicU32; 256] = [const { AtomicU32::new(0) }; 256];
/// Some slot of [`DECISION_LOST`] or [`DECISION_LOST_WINDOW`] is not 0.
static DECISION_LOST_ANY: AtomicBool = AtomicBool::new(false);
static DECISION_LOST_TOTAL: AtomicU32 = AtomicU32::new(0);

/// Record a refusal and push it to disk: `azos_decision`'s durable sink (`set_durable_sink`, installed by the kernel). Payloads of `p.to_compact()` (`azos_decision::prov`: receipt id, boot, clock, row, image), queued as one unit, all or none. A safety rule (`Rule::is_safety`) is [`Admit::Refusal`]. Any other is ordinary. A real-time caller, and one that may not block, does not flush. The record waits for the flusher. Only a queue past its limit drops it, and that is the `Err`. Any other caller flushes itself.
/// (`LOG_SAFETY_COUNT` is the e-stop path's). Does not count as a safety violation.
pub fn log_decision_provenance_durable(p: &azos_decision::ProvenanceRecord) -> Result<usize, LogStorageError> {
    push_decision_receipt(p)?;
    logger_flush()
}

/// Queueing half of [`log_decision_provenance_durable`]. `Err` only when the recorder took none of the receipt.
fn push_decision_receipt(p: &azos_decision::ProvenanceRecord) -> Result<Option<u64>, LogStorageError> {
    let mut p = *p;
    if p.session_id == 0 {
        p.session_id = BOOT_SESSION.load(Ordering::Relaxed) as u64;
    }
    let admit = if p.is_safety() && !cfg!(feature = "decision-refusal-ordinary-canary") { Admit::Refusal } else { Admit::Ordinary };
    push_durable_group(azos_decision::Compact::as_slice(&p.to_compact()), admit)
}

/// [`log_decision_provenance_durable`] for a refusal with no provenance beyond its rule, verdict, subject, and numbers.
pub fn log_decision_refusal_durable(
    rule: u8, verdict: u8, subject: u32, n: [u64; 3],
) -> Result<usize, LogStorageError> {
    log_decision_provenance_durable(&azos_decision::ProvenanceRecord::new(rule, verdict, subject, n))
}

/// [`log_decision_provenance_durable`] as `azos_decision`'s sink. The caller already has the refusal. What the recorder cannot take is counted by rule ([`DECISION_LOST`]).
/// The next refusal taken, or the flusher's next pass, writes `Rule::RefusalLimited` naming the rule and the count ([`report_lost_refusals`]). The canary `decision-sink-drop-silent` keeps the drop and the report out.
pub fn decision_refusal_sink(p: &azos_decision::ProvenanceRecord) {
    if push_decision_receipt(p).is_ok() {
        // Flush is best effort. The receipt is already queued.
        let _ = logger_flush();
        if DECISION_LOST_ANY.load(Ordering::Relaxed) {
            report_lost_refusals();
        }
        return;
    }
    if cfg!(feature = "decision-sink-drop-silent") {
        return;
    }
    // A failed report returns its count to the rule. Those losses are already in the total.
    let miscount = cfg!(feature = "decision-report-loss-miscount-canary");
    if p.is_window_report() && !miscount {
        DECISION_LOST_WINDOW[p.subject as u8 as usize].fetch_add(p.n[1].min(u32::MAX as u64) as u32, Ordering::Relaxed);
        DECISION_LOST_ANY.store(true, Ordering::Release);
        return;
    }
    let report = p.is_recorder_loss_report();
    let (rule, n) = if report { (p.n[0] as usize, p.n[1].min(u32::MAX as u64) as u32) } else { (p.rule as usize, 1) };
    if !report || miscount {
        DECISION_LOST_TOTAL.fetch_add(n, Ordering::Relaxed);
    }
    if rule < DECISION_LOST.len() {
        DECISION_LOST[rule].fetch_add(n, Ordering::Relaxed);
        DECISION_LOST_ANY.store(true, Ordering::Release);
    }
}

/// One `Rule::RefusalLimited` record per rule with a count (`n = [rule, count, LIMITED_BY_RECORDER]`). A report the recorder cannot take returns its count to that rule's slot.
fn report_lost_refusals() {
    if !DECISION_LOST_ANY.swap(false, Ordering::AcqRel) {
        return;
    }
    for (rule, slot) in DECISION_LOST.iter().enumerate() {
        // A lost `RefusalLimited` report is not written again. Its subject is the report, and the journal holds it.
        let n = slot.swap(0, Ordering::AcqRel);
        if n != 0 && rule != azos_decision::Rule::RefusalLimited as usize {
            azos_decision::report_recorder_loss(rule as u8, n);
        }
    }
    for (kind, slot) in DECISION_LOST_WINDOW.iter().enumerate() {
        let n = slot.swap(0, Ordering::AcqRel);
        if n != 0 {
            azos_decision::report_window_suppressed(kind as u8, n);
        }
    }
}

/// Host suites: forget the refusals the recorder could not take, so a test counts only its own.
#[cfg(test)]
pub fn decision_lost_reset_for_test() {
    for slot in DECISION_LOST.iter() {
        slot.store(0, Ordering::Relaxed);
    }
    for slot in DECISION_LOST_WINDOW.iter() {
        slot.store(0, Ordering::Relaxed);
    }
    DECISION_LOST_ANY.store(false, Ordering::Release);
    DECISION_LOST_TOTAL.store(0, Ordering::Relaxed);
}

/// Window reports the recorder could not take for denial kind `kind`, not yet written again.
pub fn decision_lost_window(kind: u8) -> u32 {
    DECISION_LOST_WINDOW[kind as usize].load(Ordering::Relaxed)
}

/// Refusals the recorder could not take, by rule, not yet reported.
pub fn decision_lost(rule: u8) -> u32 {
    DECISION_LOST.get(rule as usize).map_or(0, |s| s.load(Ordering::Relaxed))
}

/// Refusals the recorder could not take since boot, reported or not.
pub fn decision_lost_total() -> u32 {
    DECISION_LOST_TOTAL.load(Ordering::Relaxed)
}

pub const fn rtwd_repeats_detail(repeats: u32, stopped: bool) -> u32 {
    let n = if repeats > !RTWD_DETAIL_STOPPED { !RTWD_DETAIL_STOPPED } else { repeats };
    n | if stopped { RTWD_DETAIL_STOPPED } else { 0 }
}

/// `(repeats, stopped)` back out of an [`RTWD_ACTION_REPEATS`] `detail`.
pub const fn rtwd_repeats_from_detail(detail: u32) -> (u32, bool) {
    (detail & !RTWD_DETAIL_STOPPED, detail & RTWD_DETAIL_STOPPED != 0)
}

/// Which motor-watchdog transitions get a console line and a
/// [`SAFETY_RT_WATCHDOG`] record. No clock and no I/O: the caller passes the time.
pub struct RtWatchdogReports {
    window_ticks: u64,
    window_start: u64,
    stop_shown: bool,
    clear_shown: bool,
    repeats: u32,
}

impl RtWatchdogReports {
    pub const fn new(now: u64, window_ticks: u64) -> Self {
        Self { window_ticks, window_start: now, stop_shown: false, clear_shown: false, repeats: 0 }
    }

    /// SAFE STOP entered: `Some((action, detail))` to print and record, `None` when it is a repeat (counted).
    pub fn stop(&mut self) -> Option<(u8, u32)> {
        if self.stop_shown {
            self.repeats = self.repeats.saturating_add(1);
            None
        } else {
            self.stop_shown = true;
            Some((RTWD_ACTION_STOP, 0))
        }
    }

    pub fn clear(&mut self) -> Option<(u8, u32)> {
        if self.clear_shown {
            self.repeats = self.repeats.saturating_add(1);
            None
        } else {
            self.clear_shown = true;
            Some((RTWD_ACTION_CLEAR, 0))
        }
    }

    /// At the end of a window: the repeats record if any, or re-arm the first-transition reports.
    pub fn tick(&mut self, now: u64, safe_mode: bool) -> Option<(u8, u32)> {
        if now.wrapping_sub(self.window_start) < self.window_ticks {
            return None;
        }
        self.window_start = now;
        if self.repeats > 0 {
            let detail = rtwd_repeats_detail(self.repeats, safe_mode);
            self.repeats = 0;
            Some((RTWD_ACTION_REPEATS, detail))
        } else {
            self.stop_shown = false;
            self.clear_shown = false;
            None
        }
    }
}

/// What a `PKT_SEMANTIC_LEVEL` should record: `Some((violation, action, detail))` for [`log_safety_violation`], or `None`. Pure, no I/O. Shared by the network link and the UART bridge. `effective` is the level entered (`degrade_level_set` clamps an out-of-range index to CONTAINED), not the wire byte. `detail` is `previous`, sampled before the store. A malformed packet is recorded even when the level does not change. A well-formed resend of the level already in force writes nothing.
pub const fn semantic_level_record(
    malformed: bool,
    effective: u8,
    previous: u8,
) -> Option<(u8, u8, u32)> {
    if malformed {
        Some((SAFETY_SEMANTIC_MALFORMED, effective, previous as u32))
    } else if effective != previous {
        Some((SAFETY_SEMANTIC_LEVEL, effective, previous as u32))
    } else {
        None
    }
}

/// Size of a log record on disk (bytes).
pub const LOG_RECORD_SIZE: usize = 32;
/// Payload bytes per record (after fixed 12-byte header).
pub const LOG_PAYLOAD_BYTES: usize = 20;

/// One log event. On the wire: `[ts u64 LE] [kind u8] [flags u8] [_pad u16] [payload 20B]`.
#[derive(Clone, Copy)]
pub struct LogRecord {
    pub ts:      u64,
    pub kind:    u8,
    pub flags:   u8,
    pub payload: [u8; LOG_PAYLOAD_BYTES],
}

impl LogRecord {
    pub const fn zeroed() -> Self {
        Self { ts: 0, kind: 0, flags: 0, payload: [0; LOG_PAYLOAD_BYTES] }
    }

    pub fn encode(&self, out: &mut [u8; LOG_RECORD_SIZE]) {
        out[0..8].copy_from_slice(&self.ts.to_le_bytes());
        out[8]  = self.kind;
        out[9]  = self.flags;
        out[10] = 0;
        out[11] = 0;
        out[12..32].copy_from_slice(&self.payload);
    }

    pub fn decode(buf: &[u8; LOG_RECORD_SIZE]) -> Self {
        let mut ts = [0u8; 8];
        ts.copy_from_slice(&buf[0..8]);
        let mut payload = [0u8; LOG_PAYLOAD_BYTES];
        payload.copy_from_slice(&buf[12..32]);
        Self { ts: u64::from_le_bytes(ts), kind: buf[8], flags: buf[9], payload }
    }
}

/// Records one CPU's queue holds before the flusher writes them (Kconfig `LOG_QUEUE_ENTRIES`, a power of two).
pub const LOG_QUEUE_CAPACITY: usize = azos_limits::LOG_QUEUE_ENTRIES as usize;
const _: () = assert!(LOG_QUEUE_CAPACITY.is_power_of_two() && LOG_QUEUE_CAPACITY >= 2);

/// Queues (Kconfig `LOG_QUEUES`, at most `NR_CPUS`): a CPU past them shares the queue of its number modulo this.
pub const LOG_QUEUES: usize = {
    let (q, cpus) = (azos_limits::LOG_QUEUES as usize, azos_limits::NR_CPUS as usize);
    if q < cpus { q } else { cpus }
};
const _: () = assert!(LOG_QUEUES >= 1 && LOG_QUEUES <= 64);

#[derive(Clone, Copy)]
struct Queued {
    seq: u64,
    rec: LogRecord,
}

impl Queued {
    const EMPTY: Queued = Queued { seq: 0, rec: LogRecord::zeroed() };
}

type DurableQueue = azos_rings::Queue<Queued, LOG_QUEUE_CAPACITY>;

static QUEUES: [DurableQueue; LOG_QUEUES] =
    [const { azos_rings::Queue::new(azos_rings::Full::Backpressure) }; LOG_QUEUES];

/// Next push number. Every number below it was pushed, is being published, or is a hole. Every CPU takes it.
static NEXT_SEQ: azos_rings::Pad<AtomicU64> = azos_rings::Pad(AtomicU64::new(0));

/// Records in RAM: pushed, and not yet covered by an `Ok` fsync (queued, or with the flusher).
static HELD: azos_rings::Pad<AtomicU64> = azos_rings::Pad(AtomicU64::new(0));

#[derive(Clone, Copy, PartialEq, Eq)]
enum Admit {
    /// Admitted while fewer than [`ORDINARY_QUEUE_LIMIT`] are queued, else lost and counted.
    Ordinary,
    /// A latching or releasing `SAFETY_ESTOP`, the release nonce floor, or the release-key pin. Any free slot, reserve included.
    Safety,
    /// A write-ahead effect. Refused at [`ORDINARY_QUEUE_LIMIT`].
    Commit,
    /// An effect toward a device's safe state. May use the reserve down to the last [`STOP_KEEPS_FREE`]. Past that, lost and counted.
    Stop,
    /// A safety-relevant refusal (`azos_decision::Rule::is_safety`: effect gate, a safe state held, a safety line, a refused e-stop clear). Same band as a stop, down to the last [`STOP_KEEPS_FREE`], so a caller that cannot flush still finds room, and a flood cannot take the latching e-stop's slots.
    Refusal,
}

/// Slots only a safety record may use (Kconfig `LOG_QUEUE_SAFETY_RESERVE`): a latching or releasing `SAFETY_ESTOP`, the
/// boot-replay restore, the release nonce floor, the key pin. Nothing else queues there, so one still fits when every other record is queued.
pub const QUEUE_SAFETY_RESERVE: usize = azos_limits::LOG_QUEUE_SAFETY_RESERVE as usize;
const _: () = assert!(QUEUE_SAFETY_RESERVE >= 1 && QUEUE_SAFETY_RESERVE <= LOG_QUEUE_CAPACITY / 2);
/// Ordinary and effect records stop here: capacity minus the reserve.
/// (Canary `ring-reserve-canary`, host suites only: the reserve is open to everyone, so a full queue has no slot for a safety record.)
#[cfg(not(feature = "ring-reserve-canary"))]
pub const ORDINARY_QUEUE_LIMIT: usize = LOG_QUEUE_CAPACITY - QUEUE_SAFETY_RESERVE;
#[cfg(feature = "ring-reserve-canary")]
pub const ORDINARY_QUEUE_LIMIT: usize = LOG_QUEUE_CAPACITY;
/// Reserve slots a stop leaves for a real safety record (half). A stop loop cannot fill the latching e-stop's slots.
#[cfg(not(feature = "ring-reserve-canary"))]
pub const STOP_KEEPS_FREE: usize = QUEUE_SAFETY_RESERVE / 2;
#[cfg(feature = "ring-reserve-canary")]
pub const STOP_KEEPS_FREE: usize = 0;

impl Admit {
    const fn limit(self) -> usize {
        match self {
            Admit::Safety => LOG_QUEUE_CAPACITY,
            Admit::Stop => LOG_QUEUE_CAPACITY - STOP_KEEPS_FREE,
            // Canary `refusal-shares-stop-band-canary`: the stop's limit.
            Admit::Refusal if cfg!(feature = "refusal-shares-stop-band-canary") => LOG_QUEUE_CAPACITY - STOP_KEEPS_FREE,
            Admit::Refusal => ORDINARY_QUEUE_LIMIT + azos_decision::COMPACT_PARTS_MAX,
            Admit::Ordinary | Admit::Commit => ORDINARY_QUEUE_LIMIT,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Refused {
    /// Queue `queue` holds `queued` records, the record's [`Admit::limit`]. A record that spills found every queue full.
    Full { queue: usize, queued: usize },
    /// Other CPUs held the writer handles for as long as this class waits ([`BUSY_ROUNDS`]).
    Busy,
}

#[derive(Clone, Copy)]
struct Pushed {
    seq: u64,
    queued: usize,
}

enum Into {
    Pushed(Pushed),
    Full(usize),
    Busy,
}

/// Rounds a safety, stop, or effect record waits for a writer handle (an ordinary record waits two), and 50 us, whichever ends first. The bound is for a holder that never lets go.
const BUSY_ROUNDS: usize = 1 << 12;
const BUSY_WAIT_TICKS: u64 = azos_time::TIMER_FREQ / 20_000;

fn home_queue() -> usize {
    #[cfg(test)]
    if let Some(cpu) = CPU_FOR_TEST.with(|c| c.get()) {
        return cpu % LOG_QUEUES;
    }
    // percpu-hint: placement under the caller's interrupt mask. The writer handle, not the CPU number, keeps one producer per queue.
    azos_console::klog::cpu_tag() as usize % LOG_QUEUES
}

/// Runtime canary `log-queue-full-drops` (the kernel arms it at boot) and the
/// host `durable-full-canary`: a full queue answers as if it took the record, and keeps nothing.
static LOG_CANARY_FULL_DROPS: AtomicBool = AtomicBool::new(false);

/// Arm `canary=log-queue-full-drops` (boot, once).
pub fn logger_canary_full_drops() {
    LOG_CANARY_FULL_DROPS.store(true, Ordering::Relaxed);
}

/// Set from before a producer takes its number until the record is published. The flusher waits only while a producer is between the two. Each CPU stores its own.
static WRITING: [azos_rings::Pad<AtomicBool>; LOG_QUEUES] =
    [const { azos_rings::Pad(AtomicBool::new(false)) }; LOG_QUEUES];

static LOG_BUSY: AtomicU32 = AtomicU32::new(0);
static LOG_BUSY_WAITS: AtomicU64 = AtomicU64::new(0);

/// Push one record. Never blocks, takes no lock, evicts nothing. A safety record or a stop whose queue is full spills to the next queue with room. A busy writer is not a full queue. Safety, stop, and effect keep trying for [`BUSY_ROUNDS`].
fn queue_push(rec: &LogRecord, admit: Admit) -> Result<Pushed, Refused> {
    queue_push_n(core::slice::from_ref(rec), admit)
}

/// [`queue_push`] for records that land together: one queue takes all or none. Other CPUs may take numbers in between, so a reader pairs them by their own key. `Pushed::seq` is the last number.
fn queue_push_n(recs: &[LogRecord], admit: Admit) -> Result<Pushed, Refused> {
    // Interrupts off: this CPU cannot grow a second writer mid-push, and the producer is not migrated between the two.
    let _irq = azos_sync::scope::IrqOff::new();
    let home = home_queue();
    let spill = matches!(admit, Admit::Safety | Admit::Stop | Admit::Refusal) && !cfg!(feature = "durable-spill-canary");
    let rounds = if admit == Admit::Ordinary || cfg!(feature = "durable-busy-canary") { 2 } else { BUSY_ROUNDS };
    let all = if LOG_QUEUES == 64 { u64::MAX } else { (1u64 << LOG_QUEUES) - 1 };
    let mut full = 0u64;
    let mut home_queued = 0;
    let start = busy_clock();
    for round in 0..rounds {
        let _ = round;
        let mut busy = false;
        for i in 0..LOG_QUEUES {
            let at = (home + i) % LOG_QUEUES;
            if full & 1 << at != 0 {
                continue;
            }
            match push_into(at, recs, admit) {
                Into::Pushed(p) => return Ok(p),
                Into::Busy => busy = true,
                // Only the home queue refuses, unless the record spills. A queue reached because home was busy does not.
                Into::Full(queued) if !spill && (at == home || cfg!(feature = "durable-full-mask-canary")) => {
                    return Err(Refused::Full { queue: at, queued });
                }
                Into::Full(queued) => {
                    #[cfg(test)]
                    if let Some(f) = FULL_HOOK.take() {
                        f(at);
                    }
                    if !cfg!(feature = "durable-full-mask-canary") {
                        full |= 1 << at;
                    }
                    if at == home {
                        home_queued = queued;
                    }
                }
            }
        }
        if full == all || (cfg!(feature = "durable-full-mask-canary") && !busy) {
            return Err(Refused::Full { queue: home, queued: home_queued });
        }
        #[cfg(test)]
        if let Some(f) = BUSY_HOOK.get() {
            f(round);
        }
        if busy_clock().wrapping_sub(start) > BUSY_WAIT_TICKS {
            break;
        }
        LOG_BUSY_WAITS.fetch_add(1, Ordering::Relaxed);
        core::hint::spin_loop();
    }
    Err(Refused::Busy)
}

/// Does a full queue refuse the record (the canaries make it answer as if it took it)?
// REQ: SC-REC-001 SC-REC-002
fn full_refuses() -> bool {
    !cfg!(feature = "durable-full-canary") && !LOG_CANARY_FULL_DROPS.load(Ordering::Relaxed)
}

/// What [`commit_effect_record`] would find in this CPU's queue, without pushing. Same limit, same answer when full.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EffectRoom {
    /// The logger is off: a safe or reversible effect goes ahead unrecorded.
    Inactive,
    Room,
    /// The queue holds `queued` records, its limit for an effect.
    Full { queue: u32, queued: u32 },
}

/// Room an effect's record would find. A busy writer reads as room. The answer is for the moment it looks.
pub fn effect_room() -> EffectRoom {
    if !LOG_ACTIVE.load(Ordering::Acquire) {
        return EffectRoom::Inactive;
    }
    let _irq = azos_sync::scope::IrqOff::new();
    let at = home_queue();
    let queued = QUEUES[at].len();
    if queued >= Admit::Commit.limit() && full_refuses() {
        return EffectRoom::Full { queue: at as u32, queued: queued as u32 };
    }
    EffectRoom::Room
}

fn push_into(at: usize, recs: &[LogRecord], admit: Admit) -> Into {
    let q = &QUEUES[at];
    let Some(mut w) = q.producer() else { return Into::Busy };
    // The consumer only pops, so the room seen here does not shrink.
    let queued = q.len();
    if queued + recs.len() > admit.limit() {
        if full_refuses() {
            return Into::Full(queued);
        }
        // Canary: the full queue takes a number, keeps nothing, and answers as if it had the record.
        return Into::Pushed(Pushed { seq: NEXT_SEQ.0.fetch_add(recs.len() as u64, Ordering::SeqCst), queued });
    }
    WRITING[at].0.store(true, Ordering::SeqCst);
    let mut last = 0;
    let mut pushed = 0;
    for rec in recs {
        let seq = NEXT_SEQ.0.fetch_add(1, Ordering::SeqCst);
        #[cfg(test)]
        if let Some(f) = PUSH_GAP_HOOK.take() {
            f();
        }
        HELD.0.fetch_add(1, Ordering::AcqRel);
        if matches!(w.push(Queued { seq, rec: *rec }), azos_rings::Push::Pushed) {
            pushed += 1;
            last = seq;
        } else {
            // Not reached: room was checked with the only writer held. The number is a hole the flusher steps over.
            HELD.0.fetch_sub(1, Ordering::AcqRel);
        }
    }
    WRITING[at].0.store(false, Ordering::SeqCst);
    if pushed > 0 {
        return Into::Pushed(Pushed { seq: last, queued: queued + pushed });
    }
    Into::Full(queued)
}

/// At the flush watermark, wake the flusher. A context that may not block (the wake takes scheduler locks) leaves the request for the next pass.
fn nudge_flusher(queued: usize) {
    if queued < LOG_FLUSH_WATERMARK || cfg!(feature = "durable-nowake-canary") {
        return;
    }
    if azos_sync::preempt::may_block() {
        logger_request_flush();
    } else {
        FLUSH_REQ.fetch_add(1, Ordering::SeqCst);
    }
}

fn ring_len() -> usize {
    HELD.0.load(Ordering::Acquire) as usize
}

static LOG_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Session serial. Not persisted. A reboot starts it at 0. The kernel stores [`replay_boot`]'s `next_serial` with [`logger_seed_next_serial`] before [`logger_init`]. Skipping the seed opens serial 0 with TRUNCATE, silently. Calling the seed is the caller's job, as with `logger_set_storage`.
static LOG_SERIAL: AtomicU32 = AtomicU32::new(0);

/// Release-key fingerprint every file must carry. Set when a boot installs the key, cleared by [`logger_shutdown`]. A rotation writes it in the header ([`write_file_header`]), so wrap, which overwrites the oldest file, cannot take the only copy. `SpinLock` of a small copy.
static KEY_PIN_CARRY: SpinLock<Option<OperatorPin>> = SpinLock::new(None);
/// The e-stop latch as of the newest `SAFETY_ESTOP` logged: 0 released,
/// [`LATCH_SET`] or'd with the action. Written into every file a rotation opens.
static LATCH_CARRY: AtomicU32 = AtomicU32::new(0);
const LATCH_SET: u32 = 0x100;
/// The highest release nonce durably recorded, carried like [`LATCH_CARRY`].
static NONCE_CARRY: AtomicU64 = AtomicU64::new(0);

/// The one consumer: the open file, and records taken off the queues that the medium has not taken. Held for the whole flush (writes plus `fsync`). That serialises flushers and keeps a single consumer. A [`Claim`](azos_sync::claim::Claim), not a `Mutex`: no mutex across device I/O. The exchange mutex is held only to take and give it. No real-time task takes it. An RT [`logger_flush`] wakes the flusher. A waiter sleeps. Task context only. `azos_sync::claim::held_by` counts the owner for panic.
static LOG_FILE: azos_sync::claim::Claim<Flush> = azos_sync::claim::Claim::new(Flush::EMPTY);

struct Flush {
    /// The open file (`None` if not yet opened or rotation in progress).
    file: Option<OpenLogFile>,
    /// A record taken off each queue that is not the next to stage yet.
    fronts: [Option<Queued>; LOG_QUEUES],
    next: u64,
    /// Taken off the queues, in order, and not yet covered by an `Ok` fsync. A short write, a failed sync, or a cut keeps them for the next pass.
    staged: [Queued; LOG_FLUSH_BATCH_MAX],
    staged_n: usize,
    /// The first this many staged records are whole in the open file.
    taken: usize,
    /// The last fsync of the batch failed and the batch was not written again.
    sync_failed: bool,
    /// Lowest number stepped over while its producer was still writing. `DURABLE_POS` stays below it until it is written.
    stalled: Option<u64>,
    /// The serial the wrap notice was already queued for, so retries of one open do not repeat it.
    wrap_noted: Option<u32>,
    /// `LOG_DROPPED` when the first failed open of this run happened.
    dropped_at_open_fail: u32,
    /// The stop state last written, and the sequence number of that write.
    stop_state: Option<StopState>,
    state_seq: u32,
    /// With an anchor: what the index vouches for of it.
    vouch: Option<Vouch>,
}

impl Flush {
    const EMPTY: Flush = Flush {
        file: None,
        fronts: [None; LOG_QUEUES],
        next: 0,
        staged: [Queued::EMPTY; LOG_FLUSH_BATCH_MAX],
        staged_n: 0,
        taken: 0,
        sync_failed: false,
        stalled: None,
        wrap_noted: None,
        dropped_at_open_fail: 0,
        stop_state: None,
        state_seq: 0,
        vouch: None,
    };
}

// A real-time `logger_flush` bumps `FLUSH_REQ` and wakes the flusher (`LOG_FLUSHER_PRIORITY`, outside the RT band), which writes every queue in push order and runs `defer_io`. The caller returns at once. An RT record is durable once the flusher has run one flush after the request (a share from `RT_BAND_*`, plus one flush), not at the watermark. A non-RT caller's `Ok` still means the fsync confirmed.

static FLUSH_REQ: AtomicU32 = AtomicU32::new(0);

// The next boot starts latched only if the latching `SAFETY_ESTOP`
// reached the medium. Durable means a flush whose fsync covered that number. Until then the record is in RAM, never evicted.

/// Number + 1 of the newest latching `SAFETY_ESTOP` not yet known durable. 0: none pending.
static LATCH_PENDING: AtomicU64 = AtomicU64::new(0);
static LATCH_PENDING_ACTION: AtomicU32 = AtomicU32::new(0);
/// Records numbered below this were written AND covered by an `Ok` fsync.
static DURABLE_POS: AtomicU64 = AtomicU64::new(0);
/// Number + 1 of the newest record a `*_durable` call pushed ([`push_durable`]). Records below it are durable once [`DURABLE_POS`] reaches it.
static DURABLE_WANT: AtomicU64 = AtomicU64::new(0);

/// A `*_durable` record (e-stop, release-nonce floor, decision refusal) still waiting: queued or written, not yet covered by an `Ok` fsync. Condition for the block layer's real-time class (Kconfig `BLK_IOSCHED_RT_DEADLINE`), with [`rt_request_class_now`]. A failed fsync leaves this true until a later fsync covers the record.
pub fn durable_record_pending() -> bool {
    LOG_ACTIVE.load(Ordering::Acquire)
        && (DURABLE_WANT.load(Ordering::Acquire) > DURABLE_POS.load(Ordering::Acquire) || stop_state_pending())
}

/// Task inside [`logger_flush_locked`], else 0. That task's block requests carry the records.
static FLUSHING_TID: AtomicU32 = AtomicU32::new(0);

struct FlushingHere(u32);

impl FlushingHere {
    fn enter() -> Self {
        let tid = azos_sync::waitqueue::caller_tid();
        FLUSHING_TID.store(tid, Ordering::Release);
        FlushingHere(tid)
    }
}

impl Drop for FlushingHere {
    fn drop(&mut self) {
        // Cleared only if still ours. A flush that rotated let go of the claim before it finished.
        let _ = FLUSHING_TID.compare_exchange(self.0, 0, Ordering::AcqRel, Ordering::Relaxed);
    }
}

/// True when this task is inside a flush and a `*_durable` record still waits ([`durable_record_pending`]). The block layer asks at every submit (`azos_drv_block::queue::set_rt_class_source`): those writes and the fsync go first and may take the reserved slot. The same task's later requests are ordinary. A real-time task still does no block I/O.
pub fn rt_request_class_now() -> bool {
    let tid = azos_sync::waitqueue::caller_tid();
    tid != 0 && FLUSHING_TID.load(Ordering::Acquire) == tid && durable_record_pending()
}
static LATCH_DURABLE: AtomicU32 = AtomicU32::new(0);
static LATCH_LOST: AtomicU32 = AtomicU32::new(0);

/// Runtime gate canary `log-latch-defer` (`canary=log-latch-defer`, armed by the kernel at boot): a pending latch holds every flush back.
/// The durable write is deferred past a kill: no marker, and the next boot starts released. `safety: kill switch (gpio)` and `safety: latch survives reboot` must both go red.
static LOG_CANARY_LATCH_DEFER: AtomicBool = AtomicBool::new(false);

/// Arm `canary=log-latch-defer` (boot, once).
pub fn logger_canary_latch_defer() {
    LOG_CANARY_LATCH_DEFER.store(true, Ordering::Relaxed);
}

/// `(announced durable, lost, pending)` latching records: diagnostics.
pub fn logger_latch_stats() -> (u32, u32, bool) {
    (
        LATCH_DURABLE.load(Ordering::Relaxed),
        LATCH_LOST.load(Ordering::Relaxed),
        LATCH_PENDING.load(Ordering::Acquire) != 0,
    )
}

/// If an `Ok` fsync covered the pending latch, clear it and print the durable marker. The row keys on that line.
fn announce_latch_durable() {
    let pend = LATCH_PENDING.load(Ordering::Acquire);
    if pend == 0 || DURABLE_POS.load(Ordering::Acquire) < pend || stop_state_pending() {
        return;
    }
    if LATCH_PENDING.compare_exchange(pend, 0, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
        LATCH_DURABLE.fetch_add(1, Ordering::Relaxed);
        azos_records::kwarn!(
            "[SAFETY] ESTOP record durable (action {}): fsync confirmed",
            LATCH_PENDING_ACTION.load(Ordering::Relaxed),
        );
    }
}
static FLUSH_DONE: AtomicU32 = AtomicU32::new(0);
static FLUSH_WQ: WaitQueue = WaitQueue::new();

/// Deferred I/O jobs posted by RT tasks (one-shot `fn()`s the flusher runs). Slots claimed with a CAS from 0; a full table refuses the job.
static DEFERRED_IO: [AtomicFn<fn()>; LOG_FLUSHER_JOBS] = [const { AtomicFn::new() }; LOG_FLUSHER_JOBS];
/// Kconfig `LOG_FLUSHER_JOBS`: deferred I/O job slots.
pub const LOG_FLUSHER_JOBS: usize = azos_limits::LOG_FLUSHER_JOBS as usize;

azos_common::ro_hook! {
    /// "Is the caller real-time?" (base priority in the RT band). Unset on the host and before the scheduler exists: every caller flushes itself.
    static RT_CALLER_FN: fn() -> bool;
}

pub fn logger_set_rt_probe(f: fn() -> bool) {
    RT_CALLER_FN.set(f);
}

/// Has the kernel registered the RT-caller probe? Without it every RT [`logger_flush`] flushes itself.
pub fn logger_rt_probe_installed() -> bool {
    RT_CALLER_FN.is_set()
}

fn rt_caller() -> bool {
    if cfg!(feature = "rt-flush-canary") {
        return false;
    }
    match RT_CALLER_FN.get() {
        Some(f) => f(),
        None => false,
    }
}

/// Runtime canary `log-atomic-flush`: a caller that may not block flushes itself again, the sleep under a SpinLock this rule prevents.
static LOG_CANARY_ATOMIC_FLUSH: AtomicBool = AtomicBool::new(false);

/// Arm or disarm the runtime canary `log-atomic-flush`.
pub fn logger_canary_atomic_flush(armed: bool) {
    LOG_CANARY_ATOMIC_FLUSH.store(armed, Ordering::Relaxed);
}

/// A task holding a SpinLock or with interrupts masked. A boot path is no task (`WaitQueue::wait_if_for` does not sleep), so it writes its own record.
fn atomic_caller() -> bool {
    !matches!(azos_sync::waitqueue::caller_tid(), 0 | u32::MAX)
        && !azos_sync::preempt::may_block()
        && !LOG_CANARY_ATOMIC_FLUSH.load(Ordering::Relaxed)
}

/// `orderly-drain-smoke`: a flusher pass leaves the queues alone until [`logger_drain`].
static LOG_FLUSHER_HELD: AtomicBool = AtomicBool::new(false);

pub fn logger_hold_flusher() {
    LOG_FLUSHER_HELD.store(true, Ordering::Release);
}

/// Hand durable records still owed to the flusher and wait, `pause` between looks, until `expired`. `false`: some are still owed. The caller may be real-time, so a stuck medium must not hold it past `expired`.
pub fn logger_drain(expired: &dyn Fn() -> bool, pause: &dyn Fn()) -> bool {
    LOG_FLUSHER_HELD.store(false, Ordering::Release);
    let mut queued = publish_interp_refusals(true);
    logger_request_flush();
    while (!queued || durable_record_pending()) && !expired() {
        pause();
        if !queued {
            queued = publish_interp_refusals(true);
            logger_request_flush();
        }
    }
    queued && !durable_record_pending()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlushBy {
    Caller,
    /// A real-time task: woken at once.
    FlusherNow,
    /// May not block: no wake, because the wake takes scheduler locks. The watchdog's request runs the pass within its ~500 ms cadence.
    FlusherNextPass,
}

fn flush_by() -> FlushBy {
    if atomic_caller() {
        FlushBy::FlusherNextPass
    } else if rt_caller() {
        FlushBy::FlusherNow
    } else {
        FlushBy::Caller
    }
}

/// Ask the flusher for a flush. Never blocks: an atomic add and a wake.
pub fn logger_request_flush() {
    FLUSH_REQ.fetch_add(1, Ordering::SeqCst);
    FLUSH_WQ.wake_all();
}

/// Run `job` (block I/O a real-time task must not do, such as the OTA boot-good mark) on the flusher after the next flush. `false` when every slot is taken. Never blocks.
pub fn logger_defer_io(job: fn()) -> bool {
    for slot in DEFERRED_IO.iter() {
        if slot.install(job) == Install::Stored {
            logger_request_flush();
            return true;
        }
    }
    false
}

azos_common::ro_hook! {
    /// Run at the end of every pass (unset: none). Lockdep's printer (Kconfig `LOCKDEP=y` outside ktest), read only when `lockdep::DRAIN_IN_LOG`.
    static PASS_HOOK: fn();
}

/// Run `f` at the end of every flusher pass (task context, no lock held). The periodic request makes that about twice a second.
pub fn logger_set_pass_hook(f: fn()) {
    PASS_HOOK.set(f);
}

/// Flusher task: sleep until a request, flush, run deferred jobs. Spawned at `LOG_FLUSHER_PRIORITY`.
pub fn logger_flusher_task(_: usize) {
    loop {
        let seen = logger_flusher_pass();
        // `wait_if`, not `wait_if_for`: the wake cannot be lost. `seen` was read before the pass, and the check runs under the queue lock after this task is listed. A request during the pass either keeps it awake or finds it listed. A slice would keep an idle machine awake.
        FLUSH_WQ.wait_if(|| FLUSH_REQ.load(Ordering::SeqCst) == seen);
    }
}

/// One flusher pass. Returns the request count read before the pass. Every request up to it is served.
pub fn logger_flusher_pass() -> u32 {
    let seen = FLUSH_REQ.load(Ordering::SeqCst);
    let pass = FLUSHER_PASSES.fetch_add(1, Ordering::Relaxed);
    azos_decision::flush_limited();
    publish_interp_refusals(false);
    // A stall the timer interrupt latched: queued before this pass flushes. Best effort against the hardware reset that follows an uncut stall.
    #[cfg(not(feature = "stall-record-in-tick-canary"))]
    crate::estop::record_pending_stall();
    crate::estop::draw_arming(azos_crypto::rng::fill);
    // A stop state waiting to be written needs no queued record and no file, and the back-offs of a failing log do not hold it.
    let state_waits = stop_state_pending() && state_retry_due(pass);
    if (LOG_ACTIVE.load(Ordering::Acquire) || state_waits)
        && (ring_len() > 0 || state_waits)
        && !LOG_FLUSHER_HELD.load(Ordering::Acquire)
        && ((sync_retry_due(pass) && open_retry_due(pass)) || state_waits)
    {
        let _ = logger_flush_now();
    }
    // Report refusals the recorder could not take, now that the queues were drained.
    if DECISION_LOST_ANY.load(Ordering::Relaxed) && LOG_ACTIVE.load(Ordering::Acquire) {
        report_lost_refusals();
        if ring_len() > 0 && !LOG_FLUSHER_HELD.load(Ordering::Acquire) {
            let _ = logger_flush_now();
        }
    }
    // A pass may have synced a latch before it was marked pending. Say so here.
    announce_latch_durable();
    for slot in DEFERRED_IO.iter() {
        if let Some(job) = slot.take() {
            job();
        }
    }
    if azos_sync::lockdep::DRAIN_IN_LOG {
        if let Some(hook) = PASS_HOOK.get() {
            hook();
        }
    }
    FLUSH_DONE.store(seen, Ordering::Release);
    seen
}

static FLUSHER_PASSES: AtomicU32 = AtomicU32::new(0);
/// Fsyncs that failed in a row (0 after an `Ok` one).
static LOG_SYNC_FAILS: AtomicU32 = AtomicU32::new(0);

/// After four fsync failures in a row, retry on every 2nd, 4th, ... 64th pass. A dead medium is not asked twice a second in the block layer's real-time class. A durable call still flushes itself every time.
fn sync_retry_due(pass: u32) -> bool {
    let fails = LOG_SYNC_FAILS.load(Ordering::Relaxed);
    fails < 4 || pass % (1u32 << (fails - 3).min(6)) == 0
}

/// Failed opens in a row (0 once a file is open).
static LOG_OPEN_FAILS: AtomicU32 = AtomicU32::new(0);

/// With no file open, the flusher asks for one on every pass at first, then on every 2nd, 4th, ... 64th. A durable caller asks every time.
fn open_retry_due(pass: u32) -> bool {
    let fails = LOG_OPEN_FAILS.load(Ordering::Relaxed);
    fails < 2 || pass % (1u32 << (fails - 1).min(6)) == 0
}

/// Request count the flusher had seen when its last completed pass began.
pub fn logger_flusher_passes() -> u32 {
    FLUSH_DONE.load(Ordering::Acquire)
}

static LOG_DISTANCE_MM:     AtomicU64 = AtomicU64::new(0);
static LOG_INIT_TS:         AtomicU64 = AtomicU64::new(0);
static LOG_BATTERY_UAH:     AtomicU64 = AtomicU64::new(0);
static LOG_SAFETY_COUNT:    AtomicU32 = AtomicU32::new(0);
static LOG_DROPPED:         AtomicU32 = AtomicU32::new(0);
static LOG_FLUSH_ERRORS:    AtomicU32 = AtomicU32::new(0);

struct OpenLogFile {
    handle:        LogHandle,
    bytes_written: u32,
    serial:        u32,
    /// Push numbers below this were taken before the file's opening state records were read (`write_file_header`).
    snap:          u64,
}

pub const LOG_FILE_ROTATE_BYTES: u32 = 1024 * 1024;
/// Flush when this many records are queued (one queue, or every queue for [`logger_tick`]).
pub const LOG_FLUSH_WATERMARK: usize = LOG_QUEUE_CAPACITY / 2;
/// Log directory (always ASCII uppercase for FAT32 8.3).
pub const LOG_DIR_PATH: &[u8] = b"/LOG";
pub const LOG_FILE_MAGIC: &[u8; 4] = b"RBL1";
pub const LOG_FILE_VERSION: u16 = 2;
const _: () = assert!(LOG_FILE_VERSION < azos_abi::permit::EFFECT_RECORD_RESERVED_PERMIT);
/// State records a file opens with, at most: the latch, the nonce floor, the key pin, and an open change of each key store ([`write_file_header`]).
const SNAPSHOT_MAX: usize = 5;
/// Files a boot replay reads at most. Version 2 opens with the latch, nonce floor, and key pin, so the walk ends at the first such file. Spending this bound without a snapshot cannot rule a latch out.
pub const REPLAY_MAX_FILES: u32 = 64;
pub const LOG_FILE_HEADER_BYTES: usize = 16;
/// Records encoded per write inside a flush. 16 records is 512 B, one sector, so the frame stays small on a 16 KiB kernel stack (`CONFIG_KERNEL_STACK_SIZE_KB` on embedded) under the FAT32 write.
pub const LOG_FLUSH_BATCH_MAX: usize = 16;

/// Seed the serial [`logger_init`] opens next. Call before `logger_init`. That call reads it immediately. Pass [`BootReplay::next_serial`] from [`replay_boot`]: one past the highest serial the listing found, so the new session does not reuse or truncate a file that holds bytes. A blank medium, or a scan that failed, is already `next_serial` 0.
pub fn logger_seed_next_serial(next: u32) {
    LOG_SERIAL.store(next, Ordering::Relaxed);
}

/// Seed serial, latch, nonce floor, and key pin from [`replay_boot`], so a boot that records nothing still hands them on. Call before `logger_init`, as [`logger_seed_next_serial`].
pub fn logger_seed_boot_state(r: &BootReplay) {
    logger_seed_next_serial(r.next_serial);
    STATE_SEQ_SEED.store(r.state_seq, Ordering::Relaxed);
    seed_vouch(r.vouch);
    let carried = match r.latch {
        BootLatch::Armed(action) => LATCH_SET | action as u32,
        BootLatch::Unreadable | BootLatch::Unvouched | BootLatch::NoVolume(_) => LATCH_SET | ESTOP_ACTION_RESTORED as u32,
        BootLatch::NoRecord | BootLatch::Released => 0,
    };
    LATCH_CARRY.store(carried, Ordering::Relaxed);
    NONCE_CARRY.fetch_max(r.release_nonce_floor, Ordering::Relaxed);
    if let Some(pin) = r.operator_key_pin {
        *KEY_PIN_CARRY.lock() = Some(pin);
    }
}

/// Open the first file at the stored serial and write the header. Idempotent. `Err` leaves the logger inactive and later calls do nothing. Mounting and `/LOG` belong to [`LogStorage`]. See [`logger_seed_next_serial`].
pub fn logger_init() -> Result<(), LogStorageError> {
    if LOG_ACTIVE.load(Ordering::Acquire) { return Ok(()); }

    STATE_OFF.store(false, Ordering::Release);
    let serial = LOG_SERIAL.load(Ordering::Relaxed);
    open_log_file(serial)?;
    LOG_SERIAL.store(serial.wrapping_add(1), Ordering::Relaxed);
    BOOT_SESSION.store(serial.wrapping_add(1), Ordering::Relaxed);

    LOG_INIT_TS.store(now_ticks(), Ordering::Relaxed);
    LOG_ACTIVE.store(true, Ordering::Release);
    Ok(())
}

pub fn logger_shutdown() {
    if !logger_active() { return; }
    // Bound close even if another CPU continues to submit images.
    for _ in 0..=LOG_QUEUE_CAPACITY.div_ceil(ORDINARY_QUEUE_LIMIT) {
        if publish_interp_refusals(true) || !matches!(logger_flush(), Ok(n) if n != 0) { break; }
    }
    if !LOG_ACTIVE.swap(false, Ordering::AcqRel) { return; }
    // The carries are cleared below: the state on the medium must not follow them.
    STATE_OFF.store(true, Ordering::Release);
    LOG_OPEN_FAILS.store(0, Ordering::Relaxed);
    *KEY_PIN_CARRY.lock() = None;
    logger_seed_key_changes([None; 2]);
    LATCH_CARRY.store(0, Ordering::Relaxed);
    NONCE_CARRY.store(0, Ordering::Relaxed);
    let _ = logger_flush();
    let mut guard = LOG_FILE.acquire();
    guard.wrap_noted = None;
    guard.stop_state = None;
    guard.state_seq = 0;
    guard.vouch = None;
    seed_vouch(None);
    if let Some(open) = guard.file.take() {
        if let Ok(storage) = current_storage() {
            let _ = storage.fsync(open.handle);
            let _ = storage.close(open.handle);
        }
    }
}

/// Call from a kernel timer (~1 Hz). Flushes when the watermark is reached.
pub fn logger_tick() {
    if !LOG_ACTIVE.load(Ordering::Acquire) { return; }
    let should_flush = ring_len() >= LOG_FLUSH_WATERMARK;
    if should_flush { let _ = logger_flush(); }
}

/// Flush the queues. Returns records written (0 if empty), or `Err` if a write failed or `fsync` did not confirm them (`flush_one_batch`). A real-time caller, or one in a SpinLock or with interrupts masked, gets `Err(Deferred)` at once. The record stays queued ([`FlushBy`]). `block_current` would otherwise spin with preemption off.
pub fn logger_flush() -> Result<usize, LogStorageError> {
    match flush_by() {
        FlushBy::Caller => logger_flush_now(),
        FlushBy::FlusherNow => {
            logger_request_flush();
            Err(LogStorageError::Deferred)
        }
        FlushBy::FlusherNextPass => {
            FLUSH_REQ.fetch_add(1, Ordering::SeqCst);
            Err(LogStorageError::Deferred)
        }
    }
}

fn logger_flush_now() -> Result<usize, LogStorageError> {
    if LOG_CANARY_LATCH_DEFER.load(Ordering::Relaxed) && LATCH_PENDING.load(Ordering::Acquire) != 0 {
        return Err(LogStorageError::Deferred);
    }
    let r = logger_flush_locked();
    announce_latch_durable();
    r
}

fn logger_flush_locked() -> Result<usize, LogStorageError> {
    // A pointer copy, not I/O. A missing seam counts in `flush_errors`, same as no open file.
    let storage = match current_storage() {
        Ok(s) => s,
        Err(e) => {
            LOG_FLUSH_ERRORS.fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
    };

    // Queues take no lock. Pushing while `LOG_FILE` is held (the wrap notice below) cannot invert lock order.
    let mut guard = LOG_FILE.acquire();
    let st: &mut Flush = &mut guard;
    // The state's writes are this flush's I/O, in the same disk class as the batch.
    let _flushing = FlushingHere::enter();
    // Before anything that needs a file: a stop is on the medium when no file opens, the queue is empty or the recorder never started.
    let state_written = commit_stop_state(storage, st, LOG_SERIAL.load(Ordering::Relaxed));
    if st.file.is_none() {
        // A recorder that never opened or was shut down stays closed. One that lost its file asks again, here and at the start of every flush.
        if !LOG_ACTIVE.load(Ordering::Acquire) {
            LOG_FLUSH_ERRORS.fetch_add(1, Ordering::Relaxed);
            return Err(LogStorageError::Unavailable);
        }
        if !reopen_file(st) {
            return Err(LogStorageError::Unavailable);
        }
    }

    let mut total = 0usize;
    let mut torn = false;
    let mut gone = false;
    let mut ended_serial = 0u32;
    let mut failure: Option<LogStorageError> = None;

    loop {
        let r = flush_one_batch(storage, st);
        total += r.consumed;
        torn |= r.torn;
        gone |= r.failure == Some(LogStorageError::Gone);
        if failure.is_none() { failure = r.failure; }
        if r.stop { break; }
    }

    // The wrap notice belongs in the file being closed. Push it and drain while the old handle is still open. `open_file` is told not to emit it again.
    let rotate = torn || st.file.as_ref().is_some_and(|f| f.bytes_written >= LOG_FILE_ROTATE_BYTES);
    // One read for the decision and the record. Another flusher finds `LOG_FILE` empty and does not rotate.
    let next_serial = LOG_SERIAL.load(Ordering::Relaxed);
    let wrapping = rotate && next_serial >= LOG_SERIAL_WRAP;
    if wrapping {
        st.wrap_noted = Some(next_serial);
        log_safety_violation(SAFETY_LOG_WRAPPED, 0, next_serial);
        // Drain. One pass takes at most 16, and a torn write above may have left more queued ahead of the notice. `stop` ends it on failure or no progress.
        loop {
            let r = flush_one_batch(storage, st);
            total += r.consumed;
            if r.stop { break; }
        }
        // `torn` already rotates. A failed notice must not turn a flush whose records landed into `Err` (`log_safety_violation_durable` would report them undurable). `LOG_FLUSH_ERRORS` still counts the short write.
    }

    if rotate {
        let retry = gone;
        let mut rotations = 0u8;
        loop {
            if let Some(serial) = close_open_file(storage, st, &mut total) {
                ended_serial = serial;
            }
            rotations += 1;
            // Opened under the claim, so no other flusher sees the recorder with no file. The serial moves on only once a file is open: a refused open is tried again with the same one.
            if !reopen_file(st) { break; }
            // The staged records go to the new file in this same flush: the caller of a durable record is not told it failed for a file that was already gone.
            if !retry { break; }
            if rotations == 1 {
                log_safety_violation(SAFETY_LOG_HANDLE_ENDED, 0, ended_serial);
            }
            failure = None;
            let mut tore = false;
            loop {
                let r = flush_one_batch(storage, st);
                total += r.consumed;
                tore |= r.torn;
                if failure.is_none() { failure = r.failure; }
                if r.stop { break; }
            }
            // A file that ends in half a record takes nothing more: it is closed there, and the records go to the next one.
            if !tore { break; }
            if rotations >= ROTATIONS_PER_FLUSH {
                close_open_file(storage, st, &mut total);
                break;
            }
        }
    }

    match (failure, state_written) {
        (Some(e), _) => Err(e),
        (None, Err(e)) => Err(e),
        (None, Ok(())) => Ok(total),
    }
}

/// Files one flush opens at most when the next one keeps tearing. Then the recorder is left without a file and the next flush opens again.
const ROTATIONS_PER_FLUSH: u8 = 3;

/// Close the open file: fsync it, release the records that sync covered, close the handle. Returns its serial. Staged records are durable only if the sync succeeds. A later `Ok` does not repair an earlier failed fsync of the same batch.
fn close_open_file(storage: &'static dyn LogStorage, st: &mut Flush, total: &mut usize) -> Option<u32> {
    let open = st.file.take()?;
    let synced = storage.fsync(open.handle);
    let trusted = !st.sync_failed || cfg!(feature = "durable-rotate-trust-canary");
    if (synced.is_ok() && trusted) || cfg!(feature = "durable-rotate-sync-canary") {
        *total += staged_durable(st, st.taken);
        LOG_SYNC_FAILS.store(0, Ordering::Relaxed);
    } else if synced.is_err() {
        LOG_FLUSH_ERRORS.fetch_add(1, Ordering::Relaxed);
    }
    st.taken = 0;
    st.sync_failed = false;
    let _ = storage.close(open.handle);
    Some(open.serial)
}

/// Open the file for the next serial and make it the recorder's. `false` leaves the recorder without one, the serial where it was, and the failure counted and recorded once. The record is queued, so it is the first of what the next file holds.
fn reopen_file(st: &mut Flush) -> bool {
    let serial = LOG_SERIAL.load(Ordering::Relaxed);
    let noted = serial < LOG_SERIAL_WRAP || st.wrap_noted == Some(serial);
    if serial >= LOG_SERIAL_WRAP {
        st.wrap_noted = Some(serial);
    }
    let opened = current_storage()
        .and_then(|storage| commit_stop_state(storage, st, serial.wrapping_add(1)))
        .and_then(|_| open_file(serial, noted));
    match opened {
        Ok(file) => {
            st.file = Some(file);
            let _ = LOG_SERIAL.compare_exchange(serial, serial.wrapping_add(1), Ordering::Relaxed, Ordering::Relaxed);
            let fails = LOG_OPEN_FAILS.swap(0, Ordering::Relaxed);
            if fails != 0 {
                let lost = LOG_DROPPED.load(Ordering::Relaxed).wrapping_sub(st.dropped_at_open_fail);
                log_safety_violation(SAFETY_LOG_OPEN_RECOVERED, fails.min(255) as u8, lost);
            }
            true
        }
        Err(_) => {
            LOG_FLUSH_ERRORS.fetch_add(1, Ordering::Relaxed);
            if LOG_OPEN_FAILS.fetch_add(1, Ordering::Relaxed) == 0 {
                st.dropped_at_open_fail = LOG_DROPPED.load(Ordering::Relaxed);
                log_safety_violation(SAFETY_LOG_OPEN_FAILED, 0, serial);
            }
            false
        }
    }
}

struct BatchOutcome {
    consumed: usize,
    /// Stopped mid-record: the file ends partial and the caller rotates.
    torn: bool,
    failure: Option<LogStorageError>,
    stop: bool,
}

/// Spins before stepping over a number a producer is still publishing. A producer has interrupts off for a few stores. This bound is for one that never finishes.
const GAP_SPINS: u32 = 1 << 22;

/// Numbers the flusher stepped over: taken and never published (or published after [`GAP_SPINS`], then written late). Not a lost record, a defect.
static LOG_HOLES: AtomicU32 = AtomicU32::new(0);

/// Next record in push order, or `None` once every number taken so far is staged, written, or stepped over. Consumer only (flush claim held).
fn next_record(st: &mut Flush) -> Option<Queued> {
    let mut rescanned = false;
    let mut spins = 0u32;
    loop {
        let mut lowest: Option<(usize, u64)> = None;
        for (i, front) in st.fronts.iter_mut().enumerate() {
            if front.is_none() {
                *front = QUEUES[i].consumer().and_then(|mut c| c.pop());
            }
            if let Some(f) = front {
                if lowest.is_none_or(|(_, seq)| f.seq < seq) {
                    lowest = Some((i, f.seq));
                }
                // Canary: the queues are written one after another, not merged in push order.
                if cfg!(feature = "durable-merge-canary") {
                    break;
                }
            }
        }
        if let Some((i, seq)) = lowest {
            if seq <= st.next || cfg!(feature = "durable-merge-canary") {
                if seq < st.next {
                    azos_records::kwarn!("[LOG] record {} written after its successors", seq);
                }
                st.next = st.next.max(seq + 1);
                return st.fronts[i].take();
            }
        }
        if NEXT_SEQ.0.load(Ordering::SeqCst) <= st.next {
            return None;
        }
        let writing = WRITING.iter().any(|w| w.0.load(Ordering::SeqCst))
            && !cfg!(feature = "durable-gap-skip-canary");
        if writing && spins < GAP_SPINS {
            // Its producer is publishing it (interrupts off, a few stores).
            #[cfg(test)]
            GAP_WAITS.fetch_add(1, Ordering::Relaxed);
            spins += 1;
            rescanned = false;
            core::hint::spin_loop();
            continue;
        }
        if !writing && !rescanned {
            // No producer is between taking a number and publishing it, so a record published since the scan is at a front now.
            rescanned = true;
            continue;
        }
        if LOG_HOLES.fetch_add(1, Ordering::Relaxed) == 0 {
            azos_records::kwarn!(
                "[LOG] record {} was never published ({}): stepped over",
                st.next, if writing { "its producer did not finish" } else { "not pushed" });
        }
        if writing {
            // It may still come: nothing above it is durable until it is.
            st.stalled = Some(st.stalled.map_or(st.next, |h| h.min(st.next)));
        }
        st.next += 1;
        rescanned = false;
        spins = 0;
    }
}

/// The first `n` staged records are on the medium, covered by an `Ok` fsync: they leave RAM. Returns `n`.
fn staged_durable(st: &mut Flush, n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    if st.stalled.is_some_and(|h| st.staged[..n].iter().any(|q| q.seq == h)) {
        st.stalled = None;
    }
    let end = st.staged[n - 1].seq + 1;
    let cap = match st.stalled {
        Some(h) if !cfg!(feature = "durable-stall-cap-canary") => end.min(h),
        _ => end,
    };
    DURABLE_POS.fetch_max(cap, Ordering::AcqRel);
    st.staged.copy_within(n..st.staged_n, 0);
    st.staged_n -= n;
    st.taken = st.taken.saturating_sub(n);
    HELD.0.fetch_sub(n as u64, Ordering::AcqRel);
    n
}

// REQ: SC-REC-004
/// Encode and write the staged batch, topped up from the queues, retry a short write, then fsync. Records leave RAM only after an `Ok` fsync of a file that holds them. A failed or short write, a failed fsync, or a cut keeps them staged. The next pass writes them again, into the next file after rotation. A record written twice is harmless: replay keeps the last latch, the highest nonce floor, and the last key pin, in number order. A storage write returns a count and nothing promises it equals `buf.len()`. Treating a short write as done leaves a torn 32-byte record that misframes every later record.
fn flush_one_batch(storage: &'static dyn LogStorage, st: &mut Flush) -> BatchOutcome {
    while st.staged_n < LOG_FLUSH_BATCH_MAX {
        let Some(q) = next_record(st) else { break };
        st.staged[st.staged_n] = q;
        st.staged_n += 1;
    }
    let n = st.staged_n;
    let Some(open) = st.file.as_mut() else {
        return BatchOutcome { consumed: 0, torn: false, failure: Some(LogStorageError::Unavailable), stop: true };
    };
    if n == 0 {
        return BatchOutcome { consumed: 0, torn: false, failure: None, stop: true };
    }
    // A latch or release pushed before this file opened is already in its opening state records, which are newer. Written with `LOG_FLAG_HISTORY`, which replay does not take the latch from. As the file's last word it would be older than the truth if a power loss cut off what came after.
    let mut out = [0u8; LOG_FLUSH_BATCH_MAX * LOG_RECORD_SIZE];
    for (q, raw) in st.staged[..n].iter().zip(out.chunks_exact_mut(LOG_RECORD_SIZE)) {
        let mut rec = q.rec;
        if q.seq < open.snap && latch_record(&rec) && !cfg!(feature = "durable-resnap-canary") {
            rec.flags |= LOG_FLAG_HISTORY;
        }
        let mut buf = [0u8; LOG_RECORD_SIZE];
        rec.encode(&mut buf);
        raw.copy_from_slice(&buf);
    }
    let end = st.staged[n - 1].seq + 1;
    // Canary: the batch leaves RAM before the medium took it.
    if cfg!(feature = "durable-staging-canary") {
        st.staged_n = 0;
        st.taken = 0;
        HELD.0.fetch_sub(n as u64, Ordering::AcqRel);
    }

    let len = n * LOG_RECORD_SIZE;
    let mut off = 0usize;
    let mut failure: Option<LogStorageError> = None;
    st.sync_failed = false;
    while off < len {
        match storage.write(open.handle, &out[off..len]) {
            Ok(0) => break,                  // no progress: stop, don't spin
            Ok(w) => off += w,
            Err(e) => { failure = Some(e); break; }
        }
    }
    open.bytes_written = open.bytes_written.saturating_add(off as u32);
    let whole = off / LOG_RECORD_SIZE;
    if !cfg!(feature = "durable-staging-canary") {
        st.taken = whole;
    }

    if off != len {
        LOG_FLUSH_ERRORS.fetch_add(1, Ordering::Relaxed);
        let failure = failure.unwrap_or(LogStorageError::Io);
        return BatchOutcome {
            consumed: 0,
            torn: off % LOG_RECORD_SIZE != 0 || (failure == LogStorageError::Gone && !cfg!(feature = "log-gone-stays-canary")),
            failure: Some(failure),
            stop: true,
        };
    }

    if let Err(e) = storage.fsync(open.handle) {
        LOG_FLUSH_ERRORS.fetch_add(1, Ordering::Relaxed);
        LOG_SYNC_FAILS.fetch_add(1, Ordering::Relaxed);
        st.sync_failed = true;
        return BatchOutcome { consumed: 0, torn: e == LogStorageError::Gone && !cfg!(feature = "log-gone-stays-canary"), failure: Some(e), stop: true };
    }
    LOG_SYNC_FAILS.store(0, Ordering::Relaxed);
    let consumed = if cfg!(feature = "durable-staging-canary") {
        DURABLE_POS.fetch_max(end, Ordering::AcqRel);
        n
    } else {
        staged_durable(st, n)
    };
    BatchOutcome { consumed, torn: false, failure: None, stop: n < LOG_FLUSH_BATCH_MAX }
}

/// Odometry snapshot. Adds `distance_delta_mm` to the distance counter when it is above 0.
pub fn log_sensor_snapshot(
    battery_mv: u16,
    velocity_mm_s: i16,
    distance_delta_mm: u32,
    heading_cdeg: i32,
) {
    if distance_delta_mm > 0 {
        LOG_DISTANCE_MM.fetch_add(distance_delta_mm as u64, Ordering::Relaxed);
    }
    let mut payload = [0u8; LOG_PAYLOAD_BYTES];
    payload[0..2].copy_from_slice(&battery_mv.to_le_bytes());
    payload[2..4].copy_from_slice(&velocity_mm_s.to_le_bytes());
    payload[4..8].copy_from_slice(&distance_delta_mm.to_le_bytes());
    payload[8..12].copy_from_slice(&heading_cdeg.to_le_bytes());
    telemetry(LOG_EVT_SENSOR_SNAPSHOT, payload);
}

/// Actuator command. `ch0`/`ch1` are left/right speed on a wheeled robot. The same slots are a generic channel and value.
pub fn log_actuator_cmd(actuator_type: u8, ch0: i16, ch1: i16, ch2: i16, ch3: i16) {
    let mut payload = [0u8; LOG_PAYLOAD_BYTES];
    payload[0] = actuator_type;
    payload[2..4].copy_from_slice(&ch0.to_le_bytes());
    payload[4..6].copy_from_slice(&ch1.to_le_bytes());
    payload[6..8].copy_from_slice(&ch2.to_le_bytes());
    payload[8..10].copy_from_slice(&ch3.to_le_bytes());
    telemetry(LOG_EVT_ACTUATOR_CMD, payload);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EffectCommit {
    /// In this CPU's queue, with this number in the order of every push. Leaves RAM only when the medium took it.
    Committed(u64),
    /// Not queued. An effect stops at [`ORDINARY_QUEUE_LIMIT`]. The
    /// [`QUEUE_SAFETY_RESERVE`] slots above stay free. A stop may use them down to [`STOP_KEEPS_FREE`] free. Nothing was evicted. A stop's lost record is counted dropped. `queue` refused it and holds `queued` records.
    Full { queue: u32, queued: u32 },
    /// Not queued: every writer handle stayed held for [`BUSY_ROUNDS`]. A stop's lost record is counted dropped and busy.
    Busy,
    /// Logger off (no medium opened). Nowhere to commit.
    Inactive,
}
// A committed effect record is the device's receipt. The effect gate issues the op only after it. A `RECEIPT` caveat (`azos_caps::cap::caveat::receipt`) resolves here: two loads, not a walk of the queues. Device is `effect kind << 8 | subject` (`effect_gate::Effect`). Kind is the class byte (0 toward the safe state, 1 reversible). The contrary is `kind ^ 1`. Newest time of each (device, kind), written with `fetch_max`, read lock-free. Not durable and not replayed: a reboot leaves no receipts, so a conditioned warrant refuses until the device acts again. Bounds copy `safe_state::MAX_KINDS` and `MAX_SUBJECTS` (that module is not linked in every host suite).

const RECEIPT_EFFECT_KINDS: usize = 4;
/// Devices of one effect kind.
const RECEIPT_SUBJECTS: usize = 32;
/// Receipt kinds of a device: the effect classes.
const RECEIPT_KINDS: usize = 2;

/// The age [`receipt_ages`] answers for a kind the device has left no receipt of (`azos_caps::cap::NO_RECEIPT`).
pub const NO_RECEIPT_AGE: u64 = u64::MAX;

/// Time (timebase ticks, at least 1) of the newest receipt of each (device, kind). 0: none.
static RECEIPT_AT: [AtomicU64; RECEIPT_EFFECT_KINDS * RECEIPT_SUBJECTS * RECEIPT_KINDS] =
    [const { AtomicU64::new(0) }; RECEIPT_EFFECT_KINDS * RECEIPT_SUBJECTS * RECEIPT_KINDS];

/// Cell of (`device`, `kind`). `None` when the index does not hold that coordinate (kind past the classes, device past its bounds).
fn receipt_cell(device: u16, kind: u8) -> Option<&'static AtomicU64> {
    let (ek, subject) = ((device >> 8) as usize, (device & 0xff) as usize);
    if ek >= RECEIPT_EFFECT_KINDS || subject >= RECEIPT_SUBJECTS || kind as usize >= RECEIPT_KINDS {
        return None;
    }
    RECEIPT_AT.get((ek * RECEIPT_SUBJECTS + subject) * RECEIPT_KINDS + kind as usize)
}

/// Note the receipt of `payload` (`effect_gate::Effect::payload`: kind, class, subject) committed at `ts`. A coordinate the index does not hold leaves no receipt: a caveat on it is refused.
fn receipt_note(payload: &[u8; LOG_PAYLOAD_BYTES], ts: u64) {
    let device = (payload[0] as u16) << 8 | u16::from_le_bytes([payload[2], payload[3]]);
    if let Some(cell) = receipt_cell(device, payload[1]) {
        cell.fetch_max(ts.max(1), Ordering::Release);
    }
}

/// Milliseconds from `ts` to `now`, both timebase ticks. 0 when `ts` is ahead of `now` (another hart's clock read a moment later). Exact, and free of overflow for any tick count.
fn receipt_ms(ts: u64, now: u64) -> u64 {
    let (t, f) = (now.saturating_sub(ts), azos_time::TIMER_FREQ);
    (t / f).saturating_mul(1000).saturating_add((t % f) * 1000 / f)
}

fn receipt_ages_at(device: u16, kind: u8, now: u64) -> (u64, u64) {
    let age = |k: u8| match receipt_cell(device, k).map(|c| c.load(Ordering::Acquire)) {
        Some(ts) if ts != 0 => receipt_ms(ts, now),
        _ => NO_RECEIPT_AGE,
    };
    if receipt_cell(device, kind).is_none() {
        return (NO_RECEIPT_AGE, NO_RECEIPT_AGE);
    }
    (age(kind), age(kind ^ 1))
}

/// Age in milliseconds of the newest receipt of `kind` and of its contrary, [`NO_RECEIPT_AGE`] when it holds none. The probe a `RECEIPT` caveat uses (`azos_caps::cap::set_receipt_probe`): valid while the first is within the caveat's limit and the contrary is older (equal ages count as contradicted: the clock cannot order them). Returns `(u64, u64)`.
pub fn receipt_ages(device: u16, kind: u8) -> (u64, u64) {
    receipt_ages_at(device, kind, now_ticks())
}

// REQ: SC-REC-001 SC-REC-002 SC-REC-003
/// Commit a write-ahead effect record (`effect_gate`) to this CPU's queue. `refusable`: may be refused (`EffectCommit::Full`, nothing counted). Not `refusable` (toward a safe state, never refused): [`Admit::Stop`], using the safety reserve down to [`STOP_KEEPS_FREE`]. Past that, `Full` means this one was lost (counted dropped, and by the gate as unrecorded). Lock-free, no I/O. A commit past the flush watermark wakes the flusher, so the record waits for that pass, not the watchdog's cadence. A stop whose own queue is full goes to another queue's reserve.
pub fn commit_effect_record(payload: [u8; LOG_PAYLOAD_BYTES], refusable: bool) -> EffectCommit {
    commit_effect_record_as(payload, refusable, true)
}

/// [`commit_effect_record`] without the receipt: the gate notes it with [`note_effect_receipt`] once the op has run and landed, so a receipt never outruns the device.
pub fn commit_effect_record_unreceipted(payload: [u8; LOG_PAYLOAD_BYTES], refusable: bool) -> EffectCommit {
    commit_effect_record_as(payload, refusable, false)
}

/// The receipt of a committed effect whose op landed, at the time of the landing.
pub fn note_effect_receipt(payload: &[u8; LOG_PAYLOAD_BYTES]) {
    receipt_note(payload, now_ticks());
}

fn commit_effect_record_as(payload: [u8; LOG_PAYLOAD_BYTES], refusable: bool, receipt: bool) -> EffectCommit {
    if !LOG_ACTIVE.load(Ordering::Acquire) {
        return EffectCommit::Inactive;
    }
    let rec = LogRecord { ts: now_ticks(), kind: LOG_EVT_ACTUATOR_CMD, flags: LOG_FLAG_EFFECT, payload };
    match queue_push(&rec, if refusable { Admit::Commit } else { Admit::Stop }) {
        Ok(p) => {
            if receipt {
                receipt_note(&payload, rec.ts);
            }
            nudge_flusher(p.queued);
            EffectCommit::Committed(p.seq)
        }
        Err(why) => {
            if !refusable {
                count_lost(why);
            }
            match why {
                Refused::Full { queue, queued } => EffectCommit::Full { queue: queue as u32, queued: queued as u32 },
                Refused::Busy => EffectCommit::Busy,
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DurableCommit {
    /// On the medium, covered by an `Ok` fsync.
    Durable,
    /// Not queued, as [`EffectCommit::Full`] (after one drain by the caller).
    Full { queue: u32, queued: u32 },
    /// Not queued, as [`EffectCommit::Busy`].
    Busy,
    /// Queued but not known durable: the caller may not block (real-time or atomic), or the flush or its fsync failed. Stays in RAM for the flusher. The effect must not run.
    NotDurable,
    /// Logger off. No medium.
    Inactive,
}

/// Commit a write-ahead record and return only once it is on the medium, for an effect no later effect can undo (`Class::Irreversible`). Queued as [`commit_effect_record`] queues a reversible one, then the caller flushes and waits for the fsync that covers it. A queue at its limit is drained once before the push is refused. Only a caller that may block can wait. A real-time or atomic one gets [`DurableCommit::NotDurable`] and no wait.
pub fn commit_effect_record_durable(payload: [u8; LOG_PAYLOAD_BYTES]) -> DurableCommit {
    commit_effect_record_durable_as(payload, cfg!(feature = "receipt-before-op-canary"))
}

fn commit_effect_record_durable_as(payload: [u8; LOG_PAYLOAD_BYTES], receipt: bool) -> DurableCommit {
    if !LOG_ACTIVE.load(Ordering::Acquire) {
        return DurableCommit::Inactive;
    }
    if flush_by() != FlushBy::Caller {
        return DurableCommit::NotDurable;
    }
    let mut r = commit_effect_record_as(payload, true, receipt);
    if matches!(r, EffectCommit::Full { .. } | EffectCommit::Busy) {
        let _ = logger_flush_now();
        r = commit_effect_record_as(payload, true, receipt);
    }
    let seq = match r {
        EffectCommit::Committed(seq) => seq,
        EffectCommit::Full { queue, queued } => return DurableCommit::Full { queue, queued },
        EffectCommit::Busy => return DurableCommit::Busy,
        EffectCommit::Inactive => return DurableCommit::Inactive,
    };
    DURABLE_WANT.fetch_max(seq + 1, Ordering::AcqRel);
    if cfg!(feature = "irreversible-no-wait-canary") {
        return DurableCommit::Durable;
    }
    // A pass that stepped over a number still being written leaves the mark below ours: ask once more.
    for _ in 0..2 {
        if logger_flush_now().is_ok() && DURABLE_POS.load(Ordering::Acquire) > seq {
            return DurableCommit::Durable;
        }
    }
    DurableCommit::NotDurable
}

/// A counted foreign interpreter refusal. Payload 4..8 is the digest head, 8..12 the count, both little-endian.
pub const EXEC_REFUSED_FOREIGN_INTERP: u8 = 10;

#[derive(Clone, Copy)]
struct InterpRefusal {
    digest: [u8; 32],
    first: u64,
    window: u64,
    count: u32,
}

impl InterpRefusal {
    fn publish(&self) -> bool {
        if !LOG_ACTIVE.load(Ordering::Acquire) {
            return false;
        }
        let mut payload = [0; LOG_PAYLOAD_BYTES];
        payload[0] = SAFETY_EXEC_REFUSED;
        payload[1] = EXEC_REFUSED_FOREIGN_INTERP;
        let head = u32::from_be_bytes(self.digest[..4].try_into().unwrap());
        payload[4..8].copy_from_slice(&head.to_le_bytes());
        payload[8..12].copy_from_slice(&self.count.to_le_bytes());
        let record = LogRecord { ts: self.first, kind: LOG_EVT_SAFETY_VIOLATION, flags: 0, payload };
        let Ok(pushed) = queue_push(&record, Admit::Ordinary) else { return false };
        DURABLE_WANT.fetch_max(pushed.seq + 1, Ordering::AcqRel);
        true
    }
}

/// Distinct (image, window) pairs held at once. Ring 3 chooses the images, so the table under the lock stays small; one more pair is dropped and counted.
const INTERP_ROWS: usize = 16;
static INTERP_REFUSALS: SpinLock<[Option<InterpRefusal>; INTERP_ROWS]> = SpinLock::new([None; INTERP_ROWS]);

/// Called after the common loader releases the refused address space.
pub fn record_foreign_interp(digest: &[u8; 32]) {
    LOG_SAFETY_COUNT.fetch_add(1, Ordering::Relaxed);
    let first = now_ticks();
    let window = first / azos_time::TIMER_FREQ;
    let mut rows = INTERP_REFUSALS.lock();
    if let Some(row) = rows.iter_mut().flatten().find(|row| row.window == window && row.digest == *digest) {
        row.count = row.count.saturating_add(1);
    } else if let Some(free) = rows.iter_mut().find(|row| row.is_none()) {
        *free = Some(InterpRefusal { digest: *digest, first, window, count: 1 });
    } else {
        LOG_DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Queue the counts of closed windows, or of every window. `false`: the queue refused one, which stays. An inactive recorder is owed nothing yet.
/// The lock covers one copy; the queue is reached without it.
fn publish_interp_refusals(close_window: bool) -> bool {
    if !logger_active() {
        return true;
    }
    let window = now_ticks() / azos_time::TIMER_FREQ;
    for i in 0..INTERP_ROWS {
        let taken = INTERP_REFUSALS.lock()[i].take_if(|row| close_window || row.window != window);
        let Some(row) = taken else { continue };
        if row.publish() {
            continue;
        }
        match INTERP_REFUSALS.lock().iter_mut().find(|r| r.is_none()) {
            Some(free) => *free = Some(row),
            None => _ = LOG_DROPPED.fetch_add(row.count, Ordering::Relaxed),
        }
        return false;
    }
    true
}

fn latch_carry_note(violation_code: u8, action_code: u8) {
    if violation_code != SAFETY_ESTOP {
        return;
    }
    match estop_action_latches(action_code) {
        Some(true) => LATCH_CARRY.store(LATCH_SET | action_code as u32, Ordering::Relaxed),
        Some(false) => LATCH_CARRY.store(0, Ordering::Relaxed),
        None => return,
    }
    stop_state_changed();
}

/// Log a safety violation. Bumps the violation counter.
pub fn log_safety_violation(violation_code: u8, action_code: u8, detail: u32) {
    let _ = log_safety_violation_admitted(violation_code, action_code, detail);
}

/// [`log_safety_violation`], and whether a queue took the record. Never `true` while the recorder is inactive (no volume).
pub fn log_safety_violation_admitted(violation_code: u8, action_code: u8, detail: u32) -> bool {
    LOG_SAFETY_COUNT.fetch_add(1, Ordering::Relaxed);
    latch_carry_note(violation_code, action_code);
    let mut payload = [0u8; LOG_PAYLOAD_BYTES];
    payload[0] = violation_code;
    payload[1] = action_code;
    payload[4..8].copy_from_slice(&detail.to_le_bytes());
    match push_event_at(LOG_EVT_SAFETY_VIOLATION, 0, payload, reserve_admit(&payload)) {
        Ok(_) => true,
        Err(why) => {
            if let Some(why) = why {
                note_latch_lost(&payload, why);
            }
            false
        }
    }
}

/// `log_safety_violation` only queues. This flushes first: an e-stop is often followed within milliseconds by a reset or a power cut, and the periodic flush is about half a second away. Callers have already stopped the motors and disarmed the ESC, so blocking is safe. A log that cannot be written must not stop the e-stop. `Ok`: `fsync` confirmed the record. A write whose `fsync` failed (device could not flush, or the flush failed) is `Err`. Returns the flush result so a caller can count failures.
pub fn log_safety_violation_durable(
    violation_code: u8, action_code: u8, detail: u32,
) -> Result<usize, LogStorageError> {
    LOG_SAFETY_COUNT.fetch_add(1, Ordering::Relaxed);
    latch_carry_note(violation_code, action_code);
    let mut payload = [0u8; LOG_PAYLOAD_BYTES];
    payload[0] = violation_code;
    payload[1] = action_code;
    payload[4..8].copy_from_slice(&detail.to_le_bytes());
    let pos = push_durable(payload)?;
    // A latching e-stop stays pending until a flush whose fsync covered its number, which then prints the durable marker (`announce_latch_durable`). An RT caller gets that from the log flusher. Any other caller writes it.
    if violation_code == SAFETY_ESTOP && estop_action_latches(action_code) == Some(true) {
        match pos {
            Some(p) => {
                LATCH_PENDING_ACTION.store(action_code as u32, Ordering::Relaxed);
                LATCH_PENDING.fetch_max(p + 1, Ordering::AcqRel);
            }
            None => {}
        }
    }
    logger_flush()
}

// REQ: SC-ESTOP-006
/// Durably record the operator-release nonce floor `verify_operator_release` just accepted. Persistence closes the replay window a captured signed release has across a reset. No TRNG on any target board to seed a fresh challenge. Called before the in-memory floor advances, so a crash leaves that floor behind the disk. [`replay_boot`] catches it up.
/// Not folded into `log_safety_violation` (a `SAFETY_ESTOP`-shaped record):
/// this event's payload needs a `u64`, not a `u32` `detail`. See
/// [`SAFETY_RELEASE_NONCE`]'s doc for the layout.
pub fn log_release_nonce_floor_durable(nonce: u64) -> Result<usize, LogStorageError> {
    let mut payload = [0u8; LOG_PAYLOAD_BYTES];
    payload[0] = SAFETY_RELEASE_NONCE;
    payload[4..8].copy_from_slice(&(nonce as u32).to_le_bytes());
    payload[8..12].copy_from_slice(&((nonce >> 32) as u32).to_le_bytes());
    push_durable(payload)?;
    NONCE_CARRY.fetch_max(nonce, Ordering::Relaxed);
    stop_state_changed();
    logger_flush()
}

/// Durably record the release-key fingerprint a boot provisioned. The next boot's [`replay_boot`] hands it back, and a different key is refused. The pin is worthless if a reset can lose it between the key being installed and the first release. On success the fingerprint is carried into every file a later rotation opens ([`KEY_PIN_CARRY`]). On failure nothing is carried, so a pin that did not land is not written by a later rotation either.
pub fn log_operator_key_pin_durable(
    pin: &OperatorPin,
) -> Result<usize, LogStorageError> {
    // In the carry before the flush, so the stop state that flush writes holds it. Undone when the call fails: the caller is told nothing was pinned.
    let was = core::mem::replace(&mut *KEY_PIN_CARRY.lock(), Some(*pin));
    stop_state_changed();
    let flushed = push_durable(pin.payload()).and_then(|_| logger_flush());
    if flushed.is_err() {
        *KEY_PIN_CARRY.lock() = was;
        stop_state_changed();
    }
    flushed
}

/// Carry a pin a previous boot wrote into this boot's files. Set by `estop::operator_key_pin_install` when the topology's key matches the replayed pin, so this boot's rotations keep it in the newest file ([`KEY_PIN_CARRY`]) even if [`log_operator_key_pin_durable`] is refused.
pub fn logger_carry_key_pin(pin: &OperatorPin) {
    *KEY_PIN_CARRY.lock() = Some(*pin);
    stop_state_changed();
}

/// Push a `SAFETY_VIOLATION` record a `*_durable` caller is about to call
/// durable. An ordinary record is refused while this CPU's queue holds [`ORDINARY_QUEUE_LIMIT`] records. A record that uses the safety reserve ([`reserve_admit`]) is refused only when the reserve is full as well. A caller [`FlushBy::Caller`] names then drains and pushes again. Any other does not drain, and the flush it requested runs after it returns. A record still refused is `Err`: the flush after it would answer `Ok` for other records (for the release nonce floor that `Ok` would advance the in-memory floor with nothing on disk; `verify_operator_release` refuses on `Err`). `Ok(None)`: the logger is off (the flush reports it).
fn push_durable(payload: [u8; LOG_PAYLOAD_BYTES]) -> Result<Option<u64>, LogStorageError> {
    push_durable_group(&[payload], reserve_admit(&payload))
}

/// [`push_durable`] for the payloads of one receipt, queued as a unit: all of them or none, and the loss of the unit is one `Err`.
fn push_durable_group(payloads: &[[u8; LOG_PAYLOAD_BYTES]], admit: Admit) -> Result<Option<u64>, LogStorageError> {
    let by = flush_by();
    // A caller that drains and pushes again counts only a record still refused after the drain.
    let first = if by == FlushBy::Caller { push_group_uncounted } else { push_events_group };
    let mut why = match first(LOG_EVT_SAFETY_VIOLATION, payloads, admit) {
        Ok(p) => {
            DURABLE_WANT.fetch_max(p + 1, Ordering::AcqRel);
            return Ok(Some(p));
        }
        Err(None) => return Ok(None),
        Err(Some(why)) => why,
    };
    if by == FlushBy::Caller {
        let _ = logger_flush_now();
        match push_events_group(LOG_EVT_SAFETY_VIOLATION, payloads, admit) {
            Ok(p) => {
                DURABLE_WANT.fetch_max(p + 1, Ordering::AcqRel);
                return Ok(Some(p));
            }
            Err(None) => return Ok(None),
            Err(Some(again)) => why = again,
        }
    }
    note_latch_lost(&payloads[0], why);
    // Dropped, not deferred: nothing of this call is queued.
    match by {
        FlushBy::Caller => {}
        FlushBy::FlusherNow => logger_request_flush(),
        FlushBy::FlusherNextPass => { FLUSH_REQ.fetch_add(1, Ordering::SeqCst); }
    }
    Err(LogStorageError::Io)
}

/// [`push_events_group`] without counting a refusal.
fn push_group_uncounted(kind: u8, payloads: &[[u8; LOG_PAYLOAD_BYTES]], admit: Admit) -> Result<u64, Option<Refused>> {
    if !LOG_ACTIVE.load(Ordering::Acquire) { return Err(None); }
    let ts = now_ticks();
    let mut recs = [LogRecord::zeroed(); azos_decision::COMPACT_PARTS_MAX];
    let n = payloads.len().min(recs.len());
    for i in 0..n {
        recs[i] = LogRecord { ts, kind, flags: 0, payload: payloads[i] };
    }
    let p = queue_push_n(&recs[..n], admit).map_err(Some)?;
    nudge_flusher(p.queued);
    Ok(p.seq)
}

/// `logger_init` has succeeded and `logger_shutdown` has not run since. `safety::verify_operator_release` asks this before a durable write, instead of reading `LOG_ACTIVE`.
pub fn logger_active() -> bool {
    LOG_ACTIVE.load(Ordering::Acquire)
}

pub fn log_mode_change(old_mode: u8, new_mode: u8) {
    let mut payload = [0u8; LOG_PAYLOAD_BYTES];
    payload[0] = old_mode;
    payload[1] = new_mode;
    telemetry(LOG_EVT_MODE_CHANGE, payload);
}

pub fn log_skill_start(skill_id: u16) {
    let mut payload = [0u8; LOG_PAYLOAD_BYTES];
    payload[0..2].copy_from_slice(&skill_id.to_le_bytes());
    telemetry(LOG_EVT_SKILL_START, payload);
}

pub fn log_skill_end(skill_id: u16, result_code: u8) {
    let mut payload = [0u8; LOG_PAYLOAD_BYTES];
    payload[0..2].copy_from_slice(&skill_id.to_le_bytes());
    payload[2] = result_code;
    telemetry(LOG_EVT_SKILL_END, payload);
}

pub fn log_waypoint(x_mm: i32, y_mm: i32, index: u16, kind: u8) {
    let mut payload = [0u8; LOG_PAYLOAD_BYTES];
    payload[0..4].copy_from_slice(&x_mm.to_le_bytes());
    payload[4..8].copy_from_slice(&y_mm.to_le_bytes());
    payload[8..10].copy_from_slice(&index.to_le_bytes());
    payload[10] = kind;
    telemetry(LOG_EVT_WAYPOINT, payload);
}

pub fn log_error(subsystem: u8, error_code: u16, detail: u32) {
    let mut payload = [0u8; LOG_PAYLOAD_BYTES];
    payload[0] = subsystem;
    payload[1..3].copy_from_slice(&error_code.to_le_bytes());
    payload[4..8].copy_from_slice(&detail.to_le_bytes());
    telemetry(LOG_EVT_ERROR, payload);
}

#[derive(Clone, Copy, Debug)]
pub struct LoggerAnalytics {
    pub total_distance_mm:     u64,
    pub mission_duration_ticks: u64,
    pub battery_mah_used:      u32,
    pub safety_violations:     u32,
    pub events_dropped:        u32,
    pub flush_errors:          u32,
    /// Of `events_dropped`, the records lost because every writer handle stayed taken (not a full queue).
    pub events_busy:           u32,
    /// Rounds a push waited for a writer handle another CPU held.
    pub busy_waits:            u64,
    /// Push numbers the flusher stepped over (a defect, see `GAP_SPINS`).
    pub holes:                 u32,
}

pub fn logger_analytics() -> LoggerAnalytics {
    let init_ts = LOG_INIT_TS.load(Ordering::Relaxed);
    let duration = now_ticks().saturating_sub(init_ts);
    let battery_uah = LOG_BATTERY_UAH.load(Ordering::Relaxed);
    // mAh = uAh / 1000 (integer division, conservative for low usage).
    let battery_mah = (battery_uah / 1000) as u32;
    LoggerAnalytics {
        total_distance_mm:      LOG_DISTANCE_MM.load(Ordering::Relaxed),
        mission_duration_ticks: duration,
        battery_mah_used:       battery_mah,
        safety_violations:      LOG_SAFETY_COUNT.load(Ordering::Relaxed),
        events_dropped:         LOG_DROPPED.load(Ordering::Relaxed),
        flush_errors:           LOG_FLUSH_ERRORS.load(Ordering::Relaxed),
        events_busy:            LOG_BUSY.load(Ordering::Relaxed),
        busy_waits:             LOG_BUSY_WAITS.load(Ordering::Relaxed),
        holes:                  LOG_HOLES.load(Ordering::Relaxed),
    }
}

/// Add battery use in microamp-hours. The caller integrates the INA219 reads.
pub fn logger_add_battery_uah(uah: u32) {
    LOG_BATTERY_UAH.fetch_add(uah as u64, Ordering::Relaxed);
}

/// Zero the analytics counters and restart the mission clock (`LOG_INIT_TS`).
pub fn logger_analytics_reset() {
    LOG_DISTANCE_MM.store(0, Ordering::Relaxed);
    LOG_BATTERY_UAH.store(0, Ordering::Relaxed);
    LOG_SAFETY_COUNT.store(0, Ordering::Relaxed);
    LOG_DROPPED.store(0, Ordering::Relaxed);
    LOG_FLUSH_ERRORS.store(0, Ordering::Relaxed);
    LOG_BUSY.store(0, Ordering::Relaxed);
    LOG_BUSY_WAITS.store(0, Ordering::Relaxed);
    LOG_HOLES.store(0, Ordering::Relaxed);
    LOG_INIT_TS.store(now_ticks(), Ordering::Relaxed);
}

/// One telemetry event in its ring of the record region. No lock, no allocation, no console: the motor loop and a fault handler call it. No region (Kconfig `KLOG` off), or a boot before the handover, records nothing.
fn telemetry(kind: u8, payload: [u8; LOG_PAYLOAD_BYTES]) {
    // Gate canary: telemetry takes the safety records' queues, where a flood of it takes the room they exist to keep.
    if cfg!(feature = "telemetry-ring-canary") {
        let _ = push_event_at(kind, 0, payload, Admit::Ordinary);
        return;
    }
    // Host suites: the encoders also generate ordinary records for the queues' own tests.
    #[cfg(test)]
    if TELEMETRY_ON_RING.with(|c| c.get()) {
        let _ = push_event_at(kind, 0, payload, Admit::Ordinary);
        return;
    }
    let Some(w) = azos_records::writer(azos_records::SOURCE_TELEMETRY) else { return };
    let h = azos_records::Head {
        ts: now_ticks(),
        clock: azos_records::CLOCK_TIMEBASE,
        kind: kind as u16,
        len: LOG_PAYLOAD_BYTES as u16,
        cpu: azos_console::klog::cpu_tag(),
        flags: azos_console::klog::stamp_flags(),
    };
    w.publish(&h, |p| p.bytes(0, &payload));
}

/// Telemetry records taken so far, the sequence of the next. 0 without a telemetry ring.
pub fn telemetry_recorded() -> u64 {
    azos_records::reader(azos_records::SOURCE_TELEMETRY).map_or(0, |r| r.head())
}

/// Push into this CPU's queue and return its number. `Err(None)`: logger off. `Err(Some(why))`: refused, counted dropped.
fn push_event_at(kind: u8, flags: u8, payload: [u8; LOG_PAYLOAD_BYTES], admit: Admit) -> Result<u64, Option<Refused>> {
    let r = push_record(kind, flags, payload, admit);
    if let Err(Some(why)) = r {
        count_lost(why);
    }
    r
}

/// Push one receipt's payloads as a unit ([`queue_push_n`]). Counts every one lost when the unit is refused.
fn push_events_group(kind: u8, payloads: &[[u8; LOG_PAYLOAD_BYTES]], admit: Admit) -> Result<u64, Option<Refused>> {
    let r = push_group_uncounted(kind, payloads, admit);
    if let Err(Some(why)) = r {
        for _ in 0..payloads.len() {
            count_lost(why);
        }
    }
    r
}

/// [`push_event_at`] without counting a refusal.
fn push_record(kind: u8, flags: u8, payload: [u8; LOG_PAYLOAD_BYTES], admit: Admit) -> Result<u64, Option<Refused>> {
    if !LOG_ACTIVE.load(Ordering::Acquire) { return Err(None); }
    let rec = LogRecord { ts: now_ticks(), kind, flags, payload };
    let p = queue_push(&rec, admit).map_err(Some)?;
    nudge_flusher(p.queued);
    Ok(p.seq)
}

fn count_lost(why: Refused) {
    LOG_DROPPED.fetch_add(1, Ordering::Relaxed);
    if why == Refused::Busy {
        LOG_BUSY.fetch_add(1, Ordering::Relaxed);
    }
}

/// How a `SAFETY_VIOLATION` payload is admitted: [`Admit::Safety`], the
/// records that may use the reserve, for a `SAFETY_ESTOP` that latches or releases (the next boot's latch is decided by it), for the release nonce floor (a replayed signed release is refused by it) and for the release-key pin (a swapped key is refused by it). [`Admit::Ordinary`] for every other record, a commander-lost stop and the boot self-check's synthetic record included.
fn reserve_admit(payload: &[u8; LOG_PAYLOAD_BYTES]) -> Admit {
    let latch = payload[0] == SAFETY_ESTOP && estop_action_latches(payload[1]).is_some();
    if latch || payload[0] == SAFETY_RELEASE_NONCE || payload[0] == SAFETY_OPERATOR_KEY {
        Admit::Safety
    } else {
        Admit::Ordinary
    }
}

/// A `SAFETY_ESTOP` that latches or releases: the state a file's opening records carry.
fn latch_record(rec: &LogRecord) -> bool {
    rec.kind == LOG_EVT_SAFETY_VIOLATION && rec.payload[0] == SAFETY_ESTOP && estop_action_latches(rec.payload[1]).is_some()
}

/// A reserve record found no slot: count a latching e-stop as lost (`logger_latch_stats`) and say why. Only with every queue's reserve full of safety records the flusher has not taken, or every writer handle held for [`BUSY_ROUNDS`].
fn note_latch_lost(payload: &[u8; LOG_PAYLOAD_BYTES], why: Refused) {
    if payload[0] == SAFETY_ESTOP && estop_action_latches(payload[1]) == Some(true) {
        LATCH_LOST.fetch_add(1, Ordering::Relaxed);
        match why {
            Refused::Busy => azos_records::kwarn!(
                "[SAFETY] ESTOP record LOST (action {}): every recorder queue's writer stayed taken", payload[1]),
            Refused::Full { .. } => azos_records::kwarn!(
                "[SAFETY] ESTOP record LOST (action {}): every recorder queue is full (the safety reserve too)", payload[1]),
        }
    }
}

fn now_ticks() -> u64 {
    azos_time::now()
}

/// Clock the busy wait's time bound reads. A host test can freeze it, so only the round count ends the wait. A descheduled test thread cannot.
fn busy_clock() -> u64 {
    #[cfg(test)]
    if BUSY_CLOCK_FROZEN.with(|f| f.get()) {
        return 0;
    }
    now_ticks()
}

/// `/LOG/LOGNNNNN.BIN` for `serial`. Public so a [`LogStorage`] can use the path this module promises.
pub fn make_log_path(serial: u32, out: &mut [u8; 17]) {
    out.copy_from_slice(b"/LOG/LOG00000.BIN");
    let mut n = serial % LOG_SERIAL_WRAP;
    let digits_start = 8; // "/LOG/LOG" is 8 chars, then 5 digits.
    for i in (0..5).rev() {
        out[digits_start + i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
}

/// Which of the recorder's own names a path is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RecorderName {
    /// The log directory.
    Dir,
    /// The session file of this serial.
    File(u32),
    /// Copy 0 or 1 of the stop state, at the root of the volume.
    State(u8),
}

/// The stop state's two files, at the root of the volume that holds the log.
pub const STOP_STATE_PATHS: [&[u8]; 2] = [b"/STOPST.A", b"/STOPST.B"];

/// `detail` of [`SAFETY_LOG_NAME_REFUSED`] when the directory itself was named.
pub const RECORDER_DIR_NAMED: u32 = u32::MAX;

/// The recorder's name `path` is (below the volume root, with or without the leading `/`, any case), or `None`. A path under the directory that is not a session file is no recorder name: other services keep their own files there.
pub fn recorder_name(path: &[u8]) -> Option<RecorderName> {
    let end = path.iter().position(|&c| c == 0).unwrap_or(path.len());
    let mut parts = path[..end].split(|&c| c == b'/').filter(|c| !c.is_empty());
    let first = parts.next()?;
    if let Some(copy) = STOP_STATE_PATHS.iter().position(|p| first.eq_ignore_ascii_case(&p[1..])) {
        return parts.next().is_none().then_some(RecorderName::State(copy as u8));
    }
    if !first.eq_ignore_ascii_case(&LOG_DIR_PATH[1..]) {
        return None;
    }
    let Some(file) = parts.next() else { return Some(RecorderName::Dir) };
    if parts.next().is_some() {
        return None;
    }
    log_serial_of_name(file).map(RecorderName::File)
}

static NAME_REFUSALS: AtomicU32 = AtomicU32::new(0);

/// Refusals of a change to the recorder's names so far.
pub fn recorder_name_refusals() -> u32 {
    NAME_REFUSALS.load(Ordering::Relaxed)
}

/// Start the count over, so a host test sees the 1st refusal as the 1st. `cfg(test)` keeps it out of the kernel.
#[cfg(test)]
pub fn recorder_name_refusals_reset_for_test() {
    NAME_REFUSALS.store(0, Ordering::Relaxed);
}

/// Whether the file layer may let a change through: `op` is 1 open for write or create, 2 truncate, 3 rename, 4 unlink, 5 remove a directory, 6 make a directory, and `path` the name it changes (a rename asks once for each name). Only the recorder writes, cuts, renames or removes its own files, by its own rotation, and it does not go through the file layer. Whatever right a task holds on the log directory, a change to these names is refused and recorded ([`SAFETY_LOG_NAME_REFUSED`]). Reading stays allowed, and so does every other name under the directory.
pub fn recorder_name_admitted(path: &[u8], op: u8) -> bool {
    if cfg!(feature = "recorder-names-open-canary") {
        return true;
    }
    let Some(name) = recorder_name(path) else { return true };
    let refused = NAME_REFUSALS.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    if refused.is_power_of_two() {
        let detail = match name {
            RecorderName::Dir => RECORDER_DIR_NAMED,
            RecorderName::File(serial) => serial,
            RecorderName::State(copy) => RECORDER_DIR_NAMED - 1 - copy as u32,
        };
        log_safety_violation(SAFETY_LOG_NAME_REFUSED, op, detail);
    }
    false
}

/// Serial at which `make_log_path` reuses filenames. Named so the wrap notice and the path builder cannot drift: `make_log_path` takes `serial % LOG_SERIAL_WRAP`.
pub const LOG_SERIAL_WRAP: u32 = 100_000;

#[path = "logger_replay.rs"]
mod replay;
pub use replay::*;

#[path = "logger_state.rs"]
mod state;
pub use state::*;

#[path = "logger_keys.rs"]
mod keys;
pub use keys::*;

fn open_log_file(serial: u32) -> Result<(), LogStorageError> {
    let storage = current_storage()?;
    let mut guard = LOG_FILE.acquire();
    commit_stop_state(storage, &mut guard, serial.wrapping_add(1))?;
    let file = open_file(serial, false)?;
    guard.file = Some(file);
    Ok(())
}

/// Open session `serial`'s file and write its header. The caller stores it in the flush claim. `notice_already_written`: `logger_flush`'s rotate branch already queued and flushed the wrap notice into the file being closed, the only place still holding the old handle. Anyone else passes `false` and this emits it, which covers cold `logger_init`.
fn open_file(serial: u32, notice_already_written: bool) -> Result<OpenLogFile, LogStorageError> {
    // At `LOG_SERIAL_WRAP` this open TRUNCATEs a file that holds history. The newest record is the one worth keeping. Refusing to log would go silent on the longest runs. The discard is itself an event, so a reader can tell an overwrite from an empty past. The rotate path writes that notice into the file being closed (`notice_already_written`). If this CPU's queue is full, `push_event_at` drops it, `LOG_DROPPED` moves, and the drain that would make room is the flush that just failed. That case
    // leaves the `LOG_SAFETY_COUNT` bump as the only trace, same as the cold
    // path below. Cold path: `logger_init` past the wrap, no old file. `LOG_ACTIVE` is still false, so the push is dropped before any queue while
    // `LOG_SAFETY_COUNT` still moves.
    // `log_safety_violation` bumps that counter unconditionally. The counter is the only durable trace. Only `set_serial_for_test` reaches it. `LOG_SERIAL` does not survive a boot. `the_wrap_notice_is_logged_before_the_truncating_open` checks the order and the destination.
    if serial >= LOG_SERIAL_WRAP && !notice_already_written {
        log_safety_violation(SAFETY_LOG_WRAPPED, 0, serial);
    }

    let storage = current_storage()?;
    let handle = storage.open(serial)?;

    let mut buf = [0u8; LOG_FILE_HEADER_BYTES + SNAPSHOT_MAX * LOG_RECORD_SIZE];
    let (len, snap) = write_file_header(serial, &mut buf);
    let mut off = 0;
    while off < len {
        match storage.write(handle, &buf[off..len]) {
            Ok(0) | Err(_) => {
                let _ = storage.close(handle);
                return Err(LogStorageError::Io);
            }
            Ok(w) => off += w,
        }
    }
    let _ = storage.fsync(handle);

    Ok(OpenLogFile { handle, bytes_written: len as u32, serial, snap })
}

/// Header of session `serial`, and in the same write the state a boot must not look further back for: the latch, the nonce floor, the key pin, and the open changes of keys, one record each when set. Written whole before anything else, so [`FileScan::snapshot`] holds only when the header's count is on the medium. Returns the bytes and the push number the state was read at.
fn write_file_header(serial: u32, buf: &mut [u8; LOG_FILE_HEADER_BYTES + SNAPSHOT_MAX * LOG_RECORD_SIZE]) -> (usize, u64) {
    // Read before the carries: a push numbered below it noted its latch before it took the number, so the state below is at least that new.
    let snap = NEXT_SEQ.0.load(Ordering::SeqCst);
    let ts = now_ticks();
    let mut n = 0usize;
    let mut put = |payload: [u8; LOG_PAYLOAD_BYTES]| {
        let at = LOG_FILE_HEADER_BYTES + n * LOG_RECORD_SIZE;
        let rec = LogRecord { ts, kind: LOG_EVT_SAFETY_VIOLATION, flags: 0, payload };
        let mut raw = [0u8; LOG_RECORD_SIZE];
        rec.encode(&mut raw);
        buf[at..at + LOG_RECORD_SIZE].copy_from_slice(&raw);
        n += 1;
    };
    let latch = LATCH_CARRY.load(Ordering::Relaxed);
    if latch & LATCH_SET != 0 && !cfg!(feature = "rotate-latch-canary") {
        let mut p = [0u8; LOG_PAYLOAD_BYTES];
        p[0] = SAFETY_ESTOP;
        p[1] = latch as u8;
        put(p);
    }
    let nonce = NONCE_CARRY.load(Ordering::Relaxed);
    if nonce != 0 {
        let mut p = [0u8; LOG_PAYLOAD_BYTES];
        p[0] = SAFETY_RELEASE_NONCE;
        p[4..8].copy_from_slice(&(nonce as u32).to_le_bytes());
        p[8..12].copy_from_slice(&((nonce >> 32) as u32).to_le_bytes());
        put(p);
    }
    if let Some(pin) = *KEY_PIN_CARRY.lock() {
        put(pin.payload());
    }
    for change in key_changes_open().iter().flatten() {
        put(change.payload(BEGUN));
    }
    buf[..LOG_FILE_HEADER_BYTES].fill(0);
    buf[0..4].copy_from_slice(LOG_FILE_MAGIC);
    buf[4..6].copy_from_slice(&LOG_FILE_VERSION.to_le_bytes());
    buf[6] = n as u8;
    buf[8..12].copy_from_slice(&serial.to_le_bytes());
    buf[12..16].copy_from_slice(&(ts as u32).to_le_bytes());
    (LOG_FILE_HEADER_BYTES + n * LOG_RECORD_SIZE, snap)
}

pub fn logger_ring_len() -> usize {
    ring_len()
}

/// Open file's serial, or 0 if none.
pub fn logger_current_serial() -> u32 {
    LOG_FILE.acquire().file.as_ref().map(|f| f.serial).unwrap_or(0)
}

#[cfg(test)]
std::thread_local! {
    static TELEMETRY_ON_RING: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Host suites, per thread: telemetry encoders push into the flight recorder's queues (`on`) or, by default, the record region's telemetry ring.
#[cfg(test)]
pub fn telemetry_on_ring_for_test(on: bool) {
    TELEMETRY_ON_RING.with(|c| c.set(on));
}

/// Force the serial. The wrap path (`LOG_SERIAL_WRAP`) is 100_000 rotations, which no host suite can afford. `cfg(test)` keeps it out of the kernel.
#[cfg(test)]
pub fn set_serial_for_test(n: u32) {
    LOG_SERIAL.store(n, Ordering::Relaxed);
}

#[cfg(test)]
std::thread_local! {
    static CPU_FOR_TEST: core::cell::Cell<Option<usize>> = const { core::cell::Cell::new(None) };
    static BUSY_CLOCK_FROZEN: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Run once by the next push, between taking its number and publishing the record: the window the flusher must wait in.
#[cfg(test)]
static PUSH_GAP_HOOK: AtomicFn<fn()> = AtomicFn::new();

#[cfg(test)]
pub fn set_push_gap_hook_for_test(f: Option<fn()>) {
    PUSH_GAP_HOOK.set(f);
}

/// After each round that found a writer handle taken, with the round number from 0. A test frees the handles in a chosen round.
#[cfg(test)]
static BUSY_HOOK: AtomicFn<fn(usize)> = AtomicFn::new();

#[cfg(test)]
pub fn set_busy_hook_for_test(f: Option<fn(usize)>) {
    BUSY_HOOK.set(f);
}

#[cfg(test)]
pub fn freeze_busy_clock_for_test(frozen: bool) {
    BUSY_CLOCK_FROZEN.with(|f| f.set(frozen));
}

/// Once, on the next push that finds a queue full and spills, with that queue. A test takes its writer handle there.
#[cfg(test)]
static FULL_HOOK: AtomicFn<fn(usize)> = AtomicFn::new();

#[cfg(test)]
pub fn set_full_hook_for_test(f: Option<fn(usize)>) {
    FULL_HOOK.set(f);
}

#[cfg(test)]
pub fn hold_writer_for_test(q: usize) -> HeldWriters {
    HeldWriters {
        _writers: std::vec![loop {
            if let Some(w) = QUEUES[q].producer() {
                break w;
            }
            std::thread::yield_now();
        }],
    }
}

/// Spins the flusher spent waiting for a number a producer was publishing.
#[cfg(test)]
static GAP_WAITS: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
pub fn gap_waits_for_test() -> u64 {
    GAP_WAITS.load(Ordering::Relaxed)
}

#[cfg(test)]
pub struct HeldWriters {
    _writers: std::vec::Vec<azos_rings::Producer<'static, Queued, LOG_QUEUE_CAPACITY>>,
}

#[cfg(test)]
pub fn hold_writers_for_test() -> HeldWriters {
    HeldWriters {
        _writers: QUEUES.iter().map(|q| loop {
            if let Some(w) = q.producer() {
                break w;
            }
            std::thread::yield_now();
        }).collect(),
    }
}

#[cfg(test)]
pub fn flush_requests_for_test() -> u32 {
    FLUSH_REQ.load(Ordering::SeqCst)
}

/// Host suites, per thread: the CPU whose queue this thread's pushes try first. `None`: the build's `cpu_tag` (0 on the host).
#[cfg(test)]
pub fn cpu_for_test(cpu: Option<usize>) {
    CPU_FOR_TEST.with(|c| c.set(cpu));
}

/// Each test takes its own device, so the statics the suites share do not interleave.
#[cfg(test)]
mod receipt_index_tests {
    use super::*;

    /// Timebase ticks in `ms` milliseconds.
    fn ms(n: u64) -> u64 {
        n * (azos_time::TIMER_FREQ / 1000)
    }

    fn payload(kind: u8, class: u8, subject: u16) -> [u8; LOG_PAYLOAD_BYTES] {
        let mut p = [0u8; LOG_PAYLOAD_BYTES];
        p[0] = kind;
        p[1] = class;
        p[2..4].copy_from_slice(&subject.to_le_bytes());
        p
    }

    const DRIVE: u8 = 1;
    const STOP: u8 = 0;

    /// **Canary.** Key the cell by `subject` alone in `receipt_cell`: the second device answers the first one's receipt, red.
    #[test]
    fn a_receipt_is_found_by_device_and_kind() {
        let (a, b) = ((1u16 << 8) | 5, (1u16 << 8) | 6);
        assert_eq!(receipt_ages_at(a, DRIVE, ms(1000)), (NO_RECEIPT_AGE, NO_RECEIPT_AGE), "no receipt yet");
        receipt_note(&payload(1, DRIVE, 5), ms(100));
        assert_eq!(receipt_ages_at(a, DRIVE, ms(350)), (250, NO_RECEIPT_AGE));
        assert_eq!(receipt_ages_at(a, STOP, ms(350)), (NO_RECEIPT_AGE, 250), "the other kind sees it as its contrary");
        assert_eq!(receipt_ages_at(b, DRIVE, ms(350)), (NO_RECEIPT_AGE, NO_RECEIPT_AGE), "another wheel");
    }

    /// **Canary.** Store instead of `fetch_max` in `receipt_note`: the stale note turns the age back, red.
    #[test]
    fn the_newest_receipt_of_each_kind_is_kept() {
        let d = (2u16 << 8) | 1;
        receipt_note(&payload(2, DRIVE, 1), ms(100));
        receipt_note(&payload(2, STOP, 1), ms(200));
        assert_eq!(receipt_ages_at(d, DRIVE, ms(300)), (200, 100), "stopped after it was driven");
        receipt_note(&payload(2, DRIVE, 1), ms(250));
        assert_eq!(receipt_ages_at(d, DRIVE, ms(300)), (50, 100), "driven again after the stop");
        receipt_note(&payload(2, DRIVE, 1), ms(120));
        assert_eq!(receipt_ages_at(d, DRIVE, ms(300)), (50, 100), "a stale note does not regress it");
    }

    /// **Canary.** Drop the bound on `subject` in `receipt_cell`: the note lands in the next kind's cells, red.
    #[test]
    fn coordinates_outside_the_index_leave_no_receipt() {
        let edge = (3u16 << 8) | (RECEIPT_SUBJECTS as u16 - 1);
        receipt_note(&payload(2, DRIVE, RECEIPT_SUBJECTS as u16), ms(10));
        receipt_note(&payload(RECEIPT_EFFECT_KINDS as u8, DRIVE, 0), ms(10));
        receipt_note(&payload(3, 2, 0), ms(10));
        assert_eq!(receipt_ages_at(edge, DRIVE, ms(20)), (NO_RECEIPT_AGE, NO_RECEIPT_AGE));
        assert_eq!(receipt_ages_at(3 << 8, DRIVE, ms(20)), (NO_RECEIPT_AGE, NO_RECEIPT_AGE), "not the next kind's first device");
        assert_eq!(receipt_ages_at(3 << 8, 2, ms(20)), (NO_RECEIPT_AGE, NO_RECEIPT_AGE), "a kind past the classes");
        assert_eq!(receipt_ages_at((RECEIPT_EFFECT_KINDS as u16) << 8, DRIVE, ms(20)), (NO_RECEIPT_AGE, NO_RECEIPT_AGE));
        receipt_note(&payload(3, DRIVE, RECEIPT_SUBJECTS as u16 - 1), ms(10));
        assert_eq!(receipt_ages_at(edge, DRIVE, ms(20)), (10, NO_RECEIPT_AGE), "the last device is held");
    }

    #[test]
    fn age_is_exact_and_bounded() {
        let f = azos_time::TIMER_FREQ;
        assert_eq!(receipt_ms(0, f), 1000);
        assert_eq!(receipt_ms(0, f / 1000 - 1), 0);
        assert_eq!(receipt_ms(7, 7 + 3 * f + f / 2), 3500);
        assert_eq!(receipt_ms(1, u64::MAX) / 1000, (u64::MAX - 1) / f);
        assert_eq!(receipt_ms(100, 50), 0);
    }
}
