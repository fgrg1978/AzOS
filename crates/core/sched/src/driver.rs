// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A registry of driver entries. It restarts nothing: nothing calls `driver_start`.
//! The cold-restart supervisor is `supervisor.rs`, which shares this cooldown.

use azos_sync::SpinLock;

const MAX_DRIVERS: usize = 16;

const MAX_MMIO_PER_DRIVER: usize = 4;

const MAX_IRQS_PER_DRIVER: usize = 4;

/// Unresponsive after this many milliseconds.
const DRIVER_TIMEOUT_MS: u64 = 5000;

/// This table's restart cap. `supervisor.rs` uses `SUP_RESTART_BURST` within `SUP_RESTART_INTERVAL_S` instead.
pub const DRIVER_MAX_RESTARTS: u8 = azos_limits::DRIVER_MAX_RESTARTS as u8;

/// Cooldown in milliseconds. The supervisor's first restart is immediate. Later ones wait this long.
pub const DRIVER_RESTART_COOLDOWN_MS: u64 = 1000;

const DRIVER_NAME_LEN: usize = 32;

#[derive(Clone, Copy, PartialEq)]
pub enum DriverState {
    Empty,
    Registered,
    Running,
    Stopped,
    Crashed,
}
#[derive(Clone, Copy)]
pub struct MmioRegion {
    pub base: usize,
    pub size: usize,
}

impl MmioRegion {
    const fn empty() -> Self {
        MmioRegion { base: 0, size: 0 }
    }
}

/// Registry entry for a single driver.
#[derive(Clone, Copy)]
pub struct DriverEntry {
    pub name: [u8; DRIVER_NAME_LEN],
    pub state: DriverState,
    /// TID, not a pool slot: slots are recycled, so a slot key would blame the next occupant. 0 is never a live TID. After 2^32 creates a stale entry can alias.
    pub task_tid: u32,
    pub mmio: [MmioRegion; MAX_MMIO_PER_DRIVER],
    pub mmio_count: u8,
    pub irqs: [u32; MAX_IRQS_PER_DRIVER],
    pub irq_count: u8,
    pub restart_count: u8,
    pub last_heartbeat: u64,
    pub last_crash: u64,
}

impl DriverEntry {
    const fn empty() -> Self {
        DriverEntry {
            name: [0; DRIVER_NAME_LEN],
            state: DriverState::Empty,
            task_tid: 0, // 0 = no task; never a live TID (see field doc)
            mmio: [MmioRegion::empty(); MAX_MMIO_PER_DRIVER],
            mmio_count: 0,
            irqs: [0; MAX_IRQS_PER_DRIVER],
            irq_count: 0,
            restart_count: 0,
            last_heartbeat: 0,
            last_crash: 0,
        }
    }
}

struct DriverTable {
    entries: [DriverEntry; MAX_DRIVERS],
    count: usize,
}

impl DriverTable {
    const fn new() -> Self {
        DriverTable {
            entries: [DriverEntry::empty(); MAX_DRIVERS],
            count: 0,
        }
    }
}

static DRIVERS: SpinLock<DriverTable> = SpinLock::new(DriverTable::new());

pub fn driver_register(name: &[u8]) -> Option<usize> {
    if name.is_empty() {
        return None;
    }
    let mut table = DRIVERS.lock();
    if table.count >= MAX_DRIVERS {
        return None;
    }

    for (i, entry) in table.entries.iter_mut().enumerate() {
        if entry.state == DriverState::Empty {
            *entry = DriverEntry::empty();
            let copy_len = name.len().min(DRIVER_NAME_LEN);
            entry.name[..copy_len].copy_from_slice(&name[..copy_len]);
            entry.state = DriverState::Registered;
            table.count += 1;
            return Some(i);
        }
    }
    None
}

pub fn driver_set_mmio(id: usize, base: usize, size: usize) -> bool {
    let mut table = DRIVERS.lock();
    if id >= MAX_DRIVERS {
        return false;
    }
    // Masked after the check (Spectre v1, `azos_limits::nospec`).
    let id = azos_limits::nospec::array_index_nospec(id, MAX_DRIVERS);
    let entry = &mut table.entries[id];
    if entry.state == DriverState::Empty {
        return false;
    }
    let idx = entry.mmio_count as usize;
    if idx >= MAX_MMIO_PER_DRIVER {
        return false;
    }
    entry.mmio[idx] = MmioRegion { base, size };
    entry.mmio_count += 1;
    true
}

pub fn driver_set_irq(id: usize, irq: u32) -> bool {
    let mut table = DRIVERS.lock();
    if id >= MAX_DRIVERS {
        return false;
    }
    let id = azos_limits::nospec::array_index_nospec(id, MAX_DRIVERS);
    let entry = &mut table.entries[id];
    if entry.state == DriverState::Empty {
        return false;
    }
    let idx = entry.irq_count as usize;
    if idx >= MAX_IRQS_PER_DRIVER {
        return false;
    }
    entry.irqs[idx] = irq;
    entry.irq_count += 1;
    true
}

/// Bind `id` to TID `task_tid` and mark it running. `false`, nothing changed, when the slot is empty, `task_tid` is 0, or the restart budget is spent.
/// `restart_count` is not reset. It saturates: `u8` with overflow checks and `panic = "abort"` would reset the board on wrap.
pub fn driver_start(id: usize, task_tid: u32) -> bool {
    let mut table = DRIVERS.lock();
    if id >= MAX_DRIVERS {
        return false;
    }
    let id = azos_limits::nospec::array_index_nospec(id, MAX_DRIVERS);
    // 0 is the "no task" sentinel — accepting it would make every empty
    // entry a crash-match target for a task that never existed.
    if task_tid == 0 {
        return false;
    }
    let entry = &mut table.entries[id];
    if entry.state == DriverState::Empty {
        return false;
    }
    if entry.restart_count > DRIVER_MAX_RESTARTS {
        return false; // permanently failed — needs explicit operator action
    }
    entry.task_tid = task_tid;
    entry.state = DriverState::Running;
    entry.last_heartbeat = 0;
    true
}

/// The task `task_tid` exited. `last_crash` is left alone, so the cooldown does not apply. Callers with a clock use [`driver_on_crash_with_time`].
pub fn driver_on_crash(task_tid: u32) {
    let mut table = DRIVERS.lock();
    if task_tid == 0 {
        return; // sentinel, never a live task
    }
    for entry in table.entries.iter_mut() {
        if entry.state == DriverState::Running && entry.task_tid == task_tid {
            entry.state = DriverState::Crashed;
            // Saturating: `restart_count` is u8, overflow checks are on, and `panic = "abort"` would reset the board.
            entry.restart_count = entry.restart_count.saturating_add(1);
            return;
        }
    }
}

/// As [`driver_on_crash`], and stamps `last_crash` so the cooldown applies. `now_ms` is milliseconds.
pub fn driver_on_crash_with_time(task_tid: u32, now_ms: u64) {
    let mut table = DRIVERS.lock();
    if task_tid == 0 {
        return; // sentinel, never a live task
    }
    for entry in table.entries.iter_mut() {
        if entry.state == DriverState::Running && entry.task_tid == task_tid {
            entry.state = DriverState::Crashed;
            // See driver_on_crash for why this is saturating.
            entry.restart_count = entry.restart_count.saturating_add(1);
            entry.last_crash = now_ms;
            return;
        }
    }
}

/// Heartbeat past `DRIVER_TIMEOUT_MS` marks the driver crashed. A crashed one past its cooldown, still under the restart cap, goes back to `Registered`. How many did.
pub fn driver_check_health(now_ms: u64) -> usize {
    let mut table = DRIVERS.lock();
    let mut needs_restart = 0usize;

    for entry in table.entries.iter_mut() {
        match entry.state {
            DriverState::Running => {
                if entry.last_heartbeat > 0
                    && now_ms.saturating_sub(entry.last_heartbeat) > DRIVER_TIMEOUT_MS
                {
                    entry.state = DriverState::Crashed;
                    entry.restart_count = entry.restart_count.saturating_add(1);
                    entry.last_crash = now_ms;
                }
            }
            DriverState::Crashed => {
                if entry.restart_count <= DRIVER_MAX_RESTARTS
                    && now_ms.saturating_sub(entry.last_crash) >= DRIVER_RESTART_COOLDOWN_MS
                {
                    entry.state = DriverState::Registered;
                    needs_restart += 1;
                }
            }
            _ => {}
        }
    }

    needs_restart
}

pub fn driver_info(id: usize) -> Option<DriverEntry> {
    let table = DRIVERS.lock();
    if id >= MAX_DRIVERS {
        return None;
    }
    let id = azos_limits::nospec::array_index_nospec(id, MAX_DRIVERS);
    let entry = &table.entries[id];
    if entry.state == DriverState::Empty {
        return None;
    }
    Some(*entry)
}

pub fn driver_count() -> usize {
    DRIVERS.lock().count
}

pub const DRIVER_PATH_MAX_LEN: usize = 64;

#[derive(Clone, Copy)]
pub struct DriverDescriptor {
    pub name: [u8; DRIVER_NAME_LEN],
    pub name_len: u8,
    pub elf_path: [u8; DRIVER_PATH_MAX_LEN],
    pub elf_path_len: u8,
    pub mmio: [MmioRegion; MAX_MMIO_PER_DRIVER],
    pub mmio_count: u8,
    pub irqs: [u32; MAX_IRQS_PER_DRIVER],
    pub irq_count: u8,
}

impl DriverDescriptor {
    pub const fn empty() -> Self {
        Self {
            name: [0; DRIVER_NAME_LEN],
            name_len: 0,
            elf_path: [0; DRIVER_PATH_MAX_LEN],
            elf_path_len: 0,
            mmio: [MmioRegion::empty(); MAX_MMIO_PER_DRIVER],
            mmio_count: 0,
            irqs: [0; MAX_IRQS_PER_DRIVER],
            irq_count: 0,
        }
    }
}

pub const MAX_SPAWN_DESCRIPTORS: usize = 8;

/// Nothing populates or reads these. The kernel restarts `supervisor.rs`'s table. The component manager starts its own.
static mut SPAWN_DESCRIPTORS: [DriverDescriptor; MAX_SPAWN_DESCRIPTORS] = {
    const EMPTY: DriverDescriptor = DriverDescriptor::empty();
    [EMPTY; MAX_SPAWN_DESCRIPTORS]
};
static mut SPAWN_COUNT: usize = 0;

pub fn driver_add_spawn_descriptor(desc: DriverDescriptor) -> bool {
    unsafe {
        if SPAWN_COUNT >= MAX_SPAWN_DESCRIPTORS {
            return false;
        }
        SPAWN_DESCRIPTORS[SPAWN_COUNT] = desc;
        SPAWN_COUNT += 1;
        true
    }
}

pub fn driver_spawn_count() -> usize {
    unsafe { SPAWN_COUNT }
}

pub fn driver_spawn_descriptor(idx: usize) -> Option<DriverDescriptor> {
    unsafe {
        if idx >= SPAWN_COUNT { return None; }
        Some(SPAWN_DESCRIPTORS[idx])
    }
}

/// Register the name, MMIO and IRQs. The caller loads the ELF. The registry id, or `None`.
pub fn driver_spawn_register(desc: &DriverDescriptor) -> Option<usize> {
    let name = &desc.name[..desc.name_len as usize];

    let drv_id = driver_register(name)?;

    for i in 0..desc.mmio_count as usize {
        driver_set_mmio(drv_id, desc.mmio[i].base, desc.mmio[i].size);
    }

    for i in 0..desc.irq_count as usize {
        driver_set_irq(drv_id, desc.irqs[i]);
    }

    Some(drv_id)
}
