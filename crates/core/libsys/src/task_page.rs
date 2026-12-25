// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The calling thread's own vDSO page (`VTP_*` of `azos_abi::vdso`): its counters, its last refusal and its bound sensors.

use azos_abi::vdso::{
    VDSO_TASK, VDSO_TASK_MAGIC, VTP_CPU_TIME, VTP_DOMAIN_LABEL, VTP_LAST_DECISION, VTP_LAST_READY_SITE, VTP_LAST_SAMPLE, VTP_MAGIC,
    VTP_OWNER_TID, VTP_PUBLISHES, VTP_SENSORS, VTP_SENSOR_ACQ_NS, VTP_SENSOR_DATA, VTP_SENSOR_DATA_MAX,
    VTP_SENSOR_FLAGS, VTP_SENSOR_INSTANCE, VTP_SENSOR_MASK, VTP_SENSOR_SLOTS, VTP_SENSOR_STRIDE, VTP_SEQ, VTP_SW_PREEMPTED, VTP_SW_VOLUNTARY, VTP_SYSCALLS, VTP_USER_VA_TOP, VTP_VERSION,
};
use azos_abi::version::Version;
use core::sync::atomic::{fence, Ordering};

/// The page of the thread that mapped it. The kernel unmaps it when that thread ends, so the value stays in the thread:
/// the raw pointer makes it neither `Send` nor `Sync`.
pub struct TaskPage {
    base: *const u8,
}

/// The thread's own counters.
#[derive(Clone, Copy, Debug, Default)]
pub struct VdsoTaskCounters {
    pub owner_tid: u32,
    /// Timebase ticks, sampled at timer interrupts (tick-granular).
    pub cpu_time: u64,
    pub switches_voluntary: u64,
    pub switches_preempted: u64,
    /// `ready_site` tag: low nibble 1 create, 2 preempt, 3 kc24, 4 wake,
    /// 5 reap, 6 rebalance; the bits above the nibble the hart that set it.
    pub last_ready_site: u32,
    pub sensor_mask: u32,
    pub publishes: u64,
    pub last_sample: u64,
    /// System calls the thread has entered, as of the last timer interrupt; 0 from a kernel that does not serve
    /// minor 3 of the page or counts no entries.
    pub syscalls: u64,
    /// [`TaskPage::domain_label`].
    pub domain_label: u64,
}

/// One published sensor value's header, from [`TaskPage::sensor`].
#[derive(Clone, Copy, Debug)]
pub struct VdsoSensorValue {
    /// Samples of this sensor published into the page (never 0 here).
    pub seq: u32,
    /// Bytes copied into the caller's buffer.
    pub len: usize,
    /// Timebase counter when this sample was published into the page. Not its age: that is `acq_ns`.
    pub stamp: u64,
    /// When the value was acquired, on `vdso_now_ns`'s clock; 0 when unknown. The one word that says how fresh it is
    /// (`sample_is_fresh_ns`): a sensor that stopped keeps its last value here.
    pub acq_ns: u64,
    /// `azos_abi::sensor_sample::SENSOR_SAMPLE_FLAG_*`.
    pub flags: u32,
}

impl TaskPage {
    /// The page at `base`; `None` when it is not one, or of a layout major this program does not read.
    ///
    /// # Safety
    /// `base` is 8-byte aligned and readable for 4096 bytes as long as the calling thread runs.
    pub(crate) unsafe fn at(base: *const u8) -> Option<TaskPage> {
        let page = TaskPage { base };
        let known = page.u32_at(VTP_MAGIC) == VDSO_TASK_MAGIC
            && Version::from_word(page.u32_at(VTP_VERSION)).major == VDSO_TASK.major;
        known.then_some(page)
    }

    fn u32_at(&self, off: usize) -> u32 {
        // SAFETY: `at`'s contract; every caller passes a field offset of the layout.
        unsafe { core::ptr::read_volatile(self.base.add(off).cast()) }
    }

    fn u64_at(&self, off: usize) -> u64 {
        // SAFETY: as `u32_at`.
        unsafe { core::ptr::read_volatile(self.base.add(off).cast()) }
    }

    /// `f` again until no publication overlapped it.
    pub(crate) fn read<T>(&self, mut f: impl FnMut() -> T) -> T {
        loop {
            let seq = self.u32_at(VTP_SEQ);
            if seq & 1 == 0 {
                fence(Ordering::Acquire);
                let v = f();
                fence(Ordering::Acquire);
                if self.u32_at(VTP_SEQ) == seq {
                    return v;
                }
            }
            core::hint::spin_loop();
        }
    }

    pub fn counters(&self) -> VdsoTaskCounters {
        self.read(|| VdsoTaskCounters {
            owner_tid: self.u32_at(VTP_OWNER_TID),
            cpu_time: self.u64_at(VTP_CPU_TIME),
            switches_voluntary: self.u64_at(VTP_SW_VOLUNTARY),
            switches_preempted: self.u64_at(VTP_SW_PREEMPTED),
            last_ready_site: self.u32_at(VTP_LAST_READY_SITE),
            sensor_mask: self.u32_at(VTP_SENSOR_MASK),
            publishes: self.u64_at(VTP_PUBLISHES),
            last_sample: self.u64_at(VTP_LAST_SAMPLE),
            syscalls: self.u64_at(VTP_SYSCALLS),
            domain_label: self.u64_at(VTP_DOMAIN_LABEL),
        })
    }

    /// This process's label: a number to tell it apart in a log or a file name, never given to another before a
    /// reboot. It names no object: no call takes it. `None` when the kernel published none.
    pub fn domain_label(&self) -> Option<u64> {
        Some(self.read(|| self.u64_at(VTP_DOMAIN_LABEL))).filter(|&l| l != 0)
    }

    /// One past the highest address this process is given, the same for its whole life: how many high bits of a pointer
    /// are free for a mark. `None` when the kernel published none.
    pub fn user_va_top(&self) -> Option<u64> {
        Some(self.read(|| self.u64_at(VTP_USER_VA_TOP))).filter(|&top| top != 0)
    }

    /// This thread's id and the receipt of its last refusal (0: none yet), the pair `Decisions::resolve` takes.
    pub fn last_decision(&self) -> (u32, u64) {
        self.read(|| (self.u32_at(VTP_OWNER_TID), self.u64_at(VTP_LAST_DECISION)))
    }

    /// Copy sensor `instance`'s latest published value into `out`. `None` without a slot or a publication: only a
    /// bound sensor is published, and no longer than the capability it was bound with lasts.
    pub fn sensor(&self, instance: u32, out: &mut [u8]) -> Option<VdsoSensorValue> {
        if instance as usize >= VTP_SENSOR_SLOTS {
            return None;
        }
        let slot = VTP_SENSORS + instance as usize * VTP_SENSOR_STRIDE;
        // Whole words inside the seqlock, bytes after: a `copy_from_slice` per word is a `memcpy` each.
        let mut w = [0u64; VTP_SENSOR_DATA_MAX / 8];
        let (seq, len, stamp, acq_ns, flags, published) = self.read(|| {
            for (i, x) in w.iter_mut().enumerate() {
                *x = self.u64_at(slot + VTP_SENSOR_DATA + i * 8);
            }
            (
                self.u32_at(slot),
                self.u32_at(slot + 4) as usize,
                self.u64_at(slot + 8),
                self.u64_at(slot + VTP_SENSOR_ACQ_NS),
                self.u32_at(slot + VTP_SENSOR_FLAGS),
                self.u32_at(slot + VTP_SENSOR_INSTANCE),
            )
        });
        // `seq` alone decides: asking the bound mask too would hide a kernel that published an unbound sensor, the
        // failure vsbench's scope canary catches.
        if seq == 0 || published != instance {
            return None;
        }
        let n = len.min(out.len()).min(VTP_SENSOR_DATA_MAX);
        let (whole, tail) = out[..n].split_at_mut(n & !7);
        for (c, x) in whole.chunks_exact_mut(8).zip(w.iter()) {
            c.copy_from_slice(&x.to_le_bytes());
        }
        let last = w[(n / 8).min(w.len() - 1)].to_le_bytes();
        tail.copy_from_slice(&last[..tail.len()]);
        Some(VdsoSensorValue { seq, len: n, stamp, acq_ns, flags })
    }
}
