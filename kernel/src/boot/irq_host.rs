// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The scheduler, IPC and sound-server side of the interrupt glue (`azos_irq::IrqHost`).

use azos_irq::{IrqHost, Refusal, Share};
use azos_sched::rt::{self, Reservation};
use azos_sched::{BlockOutcome, WaitReason};

pub(crate) struct Host;

impl Host {
    /// The ISA's chip latches an edge that arrives while a line is masked, so the kernel's lines can be served by the irq thread.
    pub(crate) const THREADS_KERNEL_LINES: bool = <crate::arch_entry::Entry as azos_arch::ArchEntry>::THREADS_KERNEL_LINES;

    /// The irq thread's body for one kernel line: the ISA's own handler body.
    pub(crate) fn kernel_line_bottom_half(line: u32) {
        use azos_arch::ArchEntry as _;
        crate::arch_entry::Entry.kernel_line_bottom_half(line);
    }
}

impl IrqHost for Host {
    type BindError = azos_ipc::irq_bind::BindError;

    fn spawn_pinned(name: &str, entry: fn(usize), cpu: usize, priority: u32) -> bool {
        let free = azos_sched::free_task_slots() != 0;
        if free {
            azos_sched::task_create_affinity(name, entry, cpu, priority, cpu as i8);
        }
        free
    }

    fn current_tid() -> u32 {
        azos_sched::current_task_tid()
    }

    fn reserve(share: Share) -> Result<(), Refusal> {
        let me = azos_sched::idx_for_tid(azos_sched::current_task_tid()).unwrap_or(usize::MAX);
        let r = Reservation {
            runtime_us: share.runtime_us,
            period_us: share.period_us,
            deadline_us: 0,
            cpu_mask: 1 << share.cpu,
            band: azos_sched::task::is_rt_priority(share.level),
            level: share.level,
        };
        rt::reserve(me, r).map(|_| ()).map_err(|e| Refusal { name: e.name(), code: e.code() })
    }

    fn exit_task() -> ! {
        azos_sched::task_exit()
    }

    fn create_port(tid: u32) -> Option<u32> {
        azos_ipc::port::port_create_ref(tid as usize)
    }

    fn bind(line: u32, tid: u32, port: u32, cpu: u32) -> Result<(), Self::BindError> {
        azos_ipc::irq_bind::irq_bind_port_budgeted(line, tid, port, line as u64, azos_ipc::irq_bind::Route::Cpu(cpu)).map(|_| ())
    }

    fn unbind(line: u32, tid: u32) {
        let _ = azos_ipc::irq_bind::irq_unbind(&azos_irq::CHIP, line, tid);
    }

    fn wait_line(port: u32, tid: u32, now: fn() -> u64) -> Option<u32> {
        let waited = azos_ipc::port::port_wait_until_ref(port, tid, u64::MAX, now, |until| {
            let reason = match until {
                None => WaitReason::Port(port),
                Some(ns) => WaitReason::Timer(azos_abi::time::ns_to_ticks_ceil(ns, azos_time::freq())),
            };
            azos_sched::task_block_killable(reason) == BlockOutcome::Refused
        });
        let Ok(Some(event)) = waited else { return None };
        (event.source_type == azos_abi::syscall_nr::PORT_EVENT_IRQ).then_some(event.source_id)
    }

    fn ack_unmask(line: u32, tid: u32) {
        let _ = azos_ipc::irq_bind::irq_ack_unmask(&azos_irq::CHIP, line, tid);
    }

    fn wait_for_interrupt() {
        use azos_arch::Cpu as _;
        azos_arch::ARCH.wait_for_interrupt();
    }

    fn sleep_until(deadline: u64) {
        azos_sched::task_block(WaitReason::Timer(deadline));
    }

    fn sleep_until_killable(deadline: u64) -> bool {
        azos_sched::task_block_killable(WaitReason::Timer(deadline)) != BlockOutcome::Refused
    }

    fn wake_sleeper(tid: u32) {
        azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, WaitReason::Timer(_)));
    }

    fn wake_audio_pump() -> bool {
        azos_syscall::devices::wake_pump()
    }
}

// The thread exists, is pinned where it was asked, holds its reservation, and every kernel line registered with it is bound to its port, the console's included.
#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    fn irq_thread_serves_kernel_lines() {
        use crate::irq_thread;
        if !azos_limits::IRQ_THREADED {
            return azos_ktest::skip!("IRQ_THREADED is off: the kernel's lines run in the interrupt handler");
        }
        if !irq_thread::THREADS_LINES {
            return azos_ktest::skip!("this ISA's chip loses an edge that arrives on a masked line: its kernel lines stay in the interrupt handler");
        }
        let mut up = None;
        if !crate::ktest::until_for(10_000, || {
            up = irq_thread::status();
            up.is_some()
        }) {
            return Err("the irq-thread never came up");
        }
        let (tid, cpu, bound) = up.ok_or("the irq-thread never came up")?;
        let idx = azos_sched::idx_for_tid(tid).ok_or("the irq-thread has no task slot")?;
        if rt::task_reservation(idx).is_none() {
            return Err("the irq-thread holds no reservation");
        }
        if azos_sched::task_cpu_affinity(tid) != Some(cpu as i8) {
            return Err("the irq-thread is not pinned to the CPU it reserved on");
        }
        if !bound {
            return Err("a kernel line registered with the irq-thread is not bound to its port");
        }
        let console = azos_console::uart::console_irq();
        if !irq_thread::deferred(console) || azos_ipc::irq_bind::irq_bindings_of(console) != 1 {
            return Err("the console line is not served by the irq-thread");
        }
        Ok(())
    }
}
