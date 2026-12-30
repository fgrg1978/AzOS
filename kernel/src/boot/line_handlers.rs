// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's own lines in the descriptor table (`azos_irq::desc::DESCS`): each driver registers the handler it already has, under the
//! number its line or vector carries, before the controller enables it. The interrupt path of an ISA that serves its lines from the table
//! ([`SERVED`]) runs [`dispatch`] and keeps only claim, complete and its own vectors.

use azos_irq::desc::{self, Dispatch, Handler, HandlerFn, DESCS, NEVER_DEFER};
pub(crate) use azos_irq::desc::THREADABLE;
use azos_irq::IrqChip as _;

/// This ISA's interrupt path dispatches through the table. Until it does, registering is a no-op, so a line stays with the chain that serves it.
pub(crate) const SERVED: bool = true;

/// The hardware interrupt number a message-signalled `token` is registered under: the LPI's INTID where messages are LPIs, the number the
/// controller reports elsewhere.
pub(crate) const fn vector_hwirq(token: u32) -> u32 {
    if desc::LPI_DESCS != 0 { desc::LPI_INTID_FIRST + token } else { token }
}

/// Register `func` for `line`, which it is called with. `false` when the table refuses, and then the caller keeps its device polled. The
/// line is masked only when nobody can serve it (no descriptor, bad flags): a line another handler holds, or that was just released, is
/// theirs and stays as it is.
pub(crate) fn bind(line: u32, func: HandlerFn, flags: u32) -> bool {
    if !SERVED {
        return true;
    }
    match register(line, line, func, flags) {
        Ok(()) => true,
        Err((why, unserved)) => {
            azos_records::kerr!("[IRQ] kernel line {} has no handler ({})", line, why);
            if unserved {
                azos_irq::CHIP.mask(line);
            }
            false
        }
    }
}

/// [`bind`] for a message-signalled vector: a vector cannot be masked, so a refusal is only recorded.
pub(crate) fn bind_vector(token: u32, func: HandlerFn) {
    let _ = serve_vector(token, func);
}

/// [`bind_vector`] for a caller that looks at its device itself when the answer is `false`: nobody serves the vector.
pub(crate) fn serve_vector(token: u32, func: HandlerFn) -> bool {
    if !SERVED {
        return true;
    }
    let done = register(vector_hwirq(token), token, func, 0);
    if let Err((why, _)) = done {
        azos_records::kerr!("[IRQ] vector {} has no handler ({})", token, why);
    }
    done.is_ok()
}

/// The refusal, and whether it leaves the line with no handler at all.
fn register(hwirq: u32, token: u32, func: HandlerFn, flags: u32) -> Result<(), (&'static str, bool)> {
    let index = desc::index(hwirq).ok_or(("no descriptor", true))?;
    DESCS.register(index, Handler { func, token, flags }, |_| true).map_err(|e| match e {
        desc::RegisterError::Range => ("past the table", e.leaves_unserved()),
        desc::RegisterError::Flags => ("bad flags", e.leaves_unserved()),
        desc::RegisterError::Busy => ("the line is taken", e.leaves_unserved()),
        desc::RegisterError::Retiring => ("the line was released a moment ago", e.leaves_unserved()),
        desc::RegisterError::Inside => ("a call of the last handler is still inside", e.leaves_unserved()),
    })
}

/// Take the handler off a line that was never enabled, or that nothing delivers to any more. For a message vector ([`vector_hwirq`]) this
/// comes before its number goes back to the pool. A call still running when the wait ends leaves the number in quarantine: its pool passes
/// over it until the call has left ([`desc::settled`]).
pub(crate) fn unbind(line: u32) {
    if !SERVED {
        return;
    }
    let end = azos_time::now().saturating_add(desc::leave_ticks(azos_time::TIMER_FREQ));
    if !desc::retire(line, || azos_time::now() >= end) {
        azos_records::kwarn!("[IRQ] a call of the handler of line {} is still running: not reused until it leaves ({} such now)", line, DESCS.quarantined());
    }
}

/// Give `line` back where it is released, after the controller masked it: the handler goes, the calls inside end, and a grace period
/// passes before the line can be given to anyone else. `false` while a call is still inside: what the handler uses is not free yet.
pub(crate) fn release(line: u32) -> bool {
    if !SERVED {
        return true;
    }
    unbind(line);
    azos_sync::qsbr::synchronize_rcu();
    desc::settled(line)
}

/// The handler of `hwirq`, run now: what an ISA calls where its chain of drivers was. `None` when no kernel handler holds the number, else
/// whether a task was made ready.
pub(crate) fn serve(hwirq: u32) -> Option<bool> {
    match DESCS.dispatch(desc::index(hwirq)?) {
        Dispatch::Ran(r) => Some(r == Some(true)),
        Dispatch::Unclaimed | Dispatch::User => None,
    }
}

/// [`serve`] for a caller that only wants to know whether a task was made ready.
pub(crate) fn dispatch(hwirq: u32) -> bool {
    serve(hwirq) == Some(true)
}

/// Whether the line's handler must run in the interrupt, not on the IRQ thread.
pub(crate) fn never_defer(line: u32) -> bool {
    desc::index(line).and_then(|i| DESCS.handler_flags(i)) == Some(NEVER_DEFER)
}

/// The console UART on every ISA: what the ISA's `console_line` does with the device, then whether a reader parked on input was woken.
pub(crate) fn console(_line: u32) -> Option<bool> {
    Some(crate::boot_hooks::console_line())
}

/// A NIC's wired line (virtio-mmio, the VisionFive 2's gmac0).
pub(crate) fn net_line(line: u32) -> Option<bool> {
    azos_drv_net::net_queue::irq(line).then(crate::net_msi_wake)
}

/// The PS/2 controller's keyboard and mouse lines: the bytes queued as console input wake the parked reader.
#[cfg(feature = "ps2")]
pub(crate) fn ps2_line(line: u32) -> Option<bool> {
    azos_drv_input::ps2::irq(line).map(|pushed| pushed && crate::console_rx_wake())
}

#[cfg(feature = "pci")]
fn net_vector(token: u32) -> Option<bool> {
    azos_drv_virtio::virtio::net::msi_irq(token).then(crate::net_msi_wake)
}

#[cfg(feature = "pci")]
fn net_pci_vector(token: u32) -> Option<bool> {
    azos_drv_net::net_queue::pci_msi_irq(token).map(crate::net_queue_wake)
}

/// The kill switch's GPIO edge: acknowledged and masked at the controller, its task woken to sample, latch and stop. Never run on the IRQ thread: it would add a wake to the stop's latency.
pub(crate) fn enable_gpio_line(line: u32) -> bool {
    if !bind(line, azos_drv_gpio::gpio::gpio_edge_irq, NEVER_DEFER) {
        return false;
    }
    if super::blk_irq::enable_line(line) {
        return true;
    }
    unbind(line);
    false
}

/// The vectors of the PCI NICs, right after their drivers are up: the boot itself waits for frames, and one whose interrupt found no handler
/// is not told again.
#[cfg(feature = "pci")]
pub(crate) fn register_net_vectors() {
    azos_drv_virtio::virtio::net::msi_tokens(|t| bind_vector(t, net_vector));
    azos_drv_net::net_queue::pci_msi_tokens(|t| bind_vector(t, net_pci_vector));
}

/// The vectors the other devices that signal by message armed, once their drivers are up.
pub(crate) fn register_vectors() {
    #[cfg(feature = "nvme")]
    azos_drv_block::nvme::msi_tokens(|t| bind_vector(t, azos_drv_block::nvme::msi_irq));
    #[cfg(feature = "ahci")]
    if let Some(t) = azos_drv_block::ahci::msi_token() {
        bind_vector(t, azos_drv_block::ahci::msi_irq);
    }
    if let Some(t) = azos_drv_virtio::virtio::blk::msi_token() {
        bind_vector(t, azos_drv_virtio::virtio::blk::msi_irq);
    }
    #[cfg(feature = "fb-generic")]
    if let Some(t) = azos_drv_virtio::virtio::gpu::msi_token() {
        bind_vector(t, super::gpu_irq::msi);
    }
    #[cfg(feature = "virtio-snd")]
    if let Some(t) = azos_drv_virtio::virtio::snd::msi_token() {
        bind_vector(t, super::snd_irq::msi);
    }
}
