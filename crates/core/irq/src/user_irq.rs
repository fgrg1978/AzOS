// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Claim, mask, and complete a ring-3 line before queueing delivery or waking the driver.
//! PLIC masks by priority and leaves the enable set, because completion needs that bit.
//! A line goes to one ready hart. A later bind moves it. Task migration does not.
//! An APLIC MSI already pending on the old hart may still be delivered there.
//! Ring 3 cannot bind a line the kernel owns.

use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

/// Written once at boot. Kernel lines and the ring-3 fallback both route here.
/// UART and virtio MSI handlers run on the boot hart.
static EXT_HART: AtomicU32 = AtomicU32::new(0);

/// One bit per hart id below 32. Only those harts may receive a routed line.
static EXT_READY: AtomicU32 = AtomicU32::new(0);

/// No hart, for [`ROUTE`] and [`TAKEN`].
const NO_HART: u8 = u8::MAX;

/// PLIC's largest source count (256 on K1).
const LINES: u32 = 256;
const WORDS: usize = (LINES / 32) as usize;

static KERNEL: [AtomicU32; WORDS] = [const { AtomicU32::new(0) }; WORDS];
/// Lock-free. The handler reads ownership on every external interrupt.
static USER: [AtomicU32; WORDS] = [const { AtomicU32::new(0) }; WORDS];
/// Kept across release so the next bind can clear the old enable.
static ROUTE: [AtomicU8; LINES as usize] = [const { AtomicU8::new(NO_HART) }; LINES as usize];
/// Hart that last took the line. Cleared on bind.
static TAKEN: [AtomicU8; LINES as usize] = [const { AtomicU8::new(NO_HART) }; LINES as usize];
/// First delivery since this bind has already been reported.
static REPORTED: [AtomicU32; WORDS] = [const { AtomicU32::new(0) }; WORDS];
/// Device-tree triggers. Only APLIC reads them. PLIC has no trigger configuration.
static DTB_DESCRIBED: [AtomicU32; WORDS] = [const { AtomicU32::new(0) }; WORDS];
static DTB_EDGE: [AtomicU32; WORDS] = [const { AtomicU32::new(0) }; WORDS];

fn set(map: &[AtomicU32; WORDS], irq: u32) {
    if let Some(w) = map.get((irq / 32) as usize) {
        w.fetch_or(1 << (irq % 32), Ordering::AcqRel);
    }
}

fn clear(map: &[AtomicU32; WORDS], irq: u32) {
    if let Some(w) = map.get((irq / 32) as usize) {
        w.fetch_and(!(1 << (irq % 32)), Ordering::AcqRel);
    }
}

fn test(map: &[AtomicU32; WORDS], irq: u32) -> bool {
    match map.get((irq / 32) as usize) {
        Some(w) => w.load(Ordering::Acquire) & (1 << (irq % 32)) != 0,
        None => false,
    }
}

#[cfg(target_arch = "riscv64")]
fn limit() -> u32 {
    azos_arch::irq::plic::MAX_IRQS
}
#[cfg(not(target_arch = "riscv64"))]
fn limit() -> u32 {
    LINES
}

/// Device-tree trigger for `irq`, recorded at boot.
pub fn note_dtb_trigger(irq: u32, edge: bool) {
    set(&DTB_DESCRIBED, irq);
    if edge {
        set(&DTB_EDGE, irq);
    } else {
        clear(&DTB_EDGE, irq);
    }
}

/// `Some(true)` is edge, `Some(false)` level, `None` if the device tree never described it.
pub fn dtb_trigger(irq: u32) -> Option<bool> {
    if test(&DTB_DESCRIBED, irq) {
        Some(test(&DTB_EDGE, irq))
    } else {
        None
    }
}

/// Kernel owns the line, so ring 3 cannot bind it.
pub fn mark_kernel(irq: u32) {
    set(&KERNEL, irq);
}

/// Kernel gives the line up. Ring 3 may bind it afterwards.
pub fn unmark_kernel(irq: u32) {
    clear(&KERNEL, irq);
}

/// Nonzero, under the controller's limit, and not kept by the kernel.
pub fn bindable(irq: u32) -> bool {
    irq != 0 && irq < limit() && !test(&KERNEL, irq)
}

#[inline]
pub fn owned(irq: u32) -> bool {
    test(&USER, irq)
}

/// Ring-3 ownership without touching the controller. Host tests only.
pub fn mark(irq: u32) -> bool {
    if !bindable(irq) {
        return false;
    }
    set(&USER, irq);
    true
}

/// Drop ring-3 ownership without touching the controller. `false` if it was free. Host tests only.
pub fn unmark(irq: u32) -> bool {
    if !owned(irq) {
        return false;
    }
    clear(&USER, irq);
    true
}

/// A ready pinned hart, else the current hart, else `boot`. A negative `pin` means unpinned.
pub fn route_for(pin: i8, current: u32, ready: u32, boot: u32) -> u32 {
    let want = if pin >= 0 { pin as u32 } else { current };
    if want < 32 && ready & (1 << want) != 0 {
        want
    } else {
        boot
    }
}

pub fn target_hart(pin: i8, current: u32) -> u32 {
    route_for(pin, current, EXT_READY.load(Ordering::Acquire), boot_hart())
}

/// Ready bit only. Kernel callers use [`hart_ready`], which also prepares the controller.
pub fn note_hart_ready(hart: u32) {
    if hart < 32 {
        EXT_READY.fetch_or(1 << hart, Ordering::AcqRel);
    }
}

/// One bit per hart id, as [`note_hart_ready`] published it.
pub fn ready_mask() -> u32 {
    EXT_READY.load(Ordering::Acquire)
}

/// Hart the line is routed to, or `None` if it has never been bound.
pub fn routed_hart(irq: u32) -> Option<u32> {
    match ROUTE.get(irq as usize).map(|r| r.load(Ordering::Acquire)) {
        Some(h) if h != NO_HART => Some(h as u32),
        _ => None,
    }
}

/// Publish the route after the controller accepts it, and clear the first-delivery observation.
pub fn set_route(irq: u32, hart: u32) {
    if let Some(r) = ROUTE.get(irq as usize) {
        r.store(hart.min(NO_HART as u32 - 1) as u8, Ordering::Release);
    }
    if let Some(t) = TAKEN.get(irq as usize) {
        t.store(NO_HART, Ordering::Relaxed);
    }
    clear(&REPORTED, irq);
}

/// From the external-interrupt handler, and only for a line ring 3 owns.
#[inline]
pub fn note_taken(irq: u32, hart: u32) {
    if let Some(t) = TAKEN.get(irq as usize) {
        t.store(hart.min(NO_HART as u32 - 1) as u8, Ordering::Relaxed);
    }
}

/// First delivery hart of this bind, once. `None` before that delivery and after it has been read.
pub fn first_delivery(irq: u32) -> Option<u32> {
    let h = TAKEN.get(irq as usize)?.load(Ordering::Relaxed);
    if h == NO_HART {
        return None;
    }
    let w = REPORTED.get((irq / 32) as usize)?;
    if w.fetch_or(1 << (irq % 32), Ordering::AcqRel) & (1 << (irq % 32)) != 0 {
        return None;
    }
    Some(h as u32)
}

/// Record the boot hart and mark it ready. Call from that hart.
#[cfg(target_arch = "riscv64")]
pub fn set_boot_hart(hart: u32) {
    EXT_HART.store(hart, Ordering::Release);
    hart_ready(hart);
}

#[cfg(all(target_os = "none", not(any(target_arch = "riscv64", target_arch = "aarch64"))))]
pub fn set_boot_hart(hart: u32) {
    EXT_HART.store(hart, Ordering::Release);
    hart_ready(hart)
}

/// On `hart`, after `irqchip::init`. AIA enables here because IMSIC enables are CSR writes.
/// A PLIC hart with no S-mode context is left not ready.
#[cfg(target_arch = "riscv64")]
pub fn hart_ready(hart: u32) {
    if crate::irqchip::is_aia() {
        for id in 1..=crate::irqchip::aia_num_sources().min(LINES - 1) {
            azos_arch::irq::imsic::enable(id);
        }
    } else if !azos_arch::irq::plic::has_s_context(hart) {
        return;
    }
    note_hart_ready(hart);
}

#[cfg(all(target_os = "none", not(any(target_arch = "riscv64", target_arch = "aarch64"))))]
pub fn hart_ready(hart: u32) {
    note_hart_ready(hart)
}

pub fn boot_hart() -> u32 {
    EXT_HART.load(Ordering::Acquire)
}

/// Clear the old PLIC enable first. APLIC requires delegation and defaults to level.
/// A rebind enables a masked line. Failure leaves the route intact and clears ownership.
#[cfg(target_arch = "riscv64")]
pub fn bind(irq: u32, hart: u32, edge: Option<bool>) -> bool {
    if !mark(irq) {
        return false;
    }
    let routed = if crate::irqchip::is_aia() {
        crate::irqchip::wire_aia_user_source(irq, hart, edge.unwrap_or(false)).is_some()
    } else if azos_arch::irq::plic::implemented(irq) && azos_arch::irq::plic::has_s_context(hart) {
        if let Some(old) = routed_hart(irq) {
            if old != hart {
                azos_arch::irq::plic::disable_irq(old, irq);
            }
        }
        azos_arch::irq::plic::set_priority(irq, 1);
        azos_arch::irq::plic::enable_irq(hart, irq);
        true
    } else {
        false
    };
    if !routed {
        let _ = unmark(irq);
        return false;
    }
    set_route(irq, hart);
    true
}

/// IOAPIC vector is `IRQ_VECTOR_BASE + GSI`. Destination is that hart's APIC id.
/// Trigger is the caller's, or else the MADT override / platform default.
#[cfg(all(target_os = "none", not(any(target_arch = "riscv64", target_arch = "aarch64"))))]
pub fn bind(irq: u32, hart: u32, edge: Option<bool>) -> bool {
    use azos_arch::irq::ioapic;
    if !mark(irq) {
        return false;
    }
    let dest = azos_arch::firmware::platform::platform().apic_id(hart as usize);
    let (level, active_low) = ioapic::default_trigger(irq);
    let level = edge.map_or(level, |e| !e);
    let routed = dest.is_some_and(|d| ioapic::route(irq, d, level, active_low, false));
    if !routed {
        let _ = unmark(irq);
        return false;
    }
    set_route(irq, hart);
    true
}

/// Mask before completion. PLIC priority is global, so an ACK on any hart can unmask.
/// The context that completes has to keep its enable bit.
#[cfg(target_arch = "riscv64")]
#[inline]
pub fn mask(irq: u32) {
    if crate::irqchip::is_aia() {
        crate::irqchip::aia_source_enable(irq, false);
    } else {
        azos_arch::irq::plic::set_priority(irq, 0);
    }
}

#[cfg(all(target_os = "none", not(any(target_arch = "riscv64", target_arch = "aarch64"))))]
#[inline]
pub fn mask(irq: u32) {
    azos_arch::irq::ioapic::set_masked(irq, true);
}

/// ACK unmasks, and an asserted level line is delivered again at once.
/// APLIC's enable is domain-wide and rearms level sources on the unmask.
#[cfg(target_arch = "riscv64")]
pub fn unmask(irq: u32) {
    if crate::irqchip::is_aia() {
        crate::irqchip::aia_source_enable(irq, true);
    } else {
        azos_arch::irq::plic::set_priority(irq, 1);
    }
}

#[cfg(all(target_os = "none", not(any(target_arch = "riscv64", target_arch = "aarch64"))))]
pub fn unmask(irq: u32) {
    azos_arch::irq::ioapic::set_masked(irq, false);
}

/// Last binding: mask, then drop ownership. Leave an unowned line alone.
#[cfg(target_arch = "riscv64")]
pub fn release(irq: u32) {
    if !owned(irq) {
        return;
    }
    mask(irq);
    let _ = unmark(irq);
}

/// Owned GSI back to masked and unrouted. Leave an unowned line alone.
#[cfg(all(target_os = "none", not(any(target_arch = "riscv64", target_arch = "aarch64"))))]
pub fn release(irq: u32) {
    if !owned(irq) {
        return;
    }
    azos_arch::irq::ioapic::release(irq);
    let _ = unmark(irq);
}
