// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Device writes made under a lock are ordered before the lock is free (riscv64, `mmio::DeviceWrites`).

use azos_arch_api::mmio::DeviceWrites;
use std::cell::Cell;

fn fences(w: &DeviceWrites, cpu: usize, pinned: bool) -> u32 {
    let n = Cell::new(0);
    w.release(cpu, pinned, || n.set(n.get() + 1));
    n.get()
}

#[test]
fn release_fences_once_per_write() {
    let w = DeviceWrites::new();
    assert_eq!(fences(&w, 0, true), 0, "a plain lock pays no fence");
    w.note(0);
    w.note(0);
    assert_eq!(fences(&w, 1, true), 0, "another CPU's write");
    assert_eq!(fences(&w, 0, true), 1);
    assert_eq!(fences(&w, 0, true), 0, "ordered already");
}

/// A mutex holder can move after it read its CPU: clearing the mark there would drop the write of the task now on that CPU.
/// Canary: clear whatever `pinned` says.
#[test]
fn unpinned_release_leaves_mark() {
    let w = DeviceWrites::new();
    w.note(0);
    assert_eq!(fences(&w, 0, false), 1);
    assert_eq!(fences(&w, 0, true), 1, "the spinlock holder on this CPU still fences");
}

/// Canary: clear the mark after the fence.
#[test]
fn interrupt_write_keeps_its_mark() {
    let w = DeviceWrites::new();
    w.note(0);
    w.release(0, true, || w.note(0));
    assert_eq!(fences(&w, 0, true), 1);
}

/// `tp` is not a CPU id in ring 3.
#[test]
fn cpu_out_of_range_fences() {
    let w = DeviceWrites::new();
    w.note(usize::MAX);
    assert_eq!(fences(&w, usize::MAX, true), 1);
    assert_eq!(fences(&w, 0, true), 0);
}

fn code(src: &str, comment: &str) -> String {
    src.lines().map(|l| l.split(comment).next().unwrap_or("")).collect::<Vec<_>>().join("\n")
}

/// The locks that are not `azos_sync`'s and the task switch have no seam on the host: the order of their source is checked.
#[test]
fn other_releases_order_writes_first() {
    for (src, free) in [
        (include_str!("../../../../arch/riscv/src/irq/plic.rs"), "ENABLE_LOCK.store(false"),
        (include_str!("../../../../crates/drivers/console/src/uart.rs"), "UART_LOCK.store(false"),
    ] {
        let src = code(src, "//");
        assert_eq!(src.matches(free).count(), 1, "{free}: a second release needs its own check");
        let before = &src[..src.find(free).unwrap()];
        assert!(before.trim_end().ends_with("order_device_writes(true);"), "{free}");
    }
    for src in [
        include_str!("../../../../kernel/src/entry/riscv64/asm/context_switch.S"),
        include_str!("../../../../kernel/src/entry/riscv64/asm/context_switch_rvv.S"),
    ] {
        let src = code(src, "#");
        let publish = src.find("TASK_CTX_SAVING_OFFSET(").expect("the release of the outgoing task");
        let fence = src[..publish].rfind("fence").expect("a fence before it");
        assert!(src[fence..].starts_with("fence iorw, w"), "a task that moves takes its device writes along");
    }
}

/// `fence(Acquire)` leaves a device read out: a completion register read needs `io_rmb`.
#[test]
fn ahci_has_no_memory_fence() {
    let src = code(include_str!("../../../../crates/drivers/block/src/ahci.rs"), "//");
    assert!(!src.contains("fence("), "use azos_dma::order::io_rmb");
    assert_eq!(src.matches("order::io_rmb()").count(), 5);
}
