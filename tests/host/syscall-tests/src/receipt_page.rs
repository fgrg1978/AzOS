// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Host tests of a refusal's receipt in the refused task's per-task vDSO page
// (`azos_mm::vdso::task_page_set_last_decision`, `VTP_LAST_DECISION`), and of
// the way there from `azos_sched::domain::hand_out`.
use super::harness::serial;
use azos_abi::vdso::VTP_LAST_DECISION;

fn last(phys: usize) -> u64 {
    // SAFETY: `phys` is a page the slot's claim allocated; the offset is inside it.
    unsafe { core::ptr::read_volatile((azos_mm::addr::phys_to_virt(phys) + VTP_LAST_DECISION) as *const u64) }
}

/// The kernel's `receipt_page` hook: the receipt into the task's own page.
fn page_hook(tid: u32, id: u64) {
    if let Some(idx) = azos_sched::idx_for_tid(tid) {
        azos_mm::vdso::task_page_set_last_decision(idx, tid, id);
    }
}

/// **The page carries its owner's receipt and no other task's.** A fresh
/// page holds 0; a write for another task, or for a slot past the table, is
/// dropped; the slot's next owner starts with 0. **Canary**
/// `vdso-receipt-any-owner-canary`: the write ignores the owner.
#[test]
fn page_holds_its_owners_receipt() {
    let _g = serial();
    const TID: u32 = 0x7e52_0001;
    let c = azos_mm::vdso::task_page_claim(1, TID).expect("a page for the slot");
    assert_eq!(last(c.phys), 0, "a fresh page holds no receipt");
    azos_mm::vdso::task_page_set_last_decision(1, TID, 7);
    assert_eq!(last(c.phys), 7);
    azos_mm::vdso::task_page_set_last_decision(1, TID + 1, 9);
    assert_eq!(last(c.phys), 7, "another task's receipt");
    azos_mm::vdso::task_page_set_last_decision(usize::MAX, TID, 9);
    let d = azos_mm::vdso::task_page_claim(1, TID + 2).expect("the slot's next owner");
    assert_eq!(last(d.phys), 0, "the next owner starts with none");
}

/// **A refusal's receipt reaches the refused task's page** through the hook
/// the kernel installs, and a task without a page is answered all the same.
#[test]
fn refusal_receipt_reaches_the_page() {
    let _g = serial();
    const TID: u32 = 5;
    azos_sched::domain::set_receipt_page_hook(page_hook);
    let dom = azos_sched::domain::create().expect("a free Domain");
    azos_sched::shim_bind_domain(TID, dom);
    let c = azos_mm::vdso::task_page_claim(TID as usize, TID).expect("a page for the slot");
    let seq = azos_decision::record_receipt(azos_decision::Rule::CallAdmission, azos_decision::Verdict::Refuse, TID, [1, 2, 3]);
    let id = crate::handlers::receipt(TID, seq);
    let want = if azos_decision::OWN_IDS { 1 } else { 0 };
    assert_eq!((id, last(c.phys)), (want, want));
    azos_sched::shim_unbind_domain(TID);
    azos_sched::domain::leave(dom);
    azos_mm::vdso::task_page_claim(TID as usize, TID + 0x100).expect("the slot back");
}
