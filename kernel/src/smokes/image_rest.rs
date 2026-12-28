// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Frames the images with the largest static storage hold once their programs wait for work, armed by `canary=image-rest-run`.
//! Canary `image-zeros-eager`: both print `OVER`.
//! Then each of `rest_round::SERVICES` answers its requests and is looked at again. Canary `image-keeps-page`: all print `KEPT`.

use azos_arch::PAGE_SIZE;
use azos_devif::Transport;
use azos_records::kprintln;
use azos_sched::{scheduler::task_aspace, TaskRow, MAX_TASKS};
use azos_syscall::kcall::{KernelNamed, Purpose};
use azos_syscall::sleep::sleep_ms;

use super::rest_round::{Round, Service, REQUESTS, SERVICES};

/// Image and the most KiB its own pages may hold at rest. PKGD.ELF is 2.6 MiB in memory, 1.4 of them zeroed work area;
/// COMPSRV.ELF 550 KiB, 390 of them zeroed.
const LIMITS: [(&[u8], usize); 2] = [(b"PKGD.ELF", 1400), (b"COMPSRV.ELF", 380)];
const LOOK_MS: u64 = 1000;
/// Looks with the same answer that make a program idle, and the most looks.
const SAME: u32 = 5;
const LOOKS: u32 = 120;
/// Longest wait for one answer.
const ANSWER_NS: u64 = 2_000_000_000;

fn find(image: &[u8]) -> Option<(usize, TaskRow)> {
    (0..MAX_TASKS).find_map(|i| {
        let row = azos_sched::task_row_at(i)?;
        let len = row.name.iter().position(|&b| b == 0).unwrap_or(row.name.len());
        (&row.name[..len] == image).then_some((i, row))
    })
}

fn domain(image: &[u8]) -> Option<azos_sched::domain::Key> {
    find(image).map(|(idx, _)| azos_sched::task_domain(idx))
}

/// KiB in frames below the mapping area, where only the image and its break are.
fn image_kib(image: &[u8]) -> Option<usize> {
    let space = task_aspace(find(image)?.1.tid)?;
    Some(azos_mm::pager::user_leaves(space, 0, azos_sched::user_mmap_area().0) * PAGE_SIZE / 1024)
}

fn ask(service: &Service) -> bool {
    let now = azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ);
    let mut msg = service.request(now + ANSWER_NS);
    KernelNamed(service.endpoint, Purpose::Observe).call(&mut msg).is_ok() && msg.n_words != 0 && msg.words[0] == 0
}

fn after_requests(service: &Service) {
    let name = core::str::from_utf8(service.image).unwrap_or("?");
    let Some(key) = domain(service.image) else {
        kprintln!("[IMAGE-REST] {} is not running", name);
        return;
    };
    // The pages the canary charges in the service's name, as one that never frees a request's buffer is charged.
    let mut lost = 0;
    let round = Round::run(
        || {
            lost += u32::from(canary!("image-keeps-page") && azos_sched::mm_charge_domain(key, 1));
            ask(service)
        },
        || {
            sleep_ms(LOOK_MS);
            azos_sched::domain::used_limit(key).0.saturating_sub(azos_sched::domain_untouched(key))
        },
    );
    azos_sched::mm_discharge_domain(key, lost);
    kprintln!("[IMAGE-REST] {} answered {} of {} requests: {} pages, then {}: {}", name, round.answered, REQUESTS, round.warm,
        round.after, round.verdict());
}

pub(super) fn task(_: usize) {
    let (mut last, mut same) = ([None; LIMITS.len()], 0);
    for _ in 0..LOOKS {
        sleep_ms(LOOK_MS);
        let now = LIMITS.map(|(image, _)| image_kib(image));
        same = if now == last && now.iter().all(Option::is_some) { same + 1 } else { 0 };
        last = now;
        if same == SAME {
            break;
        }
    }
    for ((image, limit), kib) in LIMITS.into_iter().zip(last) {
        let image_name = core::str::from_utf8(image).unwrap_or("?");
        let (Some(kib), Some(key)) = (kib, domain(image)) else {
            kprintln!("[IMAGE-REST] {} is not running", image_name);
            continue;
        };
        let (used, ceiling) = azos_sched::domain::used_limit(key);
        kprintln!("[IMAGE-REST] {} holds {} KiB, limit {}: {} (charged {} pages of {}, {} of them never touched)", image_name, kib, limit,
            if kib <= limit { "ok" } else { "OVER" }, used, ceiling, azos_sched::domain_untouched(key));
    }
    SERVICES.iter().for_each(after_requests);
    kprintln!("[IMAGE-REST] done, at rest: {}", if same == SAME { "yes" } else { "no" });
}
