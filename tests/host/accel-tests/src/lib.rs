// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests of the accelerator contract; see Cargo.toml.
#![cfg(test)]

use azos_accel::backend::Backend;
use azos_accel::class::{backend_id, reserved, Class};
use azos_accel::exec::serve_one;
use azos_accel::job::{code, op, Completion, Job, JobError, ALIGN};
use azos_accel::ledger::{reason, Ledger, Limits, Request, Slice};
use azos_accel_soft::Soft;
use azos_decision::{Rule, Verdict};
use std::cell::Cell;

const LIM: Limits = Limits { device_mem_bytes: 64 * 1024, period_us: 1000, domain_mem_bytes: 32 * 1024, domain_slice_us: 600 };

fn matmul_job(m: u32, n: u32, k: u32) -> Job {
    let in_bytes = (m * k + k * n) as u64;
    Job { tag: 7, op: op::MATMUL_I8, flags: 0, deadline_ns: 0, in_off: 0, out_off: in_bytes.next_multiple_of(ALIGN), m, n, k, wcet_us: 100 }
}

#[test]
fn slots_round_trip_and_a_stray_word_is_refused() {
    let j = matmul_job(2, 3, 4);
    assert_eq!(Job::from_slot(&j.to_slot()), Some(j));
    let mut s = j.to_slot();
    s[7] = 1;
    assert_eq!(Job::from_slot(&s), None);
    let c = Completion { tag: 9, code: 2, latency_us: 5, charged_us: 6 };
    assert_eq!(Completion::from_slot(&c.to_slot()), Some(c));
}

#[test]
fn outcome_codes_are_the_devif_ones() {
    use azos_devif::outcome as o;
    assert_eq!(
        [code::OK, code::BAD_ARGUMENT, code::FAULT, code::UNSUPPORTED, code::REFUSED, code::TIMEOUT],
        [o::OK, o::BAD_ARGUMENT, o::FAULT, o::UNSUPPORTED, o::REFUSED, o::TIMEOUT]
    );
}

#[test]
fn a_job_outside_its_arena_overlapping_or_misaligned_is_refused() {
    let j = matmul_job(2, 2, 2);
    assert!(j.check(4096).is_ok());
    assert_eq!(j.check(16), Err(JobError::BadArgument), "output past the end");
    let mut o = j;
    o.out_off = 4;
    assert_eq!(o.check(4096), Err(JobError::BadArgument), "misaligned");
    let mut v = j;
    v.out_off = 0;
    assert_eq!(v.check(4096), Err(JobError::BadArgument), "overlap");
    let mut w = j;
    w.in_off = u64::MAX - 7;
    assert_eq!(w.check(4096), Err(JobError::BadArgument), "offset wraps");
    let mut z = j;
    z.k = 0;
    assert_eq!(z.check(4096), Err(JobError::BadArgument), "empty dimension");
    let mut u = j;
    u.op = azos_accel::class::reserved::QPU_OP_BASE;
    assert_eq!(u.check(4096), Err(JobError::Unsupported), "quantum ops are reserved, not run");
}

#[test]
fn the_reserved_quantum_class_is_not_a_class() {
    assert_eq!(Class::from_raw(reserved::QPU), None);
    assert_eq!(Class::from_raw(2), Some(Class::Npu));
}

#[test]
fn memory_and_time_are_admitted_per_domain_and_per_device() {
    let mut l: Ledger<2> = Ledger::new(backend_id::SOFT, LIM);
    let a = l.admit(&Request { domain: 1, mem_bytes: 32 * 1024, slice_us: 300 }).unwrap();
    let r = l.admit(&Request { domain: 1, mem_bytes: 1, slice_us: 0 }).unwrap_err();
    assert_eq!((r.reason, r.free), (reason::DOMAIN_MEMORY, 0), "the cap of the Domain comes first");
    let b = l.admit(&Request { domain: 2, mem_bytes: 32 * 1024, slice_us: 300 }).unwrap();
    let r = l.admit(&Request { domain: 2, mem_bytes: 1, slice_us: 0 }).unwrap_err();
    assert_eq!(r.reason, reason::DOMAIN_MEMORY);
    assert_eq!(l.free(), (0, 400));
    l.release(a);
    assert_eq!(l.free(), (32 * 1024, 700));
    let r = l.admit(&Request { domain: 2, mem_bytes: 0, slice_us: 400 }).unwrap_err();
    assert_eq!(r.reason, reason::DOMAIN_TIME);
    l.release(b);
    assert_eq!(l.free(), (64 * 1024, 1000));
}

#[test]
fn a_full_device_is_told_apart_from_a_full_domain() {
    let lim = Limits { domain_mem_bytes: 1 << 30, domain_slice_us: 1000, ..LIM };
    let mut l: Ledger<4> = Ledger::new(backend_id::SOFT, lim);
    let _a = l.admit(&Request { domain: 1, mem_bytes: 60 * 1024, slice_us: 900 }).unwrap();
    let r = l.admit(&Request { domain: 2, mem_bytes: 5 * 1024, slice_us: 0 }).unwrap_err();
    assert_eq!((r.reason, r.need, r.free), (reason::DEVICE_MEMORY, 5 * 1024, 4 * 1024));
    let r = l.admit(&Request { domain: 2, mem_bytes: 0, slice_us: 200 }).unwrap_err();
    assert_eq!((r.reason, r.free), (reason::DEVICE_TIME, 100));
}

#[test]
fn a_full_table_refuses_a_new_domain() {
    let mut l: Ledger<1> = Ledger::new(backend_id::SOFT, LIM);
    let _a = l.admit(&Request { domain: 1, mem_bytes: 1024, slice_us: 1 }).unwrap();
    assert_eq!(l.admit(&Request { domain: 2, mem_bytes: 1024, slice_us: 1 }).unwrap_err().reason, reason::CONTEXTS);
}

#[test]
fn a_refusal_is_a_record_in_the_brokers_packing() {
    let mut l: Ledger<2> = Ledger::new(backend_id::SOFT, LIM);
    let mut seen = Vec::new();
    let r = Request { domain: 5, mem_bytes: 33 * 1024 + 1, slice_us: 10 };
    assert!(l.admit_recorded(&r, |p| seen.push(p)).is_err());
    assert_eq!(seen.len(), 1);
    let p = &seen[0];
    assert_eq!((p.rule, p.verdict, p.subject), (Rule::AccelAdmission as u8, Verdict::Refuse as u8, 5));
    assert_eq!(p.n, [(backend_id::SOFT as u64) << 32, 34, 32 | (reason::DOMAIN_MEMORY as u64) << 32]);
    let ok = Request { domain: 5, mem_bytes: 1024, slice_us: 10 };
    let lease = l.admit_recorded(&ok, |p| seen.push(p)).unwrap();
    assert_eq!(seen[1].verdict, Verdict::Admit as u8);
    l.release(lease);
}

#[test]
fn a_slice_refills_each_period_and_refuses_inside_one() {
    let mut s = Slice::new(1000, 300);
    assert_eq!(s.charge(0, 200), Ok(200));
    assert_eq!(s.charge(10, 200), Err(JobError::Refused));
    assert_eq!(s.charge(1_000_000, 200), Ok(200), "the next period starts empty");
    s.refund(150);
    assert_eq!(s.charge(1_000_010, 250), Ok(250));
}

fn arena_with(job: &Job, a: &[i8], b: &[i8]) -> Vec<u8> {
    let mut arena = vec![0u8; 4096];
    let bytes: Vec<u8> = a.iter().chain(b).map(|&v| v as u8).collect();
    arena[job.in_off as usize..][..bytes.len()].copy_from_slice(&bytes);
    arena
}

fn out_i32(arena: &[u8], job: &Job, n: usize) -> Vec<i32> {
    (0..n).map(|i| i32::from_le_bytes(arena[job.out_off as usize + i * 4..][..4].try_into().unwrap())).collect()
}

fn clock(step_ns: u64) -> impl FnMut() -> u64 {
    let t = Cell::new(1_000_000u64);
    move || {
        let v = t.get();
        t.set(v + step_ns);
        v
    }
}

#[test]
fn matmul_matches_the_reference() {
    let j = matmul_job(2, 2, 3);
    let (a, b) = ([1i8, -2, 3, 4, 5, -6], [7i8, 8, -9, 10, 11, 12]);
    let mut arena = arena_with(&j, &a, &b);
    let mut slice = Slice::new(1000, 1000);
    let c = serve_one(&mut Soft, &mut slice, &mut arena, &j.to_slot(), clock(1000));
    assert_eq!((c.tag, c.code), (7, code::OK));
    let mut want = Vec::new();
    for i in 0..2 {
        for jn in 0..2 {
            want.push((0..3).map(|p| a[i * 3 + p] as i32 * b[p * 2 + jn] as i32).sum::<i32>());
        }
    }
    assert_eq!(out_i32(&arena, &j, 4), want);
}

#[test]
fn matmul_accumulates_wider_than_its_inputs() {
    let k = 64;
    let j = matmul_job(1, 1, k);
    let a = vec![127i8; k as usize];
    let mut arena = arena_with(&j, &a, &a);
    let c = serve_one(&mut Soft, &mut Slice::new(1000, 1000), &mut arena, &j.to_slot(), clock(1000));
    assert_eq!(c.code, code::OK);
    assert_eq!(out_i32(&arena, &j, 1), vec![127 * 127 * 64]);
}

#[test]
fn conv1d_matches_the_reference() {
    let j = Job { op: op::CONV1D_I8, m: 6, n: 1, k: 3, out_off: 16, ..matmul_job(1, 1, 1) };
    let (x, w) = ([1i8, 2, 3, 4, 5, 6], [1i8, 0, -1]);
    let mut arena = arena_with(&j, &x, &w);
    let c = serve_one(&mut Soft, &mut Slice::new(1000, 1000), &mut arena, &j.to_slot(), clock(1000));
    assert_eq!(c.code, code::OK);
    assert_eq!(out_i32(&arena, &j, 4), vec![-2, -2, -2, -2]);
}

#[test]
fn a_past_deadline_and_an_unfit_worst_case_are_refused_before_the_device_runs() {
    let mut j = matmul_job(2, 2, 2);
    j.deadline_ns = 500_000;
    let mut arena = arena_with(&j, &[1; 4], &[1; 4]);
    let c = serve_one(&mut Soft, &mut Slice::new(1000, 1000), &mut arena, &j.to_slot(), clock(1000));
    assert_eq!(c.code, code::REFUSED);
    j.deadline_ns = 0;
    j.wcet_us = 2000;
    let c = serve_one(&mut Soft, &mut Slice::new(1000, 1000), &mut arena, &j.to_slot(), clock(1000));
    assert_eq!(c.code, code::REFUSED);
    assert!(arena[j.out_off as usize..][..16].iter().all(|&b| b == 0), "nothing ran");
}

struct Slow(u32);
impl Backend for Slow {
    const ID: u32 = 99;
    const CLASS: Class = Class::Dsp;
    fn memory_bytes(&self) -> u64 {
        0
    }
    fn supports(&self, _: u32) -> bool {
        true
    }
    fn run(&mut self, _: &Job, _: azos_accel::job::Extent, _: &mut [u8]) -> Result<(), JobError> {
        Ok(())
    }
    fn reset(&mut self) {
        self.0 += 1;
    }
}

#[test]
fn a_job_that_overruns_its_declared_time_is_a_timeout_and_resets_the_device() {
    let j = matmul_job(2, 2, 2);
    let mut arena = arena_with(&j, &[1; 4], &[1; 4]);
    let mut dev = Slow(0);
    let mut slice = Slice::new(1000, 1000);
    let c = serve_one(&mut dev, &mut slice, &mut arena, &j.to_slot(), clock(500_000));
    assert_eq!((c.code, dev.0, c.charged_us), (code::TIMEOUT, 1, 100));
}

#[test]
fn an_unsupported_op_and_a_bad_slot_complete_with_their_code() {
    let mut arena = vec![0u8; 4096];
    let mut j = matmul_job(2, 2, 2);
    j.op = 77;
    let c = serve_one(&mut Soft, &mut Slice::new(1000, 1000), &mut arena, &j.to_slot(), clock(1000));
    assert_eq!(c.code, code::UNSUPPORTED);
    let mut s = j.to_slot();
    s[7] = 9;
    assert_eq!(serve_one(&mut Soft, &mut Slice::new(1000, 1000), &mut arena, &s, clock(1000)).code, code::BAD_ARGUMENT);
}
