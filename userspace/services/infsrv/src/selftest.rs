// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::out::{read_file, Line};
use crate::volume::{POLICY_PATH, POLICY_SIG_PATH};
use azos_libsys as sys;
use infsrv::policy::{self, Signature};


fn check_signature(data: &[u8], sig_path: &[u8]) -> Signature {
    // One byte past the sidecar limit, so an overlong file cannot slip through.
    let mut sig = [0u8; azos_topology::SIDECAR_MAX + 1];
    let n = read_file(sig_path, &mut sig);
    policy::check(n.map(|n| &sig[..n]), azos_topology::SIDECAR_MAX, |sidecar| {
        azos_topology::verify_signature(data, sidecar, &azos_topology::TRUSTED_PUBKEY).is_ok()
    })
}

fn gguf_self_test() {
    static mut BUF: [u8; 4096] = [0; 4096];
    // SAFETY: single-threaded program; the only reference to BUF.
    let buf = unsafe { &mut *(&raw mut BUF) };
    let Some(n) = read_file(POLICY_PATH, buf) else {
        sys::println(b"[GGUF] /fat/POLICY.GGF not found");
        return;
    };
    // Verified before the parser sees a byte.
    match check_signature(&buf[..n], POLICY_SIG_PATH) {
        Signature::Absent => {
            sys::println(b"[GGUF] /fat/POLICY.GGF REFUSED: no /fat/POLICY.SIG -- self-test skipped");
            return;
        }
        Signature::Bad => {
            sys::println(b"[GGUF] /fat/POLICY.GGF REFUSED: bad signature in /fat/POLICY.SIG -- self-test skipped");
            return;
        }
        Signature::Verified => {}
    }
    let Some(gguf) = azos_ml::gguf::GgufFile::parse(&buf[..n]) else {
        sys::println(b"[GGUF] Parse error: invalid GGUF file");
        return;
    };
    Line::new(b"[GGUF] Parsed POLICY.GGF: ").num(gguf.n_tensors as u64)
        .push(b" tensors, ").num(n as u64).push(b" bytes (in infsrv)").print();
    let tests: [([f32; 4], usize); 3] = [
        ([0.8, 0.3, 0.5, 0.9], 0),
        ([0.6, 0.1, 0.5, 0.9], 1),
        ([0.1, 0.5, 0.5, 0.9], 2),
    ];
    let mut pass = 0u64;
    for (inp, expected) in &tests {
        let mut logits = [0.0f32; 3];
        if azos_ml::ggml_nano::gguf_mlp_infer(&gguf, inp, &mut logits) {
            let idx = azos_ml::ggml_nano::argmax(&logits);
            let ok = idx == *expected;
            if ok { pass += 1; }
            Line::new(if ok { b"  [OK] " } else { b"  [MISMATCH] " })
                .push(azos_ml::CLASS_NAMES[idx].as_bytes())
                .push(b" logits ").hex(logits[0].to_bits()).push(b" ")
                .hex(logits[1].to_bits()).push(b" ").hex(logits[2].to_bits()).print();
        } else {
            sys::println(b"  [MISMATCH] gguf_mlp_infer returned false");
        }
    }
    Line::new(b"[GGUF] ").num(pass).push(b"/3 tests passed").print();
}

/// Startup checks on the model data.
pub fn prepare() {
    gguf_self_test();
}
