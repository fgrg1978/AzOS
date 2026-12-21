// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// The spawner owns `USER`. The prompt copies only a leading `[A-Za-z0-9_-]` run, and at most 16 bytes of it.
fn clean(user: &[u8]) -> &[u8] {
    let n = user.iter().take(16).take_while(|b| b.is_ascii_alphanumeric() || **b == b'_' || **b == b'-').count();
    &user[..n]
}

/// Console login sets `USER`. The system shell has none, so its prompt stays bare.
pub fn prompt(user: Option<&[u8]>, base: &[u8], out: &mut [u8; 32]) -> usize {
    let mut n = 0;
    let mut put = |s: &[u8]| {
        out[n..n + s.len()].copy_from_slice(s);
        n += s.len();
    };
    if let Some(u) = user.map(clean).filter(|u| !u.is_empty()) {
        put(u);
        put(b"@");
    }
    put(base);
    n
}
