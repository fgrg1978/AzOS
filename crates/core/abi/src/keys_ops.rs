// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `keys` interface's op numbers and the op masks a topology grants on it. `azos_devif` and `azos_topology` both take them from here; a host test holds the numbers to the generated interface table.

/// Op numbers, counted from 1 as the trait lists them. What an `OP_MASK` names.
pub mod op {
    /// `generate`.
    pub const GENERATE: u64 = 1;
    /// `import`.
    pub const IMPORT: u64 = 2;
    /// `derive`.
    pub const DERIVE: u64 = 3;
    /// `public`.
    pub const PUBLIC: u64 = 4;
    /// `sign`.
    pub const SIGN: u64 = 5;
    /// `seal`.
    pub const SEAL: u64 = 6;
    /// `unseal`.
    pub const UNSEAL: u64 = 7;
    /// `wrap`.
    pub const WRAP: u64 = 8;
    /// `unwrap`.
    pub const UNWRAP: u64 = 9;
    /// `destroy`.
    pub const DESTROY: u64 = 10;
    /// `login`.
    pub const LOGIN: u64 = 11;
    /// `login_report`.
    pub const LOGIN_REPORT: u64 = 12;
    /// `login_grant`.
    pub const LOGIN_GRANT: u64 = 13;
    /// `login_drop`.
    pub const LOGIN_DROP: u64 = 14;
    /// `login_prove`.
    pub const LOGIN_PROVE: u64 = 15;
    /// `kex_cookie`.
    pub const KEX_COOKIE: u64 = 16;
    /// `sign_kex`.
    pub const SIGN_KEX: u64 = 17;
    /// `first_user`.
    pub const FIRST_USER: u64 = 18;
    /// `ssh_key`.
    pub const SSH_KEY: u64 = 19;
    /// `device_answer`.
    pub const DEVICE_ANSWER: u64 = 20;
    /// `login_confirm`. 21 to 23 are kept ([`crate::reserved::secret_op`]).
    pub const LOGIN_CONFIRM: u64 = 24;
}

/// `OP_MASK` for a holder that opens a named key, reads its public part and signs, and does nothing else (the SSH server's host key). Bit n is op n.
pub const SIGNER_OPS: u64 = 1 << op::GENERATE | 1 << op::PUBLIC | 1 << op::SIGN;

/// `OP_MASK` of the SSH server: the signer's ops, the key exchange the kernel witnesses, the proof of a key login, the report of the decisions it takes, the grant to start a command as the user it let in, the passphrase that user gives again for it, and the drop of both.
pub const SSH_OPS: u64 =
    SIGNER_OPS | 1 << op::LOGIN_REPORT | 1 << op::LOGIN_GRANT | 1 << op::LOGIN_DROP | 1 << op::LOGIN_PROVE | 1 << op::KEX_COOKIE | 1 << op::SIGN_KEX
        | 1 << op::LOGIN_CONFIRM;

/// `OP_MASK` for `login`, the making of the first user, the change of its SSH key, an administrator's answer about a device, and the drop of a grant when the shell did not start, and nothing else. Held with `EXEC` on `keys`, so it cannot make, use, wrap or destroy a key.
pub const LOGIN_OPS: u64 = 1 << op::LOGIN | 1 << op::LOGIN_DROP | 1 << op::FIRST_USER | 1 << op::SSH_KEY | 1 << op::DEVICE_ANSWER;
