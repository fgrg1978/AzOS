// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Warrants an MCP client presents with `tools/call`.

use alloc::vec::Vec;
use azos_crypto::hkdf::hmac_sha256;
use azos_crypto::sha256::sha256;
use azos_rpc::wire::{cav, get_token, put_token, Caveat, Token, TOKEN_MAX};

/// Places of a table: in all, and for one principal.
#[derive(Clone, Copy, Debug)]
pub struct Room {
    pub total: usize,
    pub each: usize,
}

impl Room {
    /// Is there a place for `principal`, with `held` naming the holder of every place taken?
    pub fn admits(self, held: impl Iterator<Item = u32>, principal: u32) -> bool {
        let (mut all, mut own) = (0, 0);
        for holder in held {
            all += 1;
            own += usize::from(holder == principal);
        }
        self.fits(all, own)
    }

    /// Is there one more place, with `all` taken and `own` of them the asker's?
    pub fn fits(self, all: usize, own: usize) -> bool {
        all < self.total && own < self.each
    }
}

/// Counts kept of metered warrants. An agent never takes a place of a person's (a human or the operator).
#[derive(Clone, Copy, Debug)]
pub struct Uses {
    pub agents: Room,
    pub persons: Room,
}

pub const TOKEN_HEX_MAX: usize = 2 * TOKEN_MAX;

const ROOT_LABEL: &[u8] = b"azos-mcpd warrant root v2";

/// Mix a fresh nonce into the service secret on every bridge start.
pub fn boot_root(node: &impl azos_crypto::noise::StaticDh, nonce: &[u8; 32]) -> Option<[u8; 32]> {
    let mut label = [0u8; ROOT_LABEL.len() + 32];
    label[..ROOT_LABEL.len()].copy_from_slice(ROOT_LABEL);
    label[ROOT_LABEL.len()..].copy_from_slice(nonce);
    let root = azos_rpc::keys::derive(node, &label);
    azos_crypto::ct::secure_zero(&mut label);
    root
}

/// The root secret the principals' keys derive from. Wiped when dropped.
pub struct Keys {
    root: [u8; 32],
}

impl Keys {
    /// `root` is 32 bytes the operator provisioned; an all-zero one is not a key.
    pub fn new(root: [u8; 32]) -> Option<Keys> {
        if root.iter().all(|&b| b == 0) {
            return None;
        }
        Some(Keys { root })
    }

    fn derive(&self, label: &[u8], principal: u32) -> [u8; 32] {
        hmac_sha256(&self.root, &[label, &principal.to_le_bytes()])
    }

    pub fn agent(&self, principal: u32) -> [u8; 32] {
        self.derive(b"azos-mcp agent/1", principal)
    }

    pub fn human(&self, principal: u32) -> [u8; 32] {
        self.derive(b"azos-mcp human/1", principal)
    }

    pub fn admin(&self, principal: u32) -> [u8; 32] {
        self.derive(b"azos-mcp admin/1", principal)
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        azos_crypto::ct::secure_zero(&mut self.root);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// An agent's call of an interface, in the boot epoch `epoch`.
    Agent { epoch: u32 },
    /// A human's confirmation of proposal `proposal`; one-shot.
    Human { proposal: u32 },
    /// An operator's grant of warrants, in the boot epoch `epoch`.
    Admin { epoch: u32 },
}

impl Scope {
    fn session(self) -> u32 {
        match self {
            Scope::Agent { epoch } | Scope::Admin { epoch } => epoch,
            Scope::Human { proposal } => proposal,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No `_meta["azos/warrant"]`.
    NoWarrant,
    Malformed,
    NoPrincipal,
    WrongInterface,
    BadChain,
    /// A caveat the bridge does not evaluate, or a second `QUOTA`.
    Unsupported,
    /// No `EXPIRY`: a warrant that does not run out is not issued.
    NoExpiry,
    Lapsed,
    NoOpMask,
    OpDenied,
    /// A human's warrant must carry a `QUOTA` of exactly 1.
    NotOneShot,
    Spent,
    LedgerFull,
}

impl Refusal {
    pub fn name(self) -> &'static str {
        match self {
            Refusal::NoWarrant => "no-warrant",
            Refusal::Malformed => "malformed-warrant",
            Refusal::NoPrincipal => "no-principal",
            Refusal::WrongInterface => "wrong-interface",
            Refusal::BadChain => "bad-chain",
            Refusal::Unsupported => "unsupported-caveat",
            Refusal::NoExpiry => "no-expiry",
            Refusal::Lapsed => "lapsed",
            Refusal::NoOpMask => "no-op-mask",
            Refusal::OpDenied => "op-denied",
            Refusal::NotOneShot => "not-one-shot",
            Refusal::Spent => "spent",
            Refusal::LedgerFull => "ledger-full",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    /// The principal: the token's issuer, a Domain id.
    pub principal: u32,
    /// When it runs out, absolute nanoseconds on the bridge's clock.
    pub expiry_ns: u64,
    /// Issued to a human or the operator, not to an agent.
    person: bool,
    charge: Option<Charge>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Charge {
    key: [u8; 16],
    limit: u64,
    /// Earliest EXPIRY the issuer signed at or before the QUOTA.
    /// A holder's later caveats cannot shorten it, or the un-narrowed token
    /// would find its count dropped and get a fresh one.
    until_ns: u64,
}

#[derive(Clone, Copy)]
struct Spent {
    key: [u8; 16],
    principal: u32,
    person: bool,
    used: u64,
    until_ns: u64,
}

/// The uses spent of the tokens that carry a `QUOTA`.
pub struct Ledger {
    uses: Uses,
    entries: Vec<Spent>,
}

impl Ledger {
    pub fn new(uses: Uses) -> Ledger {
        Ledger { uses, entries: Vec::new() }
    }

    pub fn charge(&mut self, grant: &Grant, now_ns: u64) -> Result<(), Refusal> {
        let Some(c) = grant.charge else { return Ok(()) };
        self.entries.retain(|e| e.until_ns > now_ns);
        if let Some(e) = self.entries.iter_mut().find(|e| e.key == c.key) {
            if e.used >= c.limit {
                return Err(Refusal::Spent);
            }
            e.used += 1;
            return Ok(());
        }
        let room = if grant.person { self.uses.persons } else { self.uses.agents };
        let held = self.entries.iter().filter(|e| e.person == grant.person).map(|e| e.principal);
        if !room.admits(held, grant.principal) {
            return Err(Refusal::LedgerFull);
        }
        self.entries.push(Spent { key: c.key, principal: grant.principal, person: grant.person, used: 1, until_ns: c.until_ns });
        Ok(())
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

fn with_caveats(mut t: Token, caveats: &[Caveat]) -> Token {
    for c in caveats {
        // Four at most are ever passed, and the kinds are the kernel's own.
        let _ = t.attenuate(*c);
    }
    t
}

/// `principal` may call the ops of `mask` of interface `iface` until `expiry_ns`, `uses` times when that is non-zero.
pub fn mint_agent(keys: &Keys, epoch: u32, principal: u32, iface: u32, mask: u64, expiry_ns: u64, uses: u64) -> Token {
    let mut cs = alloc::vec![Caveat::new(cav::EXPIRY, expiry_ns), Caveat::new(cav::OP_MASK, mask)];
    if uses != 0 {
        cs.push(Caveat::new(cav::QUOTA, uses));
    }
    with_caveats(Token::mint(&keys.agent(principal), epoch, principal, iface), &cs)
}

pub fn mint_human(keys: &Keys, principal: u32, proposal: u32, expiry_ns: u64) -> Token {
    let cs = [
        Caveat::new(cav::EXPIRY, expiry_ns),
        Caveat::new(cav::OP_MASK, 1 << crate::catalog::CONFIRM_OP),
        Caveat::new(cav::QUOTA, 1),
    ];
    with_caveats(Token::mint(&keys.human(principal), proposal, principal, crate::catalog::CONTROL_ID), &cs)
}

pub fn mint_admin(keys: &Keys, epoch: u32, principal: u32, expiry_ns: u64) -> Token {
    let cs = [Caveat::new(cav::EXPIRY, expiry_ns), Caveat::new(cav::OP_MASK, 1 << crate::catalog::GRANT_OP)];
    with_caveats(Token::mint(&keys.admin(principal), epoch, principal, crate::catalog::CONTROL_ID), &cs)
}

pub fn console_enrolment(on_console: bool, keys: &Keys, epoch: u32, principal: u32, expiry_ns: u64) -> Option<alloc::string::String> {
    (on_console || cfg!(feature = "mcpd-console-canary")).then(|| token_hex(&mint_admin(keys, epoch, principal, expiry_ns)))
}

pub fn token_hex(t: &Token) -> alloc::string::String {
    let mut b = [0u8; TOKEN_MAX];
    let mut at = 0;
    // `TOKEN_MAX` holds the longest token.
    let _ = put_token(t, &mut b, &mut at);
    to_hex(&b[..at])
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Bytes of the hex text `s`; `None` for an odd length or a non-digit.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    b.chunks_exact(2).map(|p| Some(hex_val(p[0])? << 4 | hex_val(p[1])?)).collect()
}

pub fn to_hex(b: &[u8]) -> alloc::string::String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = alloc::string::String::with_capacity(b.len() * 2);
    for x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

/// The token of a hex text: exactly one, nothing after it.
pub fn parse(hex: &str) -> Result<Token, Refusal> {
    if hex.len() > TOKEN_HEX_MAX {
        return Err(Refusal::Malformed);
    }
    let bytes = from_hex(hex).ok_or(Refusal::Malformed)?;
    let mut at = 0;
    let tok = get_token(&bytes, &mut at).ok_or(Refusal::Malformed)?;
    if at != bytes.len() {
        return Err(Refusal::Malformed);
    }
    Ok(tok)
}

/// A token presented in a scope, its signature looked at once.
#[derive(Clone, Copy)]
pub struct Bearer {
    tok: Token,
    scope: Scope,
    signed: bool,
}

impl Bearer {
    pub fn of(keys: &Keys, scope: Scope, tok: Token) -> Bearer {
        let key = match scope {
            Scope::Agent { .. } => keys.agent(tok.issuer),
            Scope::Human { .. } => keys.human(tok.issuer),
            Scope::Admin { .. } => keys.admin(tok.issuer),
        };
        Bearer { tok, scope, signed: tok.issuer != 0 && tok.verify(&key, scope.session()) }
    }

    /// The scope and the principal the bridge signed the token for. `None`: it proves nobody.
    pub fn who(&self) -> Option<(Scope, u32)> {
        self.signed.then_some((self.scope, self.tok.issuer))
    }

    /// Does it grant op `op` of interface `iface` at `now_ns`?
    /// Nothing is spent. The caller charges the [`Grant`] with [`Ledger::charge`] when the call goes ahead.
    pub fn grant(&self, iface: u32, op: u16, now_ns: u64) -> Result<Grant, Refusal> {
        if self.tok.issuer == 0 {
            return Err(Refusal::NoPrincipal);
        }
        if self.tok.iface != iface {
            return Err(Refusal::WrongInterface);
        }
        if !self.signed {
            return Err(Refusal::BadChain);
        }
        caveats_grant(&self.tok, self.scope, op, now_ns)
    }
}

fn caveats_grant(tok: &Token, scope: Scope, op: u16, now_ns: u64) -> Result<Grant, Refusal> {
    let (mut expiry, mut mask, mut quota) = (None::<u64>, None::<u64>, None::<u64>);
    // What the issuer signed up to and including the QUOTA caveat: the count's key.
    let mut signed: Vec<u8> = Vec::new();
    // The earliest EXPIRY among those signed up to the QUOTA (none: keep the count for good).
    let mut signed_until = u64::MAX;
    signed.extend_from_slice(&tok.issuer.to_le_bytes());
    signed.extend_from_slice(&tok.iface.to_le_bytes());
    signed.extend_from_slice(&scope.session().to_le_bytes());
    signed.push(match scope {
        Scope::Agent { .. } => 0,
        Scope::Human { .. } => 1,
        Scope::Admin { .. } => 2,
    });
    for c in tok.caveats() {
        if quota.is_none() {
            if c.kind == cav::EXPIRY {
                signed_until = signed_until.min(c.arg);
            }
            signed.push(c.kind);
            signed.extend_from_slice(&c.arg.to_le_bytes());
        }
        match c.kind {
            cav::EXPIRY => expiry = Some(expiry.map_or(c.arg, |e| e.min(c.arg))),
            cav::OP_MASK => mask = Some(mask.map_or(c.arg, |m| m & c.arg)),
            cav::QUOTA if quota.is_none() => quota = Some(c.arg),
            _ => return Err(Refusal::Unsupported),
        }
    }
    let expiry = expiry.ok_or(Refusal::NoExpiry)?;
    if expiry <= now_ns {
        return Err(Refusal::Lapsed);
    }
    let mask = mask.ok_or(Refusal::NoOpMask)?;
    if op >= 64 || mask >> op & 1 == 0 {
        return Err(Refusal::OpDenied);
    }
    if matches!(scope, Scope::Human { .. }) && quota != Some(1) {
        return Err(Refusal::NotOneShot);
    }
    let charge = match quota {
        None => None,
        Some(0) => return Err(Refusal::Spent),
        Some(limit) => {
            let d = sha256(&signed);
            let mut key = [0u8; 16];
            key.copy_from_slice(&d[..16]);
            Some(Charge { key, limit, until_ns: signed_until })
        }
    };
    let person = !matches!(scope, Scope::Agent { .. });
    Ok(Grant { principal: tok.issuer, expiry_ns: expiry, person, charge })
}
