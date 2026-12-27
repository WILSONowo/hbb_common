//! Framing for rendezvous-authorized QUIC relay pairing. No target address
//! is accepted on the wire. Credentials are single-attempt public keys.
use sodiumoxide::crypto::sign;
use std::convert::{TryFrom, TryInto};

pub const TICKET: &[u8; 8] = b"\0RDM3TK1";
pub const JOIN: &[u8; 8] = b"\0RDM3JN1";
pub const COOKIE: &[u8; 8] = b"\0RDM3CK1";
pub const READY: &[u8; 8] = b"\0RDM3OK1";

pub type Pair = [u8; 64];
pub const TICKET_LEN: usize = sign::SIGNATUREBYTES + 8 + 8 + 64;
pub const COOKIE_OFFSET: usize = 8 + TICKET_LEN;
pub const SIG_OFFSET: usize = COOKIE_OFFSET + 32;
pub const JOIN_LEN: usize = SIG_OFFSET + sign::SIGNATUREBYTES;

pub fn pair(bytes: &[u8]) -> Option<Pair> {
    let value = Pair::try_from(bytes).ok()?;
    let (local, remote) = value.split_at(32);
    (local != remote && local != [0; 32] && remote != [0; 32]).then_some(value)
}

pub fn open(ticket: &[u8], pk: &sign::PublicKey) -> Option<(u64, Pair)> {
    if ticket.len() != TICKET_LEN {
        return None;
    }
    let fields = sign::verify(ticket, pk).ok()?;
    let body = fields.strip_prefix(TICKET)?;
    let issued = u64::from_be_bytes(body.get(..8)?.try_into().ok()?);
    Some((issued, pair(body.get(8..)?)?))
}
