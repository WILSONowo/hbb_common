//! Short-lived authority to attempt one IPv4 mapping on a pending desktop route.
//! Mapping evidence is signed separately. Never accept peer-supplied port lists.
use sodiumoxide::crypto::{hash::sha256, sign};
use std::convert::TryInto;

pub const SAMPLE: usize = 122;
pub const BUNDLE: usize = 32 + 3 * SAMPLE;
pub const OFFER: usize = BUNDLE + 8 + sign::SIGNATUREBYTES;

fn context(id: &str, route: &[u8], port: u16, body: &[u8]) -> Vec<u8> {
    [
        b"RustDeskRev/initial/v1".as_slice(),
        &sha256::hash(id.as_bytes()).0,
        &sha256::hash(route).0,
        &port.to_be_bytes(),
        body,
    ]
    .concat()
}

pub fn invite(
    sk: &sign::SecretKey,
    now: u64,
    id: &str,
    route: &[u8],
    port: u16,
    bundle: &[u8],
) -> Vec<u8> {
    if bundle.len() != BUNDLE || port < 1024 || id.is_empty() || route.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(OFFER);
    out.extend_from_slice(bundle);
    out.extend_from_slice(&now.to_be_bytes());
    let sig = sign::sign_detached(&context(id, route, port, &out), sk);
    out.extend_from_slice(sig.as_ref());
    out
}

pub fn verify<'a>(
    pk: &sign::PublicKey,
    now: u64,
    id: &str,
    route: &[u8],
    port: u16,
    raw: &'a [u8],
) -> Option<&'a [u8]> {
    if raw.len() != OFFER || port < 1024 || id.is_empty() || route.is_empty() {
        return None;
    }
    let (body, sig) = raw.split_at(BUNDLE + 8);
    let issued = u64::from_be_bytes(body[BUNDLE..].try_into().ok()?);
    if now.abs_diff(issued) > 15 {
        return None;
    }
    sign::verify_detached(
        &sign::Signature::from_bytes(sig).ok()?,
        &context(id, route, port, body),
        pk,
    )
    .then_some(&body[..BUNDLE])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invitation_requires_the_exact_route_identity_mapping_and_time() {
        let (pk, sk) = sign::gen_keypair();
        let mut raw = invite(&sk, 40, "host", b"route", 33000, &[9; BUNDLE]);
        assert_eq!(raw.len(), OFFER);
        assert!(verify(&pk, 41, "host", b"route", 33000, &raw).is_some());
        for (now, id, route, port) in [
            (56, "host", "route", 33000),
            (24, "host", "route", 33000),
            (40, "other", "route", 33000),
            (40, "host", "alter", 33000),
            (40, "host", "route", 33001),
        ] {
            assert!(verify(&pk, now, id, route.as_bytes(), port, &raw).is_none());
        }
        raw[0] ^= 1;
        assert!(verify(&pk, 40, "host", b"route", 33000, &raw).is_none());
        assert!(invite(&sk, 40, "host", b"route", 33000, &[9; BUNDLE + 1]).is_empty());
    }
}
