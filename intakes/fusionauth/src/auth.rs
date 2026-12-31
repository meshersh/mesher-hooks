// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! Whether a request came from FusionAuth, whose webhook is set to sign its
//! events (<https://fusionauth.io/docs/events/webhooks/signing>, since
//! FusionAuth 1.48.0).
//!
//! `X-FusionAuth-Signature-JWT` is a JWT whose `request_body_sha256` claim is
//! the base64 SHA-256 of the raw body. It is signed with a key of Key Master,
//! here an HMAC one: HS256, HS384 or HS512 under the key's secret as it is
//! written. FusionAuth's RSA, EC and `EdDSA` keys are refused: their public keys
//! are fetched from FusionAuth, and an intake has no network. The JWT holds no
//! time, so a captured request stays valid: the event's `id`, its dedup key,
//! keeps it from firing twice.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use mesher_intake_sdk::{Request, equal};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// Why a request is refused when its header holds no JWT.
const MALFORMED: &str = "X-FusionAuth-Signature-JWT is not a JWT";

/// `Ok` when `request` carries a JWT of its body signed with the HMAC key
/// `secret`, else why not.
pub(crate) fn check(secret: &str, request: &Request) -> Result<(), &'static str> {
    if secret.is_empty() {
        return Err("no signing key is set");
    }
    let token = request
        .header("x-fusionauth-signature-jwt")
        .ok_or("X-FusionAuth-Signature-JWT is missing: turn on Sign events in the webhook")?;
    let (signed, signature) = token.rsplit_once('.').ok_or(MALFORMED)?;
    let (header, claims) = signed.split_once('.').ok_or(MALFORMED)?;
    let header = json(header).ok_or(MALFORMED)?;
    let signature = URL_SAFE_NO_PAD.decode(signature).map_err(|_| MALFORMED)?;
    let (key, message) = (secret.as_bytes(), signed.as_bytes());
    let expected = match header["alg"].as_str() {
        Some("HS256") => mac::<Hmac<Sha256>>(key, message),
        Some("HS384") => mac::<Hmac<Sha384>>(key, message),
        Some("HS512") => mac::<Hmac<Sha512>>(key, message),
        _ => return Err("X-FusionAuth-Signature-JWT is not signed with an HMAC key"),
    };
    if !equal(&expected, &signature) {
        return Err("X-FusionAuth-Signature-JWT does not match the signing key");
    }
    let claims = json(claims).ok_or(MALFORMED)?;
    let digest = STANDARD.encode(Sha256::digest(&request.body));
    let claimed = claims["request_body_sha256"].as_str().unwrap_or_default();
    if equal(digest.as_bytes(), claimed.as_bytes()) {
        Ok(())
    } else {
        Err("X-FusionAuth-Signature-JWT's request_body_sha256 is not the body's")
    }
}

/// The JSON in a base64url part of a JWT.
fn json(part: &str) -> Option<Value> {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
}

/// The MAC `M` of `message` under `key`.
fn mac<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}
