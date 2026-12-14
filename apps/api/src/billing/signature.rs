//! Webhook signature verification for Stripe, Razorpay and GitHub.
//!
//! Every comparison is constant-time over the raw request body exactly as it
//! arrived (never a re-serialized JSON value).

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Stripe's default replay window.
pub const STRIPE_TOLERANCE_SECS: i64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SigError {
    #[error("signature header missing or malformed")]
    Missing,
    #[error("signature does not match")]
    Mismatch,
    #[error("signature timestamp outside the tolerance window")]
    Stale,
}

fn mac(secret: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // HMAC accepts keys of any length; new_from_slice cannot fail for it.
    let mut m = HmacSha256::new_from_slice(secret).expect("hmac accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.ct_eq(b).into()
}

/// `Stripe-Signature: t=<unix>,v1=<hex>[,v1=<hex>...]` over `"{t}.{body}"`.
pub fn verify_stripe(header: &str, body: &[u8], secret: &str, now: i64) -> Result<(), SigError> {
    let mut ts: Option<i64> = None;
    let mut sigs: Vec<[u8; 32]> = Vec::new();
    for part in header.split(',') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        match k {
            "t" => ts = v.parse().ok(),
            "v1" => {
                if let Some(s) = decode_hex32(v) {
                    sigs.push(s);
                }
            }
            _ => {}
        }
    }
    let ts = ts.ok_or(SigError::Missing)?;
    if sigs.is_empty() {
        return Err(SigError::Missing);
    }
    let expected = mac(secret.as_bytes(), &[ts.to_string().as_bytes(), b".", body]);
    // Check every candidate so the time taken does not depend on which matched.
    let matched = sigs.iter().fold(false, |acc, s| acc | ct_eq(s, &expected));
    if !matched {
        return Err(SigError::Mismatch);
    }
    if (now - ts).abs() > STRIPE_TOLERANCE_SECS {
        return Err(SigError::Stale);
    }
    Ok(())
}

/// `X-Razorpay-Signature: <hex>` = HMAC-SHA256(webhook secret, raw body).
pub fn verify_razorpay(header: &str, body: &[u8], secret: &str) -> Result<(), SigError> {
    let given = decode_hex32(header).ok_or(SigError::Missing)?;
    if ct_eq(&given, &mac(secret.as_bytes(), &[body])) {
        Ok(())
    } else {
        Err(SigError::Mismatch)
    }
}

/// `X-Hub-Signature-256: sha256=<hex>` = HMAC-SHA256(webhook secret, raw body).
pub fn verify_github(header: &str, body: &[u8], secret: &str) -> Result<(), SigError> {
    let hex = header
        .trim()
        .strip_prefix("sha256=")
        .ok_or(SigError::Missing)?;
    let given = decode_hex32(hex).ok_or(SigError::Missing)?;
    if ct_eq(&given, &mac(secret.as_bytes(), &[body])) {
        Ok(())
    } else {
        Err(SigError::Mismatch)
    }
}

/// Test helper and fake-provider helper: the hex HMAC a provider would send.
pub fn sign_hex(secret: &str, parts: &[&[u8]]) -> String {
    crate::crypto::hex(&mac(secret.as_bytes(), parts))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY: &[u8] = br#"{"id":"evt_1","type":"checkout.session.completed"}"#;

    fn stripe_header(secret: &str, t: i64, body: &[u8]) -> String {
        format!(
            "t={t},v1={}",
            sign_hex(secret, &[t.to_string().as_bytes(), b".", body])
        )
    }

    #[test]
    fn stripe_accepts_a_fresh_valid_signature() {
        let h = stripe_header("whsec_test", 1_800_000_000, BODY);
        assert_eq!(verify_stripe(&h, BODY, "whsec_test", 1_800_000_010), Ok(()));
    }

    #[test]
    fn stripe_accepts_any_matching_v1_among_several() {
        let good = stripe_header("whsec_new", 1_800_000_000, BODY);
        let sig = good.split("v1=").nth(1).unwrap();
        let h = format!("t=1800000000,v1={},v1={sig},v0=ignored", "0".repeat(64));
        assert_eq!(verify_stripe(&h, BODY, "whsec_new", 1_800_000_000), Ok(()));
    }

    #[test]
    fn stripe_rejects_wrong_secret_tampered_body_and_replays() {
        let h = stripe_header("whsec_test", 1_800_000_000, BODY);
        assert_eq!(
            verify_stripe(&h, BODY, "whsec_other", 1_800_000_000),
            Err(SigError::Mismatch)
        );
        assert_eq!(
            verify_stripe(
                &h,
                br#"{"id":"evt_1","type":"x"}"#,
                "whsec_test",
                1_800_000_000
            ),
            Err(SigError::Mismatch)
        );
        assert_eq!(
            verify_stripe(&h, BODY, "whsec_test", 1_800_000_301),
            Err(SigError::Stale)
        );
        assert_eq!(
            verify_stripe(&h, BODY, "whsec_test", 1_799_999_699),
            Err(SigError::Stale)
        );
    }

    #[test]
    fn stripe_rejects_a_signed_timestamp_swapped_for_a_fresh_one() {
        let h = stripe_header("whsec_test", 1_700_000_000, BODY);
        let sig = h.split("v1=").nth(1).unwrap();
        let forged = format!("t=1800000000,v1={sig}");
        assert_eq!(
            verify_stripe(&forged, BODY, "whsec_test", 1_800_000_000),
            Err(SigError::Mismatch)
        );
    }

    #[test]
    fn stripe_rejects_malformed_headers() {
        for h in [
            "",
            "t=1",
            "v1=abc",
            "t=x,v1=00",
            &format!("v1={}", "a".repeat(64)),
        ] {
            assert_eq!(
                verify_stripe(h, BODY, "s", 1),
                Err(SigError::Missing),
                "{h}"
            );
        }
    }

    #[test]
    fn razorpay_signature_is_hmac_of_the_raw_body() {
        let sig = sign_hex("rzp_whsec", &[BODY]);
        assert_eq!(verify_razorpay(&sig, BODY, "rzp_whsec"), Ok(()));
        assert_eq!(
            verify_razorpay(&sig.to_uppercase(), BODY, "rzp_whsec"),
            Ok(())
        );
        assert_eq!(
            verify_razorpay(&sig, BODY, "other"),
            Err(SigError::Mismatch)
        );
        assert_eq!(
            verify_razorpay(&sig, b"{}", "rzp_whsec"),
            Err(SigError::Mismatch)
        );
        assert_eq!(
            verify_razorpay("nothex", BODY, "rzp_whsec"),
            Err(SigError::Missing)
        );
    }

    #[test]
    fn github_signature_needs_the_sha256_prefix() {
        let sig = sign_hex("gh_secret", &[BODY]);
        assert_eq!(
            verify_github(&format!("sha256={sig}"), BODY, "gh_secret"),
            Ok(())
        );
        assert_eq!(
            verify_github(&sig, BODY, "gh_secret"),
            Err(SigError::Missing)
        );
        assert_eq!(
            verify_github(&format!("sha1={sig}"), BODY, "gh_secret"),
            Err(SigError::Missing)
        );
        assert_eq!(
            verify_github(&format!("sha256={sig}"), BODY, "wrong"),
            Err(SigError::Mismatch)
        );
    }
}
