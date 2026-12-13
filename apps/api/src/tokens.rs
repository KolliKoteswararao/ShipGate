//! Access JWTs, opaque refresh tokens, PKCE and signed short-lived cookies.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto::{derive_subkey, hmac_hex, random_bytes, EnvelopeCipher};

pub const ACCESS_TTL_SECS: i64 = 15 * 60;
pub const REFRESH_TTL_SECS: i64 = 7 * 24 * 60 * 60;
pub const ISSUER: &str = "shipgate-api";
pub const AUDIENCE: &str = "shipgate-web";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessClaims {
    pub sub: Uuid,
    pub sid: Uuid,
    pub iat: i64,
    pub exp: i64,
    pub iss: String,
    pub aud: String,
    pub typ: String,
}

/// All keys derived from configured secrets, each for exactly one purpose.
pub struct Keys {
    jwt_enc: EncodingKey,
    jwt_dec: DecodingKey,
    refresh_hash: [u8; 32],
    ip_hash: [u8; 32],
}

impl Keys {
    pub fn new(jwt_secret: &str) -> Self {
        let root = jwt_secret.as_bytes();
        let jwt = derive_subkey(root, "jwt-hs256");
        Self {
            jwt_enc: EncodingKey::from_secret(&jwt),
            jwt_dec: DecodingKey::from_secret(&jwt),
            refresh_hash: derive_subkey(root, "refresh-token-hash"),
            ip_hash: derive_subkey(root, "ip-hash"),
        }
    }

    pub fn issue_access(&self, user_id: Uuid, session_id: Uuid) -> anyhow::Result<String> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let claims = AccessClaims {
            sub: user_id,
            sid: session_id,
            iat: now,
            exp: now + ACCESS_TTL_SECS,
            iss: ISSUER.into(),
            aud: AUDIENCE.into(),
            typ: "access".into(),
        };
        Ok(encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &self.jwt_enc,
        )?)
    }

    /// Verifies signature (HS256 only — `none`/RS/ES are rejected), expiry,
    /// issuer, audience and token type.
    pub fn verify_access(&self, token: &str) -> Option<AccessClaims> {
        let mut v = Validation::new(Algorithm::HS256);
        v.set_issuer(&[ISSUER]);
        v.set_audience(&[AUDIENCE]);
        v.set_required_spec_claims(&["exp", "iat", "sub", "iss", "aud"]);
        v.leeway = 30;
        let data = decode::<AccessClaims>(token, &self.jwt_dec, &v).ok()?;
        (data.claims.typ == "access").then_some(data.claims)
    }

    /// New opaque refresh token and the keyed hash stored in `sessions`.
    pub fn new_refresh_token(&self) -> (String, String) {
        let token = B64URL.encode(random_bytes::<32>());
        let hash = self.hash_refresh(&token);
        (token, hash)
    }

    pub fn hash_refresh(&self, token: &str) -> String {
        hmac_hex(&self.refresh_hash, token.as_bytes())
    }

    pub fn hash_ip(&self, ip: &str) -> String {
        hmac_hex(&self.ip_hash, ip.as_bytes())[..32].to_string()
    }
}

/// Encrypts + authenticates a small value for a short-lived cookie (e.g. the
/// OAuth `state` and PKCE `code_verifier`). AES-256-GCM provides both
/// confidentiality and integrity; `purpose` is bound as associated data so a
/// cookie minted for one use cannot be replayed for another.
pub fn seal_cookie<T: Serialize>(
    cipher: &EnvelopeCipher,
    purpose: &str,
    value: &T,
    ttl_secs: i64,
) -> anyhow::Result<String> {
    #[derive(Serialize)]
    struct Env<'a, T> {
        exp: i64,
        v: &'a T,
    }
    let json = serde_json::to_vec(&Env {
        exp: time::OffsetDateTime::now_utc().unix_timestamp() + ttl_secs,
        v: value,
    })?;
    let sealed = cipher
        .encrypt(&json, purpose.as_bytes())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(format!(
        "{}.{}",
        B64URL.encode(sealed.nonce),
        B64URL.encode(sealed.ciphertext)
    ))
}

pub fn open_cookie<T: DeserializeOwned>(
    cipher: &EnvelopeCipher,
    purpose: &str,
    raw: &str,
) -> Option<T> {
    #[derive(Deserialize)]
    struct Env<T> {
        exp: i64,
        v: T,
    }
    if raw.len() > 4096 {
        return None;
    }
    let (nonce, ct) = raw.split_once('.')?;
    let pt = cipher
        .decrypt(
            &B64URL.decode(ct).ok()?,
            &B64URL.decode(nonce).ok()?,
            purpose.as_bytes(),
        )
        .ok()?;
    let env: Env<T> = serde_json::from_slice(&pt).ok()?;
    (env.exp > time::OffsetDateTime::now_utc().unix_timestamp()).then_some(env.v)
}

/// RFC 7636 code verifier (64 chars from the unreserved alphabet).
pub fn pkce_verifier() -> String {
    B64URL.encode(random_bytes::<48>())
}

/// S256 code challenge.
pub fn pkce_challenge(verifier: &str) -> String {
    B64URL.encode(Sha256::digest(verifier.as_bytes()))
}

pub fn random_token() -> String {
    B64URL.encode(random_bytes::<32>())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Keys {
        Keys::new("f3a9c1d27be84e0a9c6d1f2e3b4a5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d")
    }

    #[test]
    fn access_token_round_trip_and_rejects_tampering() {
        let k = keys();
        let (u, s) = (Uuid::new_v4(), Uuid::new_v4());
        let t = k.issue_access(u, s).unwrap();
        let c = k.verify_access(&t).unwrap();
        assert_eq!((c.sub, c.sid), (u, s));
        assert_eq!(c.exp - c.iat, ACCESS_TTL_SECS);

        let mut parts: Vec<&str> = t.split('.').collect();
        let forged_payload = B64URL.encode(
            serde_json::to_vec(&AccessClaims {
                sub: Uuid::new_v4(),
                ..c.clone()
            })
            .unwrap(),
        );
        parts[1] = &forged_payload;
        assert!(k.verify_access(&parts.join(".")).is_none());
        assert!(Keys::new(&"z9".repeat(40)).verify_access(&t).is_none());
    }

    #[test]
    fn alg_none_is_rejected() {
        let k = keys();
        let header = B64URL.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let payload = B64URL.encode(
            serde_json::to_vec(&AccessClaims {
                sub: Uuid::new_v4(),
                sid: Uuid::new_v4(),
                iat: now,
                exp: now + 600,
                iss: ISSUER.into(),
                aud: AUDIENCE.into(),
                typ: "access".into(),
            })
            .unwrap(),
        );
        assert!(k.verify_access(&format!("{header}.{payload}.")).is_none());
    }

    #[test]
    fn refresh_tokens_are_random_and_hashed() {
        let k = keys();
        let (t1, h1) = k.new_refresh_token();
        let (t2, _) = k.new_refresh_token();
        assert_ne!(t1, t2);
        assert_eq!(k.hash_refresh(&t1), h1);
        assert!(!h1.contains(&t1));
    }

    #[test]
    fn pkce_matches_rfc7636_appendix_b() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let v = pkce_verifier();
        assert!((43..=128).contains(&v.len()));
        assert!(v
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }

    #[test]
    fn sealed_cookie_round_trip_tamper_purpose_and_expiry() {
        let c = EnvelopeCipher::new(&random_bytes::<32>()).unwrap();
        let v = ("state".to_string(), "verifier".to_string());
        let raw = seal_cookie(&c, "oauth", &v, 60).unwrap();
        assert!(!raw.contains("verifier"));
        assert_eq!(open_cookie::<(String, String)>(&c, "oauth", &raw), Some(v));
        assert!(open_cookie::<(String, String)>(&c, "other-purpose", &raw).is_none());
        let mut bytes = raw.into_bytes();
        let last = bytes.len() - 2;
        bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
        assert!(
            open_cookie::<(String, String)>(&c, "oauth", &String::from_utf8(bytes).unwrap())
                .is_none()
        );
        let expired = seal_cookie(&c, "oauth", &"x", -1).unwrap();
        assert!(open_cookie::<String>(&c, "oauth", &expired).is_none());
    }
}
