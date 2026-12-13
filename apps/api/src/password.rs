//! Argon2id password hashing (m=65536 KiB, t=3, p=4, 16-byte random salt).
//!
//! Verification uses the parameters encoded in the stored PHC string and the
//! `password-hash` crate's constant-time comparison. Unknown-user logins run a
//! verification against a fixed dummy hash so response timing does not reveal
//! whether an account exists.

use std::sync::OnceLock;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

pub const M_COST_KIB: u32 = 65_536;
pub const T_COST: u32 = 3;
pub const P_COST: u32 = 4;

pub const MIN_PASSWORD_LEN: usize = 12;
pub const MAX_PASSWORD_LEN: usize = 128;

fn hasher() -> Argon2<'static> {
    let params =
        Params::new(M_COST_KIB, T_COST, P_COST, Some(32)).expect("static Argon2 params are valid");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = hasher()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("argon2 hashing failed: {e}"))?;
    Ok(hash.to_string())
}

/// Returns true only for a well-formed Argon2id hash that matches.
pub fn verify_password(password: &str, stored: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored) else {
        return false;
    };
    if parsed.algorithm.as_str() != "argon2id" {
        return false;
    }
    hasher()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

fn dummy_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        hash_password("shipgate-timing-equalizer-not-a-real-password").expect("dummy hash")
    })
}

/// Burns the same CPU/memory as a real verification. Call when the user is
/// unknown or has no password so timing stays uniform.
pub fn dummy_verify(password: &str) {
    let _ = verify_password(password, dummy_hash());
}

/// Pre-computes the dummy hash at startup so the first login is not slower.
pub fn warm_up() {
    let _ = dummy_hash();
}

/// Length 12-128 and at least three of: lowercase, uppercase, digit, symbol.
pub fn check_strength(password: &str) -> Result<(), &'static str> {
    let len = password.chars().count();
    if len < MIN_PASSWORD_LEN {
        return Err("Password must be at least 12 characters");
    }
    if len > MAX_PASSWORD_LEN {
        return Err("Password must be at most 128 characters");
    }
    let classes = [
        password.chars().any(|c| c.is_lowercase()),
        password.chars().any(|c| c.is_uppercase()),
        password.chars().any(|c| c.is_ascii_digit()),
        password.chars().any(|c| !c.is_alphanumeric()),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    if classes < 3 {
        return Err("Password must mix at least three of: lowercase, uppercase, digits, symbols");
    }
    let mut distinct: Vec<char> = password.chars().collect();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() < 6 {
        return Err("Password is too repetitive");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_hash_has_required_parameters() {
        let h = hash_password("Correct-Horse-9-Battery").unwrap();
        assert!(
            h.starts_with("$argon2id$v=19$m=65536,t=3,p=4$"),
            "unexpected PHC string: {h}"
        );
        let parsed = PasswordHash::new(&h).unwrap();
        assert!(
            parsed.salt.unwrap().as_str().len() >= 22,
            "salt must be >= 16 bytes"
        );
    }

    #[test]
    fn argon2id_verifies_correct_password_only() {
        let h = hash_password("Correct-Horse-9-Battery").unwrap();
        assert!(verify_password("Correct-Horse-9-Battery", &h));
        assert!(!verify_password("correct-horse-9-battery", &h));
        assert!(!verify_password("", &h));
    }

    #[test]
    fn argon2id_salts_are_unique() {
        let a = hash_password("Same-Password-123").unwrap();
        let b = hash_password("Same-Password-123").unwrap();
        assert_ne!(a, b);
        assert!(
            verify_password("Same-Password-123", &a) && verify_password("Same-Password-123", &b)
        );
    }

    #[test]
    fn rejects_malformed_and_non_argon2id_hashes() {
        assert!(!verify_password("x", "not-a-hash"));
        assert!(!verify_password(
            "password",
            "5f4dcc3b5aa765d61d8327deb882cf99"
        ));
        // argon2i (not argon2id) must be refused
        let argon2i = Argon2::new(Algorithm::Argon2i, Version::V0x13, Params::default());
        let salt = SaltString::generate(&mut OsRng);
        let h = argon2i
            .hash_password(b"pw-Value-123", &salt)
            .unwrap()
            .to_string();
        assert!(!verify_password("pw-Value-123", &h));
    }

    #[test]
    fn strength_rules() {
        assert!(check_strength("short1A!").is_err());
        assert!(check_strength("alllowercaseletters").is_err());
        assert!(check_strength("aaaaaaaaaaaaA1!").is_err());
        assert!(check_strength("Correct-Horse-9-Battery").is_ok());
    }
}
