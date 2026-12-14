//! Signed Pre-Flight Security Certificates.
//!
//! The certificate is an immutable snapshot of a completed tenant scan. Its
//! canonical JSON payload is signed with Ed25519; the signing key is derived
//! from `ENCRYPTION_MASTER_KEY` with HKDF (its own label, so it is unrelated to
//! any encryption key). Anyone can check a PDF at `/verify/<certificate id>`,
//! or offline with the published public key.

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::db::queries::certificates::CheckVerdict;
use crate::engine::types::CheckKey;
use crate::pdf::{self, Font, Image, Page, Rgb, A4};

const HKDF_INFO: &[u8] = b"shipgate:certificate-signing:v1";

pub struct CertSigner {
    key: SigningKey,
    pub key_id: String,
    /// Verify-only keys derived from retired master keys, so certificates
    /// issued before a planned key rotation stay verifiable.
    previous: Vec<(String, VerifyingKey)>,
}

fn derive_signing_key(master: &[u8; 32]) -> (SigningKey, String) {
    let hk = Hkdf::<Sha256>::new(Some(b"shipgate"), master);
    let mut seed = [0u8; 32];
    // 32 bytes is always a valid HKDF-SHA256 output length.
    let _ = hk.expand(HKDF_INFO, &mut seed);
    let key = SigningKey::from_bytes(&seed);
    let key_id = hex16(&Sha256::digest(key.verifying_key().as_bytes()));
    (key, key_id)
}

impl CertSigner {
    pub fn from_master_key(master: &[u8; 32]) -> Self {
        let (key, key_id) = derive_signing_key(master);
        Self {
            key,
            key_id,
            previous: Vec::new(),
        }
    }

    /// Adds verify-only keys from ENCRYPTION_MASTER_KEY_PREVIOUS.
    pub fn with_previous(mut self, masters: &[[u8; 32]]) -> Self {
        for m in masters {
            let (k, id) = derive_signing_key(m);
            self.previous.push((id, k.verifying_key()));
        }
        self
    }

    /// Public key (base64url) for a key id this server can verify, if any.
    pub fn public_key_for(&self, key_id: &str) -> Option<String> {
        if key_id == self.key_id {
            return Some(self.public_key_b64());
        }
        self.previous
            .iter()
            .find(|(id, _)| id == key_id)
            .map(|(_, k)| b64url(k.as_bytes()))
    }

    /// Verifies a signature made by the current key or a retired one.
    pub fn verify_for(&self, key_id: &str, canonical: &[u8], signature: &str) -> bool {
        if key_id == self.key_id {
            return self.verify(canonical, signature);
        }
        self.previous
            .iter()
            .find(|(id, _)| id == key_id)
            .is_some_and(|(_, k)| verify_with(k, canonical, signature))
    }

    pub fn public_key_b64(&self) -> String {
        b64url(self.key.verifying_key().as_bytes())
    }

    pub fn sign(&self, canonical: &[u8]) -> String {
        b64url(&self.key.sign(canonical).to_bytes())
    }

    pub fn verify(&self, canonical: &[u8], signature: &str) -> bool {
        verify_with(&self.key.verifying_key(), canonical, signature)
    }
}

pub fn verify_with(key: &VerifyingKey, canonical: &[u8], signature: &str) -> bool {
    let Ok(raw) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(signature) else {
        return false;
    };
    let Ok(sig) = ed25519_dalek::Signature::from_slice(&raw) else {
        return false;
    };
    key.verify(canonical, &sig).is_ok()
}

fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn hex16(b: &[u8]) -> String {
    b.iter().take(8).map(|x| format!("{x:02x}")).collect()
}

pub fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckLine {
    pub n: i16,
    pub key: String,
    pub status: String,
}

/// Exactly what is signed. Field order is fixed by the struct, so the JSON
/// serialisation is canonical.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Payload {
    pub v: u8,
    pub kind: String,
    pub scan_id: Uuid,
    pub issuer: String,
    pub project: Option<String>,
    pub target_repo: Option<String>,
    pub target_url: Option<String>,
    pub commit_sha: Option<String>,
    pub score: i32,
    pub grade: String,
    pub launch_blocked: bool,
    pub verdict: String,
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub checks: Vec<CheckLine>,
    pub completed_at: String,
}

impl Payload {
    pub fn canonical(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }
}

/// Worst status per check (fail > warn > pass > skipped) and failing counts.
pub fn summarize(verdicts: &[CheckVerdict]) -> (Vec<CheckLine>, [u32; 4]) {
    let rank = |s: &str| match s {
        "fail" => 3,
        "warn" => 2,
        "pass" => 1,
        _ => 0,
    };
    let mut lines: Vec<CheckLine> = Vec::with_capacity(19);
    let mut counts = [0u32; 4];
    for n in 1..=19i16 {
        let mine: Vec<&CheckVerdict> = verdicts.iter().filter(|v| v.check_number == n).collect();
        let key = mine
            .first()
            .map(|v| v.check_key.clone())
            .or_else(|| CheckKey::from_number(n).map(|k| k.key().to_string()))
            .unwrap_or_default();
        let status = mine
            .iter()
            .max_by_key(|v| rank(&v.status))
            .map(|v| v.status.clone())
            .unwrap_or_else(|| "skipped".into());
        lines.push(CheckLine { n, key, status });
    }
    for v in verdicts
        .iter()
        .filter(|v| v.status == "fail" && v.check_key != "full_audit")
    {
        match v.severity.as_str() {
            "critical" => counts[0] += 1,
            "high" => counts[1] += 1,
            "medium" => counts[2] += 1,
            "low" => counts[3] += 1,
            _ => {}
        }
    }
    (lines, counts)
}

pub fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Everything printed on the PDF.
pub struct Render<'a> {
    pub payload: &'a Payload,
    pub certificate_id: Uuid,
    pub issued_at: OffsetDateTime,
    pub signature: &'a str,
    pub key_id: &'a str,
    pub payload_sha256: &'a str,
    pub verify_url: &'a str,
    /// Agency white-label: name shown instead of "ShipGate", and a logo.
    pub brand: &'a str,
    pub white_label: bool,
    pub logo: Option<Image>,
}

const OBSIDIAN: u32 = 0x09090b;
const SURFACE: u32 = 0x111113;
const LINE: u32 = 0xe4e4e7;
const MUTED: u32 = 0x71717a;
const FG: u32 = 0x18181b;
const PASS: u32 = 0x10b981;
const CRIT: u32 = 0xef4444;
const WARN: u32 = 0xf59e0b;
const FIX: u32 = 0x6366f1;

fn short(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!(
            "{}...",
            s.chars().take(n.saturating_sub(3)).collect::<String>()
        )
    }
}

pub fn render_pdf(r: Render<'_>) -> Vec<u8> {
    let (w, h) = A4;
    let p = r.payload;
    let mut pg = Page::default();
    let white = Rgb::hex(0xffffff);
    let margin = 48.0;

    // Header band
    pg.fill_rect(0.0, h - 132.0, w, 132.0, Rgb::hex(OBSIDIAN));
    pg.fill_rect(
        0.0,
        h - 136.0,
        w,
        4.0,
        Rgb::hex(if p.launch_blocked { CRIT } else { PASS }),
    );
    let mut title_x = margin;
    if let Some(logo) = r.logo {
        // Fit inside 56x56 keeping the aspect ratio.
        let scale = (56.0 / logo.width as f32).min(56.0 / logo.height as f32);
        let (lw, lh) = (logo.width as f32 * scale, logo.height as f32 * scale);
        pg.fill_rect(margin - 4.0, h - 98.0, 64.0, 64.0, Rgb::hex(SURFACE));
        pg.image(
            logo,
            margin + (56.0 - lw) / 2.0,
            h - 94.0 + (56.0 - lh) / 2.0,
            lw,
            lh,
        );
        title_x = margin + 76.0;
    }
    pg.text(
        title_x,
        h - 60.0,
        Font::Bold,
        24.0,
        white,
        &short(r.brand, 34),
    );
    pg.text(
        title_x,
        h - 84.0,
        Font::Regular,
        11.0,
        Rgb::hex(0xa1a1aa),
        "PRE-FLIGHT SECURITY CERTIFICATE",
    );
    if r.white_label {
        pg.text_right(
            w - margin,
            h - 84.0,
            Font::Regular,
            8.0,
            Rgb::hex(0x71717a),
            "Verified with ShipGate",
        );
    }

    // Verdict + score
    // Below the header band and the card's top edge (h - 168).
    let top = h - 204.0;
    let (pill, pill_txt) = if p.launch_blocked {
        (Rgb::hex(CRIT), "LAUNCH BLOCKED")
    } else {
        (Rgb::hex(PASS), "CLEARED FOR LAUNCH")
    };
    pg.fill_rect(
        margin,
        top - 6.0,
        Font::Bold.width(pill_txt, 13.0) + 28.0,
        28.0,
        pill,
    );
    pg.text(margin + 14.0, top + 3.0, Font::Bold, 13.0, white, pill_txt);
    pg.text_right(
        w - margin,
        top - 4.0,
        Font::Bold,
        40.0,
        Rgb::hex(FG),
        &format!("{}", p.score),
    );
    pg.text_right(
        w - margin,
        top - 24.0,
        Font::Regular,
        10.0,
        Rgb::hex(MUTED),
        "SHIP-READINESS / 100",
    );
    pg.text(
        margin,
        top - 40.0,
        Font::Bold,
        28.0,
        Rgb::hex(FG),
        &format!("Grade {}", p.grade),
    );
    pg.text(
        margin,
        top - 60.0,
        Font::Regular,
        10.0,
        Rgb::hex(MUTED),
        &format!(
            "Failing findings: {} critical, {} high, {} medium, {} low",
            p.critical, p.high, p.medium, p.low
        ),
    );

    // Details
    let mut y = top - 96.0;
    let detail = |pg: &mut Page, y: f32, k: &str, v: &str| {
        pg.text(margin, y, Font::Regular, 9.0, Rgb::hex(MUTED), k);
        pg.text(
            margin + 110.0,
            y,
            Font::Mono,
            9.0,
            Rgb::hex(FG),
            &short(v, 66),
        );
    };
    let rows: Vec<(&str, String)> = vec![
        ("Project", p.project.clone().unwrap_or_else(|| "-".into())),
        (
            "Repository",
            p.target_repo.clone().unwrap_or_else(|| "-".into()),
        ),
        (
            "Live URL",
            p.target_url.clone().unwrap_or_else(|| "-".into()),
        ),
        ("Commit", p.commit_sha.clone().unwrap_or_else(|| "-".into())),
        ("Scan completed", p.completed_at.clone()),
        ("Certificate issued", rfc3339(r.issued_at)),
        ("Certificate ID", r.certificate_id.to_string()),
    ];
    for (k, v) in &rows {
        detail(&mut pg, y, k, v);
        y -= 15.0;
    }

    // 19 checks, two columns
    y -= 14.0;
    pg.line(margin, y + 8.0, w - margin, y + 8.0, Rgb::hex(LINE), 0.8);
    pg.text(
        margin,
        y - 8.0,
        Font::Bold,
        11.0,
        Rgb::hex(FG),
        "19-point audit",
    );
    y -= 28.0;
    let col_w = (w - 2.0 * margin - 20.0) / 2.0;
    for (i, c) in p.checks.iter().enumerate() {
        let col = if i < 10 { 0.0 } else { col_w + 20.0 };
        let row = if i < 10 { i } else { i - 10 } as f32;
        let yy = y - row * 17.0;
        let x = margin + col;
        let name = CheckKey::parse(&c.key)
            .map(|k| k.title())
            .unwrap_or("Check");
        pg.text(
            x,
            yy,
            Font::Mono,
            8.5,
            Rgb::hex(MUTED),
            &format!("{:02}", c.n),
        );
        pg.text(
            x + 18.0,
            yy,
            Font::Regular,
            9.0,
            Rgb::hex(FG),
            &short(name, 34),
        );
        let (color, label) = match c.status.as_str() {
            "pass" => (PASS, "PASS"),
            "fail" => (CRIT, "FAIL"),
            "warn" => (WARN, "WARN"),
            _ => (MUTED, "SKIPPED"),
        };
        pg.text_right(x + col_w, yy, Font::Bold, 8.5, Rgb::hex(color), label);
    }

    // Signature block
    let sy = 150.0;
    pg.line(
        margin,
        sy + 22.0,
        w - margin,
        sy + 22.0,
        Rgb::hex(LINE),
        0.8,
    );
    pg.text(
        margin,
        sy,
        Font::Bold,
        10.0,
        Rgb::hex(FG),
        "Digital signature (Ed25519)",
    );
    pg.text(
        margin,
        sy - 16.0,
        Font::Mono,
        7.5,
        Rgb::hex(MUTED),
        &format!("signature  {}", short(r.signature, 90)),
    );
    pg.text(
        margin,
        sy - 28.0,
        Font::Mono,
        7.5,
        Rgb::hex(MUTED),
        &format!("sha-256    {}", r.payload_sha256),
    );
    pg.text(
        margin,
        sy - 40.0,
        Font::Mono,
        7.5,
        Rgb::hex(MUTED),
        &format!("key id     {}", r.key_id),
    );
    pg.fill_rect(
        margin,
        sy - 82.0,
        w - 2.0 * margin,
        30.0,
        Rgb::hex(0xf4f4f5),
    );
    pg.text(
        margin + 12.0,
        sy - 63.0,
        Font::Regular,
        9.0,
        Rgb::hex(FG),
        "Verify this certificate:",
    );
    pg.text(
        margin + 128.0,
        sy - 63.0,
        Font::Mono,
        9.0,
        Rgb::hex(FIX),
        &short(r.verify_url, 70),
    );
    pg.text(
        margin,
        sy - 102.0,
        Font::Regular,
        7.5,
        Rgb::hex(MUTED),
        "This certificate records the automated result of the checks listed above at the time shown. \
         It is not a guarantee that the software is free of vulnerabilities.",
    );
    pg.stroke_rect(16.0, 16.0, w - 32.0, h - 32.0 - 136.0, Rgb::hex(LINE), 0.6);

    let keywords = format!(
        "certificate:{} sha256:{} key:{} sig:{}",
        r.certificate_id, r.payload_sha256, r.key_id, r.signature
    );
    let date = r.issued_at;
    let creation = format!(
        "D:{:04}{:02}{:02}{:02}{:02}{:02}Z",
        date.year(),
        u8::from(date.month()),
        date.day(),
        date.hour(),
        date.minute(),
        date.second()
    );
    pdf::render(
        pg,
        &pdf::Info {
            title: &format!("{} Pre-Flight Security Certificate", r.brand),
            subject: &format!("Scan {} - grade {} - score {}", p.scan_id, p.grade, p.score),
            keywords: &keywords,
            creation_date: &creation,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Payload {
        let verdicts = vec![
            CheckVerdict {
                check_number: 1,
                check_key: "api_keys".into(),
                status: "pass".into(),
                severity: "info".into(),
            },
            CheckVerdict {
                check_number: 11,
                check_key: "security_headers".into(),
                status: "fail".into(),
                severity: "high".into(),
            },
            CheckVerdict {
                check_number: 11,
                check_key: "security_headers".into(),
                status: "warn".into(),
                severity: "low".into(),
            },
        ];
        let (checks, c) = summarize(&verdicts);
        Payload {
            v: 1,
            kind: "shipgate.preflight.certificate".into(),
            scan_id: Uuid::nil(),
            issuer: "ShipGate".into(),
            project: Some("Acme (é)".into()),
            target_repo: Some("acme/notes".into()),
            target_url: None,
            commit_sha: Some("a".repeat(40)),
            score: 90,
            grade: "A".into(),
            launch_blocked: false,
            verdict: "CLEARED FOR LAUNCH".into(),
            critical: c[0],
            high: c[1],
            medium: c[2],
            low: c[3],
            checks,
            completed_at: "2026-12-13T10:00:00Z".into(),
        }
    }

    #[test]
    fn worst_status_wins_and_every_check_is_listed() {
        let p = sample();
        assert_eq!(p.checks.len(), 19);
        assert_eq!(p.checks[10].status, "fail");
        assert_eq!(p.checks[1].status, "skipped");
        assert_eq!(p.checks[1].key, "env_vars");
        assert_eq!((p.high, p.low), (1, 0));
    }

    #[test]
    fn signatures_verify_and_detect_tampering() {
        let s = CertSigner::from_master_key(&[9u8; 32]);
        let p = sample();
        let sig = s.sign(&p.canonical());
        assert!(s.verify(&p.canonical(), &sig));
        let mut forged = p.clone();
        forged.score = 100;
        assert!(!s.verify(&forged.canonical(), &sig));
        // Deterministic key from the master key; different master, different key.
        assert_eq!(s.key_id, CertSigner::from_master_key(&[9u8; 32]).key_id);
        assert_ne!(s.key_id, CertSigner::from_master_key(&[8u8; 32]).key_id);
        // After rotating to a new master key, old signatures still verify by key id.
        let old_sig = s.sign(b"payload");
        let rotated = CertSigner::from_master_key(&[8u8; 32]).with_previous(&[[9u8; 32]]);
        assert!(rotated.verify_for(&s.key_id, b"payload", &old_sig));
        assert!(!rotated.verify_for(&s.key_id, b"tampered", &old_sig));
        assert!(
            !CertSigner::from_master_key(&[8u8; 32]).verify_for(&s.key_id, b"payload", &old_sig)
        );
        assert_eq!(rotated.public_key_for(&s.key_id), Some(s.public_key_b64()));
        assert!((80..=100).contains(&sig.len()));
    }

    #[test]
    fn pdf_renders_with_the_signature_in_its_metadata() {
        let s = CertSigner::from_master_key(&[1u8; 32]);
        let p = sample();
        let sig = s.sign(&p.canonical());
        let sha = sha256_hex(&p.canonical());
        let bytes = render_pdf(Render {
            payload: &p,
            certificate_id: Uuid::nil(),
            issued_at: OffsetDateTime::UNIX_EPOCH,
            signature: &sig,
            key_id: &s.key_id,
            payload_sha256: &sha,
            verify_url: "https://app.shipgate.dev/verify/x",
            brand: "Agency (Ltd)",
            white_label: true,
            logo: None,
        });
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("%PDF-1.7"));
        assert!(text.contains(&sig));
        assert!(text.contains("Agency \\(Ltd\\) Pre-Flight Security Certificate"));
    }
}
