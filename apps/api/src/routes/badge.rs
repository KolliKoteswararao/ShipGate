//! `GET /api/v1/badge/{project_slug}.svg`: a live verification shield.
//!
//! Anonymous and cacheable (5 minutes). It shows only the latest completed
//! scan's grade, score, verdict and date, and only for projects whose owner
//! left `badge_public` on; anything else is a 404, so slugs cannot be probed
//! for private projects.

use axum::extract::{Path, State};
use axum::http::{header, HeaderValue};
use axum::response::{IntoResponse, Response};

use crate::db::queries::projects::{self as q, PublicBadge};
use crate::error::AppError;
use crate::state::AppState;

const LABEL: &str = "ShipGate";

pub async fn badge(
    State(state): State<AppState>,
    Path(file): Path<String>,
) -> Result<Response, AppError> {
    let slug = file.strip_suffix(".svg").ok_or(AppError::NotFound)?;
    if !valid_slug(slug) {
        return Err(AppError::NotFound);
    }
    let mut conn = state.db.acquire().await?;
    let badge = q::public_badge(&mut conn, slug)
        .await?
        .ok_or(AppError::NotFound)?;
    let svg = render(&badge);
    let mut resp = svg.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml; charset=utf-8"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    // Badges are embedded in READMEs and sites on other origins.
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("cross-origin"),
    );
    Ok(resp)
}

/// Same shape as the `projects.slug` CHECK constraint.
fn valid_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// (message, fill colour) for the right-hand side of the shield.
fn verdict(b: &PublicBadge) -> (String, &'static str) {
    let (Some(grade), Some(score)) = (b.grade.as_deref(), b.score) else {
        return ("not scanned yet".into(), "#52525B");
    };
    let date = b
        .verified_at
        .map(|t| {
            format!(
                " · {:04}-{:02}-{:02}",
                t.year(),
                u8::from(t.month()),
                t.day()
            )
        })
        .unwrap_or_default();
    if b.launch_blocked.unwrap_or(true) {
        return (format!("launch blocked · {grade}{date}"), "#EF4444");
    }
    let color = match grade {
        "A+" | "A" => "#10B981",
        "B" => "#22C55E",
        "C" => "#F59E0B",
        "D" => "#F97316",
        _ => "#EF4444",
    };
    (format!("{grade} · {score}/100{date}"), color)
}

/// Approximate advance width of 11px Verdana-like text, in pixels.
fn text_width(s: &str) -> u32 {
    let w: f32 = s
        .chars()
        .map(|c| match c {
            'i' | 'l' | 'j' | '.' | ',' | ':' | ';' | '|' | '!' | '\'' | ' ' | '·' => 3.6,
            'f' | 't' | 'r' | 'I' | '(' | ')' | '/' | '-' => 4.6,
            'm' | 'w' | 'M' | 'W' => 9.6,
            'A'..='Z' => 7.6,
            _ => 6.8,
        })
        .sum();
    w.ceil() as u32
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

pub fn render(b: &PublicBadge) -> String {
    let (msg, color) = verdict(b);
    let lw = text_width(LABEL) + 20;
    let mw = text_width(&msg) + 20;
    let w = lw + mw;
    let title = xml_escape(&format!("{}: {msg}", b.project_name));
    let msg = xml_escape(&msg);
    let (lx, mx) = (lw / 2, lw + mw / 2);
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="20" role="img" aria-label="{title}"><title>{title}</title><linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".08"/><stop offset="1" stop-opacity=".12"/></linearGradient><clipPath id="r"><rect width="{w}" height="20" rx="4" fill="#fff"/></clipPath><g clip-path="url(#r)"><rect width="{lw}" height="20" fill="#18181B"/><rect x="{lw}" width="{mw}" height="20" fill="{color}"/><rect width="{w}" height="20" fill="url(#s)"/></g><g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11"><text x="{lx}" y="15" fill="#000" fill-opacity=".3">{LABEL}</text><text x="{lx}" y="14">{LABEL}</text><text x="{mx}" y="15" fill="#000" fill-opacity=".3">{msg}</text><text x="{mx}" y="14">{msg}</text></g></svg>"##
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn badge(grade: Option<&str>, score: Option<i32>, blocked: Option<bool>) -> PublicBadge {
        PublicBadge {
            project_name: "Acme <script>".into(),
            grade: grade.map(str::to_owned),
            score,
            launch_blocked: blocked,
            verified_at: time::OffsetDateTime::from_unix_timestamp(1_797_156_000).ok(),
        }
    }

    #[test]
    fn renders_grade_score_and_date_when_cleared() {
        let svg = render(&badge(Some("A+"), Some(98), Some(false)));
        assert!(svg.contains("A+ · 98/100 · 2026-12-13"));
        assert!(svg.contains("#10B981"));
        assert!(svg.starts_with("<svg"));
    }

    #[test]
    fn blocked_and_unscanned_states() {
        assert!(render(&badge(Some("D"), Some(70), Some(true))).contains("launch blocked · D"));
        assert!(render(&badge(None, None, None)).contains("not scanned yet"));
    }

    #[test]
    fn project_names_are_escaped() {
        let svg = render(&badge(None, None, None));
        assert!(svg.contains("Acme &lt;script&gt;"));
        assert!(!svg.contains("<script>"));
    }

    #[test]
    fn slugs_are_validated_before_any_query() {
        assert!(valid_slug("my-app-1a2b3c"));
        for bad in ["", "-a", "a-", "A", "a/b", "a.svg", &"a".repeat(65)] {
            assert!(!valid_slug(bad), "{bad:?}");
        }
    }
}
