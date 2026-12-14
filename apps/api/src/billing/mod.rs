//! Dual billing: Stripe (global, USD) and Razorpay (India, INR / UPI) behind
//! one `BillingProvider` trait.
//!
//! The flow is "verify, then fetch, then act":
//! 1. `checkout` creates a hosted checkout (Stripe Checkout Session, Razorpay
//!    Payment Link or Subscription) carrying `org_id`, `sku` and (Audit Pass)
//!    `project_id` as provider-side metadata. The browser is only redirected.
//! 2. A webhook is trusted only after its signature verifies over the raw body.
//! 3. `resolve` never trusts the webhook payload's state: it re-reads the
//!    session / subscription / payment link from the provider's API with our
//!    secret key and derives the entitlement from that answer. A replayed,
//!    reordered or test-mode event therefore cannot grant anything the
//!    provider does not currently confirm.

pub mod razorpay;
pub mod signature;
pub mod stripe;

use std::future::Future;

use axum::http::HeaderMap;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

pub use razorpay::Razorpay;
pub use stripe::Stripe;

/// An Audit Pass unlocks one project for this long.
pub const AUDIT_PASS_DAYS: i64 = 30;
/// Subscriptions stay usable this long past the paid period end, so a late
/// renewal webhook never locks out a paying customer.
pub const RENEWAL_GRACE: Duration = Duration::days(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sku {
    AuditPass,
    SoloMonthly,
    AgencyMonthly,
}

impl Sku {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "audit_pass" => Some(Sku::AuditPass),
            "solo_monthly" => Some(Sku::SoloMonthly),
            "agency_monthly" => Some(Sku::AgencyMonthly),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Sku::AuditPass => "audit_pass",
            Sku::SoloMonthly => "solo_monthly",
            Sku::AgencyMonthly => "agency_monthly",
        }
    }
    /// The `entitlements.kind` this SKU grants.
    pub fn kind(self) -> &'static str {
        match self {
            Sku::AuditPass => "audit_pass",
            Sku::SoloMonthly => "solo_sub",
            Sku::AgencyMonthly => "agency_sub",
        }
    }
    pub fn is_subscription(self) -> bool {
        !matches!(self, Sku::AuditPass)
    }
    pub fn label(self) -> &'static str {
        match self {
            Sku::AuditPass => "ShipGate Audit Pass (one project, 30 days)",
            Sku::SoloMonthly => "ShipGate Solo (monthly)",
            Sku::AgencyMonthly => "ShipGate Agency (monthly)",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CheckoutRequest {
    pub org_id: Uuid,
    /// Required for the Audit Pass, absent for subscriptions.
    pub project_id: Option<Uuid>,
    pub sku: Sku,
    /// Provider customer id already stored for the org, if any.
    pub customer_id: Option<String>,
    pub customer_email: Option<String>,
    pub success_url: String,
    pub cancel_url: String,
    /// Makes a double-clicked checkout return the same session.
    pub idempotency_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckoutLink {
    /// Hosted payment page on the provider's own domain.
    pub url: String,
    pub reference: String,
}

/// A webhook whose signature verified. Only identifiers are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookEvent {
    pub id: String,
    pub kind: String,
    /// The provider object the event is about (session, subscription, link).
    pub object_id: Option<String>,
}

/// What the provider currently confirms, ready for `app.apply_entitlement`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntitlementChange {
    pub org_id: Uuid,
    pub project_id: Option<Uuid>,
    pub sku: Sku,
    pub provider_ref: String,
    pub active: bool,
    pub valid_until: OffsetDateTime,
    pub customer_id: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum BillingError {
    #[error("webhook signature: {0}")]
    Signature(#[from] signature::SigError),
    #[error("webhook payload is not a valid event")]
    BadEvent,
    #[error("provider object is missing ShipGate metadata")]
    Unattributed,
    #[error("payment provider unavailable: {0}")]
    Unavailable(String),
    #[error("payment provider rejected the request ({0})")]
    Rejected(u16),
}

impl From<reqwest::Error> for BillingError {
    fn from(e: reqwest::Error) -> Self {
        BillingError::Unavailable(e.without_url().to_string())
    }
}

pub trait BillingProvider: Send + Sync {
    /// `"stripe"` or `"razorpay"` (the `entitlements.provider` value).
    fn name(&self) -> &'static str;

    fn checkout(
        &self,
        req: &CheckoutRequest,
    ) -> impl Future<Output = Result<CheckoutLink, BillingError>> + Send;

    /// Verifies the signature over the raw body; returns identifiers only.
    fn verify_webhook(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        now: i64,
    ) -> Result<WebhookEvent, BillingError>;

    /// Re-reads the event's object from the provider and returns the
    /// entitlement it confirms, or `None` for events that grant nothing.
    fn resolve(
        &self,
        event: &WebhookEvent,
    ) -> impl Future<Output = Result<Option<EntitlementChange>, BillingError>> + Send;
}

/// The configured providers (either, both or neither).
pub struct Billing {
    pub stripe: Option<Stripe>,
    pub razorpay: Option<Razorpay>,
}

impl Billing {
    pub fn from_config(cfg: &crate::config::Config) -> anyhow::Result<Self> {
        Ok(Self {
            stripe: cfg.stripe.clone().map(Stripe::new).transpose()?,
            razorpay: cfg.razorpay.clone().map(Razorpay::new).transpose()?,
        })
    }
}

/// Parses ShipGate's metadata (`org_id`, `sku`, `project_id`) from a
/// provider metadata / notes object, enforcing the pass-vs-subscription shape.
pub(crate) fn attribution(
    meta: &serde_json::Value,
) -> Result<(Uuid, Option<Uuid>, Sku), BillingError> {
    let org = meta["org_id"]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(BillingError::Unattributed)?;
    let sku = meta["sku"]
        .as_str()
        .and_then(Sku::parse)
        .ok_or(BillingError::Unattributed)?;
    let project = meta["project_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| Uuid::parse_str(s).map_err(|_| BillingError::Unattributed))
        .transpose()?;
    if sku.is_subscription() == project.is_some() {
        return Err(BillingError::Unattributed);
    }
    Ok((org, project, sku))
}

pub(crate) fn from_unix(t: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(t).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn attribution_requires_a_project_for_passes_and_none_for_subscriptions() {
        let org = Uuid::new_v4().to_string();
        let p = Uuid::new_v4().to_string();
        assert!(attribution(&json!({"org_id": org, "sku": "audit_pass", "project_id": p})).is_ok());
        assert!(attribution(&json!({"org_id": org, "sku": "audit_pass"})).is_err());
        assert!(attribution(&json!({"org_id": org, "sku": "solo_monthly"})).is_ok());
        assert!(
            attribution(&json!({"org_id": org, "sku": "solo_monthly", "project_id": p})).is_err()
        );
        assert!(attribution(&json!({"org_id": "nope", "sku": "solo_monthly"})).is_err());
        assert!(attribution(&json!({"org_id": org, "sku": "free_forever"})).is_err());
    }
}
