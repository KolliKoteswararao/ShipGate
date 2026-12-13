//! Stripe: Checkout Sessions (Audit Pass = one-time payment, Solo / Agency =
//! subscriptions) and signed webhooks.

use std::time::Duration as StdDuration;

use axum::http::HeaderMap;
use reqwest::Method;
use serde_json::Value;
use time::{Duration, OffsetDateTime};

use super::signature::verify_stripe;
use super::{
    attribution, from_unix, BillingError, BillingProvider, CheckoutLink, CheckoutRequest,
    EntitlementChange, Sku, WebhookEvent, AUDIT_PASS_DAYS, RENEWAL_GRACE,
};
use crate::config::StripeConfig;

pub const STRIPE_API: &str = "https://api.stripe.com";
/// Pinned so object shapes (e.g. item-level billing periods) never shift under
/// us when the account's default version is upgraded.
pub const STRIPE_VERSION: &str = "2026-11-18.endive";

pub struct Stripe {
    cfg: StripeConfig,
    http: reqwest::Client,
    api: String,
}

/// Events that can change an entitlement. Everything else is acknowledged and
/// ignored.
const HANDLED: &[&str] = &[
    "checkout.session.completed",
    "checkout.session.async_payment_succeeded",
    "customer.subscription.created",
    "customer.subscription.updated",
    "customer.subscription.deleted",
    "customer.subscription.paused",
    "customer.subscription.resumed",
];

impl Stripe {
    pub fn new(cfg: StripeConfig) -> anyhow::Result<Self> {
        Self::with_base(STRIPE_API, cfg)
    }

    pub fn with_base(api: &str, cfg: StripeConfig) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(StdDuration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("ShipGate/1.0")
            .build()?;
        Ok(Self {
            cfg,
            http,
            api: api.trim_end_matches('/').to_string(),
        })
    }

    fn price(&self, sku: Sku) -> &str {
        match sku {
            Sku::AuditPass => &self.cfg.price_pass_usd,
            Sku::SoloMonthly => &self.cfg.price_solo_usd,
            Sku::AgencyMonthly => &self.cfg.price_agency_usd,
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        form: Option<&[(String, String)]>,
        idempotency_key: Option<&str>,
    ) -> Result<Value, BillingError> {
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.api))
            .bearer_auth(self.cfg.secret_key.expose())
            .header("Stripe-Version", STRIPE_VERSION);
        if let Some(k) = idempotency_key {
            req = req.header("Idempotency-Key", k);
        }
        if let Some(f) = form {
            req = req.form(f);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            Ok(body)
        } else {
            tracing::warn!(
                status = status.as_u16(),
                error_type = body["error"]["type"].as_str().unwrap_or(""),
                error_code = body["error"]["code"].as_str().unwrap_or(""),
                "stripe request rejected"
            );
            Err(BillingError::Rejected(status.as_u16()))
        }
    }

    /// The entitlement a Stripe subscription currently confirms.
    async fn subscription_change(
        &self,
        id: &str,
    ) -> Result<Option<EntitlementChange>, BillingError> {
        if !id.starts_with("sub_") {
            return Err(BillingError::BadEvent);
        }
        let sub = self
            .call(Method::GET, &format!("/v1/subscriptions/{id}"), None, None)
            .await?;
        let (org_id, project_id, sku) = attribution(&sub["metadata"])?;
        if !sku.is_subscription() {
            return Err(BillingError::Unattributed);
        }
        let status = sub["status"].as_str().unwrap_or_default();
        let active = matches!(status, "active" | "trialing");
        // Since the 2025 "basil" release the billing period lives on items.
        let period_end = sub["items"]["data"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|i| i["current_period_end"].as_i64())
            .max()
            .and_then(from_unix);
        let now = OffsetDateTime::now_utc();
        let valid_until = match (active, period_end) {
            (true, Some(end)) => end + RENEWAL_GRACE,
            (true, None) => return Err(BillingError::BadEvent),
            (false, _) => sub["ended_at"]
                .as_i64()
                .and_then(from_unix)
                .unwrap_or(now)
                .min(now),
        };
        Ok(Some(EntitlementChange {
            org_id,
            project_id,
            sku,
            provider_ref: id.to_string(),
            active,
            valid_until,
            customer_id: sub["customer"].as_str().map(str::to_string),
        }))
    }

    async fn session_change(&self, id: &str) -> Result<Option<EntitlementChange>, BillingError> {
        if !id.starts_with("cs_") {
            return Err(BillingError::BadEvent);
        }
        let s = self
            .call(
                Method::GET,
                &format!("/v1/checkout/sessions/{id}"),
                None,
                None,
            )
            .await?;
        let (org_id, project_id, sku) = attribution(&s["metadata"])?;
        match s["mode"].as_str() {
            Some("payment") if sku == Sku::AuditPass => {
                if s["payment_status"].as_str() != Some("paid") {
                    return Ok(None); // async methods: wait for async_payment_succeeded
                }
                let paid_at = s["created"]
                    .as_i64()
                    .and_then(from_unix)
                    .unwrap_or_else(OffsetDateTime::now_utc);
                Ok(Some(EntitlementChange {
                    org_id,
                    project_id,
                    sku,
                    provider_ref: id.to_string(),
                    active: true,
                    // Anchored to the purchase, so replays never extend it.
                    valid_until: paid_at + Duration::days(AUDIT_PASS_DAYS),
                    customer_id: s["customer"].as_str().map(str::to_string),
                }))
            }
            Some("subscription") if sku.is_subscription() => match s["subscription"].as_str() {
                Some(sub) => self.subscription_change(sub).await,
                None => Ok(None),
            },
            _ => Err(BillingError::Unattributed),
        }
    }
}

impl BillingProvider for Stripe {
    fn name(&self) -> &'static str {
        "stripe"
    }

    async fn checkout(&self, req: &CheckoutRequest) -> Result<CheckoutLink, BillingError> {
        let org = req.org_id.to_string();
        let mut f: Vec<(String, String)> = vec![
            (
                "mode".into(),
                if req.sku.is_subscription() {
                    "subscription"
                } else {
                    "payment"
                }
                .into(),
            ),
            (
                "line_items[0][price]".into(),
                self.price(req.sku).to_string(),
            ),
            ("line_items[0][quantity]".into(), "1".into()),
            ("success_url".into(), req.success_url.clone()),
            ("cancel_url".into(), req.cancel_url.clone()),
            ("client_reference_id".into(), org.clone()),
            ("metadata[org_id]".into(), org.clone()),
            ("metadata[sku]".into(), req.sku.as_str().into()),
        ];
        if let Some(p) = req.project_id {
            f.push(("metadata[project_id]".into(), p.to_string()));
        }
        if req.sku.is_subscription() {
            // Renewal events carry the subscription, so it needs the metadata too.
            f.push(("subscription_data[metadata][org_id]".into(), org.clone()));
            f.push((
                "subscription_data[metadata][sku]".into(),
                req.sku.as_str().into(),
            ));
        } else {
            f.push(("payment_intent_data[metadata][org_id]".into(), org.clone()));
            f.push((
                "payment_intent_data[metadata][sku]".into(),
                req.sku.as_str().into(),
            ));
        }
        match (&req.customer_id, &req.customer_email) {
            (Some(c), _) => f.push(("customer".into(), c.clone())),
            (None, email) => {
                if !req.sku.is_subscription() {
                    f.push(("customer_creation".into(), "always".into()));
                }
                if let Some(e) = email {
                    f.push(("customer_email".into(), e.clone()));
                }
            }
        }
        let s = self
            .call(
                Method::POST,
                "/v1/checkout/sessions",
                Some(&f),
                Some(&req.idempotency_key),
            )
            .await?;
        let url = s["url"]
            .as_str()
            .filter(|u| u.starts_with("https://"))
            .ok_or(BillingError::Rejected(502))?;
        let id = s["id"].as_str().ok_or(BillingError::Rejected(502))?;
        Ok(CheckoutLink {
            url: url.to_string(),
            reference: id.to_string(),
        })
    }

    fn verify_webhook(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        now: i64,
    ) -> Result<WebhookEvent, BillingError> {
        let sig = headers
            .get("stripe-signature")
            .and_then(|v| v.to_str().ok())
            .ok_or(super::signature::SigError::Missing)?;
        verify_stripe(sig, body, self.cfg.webhook_secret.expose(), now)?;
        let v: Value = serde_json::from_slice(body).map_err(|_| BillingError::BadEvent)?;
        let id = v["id"]
            .as_str()
            .filter(|s| s.starts_with("evt_"))
            .ok_or(BillingError::BadEvent)?;
        let kind = v["type"].as_str().ok_or(BillingError::BadEvent)?;
        Ok(WebhookEvent {
            id: id.to_string(),
            kind: kind.to_string(),
            object_id: v["data"]["object"]["id"].as_str().map(str::to_string),
        })
    }

    async fn resolve(
        &self,
        event: &WebhookEvent,
    ) -> Result<Option<EntitlementChange>, BillingError> {
        if !HANDLED.contains(&event.kind.as_str()) {
            return Ok(None);
        }
        let id = event.object_id.as_deref().ok_or(BillingError::BadEvent)?;
        if event.kind.starts_with("checkout.session.") {
            self.session_change(id).await
        } else {
            self.subscription_change(id).await
        }
    }
}
