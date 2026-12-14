//! Razorpay (INR, UPI and cards): Payment Links for the one-time Audit Pass,
//! Subscriptions for Solo / Agency, and signed webhooks.

use std::time::Duration as StdDuration;

use axum::http::HeaderMap;
use reqwest::Method;
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};

use super::signature::{verify_razorpay, SigError};
use super::{
    attribution, from_unix, BillingError, BillingProvider, CheckoutLink, CheckoutRequest,
    EntitlementChange, Sku, WebhookEvent, AUDIT_PASS_DAYS, RENEWAL_GRACE,
};
use crate::config::RazorpayConfig;

pub const RAZORPAY_API: &str = "https://api.razorpay.com";
/// Monthly plans bill for up to ten years unless cancelled.
const SUBSCRIPTION_CYCLES: u32 = 120;

pub struct Razorpay {
    cfg: RazorpayConfig,
    http: reqwest::Client,
    api: String,
}

impl Razorpay {
    pub fn new(cfg: RazorpayConfig) -> anyhow::Result<Self> {
        Self::with_base(RAZORPAY_API, cfg)
    }

    pub fn with_base(api: &str, cfg: RazorpayConfig) -> anyhow::Result<Self> {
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

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, BillingError> {
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.api))
            .basic_auth(&self.cfg.key_id, Some(self.cfg.key_secret.expose()));
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            Ok(v)
        } else {
            tracing::warn!(
                status = status.as_u16(),
                code = v["error"]["code"].as_str().unwrap_or(""),
                reason = v["error"]["reason"].as_str().unwrap_or(""),
                "razorpay request rejected"
            );
            Err(BillingError::Rejected(status.as_u16()))
        }
    }

    fn notes(req: &CheckoutRequest) -> Value {
        let mut n = json!({ "org_id": req.org_id.to_string(), "sku": req.sku.as_str() });
        if let Some(p) = req.project_id {
            n["project_id"] = json!(p.to_string());
        }
        n
    }

    async fn payment_link_change(
        &self,
        id: &str,
    ) -> Result<Option<EntitlementChange>, BillingError> {
        if !id.starts_with("plink_") {
            return Err(BillingError::BadEvent);
        }
        let l = self
            .call(Method::GET, &format!("/v1/payment_links/{id}"), None)
            .await?;
        let (org_id, project_id, sku) = attribution(&l["notes"])?;
        if sku != Sku::AuditPass {
            return Err(BillingError::Unattributed);
        }
        let paid = l["status"].as_str() == Some("paid")
            && l["amount_paid"].as_u64().unwrap_or(0) >= l["amount"].as_u64().unwrap_or(u64::MAX)
            && l["amount"].as_u64() == Some(self.cfg.pass_amount_paise)
            && l["currency"].as_str() == Some("INR");
        if !paid {
            return Ok(None);
        }
        let created = l["created_at"]
            .as_i64()
            .and_then(from_unix)
            .unwrap_or_else(OffsetDateTime::now_utc);
        Ok(Some(EntitlementChange {
            org_id,
            project_id,
            sku,
            provider_ref: id.to_string(),
            active: true,
            valid_until: created + Duration::days(AUDIT_PASS_DAYS),
            customer_id: l["customer"]["id"].as_str().map(str::to_string),
        }))
    }

    async fn subscription_change(
        &self,
        id: &str,
    ) -> Result<Option<EntitlementChange>, BillingError> {
        if !id.starts_with("sub_") {
            return Err(BillingError::BadEvent);
        }
        let s = self
            .call(Method::GET, &format!("/v1/subscriptions/{id}"), None)
            .await?;
        let (org_id, project_id, sku) = attribution(&s["notes"])?;
        let expected_plan = match sku {
            Sku::SoloMonthly => &self.cfg.plan_solo_inr,
            Sku::AgencyMonthly => &self.cfg.plan_agency_inr,
            Sku::AuditPass => return Err(BillingError::Unattributed),
        };
        if s["plan_id"].as_str() != Some(expected_plan.as_str()) {
            return Err(BillingError::Unattributed);
        }
        let now = OffsetDateTime::now_utc();
        let active = s["status"].as_str() == Some("active");
        let valid_until = if active {
            s["current_end"]
                .as_i64()
                .and_then(from_unix)
                .ok_or(BillingError::BadEvent)?
                + RENEWAL_GRACE
        } else {
            s["ended_at"]
                .as_i64()
                .and_then(from_unix)
                .unwrap_or(now)
                .min(now)
        };
        Ok(Some(EntitlementChange {
            org_id,
            project_id,
            sku,
            provider_ref: id.to_string(),
            active,
            valid_until,
            customer_id: s["customer_id"].as_str().map(str::to_string),
        }))
    }
}

impl BillingProvider for Razorpay {
    fn name(&self) -> &'static str {
        "razorpay"
    }

    async fn checkout(&self, req: &CheckoutRequest) -> Result<CheckoutLink, BillingError> {
        let v = match req.sku {
            Sku::AuditPass => {
                let body = json!({
                    "amount": self.cfg.pass_amount_paise,
                    "currency": "INR",
                    "accept_partial": false,
                    "description": req.sku.label(),
                    // Unique per link; attribution comes from the notes, which
                    // are re-read from Razorpay when the payment arrives.
                    "reference_id": uuid::Uuid::new_v4().simple().to_string(),
                    "notes": Self::notes(req),
                    "callback_url": req.success_url,
                    "callback_method": "get",
                    "reminder_enable": false,
                });
                self.call(Method::POST, "/v1/payment_links", Some(&body))
                    .await?
            }
            Sku::SoloMonthly | Sku::AgencyMonthly => {
                let plan = if req.sku == Sku::SoloMonthly {
                    &self.cfg.plan_solo_inr
                } else {
                    &self.cfg.plan_agency_inr
                };
                let body = json!({
                    "plan_id": plan,
                    "total_count": SUBSCRIPTION_CYCLES,
                    "quantity": 1,
                    "customer_notify": 1,
                    "notes": Self::notes(req),
                });
                self.call(Method::POST, "/v1/subscriptions", Some(&body))
                    .await?
            }
        };
        let url = v["short_url"]
            .as_str()
            .filter(|u| u.starts_with("https://"))
            .ok_or(BillingError::Rejected(502))?;
        let id = v["id"].as_str().ok_or(BillingError::Rejected(502))?;
        Ok(CheckoutLink {
            url: url.to_string(),
            reference: id.to_string(),
        })
    }

    fn verify_webhook(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        _now: i64,
    ) -> Result<WebhookEvent, BillingError> {
        let sig = headers
            .get("x-razorpay-signature")
            .and_then(|v| v.to_str().ok())
            .ok_or(SigError::Missing)?;
        verify_razorpay(sig, body, self.cfg.webhook_secret.expose())?;
        // Razorpay sends the same event id on every retry of one delivery.
        let id = headers
            .get("x-razorpay-event-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| {
                (6..=100).contains(&s.len())
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
            .ok_or(BillingError::BadEvent)?;
        let v: Value = serde_json::from_slice(body).map_err(|_| BillingError::BadEvent)?;
        let kind = v["event"].as_str().ok_or(BillingError::BadEvent)?;
        let object_id = if kind.starts_with("payment_link.") {
            v["payload"]["payment_link"]["entity"]["id"].as_str()
        } else if kind.starts_with("subscription.") {
            v["payload"]["subscription"]["entity"]["id"].as_str()
        } else {
            None
        };
        Ok(WebhookEvent {
            id: id.to_string(),
            kind: kind.to_string(),
            object_id: object_id.map(str::to_string),
        })
    }

    async fn resolve(
        &self,
        event: &WebhookEvent,
    ) -> Result<Option<EntitlementChange>, BillingError> {
        let id = event.object_id.as_deref();
        match event.kind.as_str() {
            "payment_link.paid" => {
                self.payment_link_change(id.ok_or(BillingError::BadEvent)?)
                    .await
            }
            "subscription.activated"
            | "subscription.charged"
            | "subscription.resumed"
            | "subscription.updated"
            | "subscription.cancelled"
            | "subscription.halted"
            | "subscription.completed"
            | "subscription.paused" => {
                self.subscription_change(id.ok_or(BillingError::BadEvent)?)
                    .await
            }
            _ => Ok(None),
        }
    }
}
