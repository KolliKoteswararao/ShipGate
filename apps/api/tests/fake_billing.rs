//! Stripe and Razorpay providers against local fake servers: the checkout
//! requests they send, webhook verification over the raw body, and how
//! `resolve` turns what the provider API *currently* says into an
//! entitlement. Nothing here reaches the network.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use serde_json::{json, Value};
use shipgate_api::billing::signature::sign_hex;
use shipgate_api::billing::{
    BillingError, BillingProvider, CheckoutRequest, Razorpay, Sku, Stripe, WebhookEvent,
};
use shipgate_api::config::{RazorpayConfig, Secret, StripeConfig};
use uuid::Uuid;

type Log = Arc<Mutex<Vec<(String, Value)>>>;
type Objects = Arc<Mutex<HashMap<String, Value>>>;

async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("http://{addr}")
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

// ------------------------------------------------------------------ Stripe

const STRIPE_WHSEC: &str = "whsec_test_secret";

fn stripe_cfg() -> StripeConfig {
    StripeConfig {
        secret_key: Secret::new("sk_test_fake"),
        webhook_secret: Secret::new(STRIPE_WHSEC),
        price_pass_usd: "price_pass".into(),
        price_solo_usd: "price_solo".into(),
        price_agency_usd: "price_agency".into(),
    }
}

#[derive(Clone)]
struct Fake {
    log: Log,
    objects: Objects,
}

fn stripe_authorized(h: &HeaderMap) -> bool {
    h.get("authorization")
        .map(|v| v == "Bearer sk_test_fake")
        .unwrap_or(false)
        && h.get("stripe-version").is_some()
}

fn fake_stripe(f: Fake) -> Router {
    Router::new()
        .route(
            "/v1/checkout/sessions",
            post(
                |State(f): State<Fake>, h: HeaderMap, Form(form): Form<Vec<(String, String)>>| async move {
                    if !stripe_authorized(&h) {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"error": {"type": "auth"}})));
                    }
                    let mut m = serde_json::Map::new();
                    for (k, v) in form {
                        m.insert(k, json!(v));
                    }
                    m.insert(
                        "_idempotency".into(),
                        json!(h.get("idempotency-key").and_then(|v| v.to_str().ok())),
                    );
                    f.log.lock().unwrap().push(("create-session".into(), Value::Object(m)));
                    (
                        StatusCode::OK,
                        Json(json!({"id": "cs_test_123", "url": "https://checkout.stripe.com/c/pay/cs_test_123"})),
                    )
                },
            ),
        )
        .route(
            "/v1/checkout/sessions/{id}",
            get(|State(f): State<Fake>, h: HeaderMap, Path(id): Path<String>| async move {
                if !stripe_authorized(&h) {
                    return (StatusCode::UNAUTHORIZED, Json(json!({})));
                }
                match f.objects.lock().unwrap().get(&id) {
                    Some(v) => (StatusCode::OK, Json(v.clone())),
                    None => (StatusCode::NOT_FOUND, Json(json!({"error": {"type": "invalid_request_error"}}))),
                }
            }),
        )
        .route(
            "/v1/subscriptions/{id}",
            get(|State(f): State<Fake>, h: HeaderMap, Path(id): Path<String>| async move {
                if !stripe_authorized(&h) {
                    return (StatusCode::UNAUTHORIZED, Json(json!({})));
                }
                match f.objects.lock().unwrap().get(&id) {
                    Some(v) => (StatusCode::OK, Json(v.clone())),
                    None => (StatusCode::NOT_FOUND, Json(json!({}))),
                }
            }),
        )
        .with_state(f)
}

fn stripe_headers(body: &[u8], t: i64, secret: &str) -> HeaderMap {
    let sig = sign_hex(secret, &[t.to_string().as_bytes(), b".", body]);
    let mut h = HeaderMap::new();
    h.insert(
        "stripe-signature",
        HeaderValue::from_str(&format!("t={t},v1={sig}")).unwrap(),
    );
    h
}

fn checkout_req(sku: Sku, project: Option<Uuid>) -> CheckoutRequest {
    CheckoutRequest {
        org_id: Uuid::from_u128(1),
        project_id: project,
        sku,
        customer_id: None,
        customer_email: Some("buyer@example.com".into()),
        success_url: "https://app.example/billing?checkout=success".into(),
        cancel_url: "https://app.example/billing?checkout=cancelled".into(),
        idempotency_key: "idem-key-1".into(),
    }
}

#[tokio::test]
async fn stripe_checkout_sends_metadata_price_and_idempotency_key() {
    let f = Fake {
        log: Log::default(),
        objects: Objects::default(),
    };
    let base = serve(fake_stripe(f.clone())).await;
    let stripe = Stripe::with_base(&base, stripe_cfg()).unwrap();
    let project = Uuid::from_u128(2);

    let link = stripe
        .checkout(&checkout_req(Sku::AuditPass, Some(project)))
        .await
        .unwrap();
    assert_eq!(link.url, "https://checkout.stripe.com/c/pay/cs_test_123");
    assert_eq!(link.reference, "cs_test_123");

    let log = f.log.lock().unwrap();
    let sent = &log[0].1;
    assert_eq!(sent["mode"], "payment");
    assert_eq!(sent["line_items[0][price]"], "price_pass");
    assert_eq!(sent["metadata[org_id]"], Uuid::from_u128(1).to_string());
    assert_eq!(sent["metadata[sku]"], "audit_pass");
    assert_eq!(sent["metadata[project_id]"], project.to_string());
    assert_eq!(sent["customer_creation"], "always");
    assert_eq!(sent["_idempotency"], "idem-key-1");
}

#[tokio::test]
async fn stripe_subscription_checkout_tags_the_subscription_itself() {
    let f = Fake {
        log: Log::default(),
        objects: Objects::default(),
    };
    let base = serve(fake_stripe(f.clone())).await;
    let stripe = Stripe::with_base(&base, stripe_cfg()).unwrap();
    stripe
        .checkout(&checkout_req(Sku::AgencyMonthly, None))
        .await
        .unwrap();
    let log = f.log.lock().unwrap();
    let sent = &log[0].1;
    assert_eq!(sent["mode"], "subscription");
    assert_eq!(sent["line_items[0][price]"], "price_agency");
    assert_eq!(sent["subscription_data[metadata][sku]"], "agency_monthly");
    assert!(sent.get("metadata[project_id]").is_none());
}

#[test]
fn stripe_webhook_signature_is_verified_over_the_raw_body() {
    let stripe = Stripe::with_base("http://127.0.0.1:9", stripe_cfg()).unwrap();
    let body = br#"{"id":"evt_1","type":"checkout.session.completed","data":{"object":{"id":"cs_test_paid"}}}"#;
    let t = now();

    let ev = stripe
        .verify_webhook(&stripe_headers(body, t, STRIPE_WHSEC), body, t)
        .unwrap();
    assert_eq!(ev.id, "evt_1");
    assert_eq!(ev.object_id.as_deref(), Some("cs_test_paid"));

    // Wrong secret, tampered body, stale timestamp, missing header.
    assert!(matches!(
        stripe.verify_webhook(&stripe_headers(body, t, "whsec_other"), body, t),
        Err(BillingError::Signature(_))
    ));
    let tampered = br#"{"id":"evt_1","type":"checkout.session.completed","data":{"object":{"id":"cs_test_othr"}}}"#;
    assert!(matches!(
        stripe.verify_webhook(&stripe_headers(body, t, STRIPE_WHSEC), tampered, t),
        Err(BillingError::Signature(_))
    ));
    assert!(matches!(
        stripe.verify_webhook(&stripe_headers(body, t - 3600, STRIPE_WHSEC), body, t),
        Err(BillingError::Signature(_))
    ));
    assert!(matches!(
        stripe.verify_webhook(&HeaderMap::new(), body, t),
        Err(BillingError::Signature(_))
    ));
}

fn ev(id: &str, kind: &str, object: &str) -> WebhookEvent {
    WebhookEvent {
        id: id.into(),
        kind: kind.into(),
        object_id: Some(object.into()),
    }
}

#[tokio::test]
async fn stripe_resolve_trusts_only_what_the_api_says_now() {
    let f = Fake {
        log: Log::default(),
        objects: Objects::default(),
    };
    let org = Uuid::from_u128(1).to_string();
    let project = Uuid::from_u128(2);
    let created = now() - 60;
    {
        let mut o = f.objects.lock().unwrap();
        o.insert("cs_test_paid".into(), json!({
            "id": "cs_test_paid", "mode": "payment", "payment_status": "paid", "created": created,
            "customer": "cus_1",
            "metadata": {"org_id": org, "sku": "audit_pass", "project_id": project.to_string()}
        }));
        o.insert("cs_test_unpaid".into(), json!({
            "id": "cs_test_unpaid", "mode": "payment", "payment_status": "unpaid", "created": created,
            "metadata": {"org_id": org, "sku": "audit_pass", "project_id": project.to_string()}
        }));
        o.insert(
            "cs_test_nometa".into(),
            json!({
                "id": "cs_test_nometa", "mode": "payment", "payment_status": "paid", "metadata": {}
            }),
        );
        o.insert(
            "cs_test_sub".into(),
            json!({
                "id": "cs_test_sub", "mode": "subscription", "subscription": "sub_live1",
                "metadata": {"org_id": org, "sku": "solo_monthly"}
            }),
        );
        o.insert(
            "sub_live1".into(),
            json!({
                "id": "sub_live1", "status": "active", "customer": "cus_1",
                "items": {"data": [{"current_period_end": now() + 86400 * 30}]},
                "metadata": {"org_id": org, "sku": "solo_monthly"}
            }),
        );
        o.insert(
            "sub_gone1".into(),
            json!({
                "id": "sub_gone1", "status": "canceled", "ended_at": now() - 10,
                "items": {"data": [{"current_period_end": now() + 86400 * 30}]},
                "metadata": {"org_id": org, "sku": "agency_monthly"}
            }),
        );
    }
    let base = serve(fake_stripe(f.clone())).await;
    let stripe = Stripe::with_base(&base, stripe_cfg()).unwrap();

    let pass = stripe
        .resolve(&ev("evt_a", "checkout.session.completed", "cs_test_paid"))
        .await
        .unwrap()
        .expect("a paid Audit Pass grants an entitlement");
    assert_eq!(pass.sku, Sku::AuditPass);
    assert_eq!(pass.project_id, Some(project));
    assert!(pass.active);
    assert_eq!(pass.valid_until.unix_timestamp(), created + 30 * 86400);
    assert_eq!(pass.customer_id.as_deref(), Some("cus_1"));

    // Not paid yet (async payment method): nothing granted.
    assert!(stripe
        .resolve(&ev("evt_b", "checkout.session.completed", "cs_test_unpaid"))
        .await
        .unwrap()
        .is_none());
    // A session without ShipGate metadata is never attributed to anyone.
    assert!(matches!(
        stripe
            .resolve(&ev("evt_c", "checkout.session.completed", "cs_test_nometa"))
            .await,
        Err(BillingError::Unattributed)
    ));
    // Subscription checkout follows the subscription's own state.
    let sub = stripe
        .resolve(&ev("evt_d", "checkout.session.completed", "cs_test_sub"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sub.sku, Sku::SoloMonthly);
    assert_eq!(sub.provider_ref, "sub_live1");
    assert!(sub.active && sub.valid_until.unix_timestamp() > now() + 86400 * 31);
    // A cancelled subscription ends now, even when the event says "updated".
    let gone = stripe
        .resolve(&ev("evt_e", "customer.subscription.updated", "sub_gone1"))
        .await
        .unwrap()
        .unwrap();
    assert!(!gone.active);
    assert!(gone.valid_until.unix_timestamp() <= now());
    // Events ShipGate does not handle grant nothing and make no API call.
    let calls_before = f.log.lock().unwrap().len();
    assert!(stripe
        .resolve(&ev("evt_f", "invoice.created", "in_1"))
        .await
        .unwrap()
        .is_none());
    assert_eq!(f.log.lock().unwrap().len(), calls_before);
    // An object id of the wrong kind is refused before any request.
    assert!(matches!(
        stripe
            .resolve(&ev(
                "evt_g",
                "customer.subscription.updated",
                "cs_test_paid"
            ))
            .await,
        Err(BillingError::BadEvent)
    ));
}

// ---------------------------------------------------------------- Razorpay

const RZP_WHSEC: &str = "rzp_webhook_secret";

fn rzp_cfg() -> RazorpayConfig {
    RazorpayConfig {
        key_id: "rzp_test_key".into(),
        key_secret: Secret::new("rzp_test_secret"),
        webhook_secret: Secret::new(RZP_WHSEC),
        plan_solo_inr: "plan_solo".into(),
        plan_agency_inr: "plan_agency".into(),
        pass_amount_paise: 299_900,
    }
}

fn rzp_authorized(h: &HeaderMap) -> bool {
    // base64("rzp_test_key:rzp_test_secret")
    h.get("authorization")
        .map(|v| v == "Basic cnpwX3Rlc3Rfa2V5OnJ6cF90ZXN0X3NlY3JldA==")
        .unwrap_or(false)
}

fn fake_razorpay(f: Fake) -> Router {
    let getter = |State(f): State<Fake>, h: HeaderMap, Path(id): Path<String>| async move {
        if !rzp_authorized(&h) {
            return (StatusCode::UNAUTHORIZED, Json(json!({})));
        }
        match f.objects.lock().unwrap().get(&id) {
            Some(v) => (StatusCode::OK, Json(v.clone())),
            None => (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": {"code": "BAD_REQUEST_ERROR"}})),
            ),
        }
    };
    Router::new()
        .route(
            "/v1/payment_links",
            post(
                |State(f): State<Fake>, h: HeaderMap, Json(b): Json<Value>| async move {
                    if !rzp_authorized(&h) {
                        return (StatusCode::UNAUTHORIZED, Json(json!({})));
                    }
                    f.log.lock().unwrap().push(("create-link".into(), b));
                    (
                        StatusCode::OK,
                        Json(json!({"id": "plink_1", "short_url": "https://rzp.io/i/abc"})),
                    )
                },
            ),
        )
        .route(
            "/v1/subscriptions",
            post(
                |State(f): State<Fake>, h: HeaderMap, Json(b): Json<Value>| async move {
                    if !rzp_authorized(&h) {
                        return (StatusCode::UNAUTHORIZED, Json(json!({})));
                    }
                    f.log.lock().unwrap().push(("create-sub".into(), b));
                    (
                        StatusCode::OK,
                        Json(json!({"id": "sub_rz1", "short_url": "https://rzp.io/i/sub"})),
                    )
                },
            ),
        )
        .route("/v1/payment_links/{id}", get(getter))
        .route("/v1/subscriptions/{id}", get(getter))
        .with_state(f)
}

#[tokio::test]
async fn razorpay_checkout_sends_inr_amount_notes_and_plan() {
    let f = Fake {
        log: Log::default(),
        objects: Objects::default(),
    };
    let base = serve(fake_razorpay(f.clone())).await;
    let rzp = Razorpay::with_base(&base, rzp_cfg()).unwrap();
    let project = Uuid::from_u128(2);

    let link = rzp
        .checkout(&checkout_req(Sku::AuditPass, Some(project)))
        .await
        .unwrap();
    assert_eq!(link.url, "https://rzp.io/i/abc");
    let sub = rzp
        .checkout(&checkout_req(Sku::SoloMonthly, None))
        .await
        .unwrap();
    assert_eq!(sub.reference, "sub_rz1");

    let log = f.log.lock().unwrap();
    let l = &log[0].1;
    assert_eq!(l["amount"], 299_900);
    assert_eq!(l["currency"], "INR");
    assert_eq!(l["notes"]["sku"], "audit_pass");
    assert_eq!(l["notes"]["project_id"], project.to_string());
    let reference = l["reference_id"].as_str().unwrap();
    assert!(reference.len() <= 40 && !reference.contains("idem"));
    let s = &log[1].1;
    assert_eq!(s["plan_id"], "plan_solo");
    assert_eq!(s["notes"]["sku"], "solo_monthly");
}

fn rzp_headers(body: &[u8], secret: &str, event_id: Option<&str>) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        "x-razorpay-signature",
        HeaderValue::from_str(&sign_hex(secret, &[body])).unwrap(),
    );
    if let Some(id) = event_id {
        h.insert("x-razorpay-event-id", HeaderValue::from_str(id).unwrap());
    }
    h
}

#[test]
fn razorpay_webhook_signature_and_event_id_are_required() {
    let rzp = Razorpay::with_base("http://127.0.0.1:9", rzp_cfg()).unwrap();
    let body =
        br#"{"event":"payment_link.paid","payload":{"payment_link":{"entity":{"id":"plink_1"}}}}"#;

    let ev = rzp
        .verify_webhook(
            &rzp_headers(body, RZP_WHSEC, Some("evt_RZ123")),
            body,
            now(),
        )
        .unwrap();
    assert_eq!(ev.id, "evt_RZ123");
    assert_eq!(ev.kind, "payment_link.paid");
    assert_eq!(ev.object_id.as_deref(), Some("plink_1"));

    assert!(matches!(
        rzp.verify_webhook(&rzp_headers(body, "wrong", Some("evt_RZ123")), body, now()),
        Err(BillingError::Signature(_))
    ));
    let tampered =
        br#"{"event":"payment_link.paid","payload":{"payment_link":{"entity":{"id":"plink_2"}}}}"#;
    assert!(matches!(
        rzp.verify_webhook(
            &rzp_headers(body, RZP_WHSEC, Some("evt_RZ123")),
            tampered,
            now()
        ),
        Err(BillingError::Signature(_))
    ));
    assert!(matches!(
        rzp.verify_webhook(&rzp_headers(body, RZP_WHSEC, None), body, now()),
        Err(BillingError::BadEvent)
    ));
}

#[tokio::test]
async fn razorpay_resolve_checks_amount_currency_and_plan() {
    let f = Fake {
        log: Log::default(),
        objects: Objects::default(),
    };
    let org = Uuid::from_u128(1).to_string();
    let project = Uuid::from_u128(2).to_string();
    let created = now() - 60;
    {
        let mut o = f.objects.lock().unwrap();
        o.insert(
            "plink_paid".into(),
            json!({
                "id": "plink_paid", "status": "paid", "amount": 299_900, "amount_paid": 299_900,
                "currency": "INR", "created_at": created, "customer": {"id": "cust_1"},
                "notes": {"org_id": org, "sku": "audit_pass", "project_id": project}
            }),
        );
        o.insert(
            "plink_cheap".into(),
            json!({
                "id": "plink_cheap", "status": "paid", "amount": 100, "amount_paid": 100,
                "currency": "INR", "created_at": created,
                "notes": {"org_id": org, "sku": "audit_pass", "project_id": project}
            }),
        );
        o.insert(
            "sub_rzgood".into(),
            json!({
                "id": "sub_rzgood", "status": "active", "plan_id": "plan_agency",
                "current_end": now() + 86400 * 30, "customer_id": "cust_1",
                "notes": {"org_id": org, "sku": "agency_monthly"}
            }),
        );
        o.insert(
            "sub_rzswap".into(),
            json!({
                "id": "sub_rzswap", "status": "active", "plan_id": "plan_solo",
                "current_end": now() + 86400 * 30,
                "notes": {"org_id": org, "sku": "agency_monthly"}
            }),
        );
        o.insert(
            "sub_rzhalt".into(),
            json!({
                "id": "sub_rzhalt", "status": "halted", "plan_id": "plan_solo",
                "notes": {"org_id": org, "sku": "solo_monthly"}
            }),
        );
    }
    let base = serve(fake_razorpay(f.clone())).await;
    let rzp = Razorpay::with_base(&base, rzp_cfg()).unwrap();

    let pass = rzp
        .resolve(&ev("e1", "payment_link.paid", "plink_paid"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pass.sku, Sku::AuditPass);
    assert_eq!(pass.valid_until.unix_timestamp(), created + 30 * 86400);
    // A link created for another amount (e.g. edited notes) grants nothing.
    assert!(rzp
        .resolve(&ev("e2", "payment_link.paid", "plink_cheap"))
        .await
        .unwrap()
        .is_none());

    let sub = rzp
        .resolve(&ev("e3", "subscription.charged", "sub_rzgood"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sub.sku, Sku::AgencyMonthly);
    assert!(sub.active);
    // Notes say Agency but the plan is Solo: refused, never upgraded.
    assert!(matches!(
        rzp.resolve(&ev("e4", "subscription.charged", "sub_rzswap"))
            .await,
        Err(BillingError::Unattributed)
    ));
    let halted = rzp
        .resolve(&ev("e5", "subscription.halted", "sub_rzhalt"))
        .await
        .unwrap()
        .unwrap();
    assert!(!halted.active);
    assert!(rzp
        .resolve(&ev("e6", "payment.captured", "pay_1"))
        .await
        .unwrap()
        .is_none());
}
