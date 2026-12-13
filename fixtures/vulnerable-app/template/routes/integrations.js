// Integrations: Stripe webhook, link preview, SSO return URL and API auth.
// Mounted by the production server; the dependency-free dev server skips it.
const express = require("express");
const jwt = require("jsonwebtoken");
const router = express.Router();

// Stripe webhook: trusts whatever JSON arrives (no signature check).
router.post("/api/stripe/webhook", async (req, res) => {
  const event = req.body;
  if (event.type === "checkout.session.completed") {
    await markPlanPaid(event.data.object.client_reference_id);
  }
  res.json({ received: true });
});

// Link preview: fetches any URL the user sends (SSRF).
router.get("/api/preview", async (req, res) => {
  const page = await fetch(req.query.url);
  res.send(await page.text());
});

// After sign-in, go back to wherever ?next= says (open redirect).
router.get("/auth/return", (req, res) => {
  res.redirect(req.query.next);
});

// API auth that lets the request through when the token is bad (fail-open).
function requireUser(req, res, next) {
  try {
    req.user = jwt.verify(req.headers.authorization, process.env.JWT_SECRET);
    next();
  } catch (err) {
    next();
  }
}

async function markPlanPaid(userId) {
  return userId;
}

module.exports = { router, requireUser };
