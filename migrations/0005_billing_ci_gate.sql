-- =============================================================================
-- ShipGate 0005: dual billing (Stripe + Razorpay) and the GitHub CI Ship-Gate
-- =============================================================================
BEGIN;

-- ---------------------------------------------------------------------------
-- Entitlements are written ONLY by verified webhook processing, which has no
-- tenant context. These SECURITY DEFINER functions are that single door: the
-- app role still cannot INSERT/UPDATE entitlements or plan_tier directly.
-- ---------------------------------------------------------------------------

-- Recomputes organizations.plan_tier from the org's live subscriptions.
CREATE OR REPLACE FUNCTION app.refresh_plan_tier(p_org uuid) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS
$$
DECLARE tier text;
BEGIN
    SELECT CASE
             WHEN bool_or(kind = 'agency_sub') THEN 'agency'
             WHEN bool_or(kind = 'solo_sub')   THEN 'solo'
             ELSE 'free'
           END
      INTO tier
      FROM public.entitlements
     WHERE org_id = p_org AND active AND valid_until > now()
       AND kind IN ('solo_sub', 'agency_sub');
    tier := coalesce(tier, 'free');
    UPDATE public.organizations SET plan_tier = tier WHERE id = p_org AND plan_tier <> tier;
    RETURN tier;
END
$$;

-- Creates or updates the entitlement identified by its provider reference
-- (a Stripe Checkout Session / Subscription id, a Razorpay payment link /
-- subscription id). A reference can never move to another org, project or kind.
CREATE OR REPLACE FUNCTION app.apply_entitlement(
    p_org uuid, p_project uuid, p_kind text, p_provider text, p_ref text,
    p_active boolean, p_valid_until timestamptz
) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS
$$
DECLARE existing public.entitlements%ROWTYPE;
BEGIN
    IF p_kind NOT IN ('audit_pass', 'solo_sub', 'agency_sub') THEN
        RAISE EXCEPTION 'bad entitlement kind' USING ERRCODE = '22023';
    END IF;
    IF (p_kind = 'audit_pass') <> (p_project IS NOT NULL) THEN
        RAISE EXCEPTION 'audit passes are per project; subscriptions are per org' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.organizations WHERE id = p_org) THEN
        RAISE EXCEPTION 'unknown org' USING ERRCODE = '22023';
    END IF;
    IF p_project IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM public.projects WHERE id = p_project AND org_id = p_org) THEN
        RAISE EXCEPTION 'project is not in org' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO existing FROM public.entitlements WHERE provider_ref = p_ref FOR UPDATE;
    IF FOUND THEN
        IF existing.org_id <> p_org OR existing.provider <> p_provider OR existing.kind <> p_kind
           OR existing.project_id IS DISTINCT FROM p_project THEN
            RAISE EXCEPTION 'provider reference already bound elsewhere' USING ERRCODE = '22023';
        END IF;
        UPDATE public.entitlements
           SET active = p_active,
               -- an out-of-order (older) event never shortens a paid period
               valid_until = CASE WHEN p_active THEN greatest(valid_until, p_valid_until)
                                  ELSE least(valid_until, p_valid_until) END
         WHERE id = existing.id;
    ELSE
        INSERT INTO public.entitlements (org_id, project_id, kind, provider, provider_ref, active, valid_until)
        VALUES (p_org, p_project, p_kind, p_provider, p_ref, p_active, p_valid_until);
    END IF;
    RETURN app.refresh_plan_tier(p_org);
END
$$;

-- Remembers the payment provider's customer id for an org (first one wins).
CREATE OR REPLACE FUNCTION app.set_billing_customer(p_org uuid, p_provider text, p_customer text)
    RETURNS void
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS
$$
    UPDATE public.organizations
       SET stripe_customer_id   = CASE WHEN p_provider = 'stripe'   THEN coalesce(stripe_customer_id, p_customer)   ELSE stripe_customer_id END,
           razorpay_customer_id = CASE WHEN p_provider = 'razorpay' THEN coalesce(razorpay_customer_id, p_customer) ELSE razorpay_customer_id END
     WHERE id = p_org AND length(p_customer) BETWEEN 1 AND 120;
$$;

-- Read paths compute the effective tier from live entitlements, so a lapsed
-- subscription stops counting at valid_until even before its webhook arrives.
REVOKE ALL ON FUNCTION app.refresh_plan_tier(uuid),
    app.apply_entitlement(uuid, uuid, text, text, text, boolean, timestamptz),
    app.set_billing_customer(uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.refresh_plan_tier(uuid),
    app.apply_entitlement(uuid, uuid, text, text, text, boolean, timestamptz),
    app.set_billing_customer(uuid, text, text) TO shipgate_app;

-- Payment-link / subscription ids are opaque provider strings.
ALTER TABLE entitlements
    ADD CONSTRAINT entitlements_provider_ref_shape CHECK (provider_ref ~ '^[A-Za-z0-9_:-]{6,120}$') NOT VALID;
ALTER TABLE entitlements VALIDATE CONSTRAINT entitlements_provider_ref_shape;

-- ---------------------------------------------------------------------------
-- CI Ship-Gate. The gate is switched on by an owner/admin; that person's
-- membership is the tenant context the PR-check worker acts in, and the gate
-- stops on its own if they lose the role.
-- ---------------------------------------------------------------------------
ALTER TABLE projects ADD COLUMN ci_gate_enabled_by uuid NULL REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE scans
    ADD COLUMN base_sha text NULL CHECK (base_sha IS NULL OR base_sha ~ '^[0-9a-f]{40}$'),
    ADD CONSTRAINT scans_pr_gate_shape CHECK (
        scan_mode <> 'pr_gate' OR (commit_sha IS NOT NULL AND target_repo IS NOT NULL)) NOT VALID;
ALTER TABLE scans VALIDATE CONSTRAINT scans_pr_gate_shape;
CREATE INDEX scans_project_commit_idx ON scans(project_id, commit_sha) WHERE status = 'completed';

-- Resolves a verified GitHub webhook (installation id + repository) to the
-- project whose gate is on. Returns nothing unless the person who enabled the
-- gate is still an owner/admin of the org.
CREATE OR REPLACE FUNCTION app.ci_gate_route(p_installation bigint, p_repo text)
    RETURNS TABLE (project_id uuid, org_id uuid, acting_user uuid)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS
$$
    SELECT p.id, p.org_id, p.ci_gate_enabled_by
      FROM public.projects p
      JOIN public.org_members m ON m.org_id = p.org_id AND m.user_id = p.ci_gate_enabled_by
     WHERE p.ci_gate_enabled
       AND p.github_installation_id = p_installation
       AND lower(p.repo_full_name) = lower(p_repo)
       AND m.role IN ('owner', 'admin')
$$;
REVOKE ALL ON FUNCTION app.ci_gate_route(bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.ci_gate_route(bigint, text) TO shipgate_app;

COMMIT;
