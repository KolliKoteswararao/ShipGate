-- =============================================================================
-- ShipGate 0001: initial schema, least-privilege role, and Row-Level Security
-- =============================================================================
-- Run as the database OWNER (the migration role), never as shipgate_app.
-- The application connects as `shipgate_app`, which:
--   * is NOT a superuser, has NO BYPASSRLS, owns NO tables
--   * only receives DML grants on tables
--   * sees tenant rows only through RLS policies keyed on transaction-local
--     settings `app.current_user_id`, `app.current_org_id`, `app.current_scan_id`
--     (set with set_config(..., true) inside with_tenant_tx).
-- The password for shipgate_app is set out-of-band (infra/postgres/init) so
-- no credential ever lives in a migration file.
-- =============================================================================

BEGIN;

CREATE EXTENSION IF NOT EXISTS citext;

-- ---------------------------------------------------------------------------
-- Application role
-- ---------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shipgate_app') THEN
        CREATE ROLE shipgate_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 100;
    ELSE
        ALTER ROLE shipgate_app NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
END
$$;

-- The app role must never create objects in public.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO shipgate_app;

-- Helper schema for RLS context + SECURITY DEFINER functions.
CREATE SCHEMA IF NOT EXISTS app;
REVOKE ALL ON SCHEMA app FROM PUBLIC;
GRANT USAGE ON SCHEMA app TO shipgate_app;

-- ---------------------------------------------------------------------------
-- Context accessors (transaction-local settings; NULL when unset/empty)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION app.current_user_id() RETURNS uuid
    LANGUAGE sql STABLE PARALLEL SAFE AS
$$ SELECT NULLIF(current_setting('app.current_user_id', true), '')::uuid $$;

CREATE OR REPLACE FUNCTION app.current_org_id() RETURNS uuid
    LANGUAGE sql STABLE PARALLEL SAFE AS
$$ SELECT NULLIF(current_setting('app.current_org_id', true), '')::uuid $$;

CREATE OR REPLACE FUNCTION app.current_scan_id() RETURNS uuid
    LANGUAGE sql STABLE PARALLEL SAFE AS
$$ SELECT NULLIF(current_setting('app.current_scan_id', true), '')::uuid $$;

-- ---------------------------------------------------------------------------
-- Shared trigger: updated_at
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION app.touch_updated_at() RETURNS trigger
    LANGUAGE plpgsql AS
$$ BEGIN NEW.updated_at := now(); RETURN NEW; END $$;

-- ===========================================================================
-- 1. users (global identity; no tenant RLS — access mediated by API auth)
-- ===========================================================================
CREATE TABLE users (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email           citext UNIQUE NOT NULL CHECK (length(email) <= 254),
    password_hash   text NULL CHECK (password_hash IS NULL OR password_hash LIKE '$argon2id$%'),
    name            text CHECK (name IS NULL OR length(name) <= 120),
    role            text NOT NULL DEFAULT 'user' CHECK (role IN ('user','superadmin')),
    email_verified  boolean NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER users_touch_updated_at BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION app.touch_updated_at();

-- ===========================================================================
-- 2. sessions (rotating refresh tokens; family_id enables reuse detection)
-- ===========================================================================
CREATE TABLE sessions (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id           uuid NOT NULL,
    refresh_token_hash  text UNIQUE NOT NULL,
    replaced_by         uuid NULL REFERENCES sessions(id) ON DELETE SET NULL,
    ip_hash             text,
    user_agent          text CHECK (user_agent IS NULL OR length(user_agent) <= 512),
    expires_at          timestamptz NOT NULL,
    revoked_at          timestamptz NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sessions_user_id_idx ON sessions(user_id);
CREATE INDEX sessions_family_id_idx ON sessions(family_id);
CREATE INDEX sessions_expires_at_idx ON sessions(expires_at);

-- ===========================================================================
-- 3. oauth_accounts (provider tokens encrypted with AES-256-GCM envelope)
-- ===========================================================================
CREATE TABLE oauth_accounts (
    id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                 uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider                text NOT NULL CHECK (provider IN ('github')),
    provider_account_id     text NOT NULL,
    encrypted_access_token  bytea,
    nonce                   bytea CHECK (nonce IS NULL OR length(nonce) = 12),
    created_at              timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider, provider_account_id)
);
CREATE INDEX oauth_accounts_user_id_idx ON oauth_accounts(user_id);

-- ===========================================================================
-- 4. organizations
-- ===========================================================================
CREATE TABLE organizations (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name                  text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    slug                  text UNIQUE NOT NULL CHECK (slug ~ '^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$'),
    plan_tier             text NOT NULL DEFAULT 'free' CHECK (plan_tier IN ('free','solo','agency')),
    agency_brand_name     text NULL CHECK (agency_brand_name IS NULL OR length(agency_brand_name) <= 120),
    agency_logo_url       text NULL CHECK (agency_logo_url IS NULL OR agency_logo_url LIKE 'https://%'),
    encrypted_byok_key    bytea NULL,
    byok_nonce            bytea NULL CHECK (byok_nonce IS NULL OR length(byok_nonce) = 12),
    stripe_customer_id    text NULL,
    razorpay_customer_id  text NULL,
    created_at            timestamptz NOT NULL DEFAULT now(),
    CHECK ((encrypted_byok_key IS NULL) = (byok_nonce IS NULL))
);

-- ===========================================================================
-- 5. org_members
-- ===========================================================================
CREATE TABLE org_members (
    org_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id  uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role     text NOT NULL CHECK (role IN ('owner','admin','member')),
    PRIMARY KEY (org_id, user_id)
);
CREATE INDEX org_members_user_id_idx ON org_members(user_id);

-- ===========================================================================
-- 6. projects
-- ===========================================================================
CREATE TABLE projects (
    id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id                  uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                    text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    slug                    text UNIQUE NOT NULL CHECK (slug ~ '^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$'),
    repo_full_name          text NULL CHECK (repo_full_name IS NULL OR repo_full_name ~ '^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$'),
    github_installation_id  bigint NULL,
    staging_url             text NULL CHECK (staging_url IS NULL OR staging_url ~ '^https?://'),
    encrypted_test_creds    bytea NULL,
    test_creds_nonce        bytea NULL CHECK (test_creds_nonce IS NULL OR length(test_creds_nonce) = 12),
    ci_gate_enabled         boolean NOT NULL DEFAULT false,
    badge_public            boolean NOT NULL DEFAULT true,
    created_at              timestamptz NOT NULL DEFAULT now(),
    CHECK ((encrypted_test_creds IS NULL) = (test_creds_nonce IS NULL))
);
CREATE INDEX projects_org_id_idx ON projects(org_id);

-- ===========================================================================
-- 7. scans (org_id NULL => anonymous guest scan)
-- ===========================================================================
CREATE TABLE scans (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      uuid NULL REFERENCES projects(id) ON DELETE CASCADE,
    org_id          uuid NULL REFERENCES organizations(id) ON DELETE CASCADE,
    guest_ip_hash   text NULL,
    target_url      text NULL CHECK (target_url IS NULL OR target_url ~ '^https?://'),
    target_repo     text NULL CHECK (target_repo IS NULL OR target_repo ~ '^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$'),
    commit_sha      text NULL CHECK (commit_sha IS NULL OR commit_sha ~ '^[0-9a-f]{7,64}$'),
    pr_number       int NULL CHECK (pr_number IS NULL OR pr_number > 0),
    scan_mode       text NOT NULL CHECK (scan_mode IN ('guest','full','pr_gate','reverify')),
    status          text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','completed','failed')),
    score           int NULL CHECK (score BETWEEN 0 AND 100),
    grade           text NULL CHECK (grade IN ('A+','A','B','C','D','F')),
    launch_blocked  boolean NOT NULL DEFAULT true,
    started_at      timestamptz NULL,
    completed_at    timestamptz NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    CHECK (target_url IS NOT NULL OR target_repo IS NOT NULL),
    -- guest scans are never attached to a tenant; tenant scans always are
    CHECK ((scan_mode = 'guest') = (org_id IS NULL)),
    CHECK (org_id IS NOT NULL OR project_id IS NULL)
);
CREATE INDEX scans_org_id_created_idx ON scans(org_id, created_at DESC);
CREATE INDEX scans_project_id_created_idx ON scans(project_id, created_at DESC);
CREATE INDEX scans_guest_ip_hash_created_idx ON scans(guest_ip_hash, created_at DESC) WHERE guest_ip_hash IS NOT NULL;

-- A scan's org must match its project's org (prevents cross-tenant attachment).
CREATE OR REPLACE FUNCTION app.scans_enforce_project_org() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS
$$
DECLARE p_org uuid;
BEGIN
    IF NEW.project_id IS NOT NULL THEN
        SELECT org_id INTO p_org FROM public.projects WHERE id = NEW.project_id;
        IF p_org IS DISTINCT FROM NEW.org_id THEN
            RAISE EXCEPTION 'scan org_id must match project org_id' USING ERRCODE = '42501';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER scans_enforce_project_org BEFORE INSERT OR UPDATE OF project_id, org_id ON scans
    FOR EACH ROW EXECUTE FUNCTION app.scans_enforce_project_org();

-- ===========================================================================
-- 8. scan_findings (org_id is always copied from the parent scan by trigger)
-- ===========================================================================
CREATE TABLE scan_findings (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id               uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    org_id                uuid NULL REFERENCES organizations(id) ON DELETE CASCADE,
    check_number          smallint NOT NULL CHECK (check_number BETWEEN 1 AND 19),
    check_key             text NOT NULL CHECK (check_key IN (
                            'api_keys','env_vars','admin_routes','authentication','access_control',
                            'form_sanitization','xss_protection','rate_limiting','api_endpoints',
                            'cors_settings','security_headers','debug_mode','dependencies',
                            'unused_bloat','exposed_files','database_security','password_hashing',
                            'git_secrets','full_audit')),
    status                text NOT NULL CHECK (status IN ('pass','fail','warn','skipped')),
    severity              text NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
    title                 text NOT NULL,
    plain_english_impact  text NOT NULL,
    file_path             text NULL,
    line_start            int NULL CHECK (line_start IS NULL OR line_start > 0),
    line_end              int NULL CHECK (line_end IS NULL OR line_end >= line_start),
    redacted_proof        jsonb NOT NULL DEFAULT '{}'::jsonb,
    remediation_steps     text NOT NULL,
    ai_diff               text NULL,
    ai_prompt             text NULL,
    fix_pr_url            text NULL CHECK (fix_pr_url IS NULL OR fix_pr_url LIKE 'https://github.com/%'),
    resolved_at           timestamptz NULL,
    created_at            timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX scan_findings_scan_id_idx ON scan_findings(scan_id);
CREATE INDEX scan_findings_org_id_idx ON scan_findings(org_id) WHERE org_id IS NOT NULL;

CREATE OR REPLACE FUNCTION app.findings_inherit_scan_org() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS
$$
BEGIN
    SELECT org_id INTO NEW.org_id FROM public.scans WHERE id = NEW.scan_id;
    RETURN NEW;
END
$$;
CREATE TRIGGER scan_findings_inherit_scan_org BEFORE INSERT OR UPDATE OF scan_id, org_id ON scan_findings
    FOR EACH ROW EXECUTE FUNCTION app.findings_inherit_scan_org();

-- ===========================================================================
-- 9. entitlements
-- ===========================================================================
CREATE TABLE entitlements (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id    uuid NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind          text NOT NULL CHECK (kind IN ('audit_pass','solo_sub','agency_sub')),
    provider      text NOT NULL CHECK (provider IN ('stripe','razorpay')),
    provider_ref  text UNIQUE NOT NULL,
    active        boolean NOT NULL DEFAULT true,
    valid_until   timestamptz NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX entitlements_org_active_idx ON entitlements(org_id, active, valid_until);

-- ===========================================================================
-- 10. webhook_events (idempotency guard; no tenant data)
-- ===========================================================================
CREATE TABLE webhook_events (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider      text NOT NULL CHECK (provider IN ('stripe','razorpay','github')),
    event_id      text UNIQUE NOT NULL,
    payload_hash  text NOT NULL,
    processed_at  timestamptz NOT NULL DEFAULT now()
);

-- ===========================================================================
-- 11. audit_logs (append-only)
-- ===========================================================================
CREATE TABLE audit_logs (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NULL REFERENCES organizations(id) ON DELETE SET NULL,
    actor_user_id  uuid NULL REFERENCES users(id) ON DELETE SET NULL,
    action         text NOT NULL CHECK (length(action) <= 100),
    resource_type  text CHECK (resource_type IS NULL OR length(resource_type) <= 60),
    resource_id    uuid NULL,
    metadata       jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_logs_org_created_idx ON audit_logs(org_id, created_at DESC);

-- ===========================================================================
-- Membership helpers (SECURITY DEFINER avoids recursive RLS on org_members)
-- ===========================================================================
CREATE OR REPLACE FUNCTION app.is_org_member(p_org uuid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS
$$
    SELECT EXISTS (
        SELECT 1 FROM public.org_members m
        WHERE m.org_id = p_org AND m.user_id = app.current_user_id()
    )
$$;

CREATE OR REPLACE FUNCTION app.has_org_role(p_org uuid, p_roles text[]) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS
$$
    SELECT EXISTS (
        SELECT 1 FROM public.org_members m
        WHERE m.org_id = p_org AND m.user_id = app.current_user_id() AND m.role = ANY (p_roles)
    )
$$;

-- "Active tenant": the row's org is the org selected for this transaction AND
-- the current user is a member of it. Both settings are required.
CREATE OR REPLACE FUNCTION app.is_active_tenant(p_org uuid) RETURNS boolean
    LANGUAGE sql STABLE AS
$$ SELECT p_org IS NOT NULL AND p_org = app.current_org_id() AND app.is_org_member(p_org) $$;

-- Atomically creates an organization owned by the current user.
CREATE OR REPLACE FUNCTION app.create_organization(p_name text, p_slug text) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS
$$
DECLARE
    v_user uuid := app.current_user_id();
    v_org  uuid;
BEGIN
    IF v_user IS NULL THEN
        RAISE EXCEPTION 'no authenticated user in context' USING ERRCODE = '42501';
    END IF;
    INSERT INTO public.organizations (name, slug) VALUES (p_name, p_slug) RETURNING id INTO v_org;
    INSERT INTO public.org_members (org_id, user_id, role) VALUES (v_org, v_user, 'owner');
    INSERT INTO public.audit_logs (org_id, actor_user_id, action, resource_type, resource_id)
        VALUES (v_org, v_user, 'organization.created', 'organization', v_org);
    RETURN v_org;
END
$$;

-- Cross-tenant metrics for the hidden admin surface. Verifies superadmin
-- inside the function so the app role cannot read aggregates otherwise.
CREATE OR REPLACE FUNCTION app.admin_metrics()
    RETURNS TABLE (users bigint, organizations bigint, projects bigint,
                   scans_total bigint, scans_last_24h bigint, active_sessions bigint)
    LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS
$$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.users u
                   WHERE u.id = app.current_user_id() AND u.role = 'superadmin') THEN
        RAISE EXCEPTION 'forbidden' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY SELECT
        (SELECT count(*) FROM public.users),
        (SELECT count(*) FROM public.organizations),
        (SELECT count(*) FROM public.projects),
        (SELECT count(*) FROM public.scans),
        (SELECT count(*) FROM public.scans WHERE created_at > now() - interval '24 hours'),
        (SELECT count(*) FROM public.sessions WHERE revoked_at IS NULL AND expires_at > now());
END
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA app FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    app.current_user_id(), app.current_org_id(), app.current_scan_id(),
    app.is_org_member(uuid), app.has_org_role(uuid, text[]), app.is_active_tenant(uuid),
    app.create_organization(text, text), app.admin_metrics()
TO shipgate_app;

-- ===========================================================================
-- Row-Level Security
-- ===========================================================================
ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE  ROW LEVEL SECURITY;
ALTER TABLE org_members   ENABLE ROW LEVEL SECURITY;
ALTER TABLE org_members   FORCE  ROW LEVEL SECURITY;
ALTER TABLE projects      ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects      FORCE  ROW LEVEL SECURITY;
ALTER TABLE scans         ENABLE ROW LEVEL SECURITY;
ALTER TABLE scans         FORCE  ROW LEVEL SECURITY;
ALTER TABLE scan_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_findings FORCE  ROW LEVEL SECURITY;
ALTER TABLE entitlements  ENABLE ROW LEVEL SECURITY;
ALTER TABLE entitlements  FORCE  ROW LEVEL SECURITY;
ALTER TABLE audit_logs    ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs    FORCE  ROW LEVEL SECURITY;

-- organizations: members may list their orgs; when an org is selected only that
-- org is visible. Creation goes through app.create_organization().
CREATE POLICY organizations_select ON organizations FOR SELECT TO shipgate_app
    USING (app.is_org_member(id) AND (app.current_org_id() IS NULL OR id = app.current_org_id()));
CREATE POLICY organizations_update ON organizations FOR UPDATE TO shipgate_app
    USING (app.is_active_tenant(id) AND app.has_org_role(id, ARRAY['owner','admin']))
    WITH CHECK (app.is_active_tenant(id) AND app.has_org_role(id, ARRAY['owner','admin']));
CREATE POLICY organizations_delete ON organizations FOR DELETE TO shipgate_app
    USING (app.is_active_tenant(id) AND app.has_org_role(id, ARRAY['owner']));

-- org_members
CREATE POLICY org_members_select ON org_members FOR SELECT TO shipgate_app
    USING (app.is_active_tenant(org_id) OR (user_id = app.current_user_id() AND app.current_org_id() IS NULL));
CREATE POLICY org_members_insert ON org_members FOR INSERT TO shipgate_app
    WITH CHECK (app.is_active_tenant(org_id) AND app.has_org_role(org_id, ARRAY['owner','admin']));
CREATE POLICY org_members_update ON org_members FOR UPDATE TO shipgate_app
    USING (app.is_active_tenant(org_id) AND app.has_org_role(org_id, ARRAY['owner']))
    WITH CHECK (app.is_active_tenant(org_id) AND app.has_org_role(org_id, ARRAY['owner']));
CREATE POLICY org_members_delete ON org_members FOR DELETE TO shipgate_app
    USING (app.is_active_tenant(org_id) AND (app.has_org_role(org_id, ARRAY['owner','admin']) OR user_id = app.current_user_id()));

-- projects
CREATE POLICY projects_select ON projects FOR SELECT TO shipgate_app
    USING (app.is_active_tenant(org_id));
CREATE POLICY projects_insert ON projects FOR INSERT TO shipgate_app
    WITH CHECK (app.is_active_tenant(org_id) AND app.has_org_role(org_id, ARRAY['owner','admin']));
CREATE POLICY projects_update ON projects FOR UPDATE TO shipgate_app
    USING (app.is_active_tenant(org_id) AND app.has_org_role(org_id, ARRAY['owner','admin']))
    WITH CHECK (app.is_active_tenant(org_id) AND app.has_org_role(org_id, ARRAY['owner','admin']));
CREATE POLICY projects_delete ON projects FOR DELETE TO shipgate_app
    USING (app.is_active_tenant(org_id) AND app.has_org_role(org_id, ARRAY['owner']));

-- scans: tenant scans by active tenant; a guest scan only when its exact id is
-- the transaction's app.current_scan_id (the unguessable capability).
CREATE POLICY scans_select ON scans FOR SELECT TO shipgate_app
    USING (app.is_active_tenant(org_id) OR (org_id IS NULL AND id = app.current_scan_id()));
CREATE POLICY scans_insert ON scans FOR INSERT TO shipgate_app
    WITH CHECK (app.is_active_tenant(org_id)
                OR (org_id IS NULL AND project_id IS NULL AND scan_mode = 'guest' AND id = app.current_scan_id()));
CREATE POLICY scans_update ON scans FOR UPDATE TO shipgate_app
    USING (app.is_active_tenant(org_id) OR (org_id IS NULL AND id = app.current_scan_id()))
    WITH CHECK (app.is_active_tenant(org_id) OR (org_id IS NULL AND project_id IS NULL AND id = app.current_scan_id()));
CREATE POLICY scans_delete ON scans FOR DELETE TO shipgate_app
    USING (app.is_active_tenant(org_id) AND app.has_org_role(org_id, ARRAY['owner','admin']));

-- scan_findings
CREATE POLICY scan_findings_select ON scan_findings FOR SELECT TO shipgate_app
    USING (app.is_active_tenant(org_id) OR (org_id IS NULL AND scan_id = app.current_scan_id()));
CREATE POLICY scan_findings_insert ON scan_findings FOR INSERT TO shipgate_app
    WITH CHECK (app.is_active_tenant(org_id) OR (org_id IS NULL AND scan_id = app.current_scan_id()));
CREATE POLICY scan_findings_update ON scan_findings FOR UPDATE TO shipgate_app
    USING (app.is_active_tenant(org_id) OR (org_id IS NULL AND scan_id = app.current_scan_id()))
    WITH CHECK (app.is_active_tenant(org_id) OR (org_id IS NULL AND scan_id = app.current_scan_id()));

-- entitlements: readable by tenant members; writes happen only through
-- verified webhook processing (SECURITY DEFINER function added with billing).
CREATE POLICY entitlements_select ON entitlements FOR SELECT TO shipgate_app
    USING (app.is_active_tenant(org_id));

-- audit_logs: append-only for the app; readable by org owners/admins.
CREATE POLICY audit_logs_select ON audit_logs FOR SELECT TO shipgate_app
    USING (app.is_active_tenant(org_id) AND app.has_org_role(org_id, ARRAY['owner','admin']));
CREATE POLICY audit_logs_insert ON audit_logs FOR INSERT TO shipgate_app
    WITH CHECK ((org_id IS NULL OR app.is_active_tenant(org_id))
                AND (actor_user_id IS NULL OR actor_user_id = app.current_user_id()));

-- Trusted maintenance access for the migration/owner role only. The SECURITY
-- DEFINER functions above run as this role; on managed Postgres it is usually
-- not a superuser, so FORCE RLS would otherwise deny it. The application never
-- connects as this role.
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['organizations','org_members','projects','scans',
                             'scan_findings','entitlements','audit_logs'] LOOP
        EXECUTE format('CREATE POLICY %I ON %I FOR ALL TO %I USING (true) WITH CHECK (true)',
                       t || '_owner_maintenance', t, current_user);
    END LOOP;
END
$$;

-- ===========================================================================
-- Grants (least privilege). No TRUNCATE, REFERENCES or TRIGGER anywhere.
-- ===========================================================================
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON users, sessions, oauth_accounts TO shipgate_app;
GRANT SELECT, UPDATE, DELETE          ON organizations TO shipgate_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON org_members, projects, scans TO shipgate_app;
GRANT SELECT, INSERT, UPDATE          ON scan_findings TO shipgate_app;
GRANT SELECT                          ON entitlements TO shipgate_app;
GRANT SELECT, INSERT                  ON webhook_events TO shipgate_app;
GRANT SELECT, INSERT                  ON audit_logs TO shipgate_app;

COMMIT;
