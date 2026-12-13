-- =============================================================================
-- ShipGate 0004: AI auto-fix, GitHub App fix PRs, signed certificates
-- =============================================================================
BEGIN;

-- ---------------------------------------------------------------------------
-- Auto-fix and fix-PR state on findings. Both run in the worker (the API has
-- no Docker access); the API only enqueues and reads these columns.
-- ---------------------------------------------------------------------------
ALTER TABLE scan_findings
    ADD COLUMN fix_state        text NULL CHECK (fix_state IN ('queued','running','ready','manual','failed')),
    ADD COLUMN fix_error        text NULL CHECK (fix_error IS NULL OR length(fix_error) <= 64),
    ADD COLUMN ai_explanation   text NULL CHECK (ai_explanation IS NULL OR length(ai_explanation) <= 2000),
    ADD COLUMN ai_verification  text NULL CHECK (ai_verification IS NULL OR length(ai_verification) <= 2000),
    -- true only after `git apply --check` succeeded on the scanned commit
    ADD COLUMN ai_diff_valid    boolean NOT NULL DEFAULT false,
    ADD COLUMN ai_model         text NULL CHECK (ai_model IS NULL OR length(ai_model) <= 80),
    ADD COLUMN fix_generated_at timestamptz NULL,
    ADD COLUMN fix_requested_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN pr_state         text NULL CHECK (pr_state IN ('queued','running','opened','failed')),
    ADD COLUMN pr_error         text NULL CHECK (pr_error IS NULL OR length(pr_error) <= 64),
    ADD COLUMN pr_branch        text NULL CHECK (pr_branch IS NULL OR pr_branch ~ '^shipgate/fix-[a-z_]+-[0-9a-f]{8}$'),
    ADD COLUMN pr_requested_by  uuid NULL REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN fix_updated_at   timestamptz NULL,
    ADD COLUMN pr_updated_at    timestamptz NULL,
    ADD CONSTRAINT scan_findings_ai_diff_size CHECK (ai_diff IS NULL OR length(ai_diff) <= 65536),
    ADD CONSTRAINT scan_findings_ai_prompt_size CHECK (ai_prompt IS NULL OR length(ai_prompt) <= 16384);

-- Resolves a finding to its scan and org, only for a member of that org (the
-- finding endpoints pick their tenant context with it; NULL otherwise).
CREATE OR REPLACE FUNCTION app.finding_route_for_member(p_finding uuid)
    RETURNS TABLE (scan_id uuid, org_id uuid)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS
$$
    SELECT f.scan_id, f.org_id FROM public.scan_findings f
    WHERE f.id = p_finding AND f.org_id IS NOT NULL
      AND EXISTS (SELECT 1 FROM public.org_members m
                  WHERE m.org_id = f.org_id AND m.user_id = app.current_user_id())
$$;
REVOKE ALL ON FUNCTION app.finding_route_for_member(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.finding_route_for_member(uuid) TO shipgate_app;

-- ---------------------------------------------------------------------------
-- GitHub App link on projects: who linked it (verified push access) and when.
-- ---------------------------------------------------------------------------
ALTER TABLE projects
    ADD COLUMN github_linked_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN github_linked_at timestamptz NULL,
    ADD CONSTRAINT projects_installation_positive CHECK (github_installation_id IS NULL OR github_installation_id > 0);

-- ---------------------------------------------------------------------------
-- Issued certificates: an immutable, signed snapshot of a completed scan.
-- Re-verifying a check later changes the scan, never an issued certificate.
-- ---------------------------------------------------------------------------
CREATE TABLE certificates (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id       uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    org_id        uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    payload       jsonb NOT NULL,
    payload_sha256 text NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    signature     text NOT NULL CHECK (length(signature) BETWEEN 80 AND 100),
    key_id        text NOT NULL CHECK (length(key_id) <= 32),
    issued_by     uuid NULL REFERENCES users(id) ON DELETE SET NULL,
    issued_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (scan_id, payload_sha256)
);
CREATE INDEX certificates_org_idx ON certificates(org_id, issued_at DESC);

-- A certificate's org must be its scan's org.
CREATE OR REPLACE FUNCTION app.certificates_inherit_scan_org() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS
$$
DECLARE s_org uuid;
BEGIN
    SELECT org_id INTO s_org FROM public.scans WHERE id = NEW.scan_id;
    IF s_org IS NULL OR s_org IS DISTINCT FROM NEW.org_id THEN
        RAISE EXCEPTION 'certificate org must match its tenant scan' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER certificates_inherit_scan_org BEFORE INSERT OR UPDATE ON certificates
    FOR EACH ROW EXECUTE FUNCTION app.certificates_inherit_scan_org();

ALTER TABLE certificates ENABLE ROW LEVEL SECURITY;
ALTER TABLE certificates FORCE  ROW LEVEL SECURITY;
CREATE POLICY certificates_select ON certificates FOR SELECT TO shipgate_app
    USING (app.is_active_tenant(org_id));
CREATE POLICY certificates_insert ON certificates FOR INSERT TO shipgate_app
    WITH CHECK (app.is_active_tenant(org_id) AND (issued_by IS NULL OR issued_by = app.current_user_id()));
CREATE POLICY certificates_owner_maintenance ON certificates FOR ALL TO CURRENT_USER
    USING (true) WITH CHECK (true);
GRANT SELECT, INSERT ON certificates TO shipgate_app;

-- Public verification: anyone holding a certificate id can confirm what was
-- signed. Returns only the signed payload (which is printed on the PDF anyway).
CREATE OR REPLACE FUNCTION app.certificate_public(p_id uuid)
    RETURNS TABLE (payload jsonb, payload_sha256 text, signature text, key_id text, issued_at timestamptz)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS
$$ SELECT c.payload, c.payload_sha256, c.signature, c.key_id, c.issued_at
   FROM public.certificates c WHERE c.id = p_id $$;

REVOKE ALL ON FUNCTION app.certificate_public(uuid), app.certificates_inherit_scan_org() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.certificate_public(uuid) TO shipgate_app;

COMMIT;
