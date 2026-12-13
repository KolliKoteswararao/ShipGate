-- =============================================================================
-- ShipGate 0002: scan engine support
-- =============================================================================
BEGIN;

-- The user who requested a tenant scan. The background worker runs that scan's
-- writes inside TenantCtx::org(requested_by, org_id), so RLS still applies.
ALTER TABLE scans ADD COLUMN requested_by uuid NULL REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE scans ADD COLUMN error_code text NULL CHECK (error_code IS NULL OR length(error_code) <= 64);
ALTER TABLE scans ADD CONSTRAINT scans_requested_by_tenant CHECK (org_id IS NULL OR requested_by IS NOT NULL) NOT VALID;

-- Re-verification replaces a check's findings; it must be able to delete them.
CREATE POLICY scan_findings_delete ON scan_findings FOR DELETE TO shipgate_app
    USING (app.is_active_tenant(org_id) OR (org_id IS NULL AND scan_id = app.current_scan_id()));
GRANT DELETE ON scan_findings TO shipgate_app;

-- Resolves which org a scan belongs to, but only for a member of that org.
-- Lets GET /scans/:id choose the right tenant context without leaking
-- existence of other tenants' scans (NULL for non-members and unknown ids).
CREATE OR REPLACE FUNCTION app.scan_org_for_member(p_scan uuid) RETURNS uuid
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS
$$
    SELECT s.org_id FROM public.scans s
    WHERE s.id = p_scan AND s.org_id IS NOT NULL
      AND EXISTS (SELECT 1 FROM public.org_members m
                  WHERE m.org_id = s.org_id AND m.user_id = app.current_user_id())
$$;

-- True when p_scan is an anonymous guest scan (no tenant data is revealed).
CREATE OR REPLACE FUNCTION app.is_guest_scan(p_scan uuid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS
$$ SELECT EXISTS (SELECT 1 FROM public.scans WHERE id = p_scan AND org_id IS NULL) $$;

-- Worker bootstrap: the minimal routing data for a queued scan id, so the
-- worker can pick the correct tenant context before touching any row.
CREATE OR REPLACE FUNCTION app.scan_route(p_scan uuid)
    RETURNS TABLE (org_id uuid, requested_by uuid)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS
$$ SELECT s.org_id, s.requested_by FROM public.scans s WHERE s.id = p_scan $$;

REVOKE ALL ON FUNCTION app.scan_org_for_member(uuid), app.is_guest_scan(uuid), app.scan_route(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.scan_org_for_member(uuid), app.is_guest_scan(uuid), app.scan_route(uuid) TO shipgate_app;

COMMIT;
