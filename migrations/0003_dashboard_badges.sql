-- =============================================================================
-- ShipGate 0003: dashboard history and public verification badges
-- =============================================================================
BEGIN;

-- Score timeline and badge lookups read a project's completed scans newest first.
CREATE INDEX IF NOT EXISTS scans_project_completed_idx
    ON scans(project_id, completed_at DESC)
    WHERE status = 'completed' AND project_id IS NOT NULL;

-- Public badge: the latest completed scan's verdict for a project whose owner
-- left badge_public on. Returns no row for unknown or private projects, so the
-- badge endpoint cannot be used to discover projects, and it exposes nothing
-- beyond what the badge itself shows (name, grade, score, verdict, date).
CREATE OR REPLACE FUNCTION app.public_badge(p_slug text)
    RETURNS TABLE (project_name text, grade text, score int, launch_blocked boolean,
                   verified_at timestamptz)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS
$$
    SELECT p.name, s.grade, s.score, s.launch_blocked, s.completed_at
    FROM public.projects p
    LEFT JOIN LATERAL (
        SELECT sc.grade, sc.score, sc.launch_blocked, sc.completed_at
        FROM public.scans sc
        WHERE sc.project_id = p.id AND sc.status = 'completed'
        ORDER BY sc.completed_at DESC NULLS LAST
        LIMIT 1
    ) s ON true
    WHERE p.slug = p_slug AND p.badge_public
$$;

REVOKE ALL ON FUNCTION app.public_badge(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.public_badge(text) TO shipgate_app;

COMMIT;
