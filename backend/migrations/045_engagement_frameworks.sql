-- Issue #266: framework-specific audits.
--
-- An external auditor is engaged to check one or more compliance frameworks (for example ISO 27001 and SOC 2), not
-- the whole platform. The auditor picks the frameworks they need in the auditor portal; this table holds that choice
-- per engagement. The dashboard API returns findings to an auditor only for a framework listed here, and only for a
-- cloud account in the engagement's scope (engagement_scope). Everything else stays closed to them: auditors are
-- never organization members, so every other endpoint already refuses them.
--
-- framework_key is the page key used by the frontend (iso27001, soc2, nist_csf, ...). The list of valid keys lives
-- in api/auditor_handler.py (AUDIT_FRAMEWORKS) and is checked against the menu by a unit test.
--
-- Run as cspm_admin.

CREATE TABLE IF NOT EXISTS engagement_frameworks (
    engagement_id  UUID        NOT NULL REFERENCES audit_engagements(id) ON DELETE CASCADE,
    framework_key  VARCHAR(40) NOT NULL CHECK (framework_key ~ '^[a-z0-9_]{2,40}$'),
    selected_by    VARCHAR(255),
    selected_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (engagement_id, framework_key)
);

CREATE INDEX IF NOT EXISTS idx_engagement_frameworks_engagement ON engagement_frameworks(engagement_id);

GRANT SELECT, INSERT, DELETE ON engagement_frameworks TO cspm_lambda;
