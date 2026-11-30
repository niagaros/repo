-- 044: Security role for organization members, and first + last name for every person (Stefan, 25 Nov 2026).
--
-- 1. org_members gets the role 'security'. Security paths (attack paths, privilege-escalation paths, Security Agents)
--    are only shown to organization admins and this role (tenant_auth.may_view_security_paths). A security member
--    reads like a viewer otherwise; only org_admins and bu_admins can change things (tenant_auth.ACCESS_SQL).
-- 2. First and last name are stored separately, so people can be listed and searched by name later.
--    user_profiles holds them for signed-up people (users.full_name / user_profiles.full_name stay filled as
--    "first last" for the screens that already show a full name); team_invites and org_members hold the names an admin
--    entered when inviting someone who may not have signed up yet.
-- Existing rows keep NULL names: nobody is locked out. The app asks people without a name to add it after sign-in.
-- Re-runnable.

-- org_members comes from 026 (enterprise); guarded so the migration also runs on a database without it.
DO $$ BEGIN
    IF to_regclass('org_members') IS NOT NULL THEN
        ALTER TABLE org_members DROP CONSTRAINT IF EXISTS org_members_role_check;
        ALTER TABLE org_members ADD CONSTRAINT org_members_role_check
            CHECK (role IN ('org_admin', 'bu_admin', 'security', 'viewer'));
        ALTER TABLE org_members ADD COLUMN IF NOT EXISTS first_name TEXT;
        ALTER TABLE org_members ADD COLUMN IF NOT EXISTS last_name  TEXT;
        ALTER TABLE org_members DROP CONSTRAINT IF EXISTS org_members_name_len;
        ALTER TABLE org_members ADD CONSTRAINT org_members_name_len CHECK (char_length(first_name) <= 100 AND char_length(last_name) <= 100);
    END IF;
END $$;

ALTER TABLE team_invites  ADD COLUMN IF NOT EXISTS first_name TEXT;
ALTER TABLE team_invites  ADD COLUMN IF NOT EXISTS last_name  TEXT;
ALTER TABLE user_profiles ADD COLUMN IF NOT EXISTS first_name TEXT;
ALTER TABLE user_profiles ADD COLUMN IF NOT EXISTS last_name  TEXT;

-- Names entered by a person are never longer than this; the API enforces the same limit.
ALTER TABLE team_invites  DROP CONSTRAINT IF EXISTS team_invites_name_len;
ALTER TABLE team_invites  ADD CONSTRAINT team_invites_name_len  CHECK (char_length(first_name) <= 100 AND char_length(last_name) <= 100);
ALTER TABLE user_profiles DROP CONSTRAINT IF EXISTS user_profiles_name_len;
ALTER TABLE user_profiles ADD CONSTRAINT user_profiles_name_len CHECK (char_length(first_name) <= 100 AND char_length(last_name) <= 100);
