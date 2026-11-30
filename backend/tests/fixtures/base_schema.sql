-- Minimal pre-migration schema for local Postgres tests: the parts of the
-- production database that predate backend/migrations (users comes from
-- docs/internal/architecture/aws/aws_rds_installation.md).
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cspm_lambda') THEN
        CREATE ROLE cspm_lambda;
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cognito_sub VARCHAR(255) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    full_name VARCHAR(255),
    created_at TIMESTAMP DEFAULT NOW()
);

-- user_profiles also predates backend/migrations (profile-handler); columns as in production on 30 Nov 2026.
CREATE TABLE IF NOT EXISTS user_profiles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT UNIQUE NOT NULL,
    full_name TEXT,
    title TEXT,
    phone TEXT,
    sex TEXT,
    date_of_birth DATE,
    place_of_birth TEXT,
    nationality TEXT,
    language TEXT DEFAULT 'English',
    avatar_data TEXT,
    created_at TIMESTAMPTZ DEFAULT now(),
    updated_at TIMESTAMPTZ DEFAULT now()
);
