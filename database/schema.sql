
-- =====================================
-- MONOVA DATABASE
-- User accounts and secure sessions
-- =====================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- USERS
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    first_name VARCHAR(50) NOT NULL,
    last_name VARCHAR(60) NOT NULL,

    username VARCHAR(24) NOT NULL UNIQUE,
    email VARCHAR(254) NOT NULL UNIQUE,

    password_hash TEXT NOT NULL,

    avatar_url TEXT,
    bio VARCHAR(300),

    is_verified BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    is_admin BOOLEAN NOT NULL DEFAULT FALSE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS users_email_idx
ON users (LOWER(email));

CREATE INDEX IF NOT EXISTS users_username_idx
ON users (LOWER(username));

-- LOGIN SESSIONS
CREATE TABLE IF NOT EXISTS sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,

    token_hash TEXT NOT NULL UNIQUE,

    user_agent TEXT,
    ip_address INET,

    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    revoked_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS sessions_user_idx
ON sessions(user_id);

CREATE INDEX IF NOT EXISTS sessions_expiry_idx
ON sessions(expires_at);

-- PASSWORD RESET REQUESTS
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,

    token_hash TEXT NOT NULL UNIQUE,

    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS reset_user_idx
ON password_reset_tokens(user_id);

-- SECURITY AUDIT LOG
CREATE TABLE IF NOT EXISTS security_logs (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    user_id UUID REFERENCES users(id) ON DELETE SET NULL,

    event_type VARCHAR(80) NOT NULL,
    description TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- USER BLOCK LIST
CREATE TABLE IF NOT EXISTS user_blocks (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    blocker_id UUID NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,

    blocked_id UUID NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE(blocker_id, blocked_id),

    CHECK(blocker_id <> blocked_id)
);
