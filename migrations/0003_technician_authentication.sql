ALTER TABLE users
    ADD COLUMN role TEXT NOT NULL DEFAULT 'technician'
        CHECK (role IN ('organisation_admin', 'technician')),
    ADD COLUMN mfa_secret_encrypted BYTEA,
    ADD COLUMN mfa_enabled_at TIMESTAMPTZ;

CREATE TABLE technician_sessions (
    id UUID PRIMARY KEY,
    organisation_id UUID NOT NULL,
    user_id UUID NOT NULL,
    token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (organisation_id, user_id)
        REFERENCES users(organisation_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_technician_sessions_user
    ON technician_sessions(organisation_id, user_id, expires_at);

CREATE TABLE user_mfa_enrolments (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret_encrypted BYTEA NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
