ALTER TABLE users
    ADD COLUMN last_totp_step BIGINT;

CREATE TABLE technician_login_limits (
    organisation_id UUID NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    email_key TEXT NOT NULL,
    failure_count INTEGER NOT NULL DEFAULT 0 CHECK (failure_count >= 0),
    window_started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_until TIMESTAMPTZ,
    PRIMARY KEY (organisation_id, email_key)
);
CREATE INDEX idx_technician_login_limits_locked
    ON technician_login_limits(locked_until)
    WHERE locked_until IS NOT NULL;

CREATE TABLE user_mfa_recovery_codes (
    id BIGSERIAL PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash BYTEA NOT NULL CHECK (octet_length(code_hash) = 32),
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, code_hash)
);
CREATE INDEX idx_user_mfa_recovery_codes_available
    ON user_mfa_recovery_codes(user_id)
    WHERE consumed_at IS NULL;

CREATE TABLE security_audit_events (
    id BIGSERIAL PRIMARY KEY,
    organisation_id UUID NOT NULL REFERENCES organisations(id),
    actor_user_id UUID,
    subject_user_id UUID,
    event_type TEXT NOT NULL CHECK (length(event_type) BETWEEN 1 AND 120),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (organisation_id, actor_user_id)
        REFERENCES users(organisation_id, id),
    FOREIGN KEY (organisation_id, subject_user_id)
        REFERENCES users(organisation_id, id)
);
CREATE INDEX idx_security_audit_org_time
    ON security_audit_events(organisation_id, occurred_at DESC);
CREATE INDEX idx_security_audit_subject_time
    ON security_audit_events(organisation_id, subject_user_id, occurred_at DESC);

CREATE FUNCTION reject_security_audit_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'security audit events are append-only';
END;
$$;

CREATE TRIGGER security_audit_events_no_update
    BEFORE UPDATE OR DELETE ON security_audit_events
    FOR EACH ROW EXECUTE FUNCTION reject_security_audit_mutation();
