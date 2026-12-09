CREATE TABLE organisations (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE users (
    id UUID PRIMARY KEY,
    organisation_id UUID NOT NULL REFERENCES organisations(id),
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'invited')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organisation_id, email),
    UNIQUE (organisation_id, id)
);
CREATE TABLE devices (
    id UUID PRIMARY KEY,
    organisation_id UUID NOT NULL REFERENCES organisations(id),
    display_name TEXT NOT NULL,
    operating_system TEXT NOT NULL,
    public_key BYTEA NOT NULL,
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    UNIQUE (organisation_id, id)
);
CREATE TABLE support_sessions (
    id UUID PRIMARY KEY,
    organisation_id UUID NOT NULL REFERENCES organisations(id),
    customer_device_id UUID NOT NULL,
    technician_user_id UUID NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('awaiting_customer_approval', 'active', 'rejected', 'ended', 'expired')),
    access_mode TEXT NOT NULL CHECK (access_mode IN ('attended', 'enrolled_unattended')),
    customer_approved_at TIMESTAMPTZ,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ended_at TIMESTAMPTZ,
    UNIQUE (organisation_id, id),
    FOREIGN KEY (organisation_id, customer_device_id) REFERENCES devices(organisation_id, id),
    FOREIGN KEY (organisation_id, technician_user_id) REFERENCES users(organisation_id, id)
);
CREATE TABLE session_events (
    id BIGSERIAL PRIMARY KEY,
    organisation_id UUID NOT NULL REFERENCES organisations(id),
    session_id UUID NOT NULL,
    actor_user_id UUID,
    event_type TEXT NOT NULL,
    event_data JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (organisation_id, session_id) REFERENCES support_sessions(organisation_id, id),
    FOREIGN KEY (organisation_id, actor_user_id) REFERENCES users(organisation_id, id)
);
CREATE INDEX idx_devices_org ON devices(organisation_id);
CREATE INDEX idx_sessions_org_started ON support_sessions(organisation_id, started_at DESC);
CREATE INDEX idx_session_events_session_time ON session_events(organisation_id, session_id, occurred_at);
