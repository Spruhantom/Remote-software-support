-- Scoped, pre-provisioned enrollment grants. Only the token hash is stored.
CREATE TABLE device_enrollment_grants (
    id UUID PRIMARY KEY,
    organisation_id UUID NOT NULL,
    device_id UUID NOT NULL,
    token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (organisation_id) REFERENCES organisations(id),
    UNIQUE (organisation_id, device_id, id)
);

CREATE TABLE device_registration_challenges (
    id UUID PRIMARY KEY,
    grant_id UUID NOT NULL,
    organisation_id UUID NOT NULL,
    device_id UUID NOT NULL,
    challenge BYTEA NOT NULL CHECK (octet_length(challenge) = 32),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (organisation_id, device_id, grant_id)
        REFERENCES device_enrollment_grants(organisation_id, device_id, id)
        ON DELETE CASCADE
);

CREATE INDEX idx_registration_challenges_expiry
    ON device_registration_challenges(expires_at)
    WHERE consumed_at IS NULL;
CREATE INDEX idx_enrollment_grants_org
    ON device_enrollment_grants(organisation_id);

CREATE UNIQUE INDEX idx_devices_org_public_key
    ON devices(organisation_id, public_key);
