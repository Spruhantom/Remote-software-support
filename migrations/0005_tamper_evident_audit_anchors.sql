-- Hash-chain new audit events per organisation. Existing pre-chain rows remain
-- explicitly marked as legacy (chain_version = 0); new rows start a verifiable
-- chain from the zero hash and are externally anchored by signed checkpoints.
ALTER TABLE security_audit_events
    ADD COLUMN chain_version SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN previous_hash BYTEA,
    ADD COLUMN event_hash BYTEA,
    ADD CONSTRAINT security_audit_chain_fields_valid CHECK (
        (chain_version = 0 AND previous_hash IS NULL AND event_hash IS NULL)
        OR
        (chain_version = 1
            AND previous_hash IS NOT NULL
            AND event_hash IS NOT NULL
            AND octet_length(previous_hash) = 32
            AND octet_length(event_hash) = 32)
    );

ALTER TABLE security_audit_events ALTER COLUMN chain_version SET DEFAULT 1;

CREATE INDEX idx_security_audit_chain_events
    ON security_audit_events(organisation_id, id)
    WHERE chain_version = 1;

CREATE TABLE security_audit_chain_heads (
    organisation_id UUID PRIMARY KEY REFERENCES organisations(id) ON DELETE CASCADE,
    last_event_id BIGINT,
    last_event_hash BYTEA NOT NULL DEFAULT decode(repeat('00', 32), 'hex')
        CHECK (octet_length(last_event_hash) = 32),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO security_audit_chain_heads (organisation_id)
SELECT id FROM organisations
ON CONFLICT (organisation_id) DO NOTHING;

CREATE TABLE security_audit_anchors (
    anchor_id UUID PRIMARY KEY,
    organisation_id UUID NOT NULL REFERENCES organisations(id),
    first_event_id BIGINT NOT NULL,
    last_event_id BIGINT NOT NULL,
    event_count BIGINT NOT NULL CHECK (event_count > 0),
    last_event_hash BYTEA NOT NULL CHECK (octet_length(last_event_hash) = 32),
    previous_checkpoint_hash BYTEA
        CHECK (previous_checkpoint_hash IS NULL OR octet_length(previous_checkpoint_hash) = 32),
    checkpoint_hash BYTEA NOT NULL CHECK (octet_length(checkpoint_hash) = 32),
    signature BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    signing_public_key BYTEA NOT NULL CHECK (octet_length(signing_public_key) = 32),
    signing_key_id TEXT NOT NULL CHECK (length(signing_key_id) BETWEEN 1 AND 128),
    checkpoint_payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (first_event_id <= last_event_id),
    UNIQUE (organisation_id, last_event_id)
);
CREATE INDEX idx_security_audit_anchors_org_time
    ON security_audit_anchors(organisation_id, created_at DESC);

CREATE TABLE security_audit_anchor_exports (
    id BIGSERIAL PRIMARY KEY,
    anchor_id UUID NOT NULL REFERENCES security_audit_anchors(anchor_id),
    external_uri TEXT NOT NULL,
    external_version_id TEXT NOT NULL,
    object_sha256 BYTEA NOT NULL CHECK (octet_length(object_sha256) = 32),
    exported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (anchor_id, external_version_id)
);
CREATE INDEX idx_security_audit_anchor_exports_anchor
    ON security_audit_anchor_exports(anchor_id, exported_at DESC);

CREATE FUNCTION reject_security_anchor_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'security audit anchors and export receipts are append-only';
END;
$$;

CREATE TRIGGER security_audit_anchors_no_update_delete
    BEFORE UPDATE OR DELETE ON security_audit_anchors
    FOR EACH ROW EXECUTE FUNCTION reject_security_anchor_mutation();

CREATE TRIGGER security_audit_anchor_exports_no_update_delete
    BEFORE UPDATE OR DELETE ON security_audit_anchor_exports
    FOR EACH ROW EXECUTE FUNCTION reject_security_anchor_mutation();

-- Prevent TRUNCATE through ordinary application/database roles as well.
CREATE TRIGGER security_audit_events_no_truncate
    BEFORE TRUNCATE ON security_audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION reject_security_audit_mutation();

CREATE TRIGGER security_audit_anchors_no_truncate
    BEFORE TRUNCATE ON security_audit_anchors
    FOR EACH STATEMENT EXECUTE FUNCTION reject_security_anchor_mutation();

CREATE TRIGGER security_audit_anchor_exports_no_truncate
    BEFORE TRUNCATE ON security_audit_anchor_exports
    FOR EACH STATEMENT EXECUTE FUNCTION reject_security_anchor_mutation();

-- Reject new unchained rows and require every new event to extend the current
-- organisation chain head. The AFTER trigger advances the head in the same
-- transaction as the immutable event insert.
CREATE FUNCTION enforce_security_audit_chain_link() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    current_hash BYTEA;
BEGIN
    IF NEW.chain_version <> 1
       OR NEW.previous_hash IS NULL
       OR NEW.event_hash IS NULL
       OR octet_length(NEW.previous_hash) <> 32
       OR octet_length(NEW.event_hash) <> 32 THEN
        RAISE EXCEPTION 'new security audit events must be hash chained';
    END IF;

    SELECT last_event_hash INTO current_hash
    FROM security_audit_chain_heads
    WHERE organisation_id = NEW.organisation_id
    FOR UPDATE;

    IF NOT FOUND OR NEW.previous_hash <> current_hash THEN
        RAISE EXCEPTION 'security audit event does not extend the current chain head';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION advance_security_audit_chain_head() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE security_audit_chain_heads
    SET last_event_id = NEW.id,
        last_event_hash = NEW.event_hash,
        updated_at = NOW()
    WHERE organisation_id = NEW.organisation_id;
    RETURN NEW;
END;
$$;

CREATE TRIGGER security_audit_events_require_chain
    BEFORE INSERT ON security_audit_events
    FOR EACH ROW EXECUTE FUNCTION enforce_security_audit_chain_link();

CREATE TRIGGER security_audit_events_advance_chain
    AFTER INSERT ON security_audit_events
    FOR EACH ROW EXECUTE FUNCTION advance_security_audit_chain_head();
