CREATE TABLE esign.certificate_issuance_operations (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID NOT NULL,
    profile_id UUID NOT NULL,
    client_id UUID NOT NULL,
    idempotency_key VARCHAR(128) NOT NULL,
    payload_hash VARCHAR(64) NOT NULL,
    flow VARCHAR(16) NOT NULL CHECK (flow IN ('AUTOMATIC', 'MANUAL')),
    state VARCHAR(16) NOT NULL CHECK (state IN ('GENERATING', 'PENDING', 'REFRESHING', 'IMPORTING', 'READY', 'FAILED', 'AMBIGUOUS', 'DELIVERED', 'EXPIRED')),
    cip_id VARCHAR(100) NOT NULL,
    certificate_profile_id INTEGER NOT NULL,
    generated_keys_type VARCHAR(32) NOT NULL CHECK (generated_keys_type IN ('SIGNATURE', 'AGREEMENT', 'SIGNATURE_AND_AGREEMENT')),
    requests JSONB NOT NULL DEFAULT '[]'::jsonb,
    certificates JSONB NOT NULL DEFAULT '[]'::jsonb,
    container_ready BOOLEAN NOT NULL DEFAULT FALSE,
    original_container BYTEA,
    container_password BYTEA,
    csr_material BYTEA,
    final_container BYTEA,
    download_token BYTEA,
    download_token_hash VARCHAR(64),
    download_expires_at TIMESTAMPTZ,
    busy_until TIMESTAMPTZ,
    work_version BIGINT NOT NULL DEFAULT 1,
    failure_code VARCHAR(100),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT certificate_issuance_idempotency UNIQUE (user_id, client_id, idempotency_key)
);

CREATE INDEX certificate_issuance_owner_idx ON esign.certificate_issuance_operations (user_id, client_id, created_at DESC);
CREATE INDEX certificate_issuance_expiry_idx ON esign.certificate_issuance_operations (expires_at) WHERE state NOT IN ('DELIVERED', 'EXPIRED');
CREATE INDEX certificate_issuance_download_expiry_idx ON esign.certificate_issuance_operations (download_expires_at) WHERE download_token_hash IS NOT NULL;
CREATE INDEX certificate_issuance_work_expiry_idx ON esign.certificate_issuance_operations (busy_until) WHERE state IN ('GENERATING', 'REFRESHING', 'IMPORTING');
