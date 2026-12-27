CREATE SCHEMA IF NOT EXISTS esign;
CREATE TABLE esign.keys (
    id uuid PRIMARY KEY DEFAULT uuidv7(), client_id uuid NOT NULL, user_id uuid NOT NULL,
    certificate bytea NOT NULL, thumbprint varchar(64) NOT NULL, subject text NOT NULL, issuer text NOT NULL,
    serial_number text NOT NULL, valid_from timestamptz NOT NULL, valid_until timestamptz NOT NULL,
    state varchar(16) NOT NULL CHECK (state IN ('PENDING','APPROVED','REJECTED','BLOCKED','REVOKED')),
    revision bigint NOT NULL DEFAULT 1, approved_by uuid, created_at timestamptz NOT NULL,
    UNIQUE (client_id,user_id,thumbprint)
);
CREATE UNIQUE INDEX keys_active_certificate ON esign.keys(client_id,thumbprint) WHERE state IN ('APPROVED','BLOCKED');
CREATE INDEX keys_user ON esign.keys(client_id,user_id);
CREATE TABLE esign.events (
    id uuid PRIMARY KEY DEFAULT uuidv7(), client_id uuid NOT NULL, resource_id uuid NOT NULL,
    actor_id uuid, workload varchar(255), operation varchar(64) NOT NULL, reason varchar(512),
    occurred_at timestamptz NOT NULL
);
CREATE INDEX events_resource ON esign.events(client_id, resource_id, occurred_at);
CREATE TABLE esign.requests (
    id uuid PRIMARY KEY DEFAULT uuidv7(), client_id uuid NOT NULL, resource_type varchar(64) NOT NULL,
    resource_id varchar(128) NOT NULL, resource_revision bigint NOT NULL CHECK (resource_revision > 0),
    content_hash varchar(64) NOT NULL, signing_hash varchar(64) NOT NULL, content bytea NOT NULL,
    display_json text NOT NULL, required_signers uuid[] NOT NULL,
    state varchar(32) NOT NULL DEFAULT 'OPEN' CHECK (state IN ('OPEN','VERIFIED','AUTHORIZING','AUTHORIZED','AUTHORIZATION_FAILED','EXPIRED')),
    owner_workload varchar(255) NOT NULL, idempotency_key varchar(128) NOT NULL, fingerprint varchar(64) NOT NULL,
    created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
    authorization_attempts integer NOT NULL DEFAULT 0, next_authorization_at timestamptz, authorization_failure varchar(64),
    UNIQUE (client_id,owner_workload,idempotency_key)
);
CREATE UNIQUE INDEX requests_active_resource ON esign.requests(client_id,resource_type,resource_id,resource_revision) WHERE state <> 'EXPIRED';
CREATE INDEX requests_authorization_pending ON esign.requests(next_authorization_at) WHERE state='AUTHORIZING';
CREATE TABLE esign.signatures (
    id uuid PRIMARY KEY DEFAULT uuidv7(), request_id uuid NOT NULL REFERENCES esign.requests(id),
    key_id uuid NOT NULL REFERENCES esign.keys(id), client_id uuid NOT NULL, user_id uuid NOT NULL,
    signature bytea NOT NULL, provider varchar(16) NOT NULL CHECK (provider = 'CIPHER'),
    idempotency_key varchar(128) NOT NULL, fingerprint varchar(64) NOT NULL, verified_at timestamptz NOT NULL,
    UNIQUE (request_id,user_id), UNIQUE (client_id,user_id,idempotency_key)
);
