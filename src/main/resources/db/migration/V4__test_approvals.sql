ALTER TABLE esign.requests ADD COLUMN test_signing boolean NOT NULL DEFAULT false;
ALTER TABLE esign.requests DROP CONSTRAINT requests_state_check;
ALTER TABLE esign.requests ADD CONSTRAINT requests_state_check CHECK (state IN
    ('OPEN','VERIFIED','AUTHORIZING','AUTHORIZED','AUTHORIZATION_FAILED','EXPIRED',
     'TEST_VERIFIED','TEST_AUTHORIZING','TEST_AUTHORIZED','TEST_AUTHORIZATION_FAILED'));
ALTER TABLE esign.requests ADD CONSTRAINT requests_test_state_check CHECK
    (state IN ('OPEN','EXPIRED') OR test_signing = (state LIKE 'TEST_%'));

CREATE TABLE esign.test_approvals (
    id uuid PRIMARY KEY DEFAULT uuidv7(), request_id uuid NOT NULL REFERENCES esign.requests(id),
    client_id uuid NOT NULL, user_id uuid NOT NULL, idempotency_key varchar(128) NOT NULL,
    fingerprint varchar(64) NOT NULL, approved_at timestamptz NOT NULL,
    UNIQUE (request_id,user_id), UNIQUE (client_id,user_id,idempotency_key)
);
CREATE INDEX requests_test_authorization_pending ON esign.requests(next_authorization_at)
    WHERE state='TEST_AUTHORIZING';
