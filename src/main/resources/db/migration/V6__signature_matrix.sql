-- Payments are signed per group of the company's signature matrix; other documents keep required_signers.
ALTER TABLE esign.requests ADD COLUMN matrix_session_id uuid;
ALTER TABLE esign.requests ADD COLUMN matrix_revision bigint;
ALTER TABLE esign.requests ADD CONSTRAINT requests_matrix_check
    CHECK ((matrix_session_id IS NULL) = (matrix_revision IS NULL));

ALTER TABLE esign.signatures ADD COLUMN group_id uuid;
ALTER TABLE esign.signatures ADD COLUMN signed_content bytea;
ALTER TABLE esign.signatures ADD COLUMN matrix_payload_hash varchar(64);
ALTER TABLE esign.signatures ADD COLUMN matrix_recorded boolean NOT NULL DEFAULT true;
ALTER TABLE esign.signatures ADD CONSTRAINT signatures_group_check
    CHECK ((group_id IS NULL) = (signed_content IS NULL) AND (group_id IS NULL) = (matrix_payload_hash IS NULL));
ALTER TABLE esign.signatures DROP CONSTRAINT signatures_request_id_user_id_key;
CREATE UNIQUE INDEX signatures_signer ON esign.signatures(request_id,user_id,group_id) NULLS NOT DISTINCT;
CREATE INDEX signatures_matrix_pending ON esign.signatures(verified_at) WHERE NOT matrix_recorded;

ALTER TABLE esign.test_approvals ADD COLUMN group_id uuid;
ALTER TABLE esign.test_approvals ADD COLUMN signed_content bytea;
ALTER TABLE esign.test_approvals ADD COLUMN matrix_payload_hash varchar(64);
ALTER TABLE esign.test_approvals ADD COLUMN matrix_recorded boolean NOT NULL DEFAULT true;
ALTER TABLE esign.test_approvals ADD CONSTRAINT test_approvals_group_check
    CHECK ((group_id IS NULL) = (signed_content IS NULL) AND (group_id IS NULL) = (matrix_payload_hash IS NULL));
ALTER TABLE esign.test_approvals DROP CONSTRAINT test_approvals_request_id_user_id_key;
CREATE UNIQUE INDEX test_approvals_signer ON esign.test_approvals(request_id,user_id,group_id) NULLS NOT DISTINCT;
CREATE INDEX test_approvals_matrix_pending ON esign.test_approvals(approved_at) WHERE NOT matrix_recorded;
