-- MFA's confirmation of the authenticator code, for matrix groups that require one.
ALTER TABLE esign.signatures ADD COLUMN otp_verification_id varchar(256);
ALTER TABLE esign.signatures ADD CONSTRAINT signatures_otp_check CHECK (otp_verification_id IS NULL OR group_id IS NOT NULL);
ALTER TABLE esign.test_approvals ADD COLUMN otp_verification_id varchar(256);
ALTER TABLE esign.test_approvals ADD CONSTRAINT test_approvals_otp_check CHECK (otp_verification_id IS NULL OR group_id IS NOT NULL);
