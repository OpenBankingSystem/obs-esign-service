-- The signing channel is separate from the server-side Cipher verification.
ALTER TABLE esign.signatures DROP CONSTRAINT signatures_provider_check;
ALTER TABLE esign.signatures ADD CONSTRAINT signatures_provider_check CHECK (provider IN ('CIPHER','IIT'));
