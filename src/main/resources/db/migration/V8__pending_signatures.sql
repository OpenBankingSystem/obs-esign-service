-- Requests waiting for signatures in all companies of one person.
CREATE INDEX requests_open_idx ON esign.requests (client_id, expires_at) WHERE state = 'OPEN';
