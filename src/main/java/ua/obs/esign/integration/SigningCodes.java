package ua.obs.esign.integration;

import java.time.Instant;
import java.util.UUID;

/** Confirms a prepared signature with the user's authenticator code. MFA itself attests the result to the matrix. */
public interface SigningCodes {
    record Confirmation(UUID userId, UUID clientId, UUID sessionId, UUID groupId, String payloadHash, Instant sessionExpiresAt) {}
    boolean configured();
    /** Returns the verification to pass with the signature. Safe to repeat with the same code and key. */
    String confirm(Confirmation confirmation, String code, String idempotencyKey);
    /** One code for all of them, in order; null where the matrix no longer takes the signature. All belong to one user and company. */
    java.util.List<String> confirmAll(java.util.List<Confirmation> confirmations, String code, String idempotencyKey);
}
