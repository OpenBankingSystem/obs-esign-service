package ua.obs.esign.integration;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import ua.obs.esign.domain.ApprovalGroup;

/** The company's signature rules. A 5xx problem means the outcome is unknown; anything else is a definite refusal. */
public interface SignatureMatrix {
    record Session(UUID id, long matrixRevision, String state, Instant expiresAt, List<ApprovalGroup> groups) {
        public boolean open() { return state.equals("OPEN"); }
        public boolean completed() { return state.equals("COMPLETED"); }
        public int collected() { return groups.stream().mapToInt(ApprovalGroup::collectedSignatures).sum(); }
        public int required() { return groups.stream().mapToInt(ApprovalGroup::requiredSignatures).sum(); }
    }
    record Prepared(String payload, String payloadHash, boolean otpRequired) {}
    record Evidence(UUID clientId, UUID sessionId, UUID groupId, UUID userId, String evidenceId, String payloadHash, Instant verifiedAt,
                    String otpVerificationId) {}

    /** Freezes the current matrix for this revision of a payment or standing order, or joins the session already started for it. */
    Session start(UUID clientId, String resourceType, UUID resourceId, long revision, String contentHash, Instant expiresAt);
    Session read(UUID clientId, UUID sessionId);
    Prepared prepare(UUID clientId, UUID sessionId, UUID groupId, UUID userId);
    /** Safe to repeat with the same evidence. */
    Session record(Evidence evidence);
    void cancel(UUID clientId, UUID sessionId);
}
