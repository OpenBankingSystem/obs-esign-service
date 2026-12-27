package ua.obs.esign.domain;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
public record AuthorizationEvidence(UUID requestId, UUID clientId, String resourceType, String resourceId,
                                    long resourceRevision, String contentHash, String signingHash,
                                    String state, List<Signature> signatures, String signedContentBase64,
                                    boolean testSigning, List<TestApproval> testApprovals,
                                    UUID matrixSessionId, long matrixRevision) {
    public record Signature(UUID userId, UUID keyId, String certificateBase64, String signatureBase64, Instant verifiedAt,
                            UUID groupId, byte[] signedContent) {}
    public record TestApproval(UUID userId, Instant approvedAt, UUID groupId, byte[] signedContent) {}
}
