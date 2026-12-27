package ua.obs.esign.domain;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
/** When signingGroupId is set, contentBase64 and signingHash are the bytes the current user signs for that group. */
public record SigningRequestView(UUID id, UUID clientId, String resourceType, String resourceId, long resourceRevision,
                                 String contentHash, String signingHash, String contentBase64, String displayJson,
                                 List<UUID> requiredSigners, String state, int signatureCount, Instant expiresAt,
                                 boolean testSigning, List<ApprovalGroup> groups, UUID signingGroupId) {}
