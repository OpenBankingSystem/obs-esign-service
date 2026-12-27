package ua.obs.esign.integration;

import com.google.protobuf.Timestamp;
import io.grpc.ManagedChannel;
import io.grpc.StatusRuntimeException;
import jakarta.annotation.PreDestroy;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import ua.obs.esign.domain.ApprovalGroup;
import ua.obs.esign.domain.SigningProblem;
import ua.obs.esign.integration.matrixwire.*;

@Component
public final class GrpcSignatureMatrix implements SignatureMatrix {
    private final ManagedChannel channel;
    private final ExternalCalls calls;
    private final long deadlineMs;

    @Autowired
    public GrpcSignatureMatrix(DependencyProperties config, ExternalCalls calls) {
        this(GrpcDependencyChannels.create(config.signatureMatrix(), config.certificate(), config.privateKey(), config.ca(), 8 * 1024 * 1024),
                calls, config.deadlineMs());
    }
    GrpcSignatureMatrix(ManagedChannel channel, ExternalCalls calls, long deadlineMs) {
        this.channel = channel; this.calls = calls; this.deadlineMs = deadlineMs;
    }

    @Override public Session start(UUID clientId, String resourceType, UUID resourceId, long revision, String contentHash, Instant expiresAt) {
        var request = StartSessionRequest.newBuilder().setClientId(clientId.toString()).setResourceType(resourceType)
                .setResourceId(resourceId.toString()).setResourceRevision(revision).setContentHash(contentHash)
                // Repeats join the session of this revision, so every attempt may use its own key.
                .setExpiresAt(timestamp(expiresAt)).setIdempotencyKey("esign:" + UUID.randomUUID()).build();
        var response = call(stub -> stub.startSession(request));
        if (!response.getResourceType().equals(resourceType) || !response.getResourceId().equals(resourceId.toString())
                || response.getResourceRevision() != revision || !response.getContentHash().equals(contentHash)) throw invalid();
        return session(response, clientId, null);
    }
    @Override public Session read(UUID clientId, UUID sessionId) {
        return session(call(stub -> stub.readSession(ReadSessionRequest.newBuilder().setClientId(clientId.toString())
                .setSessionId(sessionId.toString()).build())), clientId, sessionId);
    }
    @Override public Prepared prepare(UUID clientId, UUID sessionId, UUID groupId, UUID userId) {
        var response = call(stub -> stub.prepareSignature(PrepareSignatureRequest.newBuilder().setClientId(clientId.toString())
                .setSessionId(sessionId.toString()).setGroupId(groupId.toString()).setUserId(userId.toString()).build()));
        return new Prepared(response.getPayload(), response.getPayloadHash(), response.getOtpRequired());
    }
    @Override public Session record(Evidence evidence) {
        var request = RecordSignatureRequest.newBuilder()
                .setClientId(evidence.clientId().toString()).setSessionId(evidence.sessionId().toString())
                .setGroupId(evidence.groupId().toString()).setUserId(evidence.userId().toString())
                .setEvidenceId(evidence.evidenceId()).setSigningPayloadHash(evidence.payloadHash())
                .setVerifiedAt(timestamp(evidence.verifiedAt())).setIdempotencyKey(evidence.evidenceId());
        if (evidence.otpVerificationId() != null) request.setOtpVerificationId(evidence.otpVerificationId());
        return session(call(stub -> stub.recordSignature(request.build())), evidence.clientId(), evidence.sessionId());
    }
    @Override public void cancel(UUID clientId, UUID sessionId) {
        call(stub -> stub.cancelSession(CancelSessionRequest.newBuilder().setClientId(clientId.toString())
                .setSessionId(sessionId.toString()).setIdempotencyKey("esign:cancel:" + sessionId).build()));
    }

    private <T> T call(Function<SignatureMatrixServiceGrpc.SignatureMatrixServiceBlockingStub, T> operation) {
        if (channel == null) throw unavailable();
        try {
            return calls.call(() -> operation.apply(SignatureMatrixServiceGrpc.newBlockingStub(channel)
                    .withDeadlineAfter(deadlineMs, TimeUnit.MILLISECONDS)));
        } catch (StatusRuntimeException exception) { throw mapped(exception); }
    }

    /** Only refusals known to be final are reported as such; a wrong allowlist or a lost reply is not one. */
    private static SigningProblem mapped(StatusRuntimeException exception) {
        String code = String.valueOf(exception.getStatus().getDescription());
        return switch (code) {
            case "MATRIX_NOT_CONFIGURED" -> new SigningProblem(409, "SIGNATURE_MATRIX_NOT_CONFIGURED");
            case "GROUP_COMPLETED", "GROUP_NOT_AVAILABLE", "GROUP_NOT_FOUND" -> new SigningProblem(409, "SIGNATURE_GROUP_NOT_AVAILABLE");
            case "ALREADY_SIGNED" -> new SigningProblem(409, "USER_ALREADY_SIGNED");
            case "SIGNER_NOT_IN_GROUP", "MEMBER_NOT_ACTIVE_IN_CLIENT" -> new SigningProblem(403, "NOT_A_REQUIRED_SIGNER");
            case "OTP_REQUIRED" -> new SigningProblem(409, "SIGNATURE_CODE_REQUIRED");
            case "SESSION_COMPLETED", "SESSION_CANCELLED", "SESSION_EXPIRED", "SESSION_NOT_FOUND" -> new SigningProblem(409, "REQUEST_NOT_OPEN");
            case "SIGNATURE_EVIDENCE_EXPIRED", "SIGNING_PAYLOAD_MISMATCH", "OTP_VERIFICATION_INVALID" -> new SigningProblem(409, "SIGNATURE_EVIDENCE_REJECTED");
            default -> unavailable();
        };
    }

    private static Session session(SigningSession value, UUID clientId, UUID sessionId) {
        try {
            if (!value.getClientId().equals(clientId.toString()) || sessionId != null && !value.getId().equals(sessionId.toString())
                    || !List.of("OPEN", "COMPLETED", "CANCELLED", "EXPIRED").contains(value.getState())
                    || value.getMatrixRevision() < 1 || !value.hasExpiresAt()
                    || value.getGroupsCount() == 0 || value.getGroupsCount() != value.getDefinition().getGroupsCount()) throw invalid();
            var progress = new HashMap<String, GroupProgress>();
            value.getGroupsList().forEach(group -> progress.put(group.getGroupId(), group));
            var groups = value.getDefinition().getGroupsList().stream().map(group -> {
                var state = progress.get(group.getId());
                if (state == null || state.getRequiredSignatures() < 1) throw invalid();
                return new ApprovalGroup(UUID.fromString(group.getId()), group.getName(), group.getOtpRequired(),
                        state.getRequiredSignatures(), state.getCollectedSignatures(), state.getCompleted(), state.getAvailable(),
                        group.getMembersList().stream().map(UUID::fromString).toList(),
                        state.getRemainingMembersList().stream().map(UUID::fromString).toList());
            }).toList();
            return new Session(UUID.fromString(value.getId()), value.getMatrixRevision(), value.getState(),
                    Instant.ofEpochSecond(value.getExpiresAt().getSeconds(), value.getExpiresAt().getNanos()), groups);
        } catch (IllegalArgumentException exception) { throw invalid(); }
    }
    private static Timestamp timestamp(Instant value) {
        return Timestamp.newBuilder().setSeconds(value.getEpochSecond()).setNanos(value.getNano()).build();
    }
    private static SigningProblem invalid() { return new SigningProblem(503, "INVALID_SIGNATURE_MATRIX_RESPONSE"); }
    private static SigningProblem unavailable() { return new SigningProblem(503, "SIGNATURE_MATRIX_UNAVAILABLE"); }
    @PreDestroy public void close() { if (channel != null) channel.shutdownNow(); }
}
