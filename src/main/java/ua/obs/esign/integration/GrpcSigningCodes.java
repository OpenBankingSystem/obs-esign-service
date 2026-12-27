package ua.obs.esign.integration;

import com.google.protobuf.Timestamp;
import io.grpc.ManagedChannel;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import jakarta.annotation.PreDestroy;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import ua.obs.esign.domain.SigningProblem;
import ua.obs.esign.integration.mfawire.*;

@Component
public final class GrpcSigningCodes implements SigningCodes {
    private final ManagedChannel channel;
    private final ExternalCalls calls;
    private final long deadlineMs;

    @Autowired
    public GrpcSigningCodes(DependencyProperties config, ExternalCalls calls) {
        // MFA checks the identity in Auth and then reports to the matrix within this call.
        this(GrpcDependencyChannels.create(config.mfa(), config.certificate(), config.privateKey(), config.ca(), 65536), calls, config.deadlineMs() * 3);
    }
    GrpcSigningCodes(ManagedChannel channel, ExternalCalls calls, long deadlineMs) { this.channel = channel; this.calls = calls; this.deadlineMs = deadlineMs; }

    @Override public boolean configured() { return channel != null; }
    @Override public String confirm(Confirmation value, String code, String idempotencyKey) {
        if (channel == null) throw unavailable();
        var request = ConfirmSigningRequest.newBuilder().setIdempotencyKey(idempotencyKey).setUserId(value.userId().toString())
                .setClientId(value.clientId().toString()).setSessionId(value.sessionId().toString()).setGroupId(value.groupId().toString())
                .setSigningPayloadHash(value.payloadHash()).setCode(code).setSessionExpiresAt(timestamp(value.sessionExpiresAt())).build();
        var response = call(deadlineMs, stub -> stub.confirmSigning(request));
        requireConfirmed(response.getOutcome());
        return verification(response.getVerificationId());
    }
    @Override public List<String> confirmAll(List<Confirmation> values, String code, String idempotencyKey) {
        if (channel == null) throw unavailable();
        var request = ConfirmSigningsRequest.newBuilder().setIdempotencyKey(idempotencyKey).setUserId(values.getFirst().userId().toString())
                .setClientId(values.getFirst().clientId().toString()).setCode(code);
        for (var value : values) request.addSignatures(SigningBinding.newBuilder().setSessionId(value.sessionId().toString()).setGroupId(value.groupId().toString())
                .setSigningPayloadHash(value.payloadHash()).setSessionExpiresAt(timestamp(value.sessionExpiresAt())));
        // MFA reports every confirmation to the matrix before it answers.
        var response = call(deadlineMs * 2, stub -> stub.confirmSignings(request.build()));
        requireConfirmed(response.getOutcome());
        if (response.getConfirmationsCount() != values.size()) throw unavailable();
        var result = new ArrayList<String>();
        for (var confirmation : response.getConfirmationsList()) result.add(confirmation.getRefused() ? null : verification(confirmation.getVerificationId()));
        return result;
    }
    private static void requireConfirmed(SigningConfirmationOutcome outcome) {
        switch (outcome) {
            case SIGNING_CONFIRMATION_OUTCOME_CONFIRMED -> { }
            case SIGNING_CONFIRMATION_OUTCOME_INVALID_CODE -> throw new SigningProblem(422, "SIGNATURE_CODE_INVALID");
            case SIGNING_CONFIRMATION_OUTCOME_LOCKED -> throw new SigningProblem(429, "SIGNATURE_CODE_LOCKED");
            case SIGNING_CONFIRMATION_OUTCOME_UNSPECIFIED, UNRECOGNIZED -> throw unavailable();
        }
    }
    private <T> T call(long deadline, Function<SigningConfirmationServiceGrpc.SigningConfirmationServiceBlockingStub, T> operation) {
        try {
            return calls.call(() -> operation.apply(SigningConfirmationServiceGrpc.newBlockingStub(channel).withDeadlineAfter(deadline, TimeUnit.MILLISECONDS)));
        } catch (StatusRuntimeException exception) {
            String reason = String.valueOf(exception.getStatus().getDescription());
            if (exception.getStatus().getCode() == Status.Code.ALREADY_EXISTS) throw new SigningProblem(409, "IDEMPOTENCY_CONFLICT");
            throw switch (reason) {
                case "FACTOR_NOT_ENROLLED" -> new SigningProblem(409, "SIGNATURE_CODE_NOT_ENROLLED");
                case "SIGNING_SESSION_REFUSED" -> new SigningProblem(409, "SIGNATURE_GROUP_NOT_AVAILABLE");
                default -> unavailable();
            };
        }
    }
    private static String verification(String value) {
        try { return UUID.fromString(value).toString(); } catch (IllegalArgumentException invalid) { throw unavailable(); }
    }
    private static Timestamp timestamp(java.time.Instant value) { return Timestamp.newBuilder().setSeconds(value.getEpochSecond()).setNanos(value.getNano()).build(); }
    private static SigningProblem unavailable() { return new SigningProblem(503, "SIGNATURE_CODE_UNAVAILABLE"); }
    @PreDestroy public void close() { if (channel != null) channel.shutdownNow(); }
}
