package ua.obs.esign.integration;

import com.google.protobuf.util.JsonFormat;
import io.grpc.ManagedChannel;
import io.grpc.StatusRuntimeException;
import jakarta.annotation.PreDestroy;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import ua.obs.esign.domain.SigningActor;
import ua.obs.esign.domain.SigningProblem;
import ua.obs.esign.integration.paymentwire.*;

/** Authoritative reads and authorization use separately authenticated Payment workloads. */
@Component
public final class GrpcPaymentGateway implements PaymentGateway {
    private final ManagedChannel reader;
    private final ManagedChannel authorizer;
    private final ExternalCalls calls;
    private final long deadlineMs;

    @Autowired
    public GrpcPaymentGateway(DependencyProperties config, ExternalCalls calls) {
        this.calls = calls;
        this.deadlineMs = config.deadlineMs();
        reader = GrpcDependencyChannels.create(config.payment(), config.paymentReadCertificate(),
                config.paymentReadPrivateKey(), config.ca(), 131072);
        ManagedChannel authorizerChannel;
        try { authorizerChannel = GrpcDependencyChannels.create(config.payment(), config.certificate(), config.privateKey(), config.ca(), 131072); }
        catch (RuntimeException exception) { if (reader != null) reader.shutdownNow(); throw exception; }
        authorizer = authorizerChannel;
    }

    GrpcPaymentGateway(ManagedChannel reader, ManagedChannel authorizer, ExternalCalls calls, long deadlineMs) {
        this.reader = reader; this.authorizer = authorizer; this.calls = calls; this.deadlineMs = deadlineMs;
    }

    @Override public boolean configured() { return reader != null && authorizer != null; }

    @Override
    public PreparedPayment read(SigningActor actor, UUID paymentId) {
        if (!configured()) throw unavailable();
        if (actor == null || actor.clientId() == null || actor.token() == null)
            throw new SigningProblem(401, "AUTHENTICATION_REQUIRED");
        if (paymentId == null) throw new SigningProblem(400, "INVALID_PAYMENT_ID");
        try {
            var response = calls.call(() -> PaymentServiceGrpc.newBlockingStub(reader)
                    .withDeadlineAfter(deadlineMs, TimeUnit.MILLISECONDS).readPayment(
                            ReadPaymentRequest.newBuilder().setCorporateContextToken(actor.token())
                                    .setPaymentId(paymentId.toString()).build()));
            bound(response, actor.clientId(), paymentId);
            if (response.getState() != PaymentState.PAYMENT_STATE_READY)
                throw new SigningProblem(409, "PAYMENT_NOT_READY");
            if (!response.hasData()) throw invalidResponse();
            String display = JsonFormat.printer().omittingInsignificantWhitespace().print(response.getData());
            return new PreparedPayment(actor.clientId(), paymentId, response.getRevision(), response.getContentHash(), display);
        } catch (StatusRuntimeException exception) { throw mapped(exception); }
        catch (com.google.protobuf.InvalidProtocolBufferException exception) { throw invalidResponse(); }
    }

    @Override
    public void authorize(UUID clientId, UUID paymentId, long revision, String contentHash, String reference, String idempotencyKey) {
        if (!configured()) throw unavailable();
        if (clientId == null || paymentId == null || revision < 1 || contentHash == null || !contentHash.matches("[0-9a-f]{64}")
                || reference == null || reference.isBlank() || reference.length() > 255
                || idempotencyKey == null || !idempotencyKey.matches("[A-Za-z0-9._:-]{1,128}"))
            throw new SigningProblem(400, "INVALID_PAYMENT_AUTHORIZATION");
        try {
            var response = calls.call(() -> PaymentServiceGrpc.newBlockingStub(authorizer)
                    .withDeadlineAfter(deadlineMs, TimeUnit.MILLISECONDS).authorizePayment(
                            AuthorizePaymentRequest.newBuilder().setClientId(clientId.toString()).setPaymentId(paymentId.toString())
                                    .setExpectedRevision(revision).setContentHash(contentHash).setAuthorizationReference(reference)
                                    .setIdempotencyKey(idempotencyKey).build()));
            bound(response, clientId, paymentId);
            if (response.getState() != PaymentState.PAYMENT_STATE_AUTHORIZED || response.getRevision() != revision + 1
                    || !contentHash.equals(response.getContentHash()) || !response.hasAuthorizationReference()
                    || !reference.equals(response.getAuthorizationReference())) throw invalidResponse();
        } catch (StatusRuntimeException exception) { throw mapped(exception); }
    }

    @Override
    public PreparedPayment readStandingOrder(SigningActor actor, UUID orderId) {
        if (!configured()) throw unavailable();
        if (actor == null || actor.clientId() == null || actor.token() == null) throw new SigningProblem(401, "AUTHENTICATION_REQUIRED");
        if (orderId == null) throw new SigningProblem(400, "INVALID_PAYMENT_ID");
        try {
            var response = calls.call(() -> PaymentStandingOrderServiceGrpc.newBlockingStub(reader).withDeadlineAfter(deadlineMs, TimeUnit.MILLISECONDS)
                    .readStandingOrder(ReadStandingOrderRequest.newBuilder().setCorporateContextToken(actor.token()).setStandingOrderId(orderId.toString()).build()));
            bound(response, actor.clientId(), orderId);
            if (response.getState() != StandingOrderState.STANDING_ORDER_STATE_READY) throw new SigningProblem(409, "PAYMENT_NOT_READY");
            if (!response.hasData()) throw invalidResponse();
            return new PreparedPayment(actor.clientId(), orderId, response.getRevision(), response.getContentHash(),
                    JsonFormat.printer().omittingInsignificantWhitespace().print(response.getData()));
        } catch (StatusRuntimeException exception) { throw "INVALID_PAYMENT_STATE".equals(exception.getStatus().getDescription()) ? new SigningProblem(409, "PAYMENT_NOT_READY") : mapped(exception); }
        catch (com.google.protobuf.InvalidProtocolBufferException exception) { throw invalidResponse(); }
    }

    @Override
    public void authorizeStandingOrder(UUID clientId, UUID orderId, long revision, String contentHash, String reference) {
        if (!configured()) throw unavailable();
        try {
            var response = calls.call(() -> PaymentStandingOrderServiceGrpc.newBlockingStub(authorizer).withDeadlineAfter(deadlineMs, TimeUnit.MILLISECONDS)
                    .authorizeStandingOrder(AuthorizeStandingOrderRequest.newBuilder().setClientId(clientId.toString()).setStandingOrderId(orderId.toString())
                            .setExpectedRevision(revision).setContentHash(contentHash).setAuthorizationReference(reference).build()));
            bound(response, clientId, orderId);
            if (response.getState() != StandingOrderState.STANDING_ORDER_STATE_AUTHORIZED || response.getRevision() != revision + 1
                    || !contentHash.equals(response.getContentHash()) || !reference.equals(response.getAuthorizationReference())) throw invalidResponse();
        } catch (StatusRuntimeException exception) { throw mapped(exception); }
    }

    private static void bound(StandingOrder response, UUID clientId, UUID orderId) {
        if (!clientId.toString().equals(response.getClientId()) || !orderId.toString().equals(response.getId())
                || response.getRevision() < 1 || !response.getContentHash().matches("[0-9a-f]{64}")) throw invalidResponse();
    }
    private static void bound(Payment response, UUID clientId, UUID paymentId) {
        if (!clientId.toString().equals(response.getClientId()) || !paymentId.toString().equals(response.getId())
                || response.getRevision() < 1 || !response.getContentHash().matches("[0-9a-f]{64}")) throw invalidResponse();
    }

    private static SigningProblem mapped(StatusRuntimeException exception) {
        return switch (exception.getStatus().getCode()) {
            case UNAUTHENTICATED -> new SigningProblem(401, "PAYMENT_AUTHENTICATION_REJECTED");
            case PERMISSION_DENIED -> new SigningProblem(403, "PAYMENT_ACCESS_DENIED");
            case NOT_FOUND -> new SigningProblem(404, "PAYMENT_NOT_FOUND");
            case ABORTED -> java.util.Set.of("REVISION_CONFLICT","CONTENT_HASH_MISMATCH","IDEMPOTENCY_CONFLICT").contains(
                    String.valueOf(exception.getStatus().getDescription())) ? new SigningProblem(409, "PAYMENT_REVISION_CONFLICT") : unavailable();
            case FAILED_PRECONDITION -> "INVALID_PAYMENT_STATE".equals(exception.getStatus().getDescription())
                    ? new SigningProblem(409, "PAYMENT_AUTHORIZATION_CONFLICT") : unavailable();
            default -> unavailable();
        };
    }

    private static SigningProblem invalidResponse() { return new SigningProblem(503, "INVALID_PAYMENT_RESPONSE"); }
    private static SigningProblem unavailable() { return new SigningProblem(503, "PAYMENT_SERVICE_UNAVAILABLE"); }
    @PreDestroy public void close() {
        if (reader != null) reader.shutdownNow();
        if (authorizer != null) authorizer.shutdownNow();
    }
}
