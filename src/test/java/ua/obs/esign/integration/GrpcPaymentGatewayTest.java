package ua.obs.esign.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.NettyServerBuilder;
import io.grpc.stub.StreamObserver;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import ua.obs.esign.domain.SigningActor;
import ua.obs.esign.domain.SigningProblem;
import ua.obs.esign.integration.paymentwire.*;

class GrpcPaymentGatewayTest {
    private static final UUID CLIENT = UUID.fromString("01991df1-1000-7000-8000-000000000003");
    private static final UUID PAYMENT = UUID.fromString("01991df1-1000-7000-8000-000000000005");
    private static final String HASH = "a".repeat(64);
    private final ExternalCalls calls = new ExternalCalls();
    private final AtomicReference<Payment> readResult = new AtomicReference<>(ready());
    private final AtomicReference<ReadPaymentRequest> readRequest = new AtomicReference<>();
    private final AtomicReference<AuthorizePaymentRequest> authorizeRequest = new AtomicReference<>();
    private final AtomicReference<Payment> authorizeOverride = new AtomicReference<>();
    private final AtomicReference<io.grpc.Status> authorizeFailure = new AtomicReference<>();
    private Server readerServer;
    private Server authorizerServer;
    private ManagedChannel reader;
    private ManagedChannel authorizer;
    private GrpcPaymentGateway gateway;

    private void start() throws Exception {
        readerServer = NettyServerBuilder.forPort(0).addService(new PaymentServiceGrpc.PaymentServiceImplBase() {
            @Override public void readPayment(ReadPaymentRequest request, StreamObserver<Payment> observer) {
                readRequest.set(request); observer.onNext(readResult.get()); observer.onCompleted();
            }
        }).addService(new PaymentStandingOrderServiceGrpc.PaymentStandingOrderServiceImplBase() {
            @Override public void readStandingOrder(ReadStandingOrderRequest request, StreamObserver<StandingOrder> observer) { observer.onNext(order.get()); observer.onCompleted(); }
        }).build().start();
        authorizerServer = NettyServerBuilder.forPort(0).addService(new PaymentStandingOrderServiceGrpc.PaymentStandingOrderServiceImplBase() {
            @Override public void authorizeStandingOrder(AuthorizeStandingOrderRequest request, StreamObserver<StandingOrder> observer) {
                observer.onNext(order.get().toBuilder().setState(StandingOrderState.STANDING_ORDER_STATE_AUTHORIZED).setRevision(request.getExpectedRevision() + 1).setAuthorizationReference(request.getAuthorizationReference()).build()); observer.onCompleted();
            }
        }).addService(new PaymentServiceGrpc.PaymentServiceImplBase() {
            @Override public void authorizePayment(AuthorizePaymentRequest request, StreamObserver<Payment> observer) {
                authorizeRequest.set(request);
                if (authorizeFailure.get()!=null) { observer.onError(authorizeFailure.get().asRuntimeException()); return; }
                var result = authorizeOverride.get();
                if (result == null) result = ready().toBuilder().setState(PaymentState.PAYMENT_STATE_AUTHORIZED)
                        .setRevision(request.getExpectedRevision() + 1).setAuthorizationReference(request.getAuthorizationReference()).build();
                observer.onNext(result); observer.onCompleted();
            }
        }).build().start();
        reader = NettyChannelBuilder.forAddress("localhost", readerServer.getPort()).usePlaintext().build();
        authorizer = NettyChannelBuilder.forAddress("localhost", authorizerServer.getPort()).usePlaintext().build();
        gateway = new GrpcPaymentGateway(reader, authorizer, calls, 1500);
    }

    @AfterEach void close() {
        if (gateway != null) gateway.close();
        if (reader != null) reader.shutdownNow();
        if (authorizer != null) authorizer.shutdownNow();
        if (readerServer != null) readerServer.shutdownNow();
        if (authorizerServer != null) authorizerServer.shutdownNow();
        calls.close();
    }

    private final AtomicReference<StandingOrder> order = new AtomicReference<>(StandingOrder.newBuilder().setId(PAYMENT.toString()).setClientId(CLIENT.toString()).setRevision(2).setContentHash(HASH)
            .setState(StandingOrderState.STANDING_ORDER_STATE_READY).setData(StandingOrderData.newBuilder().setSchedule(StandingOrderSchedule.newBuilder().setCadence(Cadence.CADENCE_MONTHLY).setInterval(1).setEndDate("2027-12-31"))).build());
    @Test void standingOrderIsReadForSigningOnlyWhenReadyAndAuthorizedOnce() throws Exception {
        start();
        var prepared = gateway.readStandingOrder(actor(), PAYMENT);
        assertThat(prepared.displayJson()).contains("CADENCE_MONTHLY", "2027-12-31"); assertThat(prepared.revision()).isEqualTo(2);
        gateway.authorizeStandingOrder(CLIENT, PAYMENT, 2, HASH, "esign:1");
        order.set(order.get().toBuilder().setState(StandingOrderState.STANDING_ORDER_STATE_ACTIVE).build());
        assertThatThrownBy(() -> gateway.readStandingOrder(actor(), PAYMENT)).hasMessage("PAYMENT_NOT_READY");
        order.set(order.get().toBuilder().setClientId(PAYMENT.toString()).build());
        assertThatThrownBy(() -> gateway.readStandingOrder(actor(), PAYMENT)).hasMessage("INVALID_PAYMENT_RESPONSE");
    }

    @Test void bindsAuthoritativeReadyPaymentAndUsesSeparateAuthorizationChannel() throws Exception {
        start();
        var prepared = gateway.read(actor(), PAYMENT);
        assertThat(prepared.clientId()).isEqualTo(CLIENT);
        assertThat(prepared.revision()).isEqualTo(7);
        assertThat(prepared.contentHash()).isEqualTo(HASH);
        assertThat(prepared.displayJson()).contains("purpose", "Invoice 42");
        assertThat(readRequest.get().getCorporateContextToken()).isEqualTo("token");
        gateway.authorize(CLIENT, PAYMENT, 7, HASH, "esign-request-id", "authorize-1");
        assertThat(authorizeRequest.get().getClientId()).isEqualTo(CLIENT.toString());
        assertThat(authorizeRequest.get().getPaymentId()).isEqualTo(PAYMENT.toString());
        assertThat(authorizeRequest.get().getExpectedRevision()).isEqualTo(7);
        assertThat(authorizeRequest.get().getContentHash()).isEqualTo(HASH);
        assertThat(authorizeRequest.get().getAuthorizationReference()).isEqualTo("esign-request-id");
    }

    @Test void rejectsForeignPaymentAndInvalidAuthoritativeState() throws Exception {
        start();
        readResult.set(ready().toBuilder().setClientId(PAYMENT.toString()).build());
        assertProblem(() -> gateway.read(actor(), PAYMENT), "INVALID_PAYMENT_RESPONSE");
        readResult.set(ready().toBuilder().setState(PaymentState.PAYMENT_STATE_DRAFT).build());
        assertProblem(() -> gateway.read(actor(), PAYMENT), "PAYMENT_NOT_READY");
        readResult.set(ready().toBuilder().setContentHash("not-a-hash").build());
        assertProblem(() -> gateway.read(actor(), PAYMENT), "INVALID_PAYMENT_RESPONSE");
    }

    @Test void paymentPayloadPreservesDomesticVatPriorityAndRegulatoryDetails() throws Exception {
        start();
        var data = ready().getData().toBuilder()
                .setDomestic(DomesticDetails.newBuilder()
                        .setCategory(PaymentCategory.PAYMENT_CATEGORY_COUNTERPARTY)
                        .setTransferPriority(TransferPriority.TRANSFER_PRIORITY_URGENT)
                        .setCurrencyCode("980").setVatIncluded(false).setVatRatePercent(0).setVatAmountMinor(0))
                .setRegulatory(RegulatoryDetails.newBuilder().setPurposeDetails(PurposeDetails.newBuilder()
                        .setPrimaryDocumentNumber("INV-42").setPrimaryDocumentDate("2026-10-11"))).build();
        readResult.set(ready().toBuilder().setData(data).build());
        var prepared = gateway.read(actor(), PAYMENT);
        var decoded = PaymentData.newBuilder();
        com.google.protobuf.util.JsonFormat.parser().merge(prepared.displayJson(), decoded);
        assertThat(decoded.build()).isEqualTo(data);
        assertThat(decoded.getDomestic().hasVatIncluded()).isTrue();
        assertThat(decoded.getDomestic().getVatIncluded()).isFalse();
        assertThat(prepared.contentHash()).isEqualTo(HASH);
    }

    @Test void cannotAcceptAuthorizationForDifferentContentOrReference() throws Exception {
        start();
        authorizeOverride.set(ready().toBuilder().setState(PaymentState.PAYMENT_STATE_AUTHORIZED).setRevision(8)
                .setAuthorizationReference("different-reference").build());
        assertProblem(() -> gateway.authorize(CLIENT, PAYMENT, 7, HASH, "reference", "authorize-1"), "INVALID_PAYMENT_RESPONSE");
        authorizeOverride.set(ready().toBuilder().setState(PaymentState.PAYMENT_STATE_AUTHORIZED).setRevision(8)
                .setContentHash("b".repeat(64)).setAuthorizationReference("reference").build());
        assertProblem(() -> gateway.authorize(CLIENT, PAYMENT, 7, HASH, "reference", "authorize-1"), "INVALID_PAYMENT_RESPONSE");
    }
    @Test void distinguishesDefiniteStateConflictFromRetryableDatabaseConflict() throws Exception {
        start();
        authorizeFailure.set(io.grpc.Status.ABORTED.withDescription("PERSISTENCE_CONFLICT"));
        assertProblem(()->gateway.authorize(CLIENT,PAYMENT,7,HASH,"reference","key"),"PAYMENT_SERVICE_UNAVAILABLE");
        authorizeFailure.set(io.grpc.Status.ABORTED);
        assertProblem(()->gateway.authorize(CLIENT,PAYMENT,7,HASH,"reference","key"),"PAYMENT_SERVICE_UNAVAILABLE");
        authorizeFailure.set(io.grpc.Status.ABORTED.withDescription("REVISION_CONFLICT"));
        assertProblem(()->gateway.authorize(CLIENT,PAYMENT,7,HASH,"reference","key"),"PAYMENT_REVISION_CONFLICT");
        authorizeFailure.set(io.grpc.Status.FAILED_PRECONDITION.withDescription("INVALID_PAYMENT_STATE"));
        assertProblem(()->gateway.authorize(CLIENT,PAYMENT,7,HASH,"reference","key"),"PAYMENT_AUTHORIZATION_CONFLICT");
    }

    private static SigningActor actor() { return new SigningActor(CLIENT, CLIENT, CLIENT, "token", "rest"); }
    private static Payment ready() {
        return Payment.newBuilder().setId(PAYMENT.toString()).setClientId(CLIENT.toString()).setRevision(7)
                .setState(PaymentState.PAYMENT_STATE_READY).setContentHash(HASH)
                .setData(PaymentData.newBuilder().setType(PaymentType.PAYMENT_TYPE_DOMESTIC).setPurpose("Invoice 42")).build();
    }
    private static void assertProblem(Runnable operation, String code) {
        assertThatThrownBy(operation::run).isInstanceOfSatisfying(SigningProblem.class,
                problem -> assertThat(problem.code()).isEqualTo(code));
    }
}
