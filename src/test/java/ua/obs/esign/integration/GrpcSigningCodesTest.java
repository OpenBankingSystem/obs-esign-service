package ua.obs.esign.integration;

import static org.assertj.core.api.Assertions.*;

import io.grpc.*;
import io.grpc.netty.*;
import io.grpc.stub.StreamObserver;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.*;
import ua.obs.esign.domain.SigningProblem;
import ua.obs.esign.integration.mfawire.*;

class GrpcSigningCodesTest {
    private static final UUID ID = UUID.fromString("01991df1-1000-7000-8000-000000000003");
    private final ExternalCalls calls = new ExternalCalls();
    private final AtomicReference<ConfirmSigningRequest> received = new AtomicReference<>();
    private Object answer;
    private Server server;
    private GrpcSigningCodes codes;
    @BeforeEach void start() throws Exception {
        server = NettyServerBuilder.forPort(0).addService(new SigningConfirmationServiceGrpc.SigningConfirmationServiceImplBase() {
            @Override public void confirmSigning(ConfirmSigningRequest request, StreamObserver<ConfirmSigningResponse> observer) {
                received.set(request);
                if (answer instanceof Status status) observer.onError(status.asRuntimeException());
                else { observer.onNext((ConfirmSigningResponse) answer); observer.onCompleted(); }
            }
        }).build().start();
        codes = new GrpcSigningCodes(NettyChannelBuilder.forAddress("localhost", server.getPort()).usePlaintext().build(), calls, 2000);
    }
    @AfterEach void stop() { codes.close(); server.shutdownNow(); calls.close(); }
    private String confirm() { return codes.confirm(new SigningCodes.Confirmation(ID, ID, ID, ID, "a".repeat(64), Instant.ofEpochSecond(2_000_000_000L)), "123456", "key"); }

    @Test void returnsOnlyAConfirmedVerification() {
        answer = ConfirmSigningResponse.newBuilder().setOutcome(SigningConfirmationOutcome.SIGNING_CONFIRMATION_OUTCOME_CONFIRMED).setVerificationId(ID.toString()).build();
        assertThat(confirm()).isEqualTo(ID.toString());
        assertThat(received.get().getSigningPayloadHash()).isEqualTo("a".repeat(64)); assertThat(received.get().getCode()).isEqualTo("123456");
        refused(ConfirmSigningResponse.newBuilder().setOutcome(SigningConfirmationOutcome.SIGNING_CONFIRMATION_OUTCOME_INVALID_CODE).build(), 422, "SIGNATURE_CODE_INVALID");
        refused(ConfirmSigningResponse.newBuilder().setOutcome(SigningConfirmationOutcome.SIGNING_CONFIRMATION_OUTCOME_LOCKED).build(), 429, "SIGNATURE_CODE_LOCKED");
        refused(ConfirmSigningResponse.getDefaultInstance(), 503, "SIGNATURE_CODE_UNAVAILABLE");
        refused(Status.FAILED_PRECONDITION.withDescription("FACTOR_NOT_ENROLLED"), 409, "SIGNATURE_CODE_NOT_ENROLLED");
        refused(Status.FAILED_PRECONDITION.withDescription("SIGNING_SESSION_REFUSED"), 409, "SIGNATURE_GROUP_NOT_AVAILABLE");
        refused(Status.ALREADY_EXISTS, 409, "IDEMPOTENCY_CONFLICT");
        refused(Status.PERMISSION_DENIED, 503, "SIGNATURE_CODE_UNAVAILABLE");
    }
    private void refused(Object value, int http, String code) {
        answer = value;
        assertThatThrownBy(this::confirm).isInstanceOfSatisfying(SigningProblem.class, p -> { assertThat(p.httpStatus()).isEqualTo(http); assertThat(p.code()).isEqualTo(code); });
    }
}
