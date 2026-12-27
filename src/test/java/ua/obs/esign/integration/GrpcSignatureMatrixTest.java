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
import ua.obs.esign.integration.matrixwire.*;

class GrpcSignatureMatrixTest {
    private static final UUID CLIENT = UUID.fromString("01991df1-1000-7000-8000-000000000003");
    private static final UUID PAYMENT = UUID.fromString("01991df1-1000-7000-8000-000000000005");
    private static final UUID USER = UUID.fromString("01991df1-1000-7000-8000-000000000001");
    private static final UUID SESSION = UUID.fromString("01991df1-1000-7000-8000-000000000009");
    private static final UUID GROUP = UUID.fromString("00000000-0000-4000-8000-000000000001");
    private static final String HASH = "a".repeat(64);
    private final ExternalCalls calls = new ExternalCalls();
    private final AtomicReference<StartSessionRequest> started = new AtomicReference<>();
    private final AtomicReference<RecordSignatureRequest> recorded = new AtomicReference<>();
    private Status failure;
    private SigningSession reply = session();
    private Server server;
    private ManagedChannel channel;
    private GrpcSignatureMatrix matrix;

    @BeforeEach void start() throws Exception {
        server = NettyServerBuilder.forPort(0).addService(new SignatureMatrixServiceGrpc.SignatureMatrixServiceImplBase() {
            @Override public void startSession(StartSessionRequest request, StreamObserver<SigningSession> observer) { started.set(request); answer(observer); }
            @Override public void recordSignature(RecordSignatureRequest request, StreamObserver<SigningSession> observer) { recorded.set(request); answer(observer); }
        }).build().start();
        channel = NettyChannelBuilder.forAddress("localhost", server.getPort()).usePlaintext().build();
        matrix = new GrpcSignatureMatrix(channel, calls, 1500);
    }
    @AfterEach void stop() { matrix.close(); server.shutdownNow(); calls.close(); }
    private void answer(StreamObserver<SigningSession> observer) {
        if (failure != null) { observer.onError(failure.asRuntimeException()); return; }
        observer.onNext(reply); observer.onCompleted();
    }
    private static SigningSession session() {
        return SigningSession.newBuilder().setId(SESSION.toString()).setClientId(CLIENT.toString()).setResourceType("PAYMENT")
                .setResourceId(PAYMENT.toString()).setResourceRevision(2).setContentHash(HASH).setMatrixRevision(3).setState("OPEN")
                .setExpiresAt(com.google.protobuf.Timestamp.newBuilder().setSeconds(2_000_000_000L))
                .setDefinition(MatrixDefinition.newBuilder().addGroups(SignatureGroup.newBuilder().setId(GROUP.toString()).setName("G").addMembers(USER.toString())))
                .addGroups(GroupProgress.newBuilder().setGroupId(GROUP.toString()).setRequiredSignatures(1).setAvailable(true).addRemainingMembers(USER.toString())).build();
    }

    @Test void startsWithCurrentMatrixAndRejectsAnotherResource() {
        var result = matrix.start(CLIENT, "PAYMENT", PAYMENT, 2, HASH, Instant.ofEpochSecond(2_000_000_000L));
        assertThat(started.get().getExpectedMatrixRevision()).isZero();
        assertThat(result.matrixRevision()).isEqualTo(3); assertThat(result.groups().getFirst().remainingMembers()).containsExactly(USER);
        reply = session().toBuilder().setContentHash("b".repeat(64)).build();
        assertThatThrownBy(() -> matrix.start(CLIENT, "PAYMENT", PAYMENT, 2, HASH, Instant.now())).hasMessage("INVALID_SIGNATURE_MATRIX_RESPONSE");
    }
    @Test void onlyKnownRefusalsAreFinal() {
        var evidence = new SignatureMatrix.Evidence(CLIENT, SESSION, GROUP, USER, "esign:1", HASH, Instant.now(), null);
        matrix.record(evidence);
        assertThat(recorded.get().getIdempotencyKey()).isEqualTo("esign:1"); assertThat(recorded.get().getOtpVerificationId()).isEmpty();
        refused(evidence, Status.ABORTED.withDescription("GROUP_COMPLETED"), 409, "SIGNATURE_GROUP_NOT_AVAILABLE");
        refused(evidence, Status.PERMISSION_DENIED.withDescription("SIGNER_NOT_IN_GROUP"), 403, "NOT_A_REQUIRED_SIGNER");
        refused(evidence, Status.PERMISSION_DENIED.withDescription("WORKLOAD_ACCESS_REJECTED"), 503, "SIGNATURE_MATRIX_UNAVAILABLE");
        refused(evidence, Status.ABORTED.withDescription("PERSISTENCE_CONFLICT"), 503, "SIGNATURE_MATRIX_UNAVAILABLE");
        refused(evidence, Status.DEADLINE_EXCEEDED, 503, "SIGNATURE_MATRIX_UNAVAILABLE");
    }
    @Test void missingAddressFailsClosed() {
        assertThatThrownBy(() -> new GrpcSignatureMatrix((ManagedChannel) null, calls, 1500).read(CLIENT, SESSION)).hasMessage("SIGNATURE_MATRIX_UNAVAILABLE");
    }
    private void refused(SignatureMatrix.Evidence evidence, Status status, int http, String code) {
        failure = status;
        assertThatThrownBy(() -> matrix.record(evidence)).isInstanceOfSatisfying(SigningProblem.class,
                p -> { assertThat(p.httpStatus()).isEqualTo(http); assertThat(p.code()).isEqualTo(code); });
    }
}
