package ua.obs.esign.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import com.google.protobuf.Timestamp;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.NettyServerBuilder;
import io.grpc.stub.StreamObserver;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import ua.obs.esign.domain.SigningActor;
import ua.obs.esign.domain.SigningProblem;
import ua.obs.esign.integration.accesswire.*;
import ua.obs.esign.integration.authwire.*;

class GrpcSigningAccessTest {
    private static final UUID USER = UUID.fromString("01991df1-1000-7000-8000-000000000001");
    private static final UUID PROFILE = UUID.fromString("01991df1-1000-7000-8000-000000000002");
    private static final UUID CLIENT = UUID.fromString("01991df1-1000-7000-8000-000000000003");
    private static final UUID SESSION = UUID.fromString("01991df1-1000-7000-8000-000000000004");
    private static final Instant NOW = Instant.parse("2026-10-08T10:00:00Z");
    private final ExternalCalls calls = new ExternalCalls();
    private final AtomicReference<ResolveAccessContextRequest> authRequest = new AtomicReference<>();
    private final AtomicReference<CheckProfilePermissionRequest> permissionRequest = new AtomicReference<>();
    private final AtomicReference<ResolveAccessContextResponse> context = new AtomicReference<>(context(NOW));
    private final AtomicReference<ResolveProfileAccessResponse> membership = new AtomicReference<>(membership(CLIENT, NOW));
    private final AtomicReference<CheckProfilePermissionResponse> permission = new AtomicReference<>(CheckProfilePermissionResponse
            .newBuilder().setAllowed(true).setEvaluatedAt(timestamp(NOW)).setPolicyRevision("1").build());
    private Server server;
    private ManagedChannel channel;
    private GrpcSigningAccess access;

    private void start() throws Exception {
        server = NettyServerBuilder.forPort(0).addService(new AccessContextServiceGrpc.AccessContextServiceImplBase() {
            @Override public void resolveAccessContext(ResolveAccessContextRequest request, StreamObserver<ResolveAccessContextResponse> observer) {
                authRequest.set(request);
                if (context.get() == null) { observer.onError(Status.UNAUTHENTICATED.asRuntimeException()); return; }
                observer.onNext(context.get()); observer.onCompleted();
            }
        }).addService(new CorporateProfileAccessServiceGrpc.CorporateProfileAccessServiceImplBase() {
            @Override public void resolveProfileAccess(ResolveProfileAccessRequest request, StreamObserver<ResolveProfileAccessResponse> observer) {
                observer.onNext(membership.get()); observer.onCompleted();
            }
            @Override public void checkProfilePermission(CheckProfilePermissionRequest request, StreamObserver<CheckProfilePermissionResponse> observer) {
                permissionRequest.set(request); observer.onNext(permission.get()); observer.onCompleted();
            }
        }).build().start();
        channel = NettyChannelBuilder.forAddress("localhost", server.getPort()).usePlaintext().build();
        access = new GrpcSigningAccess(channel, channel, calls, Clock.fixed(NOW, ZoneOffset.UTC), 1500);
    }

    @AfterEach void close() {
        if (access != null) access.close();
        if (channel != null) channel.shutdownNow();
        if (server != null) server.shutdownNow();
        calls.close();
    }

    @Test void resolvesAuthContextAndPassesExactResourceScopeToCurrentAccessPolicy() throws Exception {
        start();
        var actor = access.authenticate("corporate-token", "spiffe://obs/esign-client");
        assertThat(actor.userId()).isEqualTo(USER);
        assertThat(actor.profileId()).isEqualTo(PROFILE);
        assertThat(actor.clientId()).isEqualTo(CLIENT);
        assertThat(authRequest.get().getExpectedAudience()).isEqualTo("obs-corporate-api");
        access.require(actor, "PAYMENTS_APPROVE", "APPROVE", "PAYMENT", "payment-id");
        assertThat(permissionRequest.get().getLegalEntityId()).isEqualTo(CLIENT.toString());
        assertThat(permissionRequest.get().getFeatureCode()).isEqualTo("PAYMENTS_APPROVE");
        assertThat(permissionRequest.get().getResourceType()).isEqualTo("PAYMENT");
        assertThat(permissionRequest.get().getResourceId()).isEqualTo("payment-id");
    }

    @Test void rejectsStaleOrMalformedAuthContextAndInvalidToken() throws Exception {
        start();
        context.set(context(NOW.minusSeconds(31)));
        assertProblem(() -> access.authenticate("token", "rest"), 503, "INVALID_ACCESS_CONTEXT");
        context.set(context(NOW).toBuilder().setUserId("00000000-0000-4000-8000-000000000001").build());
        assertProblem(() -> access.authenticate("token", "rest"), 503, "INVALID_ACCESS_CONTEXT");
        assertProblem(() -> access.authenticate("token with spaces", "rest"), 401, "INVALID_ACCESS_TOKEN");
        context.set(null);
        assertProblem(() -> access.authenticate("token", "rest"), 401, "INVALID_ACCESS_TOKEN");
    }

    @Test void foreignMembershipAndMissingDecisionEvidenceCannotGrantPermission() throws Exception {
        start();
        SigningActor actor = access.authenticate("token", "rest");
        membership.set(membership(USER, NOW));
        assertProblem(() -> access.require(actor, "PAYMENTS_APPROVE", "APPROVE", "PAYMENT", "id"), 403, "ACCESS_DENIED");
        assertThat(permissionRequest.get()).isNull();
        membership.set(membership(CLIENT, NOW));
        permission.set(CheckProfilePermissionResponse.newBuilder().setAllowed(true).build());
        assertProblem(() -> access.require(actor, "PAYMENTS_APPROVE", "APPROVE", "PAYMENT", "id"), 503, "INVALID_ACCESS_DECISION");
        permission.set(CheckProfilePermissionResponse.newBuilder().setAllowed(false).build());
        assertProblem(() -> access.require(actor, "PAYMENTS_APPROVE", "APPROVE", "PAYMENT", "id"), 403, "ACCESS_DENIED");
    }

    private static ResolveAccessContextResponse context(Instant at) {
        return ResolveAccessContextResponse.newBuilder().setUserId(USER.toString()).setSessionId(SESSION.toString())
                .setProfileId(PROFILE.toString()).setLegalEntityId(CLIENT.toString()).setAssurancePolicy("BASE_MFA")
                .setEvaluatedAt(timestamp(at)).build();
    }
    private static ResolveProfileAccessResponse membership(UUID company, Instant at) {
        return ResolveProfileAccessResponse.newBuilder().setAllowed(true).setUserId(USER.toString()).setProfileId(PROFILE.toString())
                .setLegalEntityId(company.toString()).setPolicyRevision("1").setEvaluatedAt(timestamp(at)).build();
    }
    private static Timestamp timestamp(Instant value) {
        return Timestamp.newBuilder().setSeconds(value.getEpochSecond()).setNanos(value.getNano()).build();
    }
    private static void assertProblem(Runnable action, int status, String code) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(SigningProblem.class, problem -> {
            assertThat(problem.httpStatus()).isEqualTo(status); assertThat(problem.code()).isEqualTo(code);
        });
    }
}
