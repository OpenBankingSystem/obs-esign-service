package ua.obs.esign.transport;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.NettyServerBuilder;
import io.grpc.stub.MetadataUtils;
import io.grpc.stub.StreamObserver;
import io.netty.handler.ssl.ClientAuth;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import ua.obs.esign.api.v1.*;
import ua.obs.esign.testsupport.TlsTestMaterial;

class SigningWorkloadGuardTest {
    private static final String DELEGATED = "spiffe://obs.test/esign-delegated";
    private static final String OWNER = "spiffe://obs.test/document-owner";
    private static final String READER = "spiffe://obs.test/evidence-reader";

    @Test void realMtlsEnforcesRpcRolesAndIgnoresSpoofedMetadata() throws Exception {
        try (var tls = new TlsTestMaterial()) {
            var serverLeaf = tls.leaf("server", "spiffe://obs.test/esign-service");
            var guard = new SigningWorkloadGuard(new WorkloadPermissions(Set.of(DELEGATED), Set.of(OWNER), Set.of(READER)), org.mockito.Mockito.mock(ua.obs.esign.audit.ServiceAudit.class));
            var server = NettyServerBuilder.forPort(0).sslContext(GrpcSslContexts.forServer(serverLeaf.certificate().toFile(), serverLeaf.key().toFile())
                    .trustManager(tls.authority.toFile()).clientAuth(ClientAuth.REQUIRE).build())
                    .intercept(guard).addService(new EsignServiceGrpc.EsignServiceImplBase() {
                        @Override public void readSigningRequest(ReadSigningRequestRequest request, StreamObserver<SigningRequest> observer) {
                            observer.onNext(SigningRequest.newBuilder().setState(SigningWorkloadGuard.IDENTITY.get()).build()); observer.onCompleted();
                        }
                        @Override public void registerDocument(RegisterDocumentRequest request, StreamObserver<SigningRequest> observer) {
                            observer.onNext(SigningRequest.newBuilder().setState(SigningWorkloadGuard.IDENTITY.get()).build()); observer.onCompleted();
                        }
                        @Override public void readAuthorization(ReadAuthorizationRequest request, StreamObserver<AuthorizationEvidence> observer) {
                            observer.onNext(AuthorizationEvidence.newBuilder().setState(SigningWorkloadGuard.IDENTITY.get()).build()); observer.onCompleted();
                        }
                    }).build().start();
            List<ManagedChannel> channels = new ArrayList<>();
            try {
                var delegated = channel(tls, tls.leaf("delegated", DELEGATED), server, channels);
                var owner = channel(tls, tls.leaf("owner", OWNER), server, channels);
                var reader = channel(tls, tls.leaf("reader", READER), server, channels);
                assertThat(EsignServiceGrpc.newBlockingStub(delegated).withDeadlineAfter(3, TimeUnit.SECONDS)
                        .readSigningRequest(ReadSigningRequestRequest.getDefaultInstance()).getState()).isEqualTo(DELEGATED);
                assertThat(EsignServiceGrpc.newBlockingStub(owner).withDeadlineAfter(3, TimeUnit.SECONDS)
                        .registerDocument(RegisterDocumentRequest.getDefaultInstance()).getState()).isEqualTo(OWNER);
                assertThat(EsignServiceGrpc.newBlockingStub(reader).withDeadlineAfter(3, TimeUnit.SECONDS)
                        .readAuthorization(ReadAuthorizationRequest.getDefaultInstance()).getState()).isEqualTo(READER);

                var spoofed = new Metadata();
                spoofed.put(Metadata.Key.of("x-workload-identity", Metadata.ASCII_STRING_MARSHALLER), OWNER);
                var caller = EsignServiceGrpc.newBlockingStub(delegated).withInterceptors(MetadataUtils.newAttachHeadersInterceptor(spoofed))
                        .withDeadlineAfter(3, TimeUnit.SECONDS);
                assertStatus(() -> caller.registerDocument(RegisterDocumentRequest.getDefaultInstance()), Status.Code.PERMISSION_DENIED);
                assertStatus(() -> caller.readAuthorization(ReadAuthorizationRequest.getDefaultInstance()), Status.Code.PERMISSION_DENIED);

                var ambiguous = channel(tls, tls.leaf("ambiguous", DELEGATED, OWNER), server, channels);
                assertStatus(() -> EsignServiceGrpc.newBlockingStub(ambiguous).withDeadlineAfter(3, TimeUnit.SECONDS)
                        .readSigningRequest(ReadSigningRequestRequest.getDefaultInstance()), Status.Code.UNAUTHENTICATED);
                var unknown = channel(tls, tls.leaf("unknown", "spiffe://obs.test/unknown"), server, channels);
                assertStatus(() -> EsignServiceGrpc.newBlockingStub(unknown).withDeadlineAfter(3, TimeUnit.SECONDS)
                        .readSigningRequest(ReadSigningRequestRequest.getDefaultInstance()), Status.Code.PERMISSION_DENIED);
                var noCertificate = channel(tls, null, server, channels);
                assertThatThrownBy(() -> EsignServiceGrpc.newBlockingStub(noCertificate).withDeadlineAfter(3, TimeUnit.SECONDS)
                        .readSigningRequest(ReadSigningRequestRequest.getDefaultInstance())).isInstanceOf(StatusRuntimeException.class);
            } finally {
                for (var channel : channels) channel.shutdownNow();
                for (var channel : channels) channel.awaitTermination(5, TimeUnit.SECONDS);
                server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
            }
        }
    }

    @Test void rejectsOverlappingResponsibilitiesAndMalformedAllowlistIdentities() {
        assertThatThrownBy(() -> new WorkloadPermissions(Set.of(DELEGATED), Set.of(DELEGATED), Set.of()))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new WorkloadPermissions(Set.of("http://obs.test/delegated"), Set.of(), Set.of()))
                .isInstanceOf(IllegalArgumentException.class);
        var guard = new SigningWorkloadGuard(new WorkloadPermissions(Set.of(DELEGATED), Set.of(), Set.of()), org.mockito.Mockito.mock(ua.obs.esign.audit.ServiceAudit.class));
        assertThat(guard.allowed(DELEGATED, "obs.esign.v1.EsignService/Unknown")).isFalse();
    }

    private static ManagedChannel channel(TlsTestMaterial tls, TlsTestMaterial.Leaf leaf, Server server,
                                          List<ManagedChannel> channels) throws Exception {
        var ssl = GrpcSslContexts.forClient().trustManager(tls.authority.toFile());
        if (leaf != null) ssl.keyManager(leaf.certificate().toFile(), leaf.key().toFile());
        var channel = NettyChannelBuilder.forAddress("localhost", server.getPort()).sslContext(ssl.build()).build();
        channels.add(channel); return channel;
    }

    private static void assertStatus(Runnable operation, Status.Code status) {
        assertThatThrownBy(operation::run).isInstanceOfSatisfying(StatusRuntimeException.class,
                exception -> assertThat(exception.getStatus().getCode()).isEqualTo(status));
    }
}
