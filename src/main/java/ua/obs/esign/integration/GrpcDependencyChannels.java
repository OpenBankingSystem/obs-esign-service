package ua.obs.esign.integration;

import io.grpc.ManagedChannel;
import io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.NettyChannelBuilder;
import java.io.File;

final class GrpcDependencyChannels {
    private GrpcDependencyChannels() {}

    static ManagedChannel create(String address, String certificate, String privateKey, String ca, int maxMessageBytes) {
        if (!present(address)) return null;
        if (!present(certificate) || !present(privateKey) || !present(ca))
            throw new IllegalArgumentException("Configured gRPC dependencies require certificate, private key and CA");
        try {
            var tls = GrpcSslContexts.forClient().trustManager(new File(ca))
                    .keyManager(new File(certificate), new File(privateKey)).build();
            return NettyChannelBuilder.forTarget(address).sslContext(tls).maxInboundMessageSize(maxMessageBytes).build();
        } catch (Exception exception) {
            throw new IllegalStateException("Invalid dependency TLS configuration", exception);
        }
    }

    static boolean present(String value) { return value != null && !value.isBlank(); }
}
