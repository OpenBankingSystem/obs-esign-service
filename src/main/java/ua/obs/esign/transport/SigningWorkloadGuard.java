package ua.obs.esign.transport;

import io.grpc.Context;
import io.grpc.Contexts;
import io.grpc.Grpc;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;
import java.security.cert.X509Certificate;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.core.annotation.Order;
import org.springframework.grpc.server.GlobalServerInterceptor;
import org.springframework.stereotype.Component;

/** RPC scope comes from the verified workload certificate, never request metadata. */
@Component
@GlobalServerInterceptor
@Order(-100)
public final class SigningWorkloadGuard implements ServerInterceptor {
    public static final Context.Key<String> IDENTITY = Context.key("esign-workload-identity");
    private static final String SERVICE = "obs.esign.v1.EsignService/";
    private final WorkloadPermissions permissions;
    private final ua.obs.esign.audit.ServiceAudit auditEvents;

    public SigningWorkloadGuard(WorkloadPermissions permissions, ua.obs.esign.audit.ServiceAudit auditEvents) { this.auditEvents=auditEvents; this.permissions = permissions; }

    @Override
    public <Q, A> ServerCall.Listener<Q> interceptCall(ServerCall<Q, A> call, Metadata metadata,
                                                     ServerCallHandler<Q, A> next) {
        String identity = verifiedPeer(call);
        Status denial = identity == null ? Status.UNAUTHENTICATED
                : (!allowed(identity, call.getMethodDescriptor().getFullMethodName()) ? Status.PERMISSION_DENIED : null);
        if (denial != null) {
            var action=mutation(call.getMethodDescriptor().getFullMethodName());
            if (action!=null) auditEvents.denied(identity==null?ua.obs.esign.audit.AuditContext.anonymous("API"):ua.obs.esign.audit.AuditContext.workload(identity),action[0],action[1],identity==null?"WORKLOAD_AUTHENTICATION_REQUIRED":"WORKLOAD_ACCESS_DENIED");
            call.close(denial.withDescription("WORKLOAD_ACCESS_REJECTED"), new Metadata());
            return new ServerCall.Listener<>() {};
        }
        return Contexts.interceptCall(Context.current().withValue(IDENTITY, identity), call, metadata, next);
    }

    boolean allowed(String identity, String method) {
        Set<String> callers = switch (method) {
            case SERVICE + "CreatePaymentSigningRequest", SERVICE + "ReadSigningRequest",
                    SERVICE + "AddSignature", SERVICE + "Sign", SERVICE + "AuthorizePaymentSigningRequest" -> permissions.delegatedCallers();
            case SERVICE + "RegisterDocument" -> permissions.documentOwners();
            case SERVICE + "ReadAuthorization" -> permissions.evidenceReaders();
            default -> Set.of();
        };
        return identity != null && callers.contains(identity);
    }

    static String verifiedPeer(ServerCall<?, ?> call) {
        try {
            var tls = call.getAttributes().get(Grpc.TRANSPORT_ATTR_SSL_SESSION);
            if (tls == null) return null;
            var certificates = tls.getPeerCertificates();
            if (certificates.length == 0 || !(certificates[0] instanceof X509Certificate certificate)) return null;
            certificate.checkValidity();
            var alternatives = certificate.getSubjectAlternativeNames();
            if (alternatives == null) return null;
            var identities = new TreeSet<String>();
            for (var entry : alternatives) {
                if (entry.size() == 2 && Integer.valueOf(6).equals(entry.getFirst()) && entry.get(1) instanceof String value
                        && WorkloadPermissions.validIdentity(value)) identities.add(value);
            }
            return identities.size() == 1 ? identities.first() : null;
        } catch (Exception exception) { return null; }
    }

    private static String[] mutation(String fullMethod) {
        String method=fullMethod.substring(fullMethod.lastIndexOf('/')+1);
        return switch(method) {
            case "CreatePaymentSigningRequest" -> new String[]{"REQUEST_REGISTERED","CREATE"};
            case "RegisterDocument" -> new String[]{"REQUEST_REGISTERED","CREATE"};
            case "AddSignature" -> new String[]{"SIGNATURE_VERIFIED","SIGN"};
            case "Sign" -> new String[]{"SIGNATURE_VERIFIED","SIGN"};
            case "AuthorizePaymentSigningRequest" -> new String[]{"PAYMENT_AUTHORIZED","SIGN"};
            default -> null;
        };
    }
}
