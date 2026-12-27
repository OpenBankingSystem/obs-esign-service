package ua.obs.esign.transport;

import io.grpc.Status;
import io.grpc.stub.StreamObserver;
import java.util.function.Supplier;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.dao.PessimisticLockingFailureException;
import org.springframework.stereotype.Service;
import ua.obs.esign.api.v1.*;
import ua.obs.esign.application.SigningOperations;
import ua.obs.esign.domain.DocumentRegistration;
import ua.obs.esign.domain.SigningActor;
import ua.obs.esign.domain.SigningProblem;
import ua.obs.esign.integration.SigningAccess;

@Service
public class SigningGrpcEndpoint extends EsignServiceGrpc.EsignServiceImplBase {
    private ua.obs.esign.audit.ServiceAudit auditEvents;
    @org.springframework.beans.factory.annotation.Autowired public void auditEvents(ua.obs.esign.audit.ServiceAudit auditEvents) { this.auditEvents=auditEvents; }

    private final SigningOperations operations;
    private final SigningAccess access;

    public SigningGrpcEndpoint(SigningOperations operations, SigningAccess access) {
        this.operations = operations; this.access = access;
    }

    @Override
    public void createPaymentSigningRequest(CreatePaymentSigningRequestRequest request, StreamObserver<SigningRequest> observer) {
        respondMutation(observer,"REQUEST_REGISTERED","CREATE", () -> SigningWireMapper.request(operations.createPayment(actor(request.getCorporateContextToken()),
                SigningWireMapper.uuid(request.getPaymentId()), request.getIdempotencyKey())));
    }

    @Override
    public void registerDocument(RegisterDocumentRequest request, StreamObserver<SigningRequest> observer) {
        respondMutation(observer,"REQUEST_REGISTERED","CREATE", () -> {
            if (!request.hasResourceRevision() || request.getResourceRevision() < 1) throw invalid();
            var registration=new DocumentRegistration(SigningWireMapper.uuid(request.getClientId()),
                    request.getResourceType(), request.getResourceId(), request.getResourceRevision(), request.getContentHash(),
                    request.getContent().toByteArray(), request.getDisplayJson(),
                    request.getRequiredSignersList().stream().map(SigningWireMapper::uuid).toList(),
                    SigningWireMapper.instant(request.hasExpiresAt(), request.getExpiresAt()), workload(), request.getIdempotencyKey());
            return SigningWireMapper.request(request.getUseSignatureMatrix()?operations.registerForMatrix(registration):operations.register(registration));
        });
    }

    @Override
    public void readSigningRequest(ReadSigningRequestRequest request, StreamObserver<SigningRequest> observer) {
        respond(observer, () -> SigningWireMapper.request(operations.get(actor(request.getCorporateContextToken()),
                SigningWireMapper.uuid(request.getRequestId()))));
    }

    @Override
    public void addSignature(AddSignatureRequest request, StreamObserver<SigningRequest> observer) {
        respondMutation(observer,"SIGNATURE_VERIFIED","SIGN", () -> SigningWireMapper.request(operations.addSignature(actor(request.getCorporateContextToken()),
                SigningWireMapper.uuid(request.getRequestId()), SigningWireMapper.uuid(request.getKeyId()),
                request.getSignatureBase64(), code(request.getConfirmationCode()), request.getIdempotencyKey())));
    }

    @Override
    public void sign(SignRequest request, StreamObserver<SigningRequest> observer) {
        respondMutation(observer,"SIGNATURE_VERIFIED","SIGN", () -> SigningWireMapper.request(operations.sign(actor(request.getCorporateContextToken()),
                SigningWireMapper.uuid(request.getRequestId()), SigningWireMapper.uuid(request.getKeyId()),
                request.getContainerBase64(), request.getPassword(), code(request.getConfirmationCode()), request.getIdempotencyKey())));
    }

    @Override
    public void authorizePaymentSigningRequest(AuthorizePaymentSigningRequestRequest request, StreamObserver<SigningRequest> observer) {
        respondMutation(observer,"PAYMENT_AUTHORIZED","SIGN", () -> SigningWireMapper.request(operations.authorize(actor(request.getCorporateContextToken()),
                SigningWireMapper.uuid(request.getRequestId()))));
    }

    @Override
    public void readAuthorization(ReadAuthorizationRequest request, StreamObserver<ua.obs.esign.api.v1.AuthorizationEvidence> observer) {
        respond(observer, () -> SigningWireMapper.evidence(operations.authorization(SigningWireMapper.uuid(request.getClientId()),
                SigningWireMapper.uuid(request.getRequestId()))));
    }

    private SigningActor actor(String token) {
        var actor = access.authenticate(token, workload());
        if (actor == null) throw new SigningProblem(503, "INVALID_ACCESS_CONTEXT");
        if (auditEvents.active()) auditEvents.enrich(auditEvents.identity(actor));
        return actor;
    }

    private static String workload() {
        String caller = SigningWorkloadGuard.IDENTITY.get();
        if (caller == null) throw new SigningProblem(401, "WORKLOAD_AUTHENTICATION_REQUIRED");
        return caller;
    }

    private static <T> void respond(StreamObserver<T> observer, Supplier<T> operation) {
        try {
            workload();
            observer.onNext(operation.get()); observer.onCompleted();
        } catch (SigningProblem problem) {
            Status status = switch (problem.httpStatus()) {
                case 400 -> Status.INVALID_ARGUMENT;
                case 401 -> Status.UNAUTHENTICATED;
                case 403 -> Status.PERMISSION_DENIED;
                case 404 -> Status.NOT_FOUND;
                case 409 -> Status.ABORTED;
                case 410, 412, 422 -> Status.FAILED_PRECONDITION;
                case 429 -> Status.RESOURCE_EXHAUSTED;
                case 501 -> Status.UNIMPLEMENTED;
                case 502, 503, 504 -> Status.UNAVAILABLE;
                default -> Status.INTERNAL;
            };
            observer.onError(status.withDescription(status == Status.INTERNAL ? "INTERNAL_ERROR" : problem.code()).asRuntimeException());
        } catch (DataIntegrityViolationException | OptimisticLockingFailureException | PessimisticLockingFailureException exception) {
            observer.onError(Status.ABORTED.withDescription("PERSISTENCE_CONFLICT").asRuntimeException());
        } catch (DataAccessException exception) {
            observer.onError(Status.UNAVAILABLE.withDescription("PERSISTENCE_UNAVAILABLE").asRuntimeException());
        } catch (RuntimeException exception) {
            observer.onError(Status.INTERNAL.withDescription("INTERNAL_ERROR").asRuntimeException());
        }
    }

    private static String code(String value) { return value.isEmpty() ? null : value; }
    private static SigningProblem invalid() { return new SigningProblem(400, "INVALID_REQUEST"); }

    private <T> void respondMutation(StreamObserver<T> observer,String action,String operation,Supplier<T> supplier) {
        boolean ownScope=!auditEvents.active();
        if (ownScope) auditEvents.enter(auditEvents.context());
        try {
            respond(observer,() -> {
                try { return supplier.get(); }
                catch(RuntimeException rejected) { auditEvents.transportFailure(action,operation,rejected); throw rejected; }
            });
        } finally { if (ownScope) auditEvents.exit(); }
    }
}
