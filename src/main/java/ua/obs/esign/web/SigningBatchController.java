package ua.obs.esign.web;

import java.util.List;
import java.util.UUID;
import org.springframework.web.bind.annotation.*;
import ua.obs.esign.application.SigningOperations;
import ua.obs.esign.domain.*;
import ua.obs.esign.integration.security.CurrentUser;

/** One user action for up to 50 payments. Every payment still gets its own request, signature and evidence. */
@RestController
@RequestMapping("/api/v1/esign/batch")
public class SigningBatchController {
    private final SigningOperations operations;
    public SigningBatchController(SigningOperations operations) { this.operations=operations; }
    public record Payments(List<UUID> paymentIds) {}
    public record Requests(List<UUID> requestIds) {}
    public record Approvals(List<UUID> requestIds,String code) {
        @Override public String toString() { return "Approvals[requestIds="+requestIds+"]"; }
    }
    public record Signatures(List<OfferedSignature> signatures,String code) {
        @Override public String toString() { return "Signatures[signatures="+signatures+"]"; }
    }
    public record Sign(List<UUID> requestIds,UUID keyId,String containerBase64,String password,String code) {
        @Override public String toString() { return "Sign[requestIds="+requestIds+", keyId="+keyId+"]"; }
    }
    @ua.obs.esign.audit.AuditAttempt(action="SIGNING_REQUEST_REGISTERED",operation="CREATE",resourceType="SIGNING_REQUEST")
    @PostMapping("/requests") public List<SigningBatchItem> open(@CurrentUser SigningActor actor,@RequestHeader("Idempotency-Key") String key,@RequestBody Payments body) {
        return operations.createPayments(actor,body.paymentIds(),key);
    }
    @ua.obs.esign.audit.AuditAttempt(action="SIGNATURE_VERIFIED",operation="SIGN",resourceType="SIGNING_REQUEST")
    @PostMapping("/signatures") public List<SigningBatchItem> verify(@CurrentUser SigningActor actor,@RequestHeader("Idempotency-Key") String key,@RequestBody Signatures body) {
        return operations.addSignatures(actor,body.signatures(),body.code(),key);
    }
    @ua.obs.esign.audit.AuditAttempt(action="SIGNATURE_VERIFIED",operation="SIGN",resourceType="SIGNING_REQUEST")
    @PostMapping("/sign") public List<SigningBatchItem> sign(@CurrentUser SigningActor actor,@RequestHeader("Idempotency-Key") String key,@RequestBody Sign body) {
        return operations.signAll(actor,body.requestIds(),body.keyId(),body.containerBase64(),body.password(),body.code(),key);
    }
    @ua.obs.esign.audit.AuditAttempt(action="TEST_APPROVAL_RECORDED",operation="SIGN",resourceType="SIGNING_REQUEST")
    @PostMapping("/test-signatures") public List<SigningBatchItem> test(@CurrentUser SigningActor actor,@RequestHeader("Idempotency-Key") String key,@RequestBody Approvals body) {
        return operations.testSignAll(actor,body.requestIds(),body.code(),key);
    }
    @ua.obs.esign.audit.AuditAttempt(action="PAYMENT_AUTHORIZED",operation="SIGN",resourceType="SIGNING_REQUEST")
    @PostMapping("/authorize-payments") public List<SigningBatchItem> authorize(@CurrentUser SigningActor actor,@RequestBody Requests body) {
        return operations.authorizeAll(actor,body.requestIds());
    }
}
