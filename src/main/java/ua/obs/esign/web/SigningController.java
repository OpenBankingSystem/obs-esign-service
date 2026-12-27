package ua.obs.esign.web;

import java.util.List;
import java.util.UUID;
import org.springframework.web.bind.annotation.*;
import ua.obs.esign.application.KeyRegistry;
import ua.obs.esign.application.SigningOperations;
import ua.obs.esign.domain.*;
import ua.obs.esign.integration.security.CurrentUser;

@RestController
@RequestMapping("/api/v1/esign")
public class SigningController {
    private final SigningOperations operations;
    private final KeyRegistry keys;
    private final ProviderPolicy policy;
    private final TestSigningPolicy testSigning;
    public SigningController(SigningOperations operations,KeyRegistry keys,ProviderPolicy policy,TestSigningPolicy testSigning) { this.operations=operations; this.keys=keys; this.policy=policy; this.testSigning=testSigning; }
    public record Capabilities(Provider provider,boolean serverSigning,boolean signatureVerification,
                               boolean uiSigningImplemented,Provider verificationProvider,boolean testSigning) {}
    @GetMapping("/capabilities") public Capabilities capabilities() {
        return new Capabilities(policy.provider(),policy.provider()==Provider.CIPHER,true,policy.provider()==Provider.IIT,Provider.CIPHER,testSigning.enabled());
    }
    public record CertificateSubmission(String certificateBase64) {}
    @ua.obs.esign.audit.AuditAttempt(action="SIGNING_KEY_SUBMITTED",operation="CREATE",resourceType="SIGNING_KEY")
    @PostMapping("/keys") public KeyView submit(@CurrentUser SigningActor actor,@RequestBody CertificateSubmission body) {
        return keys.submit(actor,body.certificateBase64());
    }
    @GetMapping("/keys") public List<KeyView> list(@CurrentUser SigningActor actor,@RequestParam(defaultValue="0") int page,@RequestParam(defaultValue="50") int size) { return keys.list(actor,page,size); }
    @GetMapping("/keys/{id}") public KeyView key(@CurrentUser SigningActor actor,@PathVariable String id) { return keys.get(actor,Inputs.uuid(id)); }
    public record KeyMutation(long expectedRevision,String reason) {}
    @ua.obs.esign.audit.AuditAttempt(action="SIGNING_KEY_CHANGED",operation="UPDATE",resourceType="SIGNING_KEY",resourceIndex=1)
    @PostMapping("/keys/{id}/{operation}") public KeyView mutate(@CurrentUser SigningActor actor,@PathVariable String id,@PathVariable String operation,@RequestBody KeyMutation body) {
        return keys.change(actor,Inputs.uuid(id),body.expectedRevision(),operation,body.reason());
    }
    @GetMapping("/keys/{id}/history") public List<KeyRegistry.Event> history(@CurrentUser SigningActor actor,@PathVariable String id,@RequestParam(defaultValue="0") int page,@RequestParam(defaultValue="50") int size) {
        return keys.history(actor,Inputs.uuid(id),page,size);
    }
    @ua.obs.esign.audit.AuditAttempt(action="SIGNING_REQUEST_REGISTERED",operation="CREATE",resourceType="SIGNING_REQUEST",resourceIndex=1)
    @PostMapping("/payments/{id}/requests") public SigningRequestView payment(@CurrentUser SigningActor actor,@PathVariable String id,@RequestHeader("Idempotency-Key") String key) {
        return operations.createPayment(actor,Inputs.uuid(id),key);
    }
    @ua.obs.esign.audit.AuditAttempt(action="SIGNING_REQUEST_REGISTERED",operation="CREATE",resourceType="SIGNING_REQUEST",resourceIndex=1)
    @PostMapping("/standing-orders/{id}/requests") public SigningRequestView standingOrder(@CurrentUser SigningActor actor,@PathVariable String id,@RequestHeader("Idempotency-Key") String key) {
        return operations.createStandingOrder(actor,Inputs.uuid(id),key);
    }
    @GetMapping("/requests/{id}") public SigningRequestView request(@CurrentUser SigningActor actor,@PathVariable String id) { return operations.get(actor,Inputs.uuid(id)); }
    /** The exact stored UTF-8 bytes; HTTP output formatting must never alter them. */
    @GetMapping(value="/requests/{id}/body",produces="application/json")
    public org.springframework.http.ResponseEntity<byte[]> body(@CurrentUser SigningActor actor,@PathVariable String id) {
        var request=operations.get(actor,Inputs.uuid(id));
        return org.springframework.http.ResponseEntity.ok()
                .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                .header("X-Signing-Hash",request.signingHash()).header("X-Test-Signing",String.valueOf(request.testSigning()))
                .body(java.util.Base64.getDecoder().decode(request.contentBase64()));
    }
    @PostMapping("/requests/{id}/test-signature")
    @ua.obs.esign.audit.AuditAttempt(action="TEST_APPROVAL_RECORDED",operation="SIGN",resourceType="SIGNING_REQUEST",resourceIndex=1)
    public SigningRequestView testSignature(@CurrentUser SigningActor actor,@PathVariable String id,@RequestHeader("Idempotency-Key") String key,@RequestBody(required=false) CodeSubmission body) {
        return operations.testSign(actor,Inputs.uuid(id),body==null?null:body.code(),key);
    }
    /** Required only for a signing group with otpRequired; another code needs a new Idempotency-Key. */
    public record CodeSubmission(String code) {
        @Override public String toString() { return "CodeSubmission[]"; }
    }
    public record SignatureSubmission(UUID keyId,String signatureBase64,String code) {
        @Override public String toString() { return "SignatureSubmission[keyId="+keyId+"]"; }
    }
    @ua.obs.esign.audit.AuditAttempt(action="SIGNATURE_VERIFIED",operation="SIGN",resourceType="SIGNING_REQUEST",resourceIndex=1)
    @PostMapping("/requests/{id}/signatures") public SigningRequestView verify(@CurrentUser SigningActor actor,@PathVariable String id,@RequestHeader("Idempotency-Key") String key,@RequestBody SignatureSubmission body) {
        return operations.addSignature(actor,Inputs.uuid(id),body.keyId(),body.signatureBase64(),body.code(),key);
    }
    public record SignCommand(UUID keyId,String containerBase64,String password,String code) {
        @Override public String toString() { return "SignCommand[keyId="+keyId+"]"; }
    }
    @ua.obs.esign.audit.AuditAttempt(action="SIGNATURE_VERIFIED",operation="SIGN",resourceType="SIGNING_REQUEST",resourceIndex=1)
    @PostMapping("/requests/{id}/sign") public SigningRequestView sign(@CurrentUser SigningActor actor,@PathVariable String id,@RequestHeader("Idempotency-Key") String key,@RequestBody SignCommand body) {
        return operations.sign(actor,Inputs.uuid(id),body.keyId(),body.containerBase64(),body.password(),body.code(),key);
    }
    @ua.obs.esign.audit.AuditAttempt(action="PAYMENT_AUTHORIZED",operation="SIGN",resourceType="SIGNING_REQUEST",resourceIndex=1)
    @PostMapping("/requests/{id}/authorize-payment") public SigningRequestView authorize(@CurrentUser SigningActor actor,@PathVariable String id) { return operations.authorize(actor,Inputs.uuid(id)); }
}
