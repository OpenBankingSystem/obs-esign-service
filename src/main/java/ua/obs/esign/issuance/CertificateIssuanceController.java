package ua.obs.esign.issuance;

import jakarta.validation.Valid;
import org.springframework.http.CacheControl;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import ua.obs.esign.domain.SigningActor;
import ua.obs.esign.integration.security.CurrentUser;

import java.net.URI;
import java.util.Locale;
import java.util.UUID;

import static ua.obs.esign.issuance.IssuanceModels.*;

@RestController
@RequestMapping("/api/v1/esign/certificates")
public class CertificateIssuanceController {
    private final CertificateIssuanceService issuance;
    public CertificateIssuanceController(CertificateIssuanceService issuance) { this.issuance = issuance; }

    @PostMapping("/issue")
    public ResponseEntity<OperationResponse> issue(@CurrentUser SigningActor actor,
            @RequestHeader("Idempotency-Key") String idempotencyKey, @Valid @RequestBody IssueRequest request) {
        return created(issuance.create(actor, idempotencyKey, request, Flow.AUTOMATIC));
    }

    @PostMapping("/manual/operations")
    public ResponseEntity<OperationResponse> manual(@CurrentUser SigningActor actor,
            @RequestHeader("Idempotency-Key") String idempotencyKey, @Valid @RequestBody IssueRequest request) {
        return created(issuance.create(actor, idempotencyKey, request, Flow.MANUAL));
    }

    @GetMapping({"/operations/{operationId}", "/manual/operations/{operationId}"})
    public ResponseEntity<OperationResponse> get(@CurrentUser SigningActor actor, @PathVariable UUID operationId) {
        return ok(issuance.get(operationId, actor));
    }

    @PostMapping("/manual/operations/{operationId}:refresh")
    public ResponseEntity<OperationResponse> refresh(@CurrentUser SigningActor actor, @PathVariable UUID operationId) {
        return ok(issuance.refresh(operationId, actor));
    }

    @PostMapping("/manual/operations/{operationId}/import")
    public ResponseEntity<OperationResponse> importContainer(@CurrentUser SigningActor actor, @PathVariable UUID operationId) {
        return ok(issuance.importContainer(operationId, actor));
    }

    @GetMapping("/operations/{operationId}/certificate/{purpose}")
    public ResponseEntity<byte[]> certificate(@CurrentUser SigningActor actor, @PathVariable UUID operationId,
                                             @PathVariable Purpose purpose) {
        return binary(issuance.certificate(operationId, purpose, actor), "application/pkix-cert",
                purpose.name().toLowerCase(Locale.ROOT) + "_certificate.cer");
    }

    @GetMapping("/operations/{operationId}/key-container")
    public ResponseEntity<byte[]> download(@CurrentUser SigningActor actor, @PathVariable UUID operationId,
                                           @RequestHeader("X-Download-Token") String token) {
        return binary(issuance.download(operationId, token, actor), "application/x-pkcs12", "client_certificate.p12");
    }

    private static ResponseEntity<OperationResponse> created(OperationResponse response) {
        return ResponseEntity.created(URI.create("/api/v1/esign/certificates/operations/" + response.operationId()))
                .cacheControl(CacheControl.noStore()).body(response);
    }
    private static ResponseEntity<OperationResponse> ok(OperationResponse response) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(response);
    }
    private static ResponseEntity<byte[]> binary(byte[] content, String type, String name) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .contentType(MediaType.parseMediaType(type)).contentLength(content.length)
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename(name).build().toString())
                .body(content);
    }
}
