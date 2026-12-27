package ua.obs.esign.issuance;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public final class IssuanceModels {
    private IssuanceModels() {}

    public enum Flow { AUTOMATIC, MANUAL }
    public enum State { GENERATING, PENDING, REFRESHING, IMPORTING, READY, FAILED, AMBIGUOUS, DELIVERED, EXPIRED }
    public enum Purpose { SIGNATURE, AGREEMENT }
    public enum KeysType { SIGNATURE, AGREEMENT, SIGNATURE_AND_AGREEMENT }

    public record IssueRequest(
            @NotBlank @Size(max = 1024) String password,
            @Size(max = 100) String cipId,
            @Positive Integer certificateProfileId,
            KeysType generatedKeysType,
            @Valid UserInfo userInfo,
            @Valid OrganizationInfo organizationInfo,
            @Size(max = 50) Map<@NotBlank @Size(max = 100) String, @NotBlank @Size(max = 2048) String> additionalPkcs10Fields) {
        @Override public String toString() { return "IssueRequest[redacted]"; }
    }

    public record UserInfo(
            @Size(max = 256) String surname,
            @Size(max = 256) String givenName,
            @Size(max = 512) String commonName,
            @Size(max = 30) String drfou,
            @Size(max = 256) String mail,
            @Size(max = 30) String passport,
            @Size(max = 100) String externalUserId) {}

    public record OrganizationInfo(
            @Size(max = 512) String organizationName,
            @Size(max = 30) String edrpou,
            @Size(max = 512) String streetAddress,
            @Size(max = 256) String stateOrProvinceName) {}

    public record RequestProgress(
            Purpose purpose, String requestId, boolean processingFinished, boolean processingSuccessful,
            String extendedStatusCode, String extendedStatusDescription) {
        public boolean downloadable() {
            return processingSuccessful && ("0x1008".equalsIgnoreCase(extendedStatusCode)
                    || "0x2002".equalsIgnoreCase(extendedStatusCode));
        }
    }

    public record IssuedCertificate(Purpose purpose, String certificateBase64) {}

    public record Download(String token, Instant expiresAt, String fileName, String contentType) {
        @Override public String toString() { return "Download[expiresAt=" + expiresAt + "]"; }
    }

    public record OperationResponse(
            UUID operationId, Flow flow, State state, List<RequestProgress> requests,
            List<IssuedCertificate> certificates, Download download, Instant expiresAt, String failureCode) {
        @Override public String toString() {
            return "OperationResponse[operationId=" + operationId + ", flow=" + flow + ", state=" + state + "]";
        }
    }

    record ResolvedRequest(String password, String cipId, int certificateProfileId, KeysType type,
                           Map<String, String> subject, String payloadHash) {
        @Override public String toString() { return "ResolvedRequest[redacted]"; }
    }
}
