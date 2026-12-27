package ua.obs.esign.domain;
import java.util.UUID;
public record OfferedSignature(UUID requestId, UUID keyId, String signatureBase64) {
    @Override public String toString() { return "OfferedSignature[requestId=" + requestId + ", keyId=" + keyId + "]"; }
}
