package ua.obs.esign.crypto;

import java.time.Duration;
import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("esign.cipher")
public record CipherProperties(String baseUrl, String token, Duration connectTimeout,
        Duration requestTimeout, Duration operationTimeout, Duration pollInterval,
        Integer maxResponseBytes, String cadesType, String caId) {
    public CipherProperties {
        if (connectTimeout == null) connectTimeout = Duration.ofSeconds(3);
        if (requestTimeout == null) requestTimeout = Duration.ofSeconds(30);
        if (operationTimeout == null) operationTimeout = Duration.ofSeconds(60);
        if (pollInterval == null) pollInterval = Duration.ofMillis(200);
        if (maxResponseBytes == null) maxResponseBytes = 10 * 1024 * 1024;
        if (cadesType == null) cadesType = "CADES_X_LONG";
        positive(connectTimeout, Duration.ofSeconds(30));
        positive(requestTimeout, Duration.ofSeconds(60));
        positive(operationTimeout, Duration.ofMinutes(5));
        positive(pollInterval, Duration.ofSeconds(2));
        if (maxResponseBytes < 1024 || maxResponseBytes > 50 * 1024 * 1024)
            throw new IllegalArgumentException("Invalid Cipher response size limit");
        if (!Set.of("CADES_BES", "CADES_T", "CADES_E_T", "CADES_X_LONG").contains(cadesType))
            throw new IllegalArgumentException("Invalid Cipher CAdES format");
    }

    private static void positive(Duration value, Duration maximum) {
        if (value.isNegative() || value.isZero() || value.compareTo(maximum) > 0)
            throw new IllegalArgumentException("Invalid Cipher timeout");
    }

    @Override public String toString() {
        return "CipherProperties[baseUrl=" + (baseUrl == null || baseUrl.isBlank() ? "unset" : "configured")
                + ", token=<redacted>, connectTimeout=" + connectTimeout + ", requestTimeout=" + requestTimeout
                + ", operationTimeout=" + operationTimeout + ", pollInterval=" + pollInterval
                + ", maxResponseBytes=" + maxResponseBytes + ", cadesType=" + cadesType + "]";
    }
}
