package ua.obs.esign.issuance;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.List;

@ConfigurationProperties("esign.issuance")
public record IssuanceProperties(
        boolean enabled,
        String baseUrl,
        String token,
        String cipId,
        Integer certificateProfileId,
        Duration connectTimeout,
        Duration requestTimeout,
        Duration workTimeout,
        Duration operationTtl,
        Duration downloadTtl,
        int maxResponseBytes,
        List<String> chainCertificates) {

    public IssuanceProperties {
        connectTimeout = positive(connectTimeout, Duration.ofSeconds(3));
        requestTimeout = positive(requestTimeout, Duration.ofSeconds(20));
        workTimeout = positive(workTimeout, Duration.ofMinutes(5));
        operationTtl = positive(operationTtl, Duration.ofDays(7));
        downloadTtl = positive(downloadTtl, Duration.ofMinutes(10));
        maxResponseBytes = maxResponseBytes > 0 ? maxResponseBytes : 8 * 1024 * 1024;
        chainCertificates = chainCertificates == null ? List.of() : List.copyOf(chainCertificates);
    }

    private static Duration positive(Duration value, Duration fallback) {
        return value == null || value.isNegative() || value.isZero() ? fallback : value;
    }

    @Override
    public String toString() {
        return "IssuanceProperties[enabled=" + enabled + "]";
    }
}
