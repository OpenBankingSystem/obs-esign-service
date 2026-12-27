package ua.obs.esign.integration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** Payment read and authorization intentionally use different workload certificates. */
@ConfigurationProperties("esign.dependencies")
public record DependencyProperties(String auth, String access, String payment, String signatureMatrix, String mfa, String certificate,
        String privateKey, String ca, String paymentReadCertificate, String paymentReadPrivateKey, Long deadlineMs) {
    public DependencyProperties {
        if (deadlineMs == null) deadlineMs = 1500L;
        if (deadlineMs < 100 || deadlineMs > 30_000) throw new IllegalArgumentException("Invalid dependency deadline");
    }
}
