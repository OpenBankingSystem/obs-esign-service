package ua.obs.esign.domain;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** Selects the signing channel; detached signatures always use the server verifier. */
@ConfigurationProperties("esign.features")
public record ProviderPolicy(Provider provider) {
    public ProviderPolicy { if (provider == null) provider = Provider.CIPHER; }
    public void requireCipher() {
        if (provider != Provider.CIPHER) throw new SigningProblem(501, "CIPHER_PROVIDER_REQUIRED");
    }
}
