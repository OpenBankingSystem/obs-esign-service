package ua.obs.esign.domain;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

/** Explicit sandbox approval without pretending it is a cryptographic signature. */
@Component
public final class TestSigningPolicy {
    private final boolean enabled;
    public TestSigningPolicy(@Value("${esign.test-signing.enabled:false}") boolean enabled, Environment environment) {
        if (enabled && (!environment.acceptsProfiles(Profiles.of("dev", "test"))
                || environment.acceptsProfiles(Profiles.of("prod", "production"))))
            throw new IllegalArgumentException("Test signing requires only a dev/test environment");
        this.enabled=enabled;
    }
    public boolean enabled() { return enabled; }
    public void requireEnabled() { if (!enabled) throw new SigningProblem(409,"TEST_SIGNING_DISABLED"); }
}
