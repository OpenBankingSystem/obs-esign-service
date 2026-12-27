package ua.obs.esign;

import static org.assertj.core.api.Assertions.*;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;
import ua.obs.esign.domain.TestSigningPolicy;

class TestSigningPolicyTest {
    @Test void enablingRequiresExplicitDevOrTestAndRejectsProductionEvenWithDevProfile() {
        for (String[] profiles:new String[][] {{},{"prod"},{"production"},{"dev","prod"},{"test","production"}}) {
            var environment=new MockEnvironment(); environment.setActiveProfiles(profiles);
            assertThatThrownBy(()->new TestSigningPolicy(true,environment)).isInstanceOf(IllegalArgumentException.class);
        }
        for (String profile:new String[] {"dev","test"}) {
            var environment=new MockEnvironment(); environment.setActiveProfiles(profile);
            var policy=new TestSigningPolicy(true,environment); policy.requireEnabled(); assertThat(policy.enabled()).isTrue();
        }
        var disabled=new TestSigningPolicy(false,new MockEnvironment());
        assertThatThrownBy(disabled::requireEnabled).hasMessage("TEST_SIGNING_DISABLED");
    }
}
