package ua.obs.esign;
import static org.assertj.core.api.Assertions.*;
import org.junit.jupiter.api.Test;
import ua.obs.esign.security.SecretBox;
import ua.obs.esign.domain.*;
class SecretBoxTest {
    @Test void authenticatedEncryptionRejectsTamperingAndMissingKey() {
        var box=new SecretBox(java.util.Base64.getEncoder().encodeToString(new byte[32]));
        var plain=new byte[]{1,2,3}; var sealed=box.seal(plain);
        assertThat(sealed).isNotEqualTo(plain); assertThat(box.open(sealed)).isEqualTo(plain);
        sealed[15]^=1; assertThatThrownBy(()->box.open(sealed)).hasMessage("SECRET_DECRYPTION_FAILED");
        assertThatThrownBy(()->new SecretBox("").seal(plain)).hasMessage("SECRET_KEY_NOT_CONFIGURED");
    }
    @Test void iitChannelRequiresBrowserSigning() {
        assertThat(new ProviderPolicy(null).provider()).isEqualTo(Provider.CIPHER);
        assertThatThrownBy(()->new ProviderPolicy(Provider.IIT).requireCipher()).hasMessage("CIPHER_PROVIDER_REQUIRED");
    }
}
