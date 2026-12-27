package ua.obs.esign.security;

import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import ua.obs.esign.domain.SigningProblem;

/** AES-256-GCM envelopes; the external key is required only for secret-bearing operations. */
@Component
public final class SecretBox {
    private final byte[] key;
    private final SecureRandom random = new SecureRandom();
    public SecretBox(@Value("${esign.secrets.key:}") String encodedKey) {
        try { key = encodedKey.isBlank() ? null : Base64.getDecoder().decode(encodedKey); }
        catch (IllegalArgumentException e) { throw new IllegalArgumentException("Invalid esign secret key"); }
        if (key != null && key.length != 32) throw new IllegalArgumentException("Esign secret key must contain 32 bytes");
    }
    public byte[] seal(byte[] plain) {
        requireKey();
        try {
            byte[] nonce = new byte[12]; random.nextBytes(nonce);
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            cipher.updateAAD(new byte[]{1});
            byte[] data = cipher.doFinal(plain);
            return ByteBuffer.allocate(1 + nonce.length + data.length).put((byte)1).put(nonce).put(data).array();
        } catch (Exception e) { throw new SigningProblem(503, "SECRET_ENCRYPTION_FAILED"); }
    }
    public byte[] open(byte[] envelope) {
        requireKey();
        try {
            var buffer = ByteBuffer.wrap(envelope);
            if (buffer.get() != 1 || envelope.length < 29) throw new IllegalArgumentException();
            byte[] nonce = new byte[12]; buffer.get(nonce);
            byte[] data = new byte[buffer.remaining()]; buffer.get(data);
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            cipher.updateAAD(new byte[]{1});
            return cipher.doFinal(data);
        } catch (Exception e) { throw new SigningProblem(503, "SECRET_DECRYPTION_FAILED"); }
    }
    private void requireKey() { if (key == null) throw new SigningProblem(503, "SECRET_KEY_NOT_CONFIGURED"); }
}
