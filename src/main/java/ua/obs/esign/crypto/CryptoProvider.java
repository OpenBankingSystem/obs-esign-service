package ua.obs.esign.crypto;

/** Detached CAdES signatures over the exact supplied byte sequence. */
public interface CryptoProvider {
    byte[] sign(byte[] content, byte[] keyContainer, String password);
    Verification verify(byte[] content, byte[] signature, byte[] expectedCertificate);

    record Verification(boolean valid, String code) {}
}
