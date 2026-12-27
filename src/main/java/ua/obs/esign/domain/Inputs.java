package ua.obs.esign.domain;

import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

public final class Inputs {
    private Inputs() {}
    public static byte[] base64(String value, int maxBytes) {
        if (value == null || value.isBlank() || value.length() > ((long)maxBytes + 2) / 3 * 4 + 4)
            throw new SigningProblem(400, "INVALID_BASE64_DATA");
        try {
            byte[] bytes = Base64.getDecoder().decode(value);
            if (bytes.length == 0 || bytes.length > maxBytes) throw new IllegalArgumentException();
            return bytes;
        } catch (IllegalArgumentException e) { throw new SigningProblem(400, "INVALID_BASE64_DATA"); }
    }
    public static String hash(byte[] bytes) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }
    public static void idempotency(String value) {
        if (value == null || !value.matches("[A-Za-z0-9_.:-]{1,128}")) throw new SigningProblem(400, "INVALID_IDEMPOTENCY_KEY");
    }
    public static UUID uuid(String value) {
        try {
            UUID id = UUID.fromString(value);
            if (id.version() != 7 || id.variant() != 2 || !id.toString().equals(value)) throw new IllegalArgumentException();
            return id;
        } catch (RuntimeException e) { throw new SigningProblem(400, "INVALID_IDENTIFIER"); }
    }
}
