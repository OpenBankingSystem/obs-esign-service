package ua.obs.esign.domain;

import java.time.Instant;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;

/** The certificate, rather than a caller supplied metadata object, is authoritative. */
public record CertificateMetadata(String thumbprint, String subject, String issuer, String serialNumber,
                                  Instant validFrom, Instant validUntil) {
    public static CertificateMetadata parse(byte[] der) {
        try {
            var certificate = new X509CertificateHolder(der);
            if (!java.util.Arrays.equals(der, certificate.getEncoded())) throw new IllegalArgumentException();
            var constraints = org.bouncycastle.asn1.x509.BasicConstraints.fromExtensions(certificate.getExtensions());
            if (constraints != null && constraints.isCA()) throw new IllegalArgumentException();
            var usage = KeyUsage.fromExtensions(certificate.getExtensions());
            if (usage != null && !usage.hasUsages(KeyUsage.digitalSignature) && !usage.hasUsages(KeyUsage.nonRepudiation))
                throw new IllegalArgumentException();
            return new CertificateMetadata(Inputs.hash(der), certificate.getSubject().toString(), certificate.getIssuer().toString(),
                    certificate.getSerialNumber().toString(16), certificate.getNotBefore().toInstant(), certificate.getNotAfter().toInstant());
        } catch (Exception e) { throw new SigningProblem(400, "INVALID_SIGNING_CERTIFICATE"); }
    }
    public void requireValid(Instant now) {
        if (now.isBefore(validFrom) || !now.isBefore(validUntil)) throw new SigningProblem(409, "CERTIFICATE_NOT_CURRENT");
    }
}
