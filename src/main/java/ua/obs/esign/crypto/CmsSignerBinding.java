package ua.obs.esign.crypto;

import java.io.IOException;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Collection;
import java.util.HexFormat;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import tools.jackson.databind.JsonNode;

/** Binds Cipher's verified CMS signer to registered DER, never to caller metadata. */
final class CmsSignerBinding {
    private final X509CertificateHolder certificate;
    private final byte[] publicKey;

    private CmsSignerBinding(X509CertificateHolder certificate) {
        this.certificate = certificate;
        this.publicKey = certificate.getSubjectPublicKeyInfo().getPublicKeyData().getBytes();
    }

    @SuppressWarnings("unchecked")
    static CmsSignerBinding from(byte[] signature, byte[] expectedDer) throws IOException, CMSException {
        X509CertificateHolder expected = new X509CertificateHolder(expectedDer);
        if (!Arrays.equals(expected.getEncoded(), expectedDer)) throw new IOException("Invalid DER certificate");
        CMSSignedData cms = new CMSSignedData(signature);
        if (cms.getSignedContent() != null || cms.getSignerInfos().size() != 1)
            throw new CMSException("Expected one detached signer");
        SignerInformation signer = cms.getSignerInfos().getSigners().iterator().next();
        if (!signer.getSID().match(expected)) throw new CMSException("Unexpected signer");
        Collection<X509CertificateHolder> matches = cms.getCertificates().getMatches(signer.getSID());
        if (matches.size() != 1 || !MessageDigest.isEqual(matches.iterator().next().getEncoded(), expectedDer))
            throw new CMSException("Unexpected signer certificate");
        return new CmsSignerBinding(expected);
    }

    boolean matches(JsonNode signerInfo) {
        String serial = signerInfo.path("certificateSerialNumber").path("value").asText("");
        String key = signerInfo.path("publicKeyCertificateInfo").path("value")
                .path("publicKey").path("value").asText("");
        try {
            String normalizedSerial = serial.replaceAll("\\s+", "");
            if (!normalizedSerial.matches("[0-9a-fA-F]{1,256}")
                    || !new BigInteger(normalizedSerial, 16).equals(certificate.getSerialNumber())) return false;
            byte[] returnedKey = HexFormat.of().parseHex(key.replaceAll("\\s+", ""));
            if (MessageDigest.isEqual(returnedKey, publicKey)) return true;
            // DSTU 4145's BIT STRING contains a DER OCTET STRING. Cipher exposes its octets.
            ASN1Primitive primitive = ASN1Primitive.fromByteArray(publicKey);
            return primitive instanceof ASN1OctetString octets
                    && MessageDigest.isEqual(returnedKey, octets.getOctets());
        } catch (IOException | IllegalArgumentException e) {
            return false;
        }
    }
}
