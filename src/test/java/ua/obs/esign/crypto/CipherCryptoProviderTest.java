package ua.obs.esign.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;
import ua.obs.esign.domain.Provider;
import ua.obs.esign.domain.ProviderPolicy;
import ua.obs.esign.domain.SigningProblem;

class CipherCryptoProviderTest {
    private static final String TICKET = "79343564-147f-4a2a-ac2a-182d7a55f802";
    private static final String SESSION = "/ccs/api/v1/ticket/" + TICKET;
    private static final byte[] CONTENT = "Платіж\r\n  100.00 UAH\n".getBytes(StandardCharsets.UTF_8);
    private final ObjectMapper mapper = new ObjectMapper();
    private final List<Request> requests = new CopyOnWriteArrayList<>();
    private HttpServer server;
    private CipherCryptoProvider provider;
    private Fixture fixture;
    private volatile Handler handler;

    @BeforeEach
    void setUp() throws Exception {
        fixture = fixture(BigInteger.valueOf(42));
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor());
        handler = this::verificationResponse;
        server.createContext("/", exchange -> {
            Request request = new Request(exchange.getRequestMethod(), exchange.getRequestURI().getPath(),
                    exchange.getRequestBody().readAllBytes(), exchange.getRequestHeaders().getFirst("Content-Type"),
                    exchange.getRequestHeaders().getFirst("Authorization"));
            requests.add(request);
            try { handler.handle(exchange, request); }
            catch (Exception e) { exchange.close(); }
        });
        server.start();
        provider = provider(Duration.ofSeconds(2), Duration.ofSeconds(3), 1024 * 1024, Provider.CIPHER);
    }

    @AfterEach void close() { server.stop(0); }

    @Test
    void verifiesRealDetachedCmsAndUploadsExactBytes() throws Exception {
        assertThat(provider.verify(CONTENT, fixture.signature(), fixture.certificate().getEncoded()))
                .isEqualTo(new CryptoProvider.Verification(true, "VALID"));
        assertThat(requests).extracting(Request::method)
                .containsExactly("POST", "POST", "POST", "PUT", "POST", "GET", "DELETE");
        assertThat(requests.get(1).body()).isEqualTo(CONTENT);
        assertThat(requests.get(2).body()).isEqualTo(fixture.signature());
        assertThat(requests).allMatch(r -> "Bearer test-token".equals(r.authorization()));
        var options = mapper.readTree(requests.get(3).body());
        assertThat(options.path("signatureType").asText()).isEqualTo("detached");
        assertThat(options.path("signatureTsVerifyOption").asText()).isEqualTo("verifyIfPresent");
        assertThat(requests.getLast().path()).isEqualTo(SESSION);
    }

    @Test
    void alteredContentFailsCipherCryptographicVerificationAndCleansSession() throws Exception {
        assertThat(provider.verify("altered".getBytes(StandardCharsets.UTF_8), fixture.signature(),
                fixture.certificate().getEncoded()))
                .isEqualTo(new CryptoProvider.Verification(false, "SIGNATURE_INVALID"));
        assertThat(requests.getLast().method()).isEqualTo("DELETE");
    }

    @Test
    void rejectsDifferentCertificateWithSameIssuerAndSerialBeforeCallingCipher() throws Exception {
        Fixture otherKey = fixture(BigInteger.valueOf(42));
        assertThat(provider.verify(CONTENT, fixture.signature(), otherKey.certificate().getEncoded()))
                .isEqualTo(new CryptoProvider.Verification(false, "SIGNER_CERTIFICATE_MISMATCH"));
        assertThat(requests).isEmpty();
    }

    @Test
    void rejectsAttachedCmsEvenIfCipherWouldClaimValid() throws Exception {
        CMSSignedDataGenerator generator = generator(fixture);
        byte[] attached = generator.generate(new CMSProcessableByteArray(CONTENT), true).getEncoded();
        assertThat(provider.verify(CONTENT, attached, fixture.certificate().getEncoded()).valid()).isFalse();
        assertThat(requests).isEmpty();
    }

    @Test
    void matchesHexSerialWithPaddingAndWhitespaceAndRejectsPublicKeyMismatch() throws Exception {
        handler = (exchange, request) -> {
            if (request.method().equals("GET")) {
                var result = validResult();
                @SuppressWarnings("unchecked") var signer = (Map<String, Object>) result.get("signerInfo");
                signer.put("certificateSerialNumber", Map.of("value", "00 2a"));
                sendJson(exchange, 200, Map.of("verifyResults", List.of(result)));
            } else verificationResponse(exchange, request);
        };
        assertThat(provider.verify(CONTENT, fixture.signature(), fixture.certificate().getEncoded()).valid()).isTrue();
        handler = (exchange, request) -> {
            if (request.method().equals("GET")) {
                var result = validResult();
                @SuppressWarnings("unchecked") var signer = (Map<String, Object>) result.get("signerInfo");
                signer.put("publicKeyCertificateInfo", Map.of("value", Map.of("publicKey", Map.of("value", "00"))));
                sendJson(exchange, 200, Map.of("verifyResults", List.of(result)));
            } else verificationResponse(exchange, request);
        };
        assertThat(provider.verify(CONTENT, fixture.signature(), fixture.certificate().getEncoded()))
                .isEqualTo(new CryptoProvider.Verification(false, "SIGNER_CERTIFICATE_MISMATCH"));
    }

    @Test
    void rejectsAdditionalAndFailedVerificationResultsAndInvalidTimestamps() throws Exception {
        for (String scenario : List.of("additional", "failed", "invalidTimestamp", "missingValid")) {
            handler = (exchange, request) -> {
                if (request.method().equals("GET")) {
                    var result = validResult();
                    if (scenario.equals("failed")) result.put("status", "FAILURE");
                    if (scenario.equals("missingValid")) result.remove("isValid");
                    if (scenario.equals("invalidTimestamp")) result.put("signatureTimestamps",
                            List.of(Map.of("isValid", false, "isFailure", true)));
                    sendJson(exchange, 200, Map.of("verifyResults", scenario.equals("additional")
                            ? List.of(result, validResult()) : List.of(result)));
                } else verificationResponse(exchange, request);
            };
            assertThat(provider.verify(CONTENT, fixture.signature(), fixture.certificate().getEncoded()).valid())
                    .as(scenario).isFalse();
            assertThat(requests.getLast().method()).isEqualTo("DELETE");
        }
    }

    @Test
    void signsUsingDocumentedBinaryKeyUploadAndAsyncCreatorPolling() throws Exception {
        AtomicInteger polls = new AtomicInteger();
        handler = (exchange, request) -> {
            if (request.path().endsWith("/ds/creator") && request.method().equals("GET")) {
                sendJson(exchange, polls.getAndIncrement() == 0 ? 202 : 200, Map.of("message", "completed"));
            } else if (request.path().endsWith("/ds/data") && request.method().equals("GET")) {
                send(exchange, 200, "application/octet-stream", fixture.signature());
            } else verificationResponse(exchange, request);
        };
        byte[] container = new byte[] {0, 1, (byte) 255, 22};
        assertThat(provider.sign(CONTENT, container, "secret-password")).isEqualTo(fixture.signature());
        assertThat(requests).extracting(Request::method)
                .containsExactly("POST", "PUT", "POST", "PUT", "POST", "GET", "GET", "GET", "DELETE");
        assertThat(requests.get(1).path()).isEqualTo(SESSION + "/keyStore");
        assertThat(requests.get(1).contentType()).isEqualTo("application/octet-stream");
        assertThat(requests.get(1).body()).isEqualTo(container);
        assertThat(requests.get(2).body()).isEqualTo(CONTENT);
        assertThat(mapper.readTree(requests.get(3).body()).path("cadesType").asText()).isEqualTo("CADES_X_LONG");
        assertThat(mapper.readTree(requests.get(4).body()).path("keyStorePassword").asText())
                .isEqualTo("secret-password");
        assertThat(polls).hasValue(2);
    }

    @Test
    void providerFailureDoesNotExposeUpstreamSecretsAndStillDeletesSession() {
        handler = (exchange, request) -> {
            if (request.path().endsWith("/keyStore"))
                sendJson(exchange, 500, Map.of("failureCause", "password=secret; privateKey=hidden"));
            else verificationResponse(exchange, request);
        };
        assertThatThrownBy(() -> provider.sign(CONTENT, new byte[] {1}, "secret"))
                .isInstanceOf(SigningProblem.class).hasMessage("CIPHER_OPERATION_FAILED");
        assertThat(requests.getLast().method()).isEqualTo("DELETE");
    }

    @Test
    void preservesVerificationOutcomeWhenCleanupFails() throws Exception {
        handler = (exchange, request) -> {
            if (request.method().equals("DELETE")) sendJson(exchange, 503, Map.of("failureCause", "sensitive"));
            else verificationResponse(exchange, request);
        };
        assertThat(provider.verify(CONTENT, fixture.signature(), fixture.certificate().getEncoded()).valid()).isTrue();
    }

    @Test
    void responseLimitAndRequestTimeoutAreEnforced() throws Exception {
        // The size limit must not race a short timeout on a busy computer.
        provider = provider(Duration.ofSeconds(5), Duration.ofSeconds(10), 1024, Provider.CIPHER);
        handler = (exchange, request) -> send(exchange, 200, "application/json", new byte[2048]);
        assertThatThrownBy(() -> provider.sign(CONTENT, new byte[] {1}, "secret"))
                .isInstanceOf(SigningProblem.class).hasMessage("CIPHER_CONNECTION_FAILED");
        provider = provider(Duration.ofMillis(100), Duration.ofSeconds(1), 1024, Provider.CIPHER);
        handler = (exchange, request) -> { Thread.sleep(300); sendJson(exchange, 200, Map.of("ticketUuid", TICKET)); };
        assertThatThrownBy(() -> provider.sign(CONTENT, new byte[] {1}, "secret"))
                .isInstanceOf(SigningProblem.class).hasMessage("CIPHER_TIMEOUT");
    }

    @Test
    void operationDeadlineStopsEndlessAsyncCreatorAndDeletesSession() {
        provider = provider(Duration.ofSeconds(1), Duration.ofMillis(150), 1024 * 1024, Provider.CIPHER);
        handler = (exchange, request) -> {
            if (request.path().endsWith("/ds/creator") && request.method().equals("GET"))
                sendJson(exchange, 202, Map.of());
            else verificationResponse(exchange, request);
        };
        assertThatThrownBy(() -> provider.sign(CONTENT, new byte[] {1}, "secret"))
                .isInstanceOf(SigningProblem.class).hasMessage("CIPHER_TIMEOUT");
        assertThat(requests.getLast().method()).isEqualTo("DELETE");
    }

    @Test
    void requestDeadlineIncludesStalledBodyAfterHeadersAndDeletesSession() throws Exception {
        provider = provider(Duration.ofMillis(500), Duration.ofSeconds(3), 1024 * 1024, Provider.CIPHER);
        handler = (exchange, request) -> {
            if (request.method().equals("GET") && request.path().endsWith("/ds/verifier")) {
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, 4096);
                exchange.getResponseBody().write('{');
                exchange.getResponseBody().flush();
                Thread.sleep(900);
                exchange.close();
            } else verificationResponse(exchange, request);
        };
        assertThatThrownBy(() -> provider.verify(CONTENT, fixture.signature(), fixture.certificate().getEncoded()))
                .isInstanceOf(SigningProblem.class).hasMessage("CIPHER_TIMEOUT");
        assertThat(requests.getLast().method()).isEqualTo("DELETE");
    }

    @Test
    void configurationDescriptionRedactsToken() {
        var properties = new CipherProperties("https://cipher.example/ccs/api/v1", "super-secret",
                null, null, null, null, null, null, null);
        assertThat(properties.toString()).contains("token=<redacted>").doesNotContain("super-secret");
    }

    @Test
    void selectedIitRejectsServerSigningWithoutCallingCipher() {
        provider = provider(Duration.ofSeconds(1), Duration.ofSeconds(2), 1024, Provider.IIT);
        assertThatThrownBy(() -> provider.sign(CONTENT, new byte[] {1}, "secret"))
                .hasMessage("CIPHER_PROVIDER_REQUIRED");
        assertThat(requests).isEmpty();
    }

    @Test
    void iitBrowserChannelStillVerifiesDetachedCmsWithExactContentAndCertificate() throws Exception {
        provider = provider(Duration.ofSeconds(1), Duration.ofSeconds(2), 1024 * 1024, Provider.IIT);
        assertThat(provider.verify(CONTENT, fixture.signature(), fixture.certificate().getEncoded()).valid()).isTrue();
        assertThat(requests.get(1).body()).isEqualTo(CONTENT);
        assertThat(requests.get(2).body()).isEqualTo(fixture.signature());
        requests.clear();
        assertThat(provider.verify("changed".getBytes(StandardCharsets.UTF_8), fixture.signature(),
                fixture.certificate().getEncoded()).valid()).isFalse();
        assertThat(requests.getLast().method()).isEqualTo("DELETE");
    }

    private CipherCryptoProvider provider(Duration request, Duration operation, int limit, Provider selected) {
        return new CipherCryptoProvider(new CipherProperties("http://127.0.0.1:" + server.getAddress().getPort()
                + "/ccs/api/v1", "test-token", Duration.ofSeconds(1), request, operation,
                Duration.ofMillis(5), limit, null, null), mapper, new ProviderPolicy(selected));
    }

    private void verificationResponse(HttpExchange exchange, Request request) throws Exception {
        if (request.method().equals("POST") && request.path().equals("/ccs/api/v1/ticket")) {
            sendJson(exchange, 200, Map.of("ticketUuid", TICKET));
        } else if (request.method().equals("GET") && request.path().endsWith("/ds/verifier")) {
            byte[] content = requests.stream().filter(r -> r.path().endsWith("/data")
                    && !r.path().endsWith("/ds/data") && r.method().equals("POST")).reduce((a, b) -> b).orElseThrow().body();
            byte[] signature = requests.stream().filter(r -> r.path().endsWith("/ds/data")
                    && r.method().equals("POST")).reduce((a, b) -> b).orElseThrow().body();
            CMSSignedData signed = new CMSSignedData(new CMSProcessableByteArray(content), signature);
            boolean valid = false;
            try { valid = signed.getSignerInfos().getSigners().iterator().next()
                    .verify(new JcaSimpleSignerInfoVerifierBuilder().build(fixture.certificate())); }
            catch (org.bouncycastle.cms.CMSException e) { /* Altered content must fail. */ }
            sendJson(exchange, valid ? 200 : 406, Map.of("verifyResults", valid ? List.of(validResult()) : List.of()));
        } else sendJson(exchange, 200, Map.of("message", "OK"));
    }

    private java.util.LinkedHashMap<String, Object> validResult() {
        var result = new java.util.LinkedHashMap<String, Object>();
        result.put("status", "SUCCESS");
        result.put("isValid", true);
        result.put("signatureType", "DETACHED");
        result.put("signerInfo", new java.util.LinkedHashMap<>(Map.of(
                "certificateSerialNumber", Map.of("value", fixture.certificate().getSerialNumber().toString(16)),
                "publicKeyCertificateInfo", Map.of("value", Map.of("publicKey", Map.of("value",
                        HexFormat.ofDelimiter(" ").formatHex(fixture.certificate().getSubjectPublicKeyInfo()
                                .getPublicKeyData().getBytes())))))));
        return result;
    }

    private void sendJson(HttpExchange exchange, int status, Object body) throws IOException {
        send(exchange, status, "application/json", mapper.writeValueAsBytes(body));
    }
    private void send(HttpExchange exchange, int status, String type, byte[] body) throws IOException {
        exchange.getResponseHeaders().add("Content-Type", type);
        exchange.sendResponseHeaders(status, body.length);
        exchange.getResponseBody().write(body);
        exchange.close();
    }

    private static Fixture fixture(BigInteger serial) throws Exception {
        KeyPairGenerator keys = KeyPairGenerator.getInstance("RSA");
        keys.initialize(2048);
        KeyPair key = keys.generateKeyPair();
        X500Name name = new X500Name("CN=Test signer,O=OBS,C=UA");
        X509CertificateHolder certificate = new JcaX509v3CertificateBuilder(name, serial,
                Date.from(Instant.now().minusSeconds(3600)), Date.from(Instant.now().plusSeconds(3600)), name,
                key.getPublic()).build(new JcaContentSignerBuilder("SHA256withRSA").build(key.getPrivate()));
        Fixture unsigned = new Fixture(key, certificate, null);
        return new Fixture(key, certificate, generator(unsigned).generate(new CMSProcessableByteArray(CONTENT), false)
                .getEncoded());
    }
    private static CMSSignedDataGenerator generator(Fixture fixture) throws Exception {
        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
        generator.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().build())
                .build(new JcaContentSignerBuilder("SHA256withRSA").build(fixture.key().getPrivate()), fixture.certificate()));
        generator.addCertificate(fixture.certificate());
        return generator;
    }

    private record Fixture(KeyPair key, X509CertificateHolder certificate, byte[] signature) {}
    private record Request(String method, String path, byte[] body, String contentType, String authorization) {}
    @FunctionalInterface private interface Handler { void handle(HttpExchange exchange, Request request) throws Exception; }
}
