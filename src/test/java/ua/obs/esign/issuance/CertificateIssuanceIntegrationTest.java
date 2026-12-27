package ua.obs.esign.issuance;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import ua.obs.esign.domain.Provider;
import ua.obs.esign.domain.ProviderPolicy;
import ua.obs.esign.domain.SigningActor;
import ua.obs.esign.domain.SigningProblem;
import ua.obs.esign.integration.SigningAccess;
import ua.obs.esign.security.SecretBox;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static ua.obs.esign.issuance.IssuanceModels.*;

class CertificateIssuanceIntegrationTest {
    private static final PostgreSQLContainer DATABASE = new PostgreSQLContainer("postgres:18-alpine");
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SigningActor ACTOR = new SigningActor(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), "gateway-token", "rest");
    private static Fixture signature;
    private static Fixture agreement;
    private static JdbcTemplate db;
    private static IssuanceRepository repository;
    private static byte[] p12;
    private HttpServer server;
    private ExecutorService httpWorkers;
    private SigningAccess access;
    private CertificateIssuanceService service;
    private SecretBox secrets;
    private MutableClock clock;
    private IssuanceProperties properties;
    private final AtomicInteger generated = new AtomicInteger();
    private final AtomicInteger issued = new AtomicInteger();
    private final AtomicInteger registered = new AtomicInteger();
    private final AtomicInteger imported = new AtomicInteger();
    private final AtomicBoolean agreementPublished = new AtomicBoolean();
    private final AtomicReference<String> behavior = new AtomicReference<>("normal");
    private final List<JsonNode> imports = new ArrayList<>();
    private final AtomicReference<Throwable> fixtureFailure = new AtomicReference<>();
    private CountDownLatch generationStarted;
    private CountDownLatch generationRelease;

    @BeforeAll static void database() throws Exception {
        DATABASE.start();
        var source = new DriverManagerDataSource(DATABASE.getJdbcUrl(), DATABASE.getUsername(), DATABASE.getPassword());
        db = new JdbcTemplate(source);
        db.execute("CREATE SCHEMA esign");
        db.execute(Files.readString(Path.of("src/main/resources/db/migration/V2__certificate_issuance.sql")));
        var manager=new DataSourceTransactionManager(source);
        repository = new IssuanceRepository(db, manager, JSON);
        db.execute(Files.readString(Path.of("src/main/resources/db/migration/V5__audit_outbox.sql")));
        repository.auditEvents(new ua.obs.esign.audit.ServiceAudit(new ua.obs.esign.audit.AuditTrail(new ua.obs.esign.audit.AuditEventFactory("obs-esign-service"),new ua.obs.messaging.AuditOutboxStore(db.getDataSource(),manager,"esign"))));
        signature = fixture("signature", 1);
        agreement = fixture("agreement", 2);
        var keystore = KeyStore.getInstance("PKCS12");
        keystore.load(null, null);
        keystore.setKeyEntry("signing", signature.privateKey(), "chosen-password".toCharArray(),
                new java.security.cert.Certificate[]{new JcaX509CertificateConverter().getCertificate(signature.holder())});
        var output = new ByteArrayOutputStream();
        keystore.store(output, "chosen-password".toCharArray());
        p12 = output.toByteArray();
    }

    @AfterAll static void stopDatabase() { DATABASE.stop(); }

    @BeforeEach void setup() throws Exception {
        db.execute("TRUNCATE esign.audit_outbox,esign.certificate_issuance_operations");
        generated.set(0); issued.set(0); registered.set(0); imported.set(0); imports.clear();
        agreementPublished.set(false); behavior.set("normal"); fixtureFailure.set(null);
        generationStarted = new CountDownLatch(1); generationRelease = new CountDownLatch(1);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        httpWorkers = Executors.newCachedThreadPool(); server.setExecutor(httpWorkers);
        server.createContext("/", exchange -> {
            try { respond(exchange); }
            catch (Throwable failure) { fixtureFailure.compareAndSet(null, failure); exchange.close(); }
        });
        server.start();
        properties = properties(Duration.ofSeconds(3), 1024 * 1024);
        access = mock(SigningAccess.class);
        secrets = new SecretBox(Base64.getEncoder().encodeToString(new byte[32]));
        clock = new MutableClock();
        service = service(properties, new ProviderPolicy(Provider.CIPHER));
    }

    @AfterEach void stopHttp() {
        generationRelease.countDown();
        server.stop(0); httpWorkers.shutdownNow();
        assertThat(fixtureFailure.get()).as("local Cipher fixture assertions").isNull();
    }

    @Test void automaticIssuesBothCertificatesEncryptsPrivateMaterialAndConsumesBoundTokenOnce() {
        OperationResponse result = service.create(ACTOR, "both", request(KeysType.SIGNATURE_AND_AGREEMENT), Flow.AUTOMATIC);
        assertThat(result.state()).isEqualTo(State.READY);
        assertThat(db.queryForObject("SELECT count(*) FROM esign.audit_outbox WHERE payload::jsonb->>'action'='CERTIFICATE_ISSUANCE_REQUESTED'",Long.class)).isEqualTo(1);
        assertThat(db.queryForList("SELECT payload FROM esign.audit_outbox",String.class)).allSatisfy(payload -> assertThat(payload).contains(ACTOR.userId().toString(),ACTOR.profileId().toString()).doesNotContain("gateway-token","chosen-password",Base64.getEncoder().encodeToString(p12)));

        assertThat(result.operationId().version()).isEqualTo(7);
        assertThat(result.certificates()).extracting(IssuedCertificate::purpose).containsExactly(Purpose.SIGNATURE, Purpose.AGREEMENT);
        assertThat(generated).hasValue(1); assertThat(issued).hasValue(2); assertThat(imported).hasValue(1);
        assertThat(imports.getFirst().path("certificates").size()).isEqualTo(2);
        byte[] password = db.queryForObject("SELECT container_password FROM esign.certificate_issuance_operations WHERE id=?", byte[].class, result.operationId());
        byte[] container = db.queryForObject("SELECT original_container FROM esign.certificate_issuance_operations WHERE id=?", byte[].class, result.operationId());
        assertThat(password).isNotEqualTo("chosen-password".getBytes(StandardCharsets.UTF_8));
        assertThat(container).isNotEqualTo(p12);
        assertThat(result.toString()).doesNotContain(result.download().token(), "chosen-password");
        SigningActor other = new SigningActor(ACTOR.userId(), ACTOR.profileId(), UUID.randomUUID(), "gateway-token", "rest");
        assertThatThrownBy(() -> service.download(result.operationId(), result.download().token(), other))
                .hasMessage("CERTIFICATE_OPERATION_NOT_FOUND");
        assertThat(service.download(result.operationId(), result.download().token(), ACTOR)).isEqualTo(p12);
        assertThatThrownBy(() -> service.download(result.operationId(), result.download().token(), ACTOR))
                .hasMessage("CERTIFICATE_DOWNLOAD_UNAVAILABLE");
        assertThat(db.queryForObject("SELECT original_container IS NULL AND container_password IS NULL AND csr_material IS NULL AND final_container IS NULL AND download_token IS NULL FROM esign.certificate_issuance_operations WHERE id=?", Boolean.class, result.operationId())).isTrue();
        assertThat(service.get(result.operationId(), ACTOR).state()).isEqualTo(State.DELIVERED);
        verify(access).require(ACTOR, "DOCUMENTS_CREATE", "CREATE", "CERTIFICATE", ACTOR.clientId().toString());
    }

    @Test void agreementOnlyFlowDoesNotRequireSignatureCsr() {
        OperationResponse result = service.create(ACTOR, "agreement", request(KeysType.AGREEMENT), Flow.AUTOMATIC);
        assertThat(result.state()).isEqualTo(State.READY);
        assertThat(result.certificates()).extracting(IssuedCertificate::purpose).containsExactly(Purpose.AGREEMENT);
        assertThat(issued).hasValue(1);
    }

    @Test void canonicalIdempotencyRejectsChangesAndConcurrentRetryDoesNotGenerateAnotherKey() throws Exception {
        behavior.set("block-generation");
        try (var workers = Executors.newFixedThreadPool(2)) {
            var first = workers.submit(() -> service.create(ACTOR, "concurrent", request(KeysType.SIGNATURE), Flow.AUTOMATIC));
            assertThat(generationStarted.await(2, TimeUnit.SECONDS)).isTrue();
            var second = workers.submit(() -> service.create(ACTOR, "concurrent", request(KeysType.SIGNATURE), Flow.AUTOMATIC));
            assertThat(second.get(2, TimeUnit.SECONDS).state()).isEqualTo(State.GENERATING);
            generationRelease.countDown();
            var ready = first.get(3, TimeUnit.SECONDS);
            assertThat(service.create(ACTOR, "concurrent", request(KeysType.SIGNATURE), Flow.AUTOMATIC).operationId()).isEqualTo(ready.operationId());
            assertThat(generated).hasValue(1);
        }
        assertThatThrownBy(() -> service.create(ACTOR, "concurrent", request(KeysType.AGREEMENT), Flow.AUTOMATIC))
                .hasMessage("CERTIFICATE_IDEMPOTENCY_CONFLICT");
        Map<String, String> fieldsA = new LinkedHashMap<>(); fieldsA.put("B", "2"); fieldsA.put("A", "1");
        Map<String, String> fieldsB = new LinkedHashMap<>(); fieldsB.put("A", "1"); fieldsB.put("B", "2");
        var first = service.create(ACTOR, "sorted", request(KeysType.SIGNATURE, fieldsA), Flow.MANUAL);
        assertThat(service.create(ACTOR, "sorted", request(KeysType.SIGNATURE, fieldsB), Flow.MANUAL).operationId()).isEqualTo(first.operationId());
    }

    @Test void manualCombinedFlowTracksBothCaRequestsAndRequiresBothPublishedBeforeImport() {
        OperationResponse result = service.create(ACTOR, "manual", request(KeysType.SIGNATURE_AND_AGREEMENT), Flow.MANUAL);
        assertThat(result.state()).isEqualTo(State.PENDING);
        assertThat(result.requests()).extracting(RequestProgress::requestId).containsExactly("signature-request", "agreement-request");
        assertThat(registered).hasValue(2);
        assertThatThrownBy(() -> service.importContainer(result.operationId(), ACTOR)).hasMessage("CERTIFICATE_NOT_READY");
        OperationResponse pending = service.refresh(result.operationId(), ACTOR);
        assertThat(pending.state()).isEqualTo(State.PENDING);
        assertThat(pending.certificates()).isEmpty();
        agreementPublished.set(true);
        OperationResponse ready = service.refresh(result.operationId(), ACTOR);
        assertThat(ready.state()).isEqualTo(State.READY); assertThat(ready.download()).isNull();
        assertThat(ready.certificates()).hasSize(2);
        assertThat(service.certificate(result.operationId(), Purpose.AGREEMENT, ACTOR)).isEqualTo(Base64.getDecoder().decode(agreement.certificate()));
        OperationResponse importedResult = service.importContainer(result.operationId(), ACTOR);
        assertThat(importedResult.download()).isNotNull(); assertThat(imported).hasValue(1);
        assertThat(service.importContainer(result.operationId(), ACTOR).download().token()).isEqualTo(importedResult.download().token());
        assertThat(imported).hasValue(1);
        assertThat(service.download(result.operationId(), importedResult.download().token(), ACTOR)).isEqualTo(p12);
    }

    @Test void unknownRegistrationOutcomeIsRetainedAndSameIdempotencyKeyNeverRepeatsMutation() {
        behavior.set("fail-second-registration");
        assertThatThrownBy(() -> service.create(ACTOR, "unknown", request(KeysType.SIGNATURE_AND_AGREEMENT), Flow.MANUAL))
                .hasMessage("CIPHER_CERTIFICATE_UPSTREAM_REJECTED");
        OperationResponse existing = service.create(ACTOR, "unknown", request(KeysType.SIGNATURE_AND_AGREEMENT), Flow.MANUAL);
        assertThat(existing.state()).isEqualTo(State.AMBIGUOUS);
        assertThat(existing.requests()).hasSize(1);
        assertThat(existing.failureCode()).isEqualTo("CIPHER_CERTIFICATE_UPSTREAM_REJECTED");
        assertThat(generated).hasValue(1); assertThat(registered).hasValue(2);
        assertThatThrownBy(() -> service.refresh(existing.operationId(), ACTOR)).hasMessage("CERTIFICATE_OPERATION_REQUIRES_RECONCILIATION");
    }

    @Test void mismatchedCertificateIsRejectedBeforeImport() {
        behavior.set("wrong-certificate");
        assertThatThrownBy(() -> service.create(ACTOR, "wrong-key", request(KeysType.SIGNATURE), Flow.AUTOMATIC))
                .hasMessage("CIPHER_CERTIFICATE_RESPONSE_KEY_MISMATCH");
        assertThat(imported).hasValue(0);
        assertThat(service.create(ACTOR, "wrong-key", request(KeysType.SIGNATURE), Flow.AUTOMATIC).state()).isEqualTo(State.AMBIGUOUS);
    }

    @Test void downloadExpiryRemovesEncryptedSecretsAndAbandonedMutationFailsClosed() {
        OperationResponse ready = service.create(ACTOR, "expiry", request(KeysType.SIGNATURE), Flow.AUTOMATIC);
        clock.advance(Duration.ofMinutes(11));
        assertThatThrownBy(() -> service.download(ready.operationId(), ready.download().token(), ACTOR)).hasMessage("CERTIFICATE_DOWNLOAD_EXPIRED");
        service.cleanupExpiredSecrets();
        assertThat(service.get(ready.operationId(), ACTOR).state()).isEqualTo(State.EXPIRED);
        assertThat(db.queryForObject("SELECT original_container IS NULL AND container_password IS NULL AND csr_material IS NULL AND final_container IS NULL AND download_token IS NULL FROM esign.certificate_issuance_operations WHERE id=?", Boolean.class, ready.operationId())).isTrue();
        var reserved = repository.reserve(ACTOR, "abandoned", new ResolvedRequest("password", "test", 3, KeysType.SIGNATURE, Map.of("COMMON_NAME", "test"), "a".repeat(64)),
                Flow.AUTOMATIC, clock.instant(), clock.instant().plusSeconds(600), clock.instant().plusSeconds(1));
        clock.advance(Duration.ofSeconds(2)); service.cleanupExpiredSecrets();
        assertThat(repository.owned(reserved.operation().id(), ACTOR).state()).isEqualTo(State.AMBIGUOUS);
    }

    @Test void revokedAccessAndIitToggleStopBeforeUpstreamMutation() {
        doThrow(new SigningProblem(403, "ACCESS_DENIED")).when(access).require(any(), any(), any(), any(), any());
        assertThatThrownBy(() -> service.create(ACTOR, "denied", request(KeysType.SIGNATURE), Flow.AUTOMATIC)).hasMessage("ACCESS_DENIED");
        reset(access);
        var iit = service(properties, new ProviderPolicy(Provider.IIT));
        assertThatThrownBy(() -> iit.create(ACTOR, "iit", request(KeysType.SIGNATURE), Flow.AUTOMATIC)).hasMessage("CIPHER_PROVIDER_REQUIRED");
        assertThat(generated).hasValue(0);
        assertThat(db.queryForObject("SELECT count(*) FROM esign.certificate_issuance_operations", Integer.class)).isZero();
    }

    @Test void responseBodyStallTimesOutAcrossCompleteResponseAndOversizedBodyFailsClosed() {
        behavior.set("stalled-body");
        var shortDeadline = service(properties(Duration.ofMillis(150), 1024 * 1024), new ProviderPolicy(Provider.CIPHER));
        long started = System.nanoTime();
        assertThatThrownBy(() -> shortDeadline.create(ACTOR, "stall", request(KeysType.SIGNATURE), Flow.AUTOMATIC))
                .hasMessage("CIPHER_CERTIFICATE_TIMEOUT");
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(2));
        behavior.set("oversized");
        var smallBody = service(properties(Duration.ofSeconds(3), 100), new ProviderPolicy(Provider.CIPHER));
        assertThatThrownBy(() -> smallBody.create(ACTOR, "large", request(KeysType.SIGNATURE), Flow.AUTOMATIC))
                .hasMessage("CIPHER_CERTIFICATE_UNAVAILABLE");
        assertThat(service.get(db.queryForObject("SELECT id FROM esign.certificate_issuance_operations WHERE idempotency_key='large'", UUID.class), ACTOR).state()).isEqualTo(State.AMBIGUOUS);
    }

    @Test void changedUpstreamPasswordFailsClosedAndCannotDeliverUnknownPasswordContainer() {
        behavior.set("changed-password");
        assertThatThrownBy(() -> service.create(ACTOR, "password-mismatch", request(KeysType.SIGNATURE), Flow.AUTOMATIC))
                .hasMessage("CIPHER_CERTIFICATE_PASSWORD_MISMATCH");
        var existing = service.create(ACTOR, "password-mismatch", request(KeysType.SIGNATURE), Flow.AUTOMATIC);
        assertThat(existing.state()).isEqualTo(State.AMBIGUOUS); assertThat(existing.download()).isNull();
        assertThat(generated).hasValue(1); assertThat(issued).hasValue(0); assertThat(imported).hasValue(0);
    }

    @Test void reclaimedRefreshLeaseFencesPreviousWorkerResultsAndFailure() {
        var pending = service.create(ACTOR, "refresh-fence", request(KeysType.SIGNATURE), Flow.MANUAL);
        var oldWork = repository.begin(pending.operationId(), ACTOR, State.REFRESHING, clock.instant(), clock.instant().plusSeconds(1));
        clock.advance(Duration.ofSeconds(2)); service.cleanupExpiredSecrets();
        var newWork = repository.begin(pending.operationId(), ACTOR, State.REFRESHING, clock.instant(), clock.instant().plusSeconds(60));
        assertThat(newWork.operation().workVersion()).isGreaterThan(oldWork.operation().workVersion());
        assertThatThrownBy(() -> repository.stillPending(pending.operationId(), oldWork.operation().workVersion(), clock.instant()))
                .hasMessage("CERTIFICATE_OPERATION_STATE_CHANGED");
        assertThatThrownBy(() -> repository.requests(pending.operationId(), List.of(), oldWork.operation().workVersion(), clock.instant()))
                .hasMessage("CERTIFICATE_OPERATION_STATE_CHANGED");
        repository.refreshFailed(pending.operationId(), "OLD_WORK_ERROR", oldWork.operation().workVersion(), clock.instant());
        assertThat(repository.owned(pending.operationId(), ACTOR).state()).isEqualTo(State.REFRESHING);
        repository.stillPending(pending.operationId(), newWork.operation().workVersion(), clock.instant());
        assertThat(repository.owned(pending.operationId(), ACTOR).state()).isEqualTo(State.PENDING);
    }

    @Test void wrongEncryptionKeyRollsBackConsumptionAndValidKeyCanRetry() {
        var ready = service.create(ACTOR, "key-restoration", request(KeysType.SIGNATURE), Flow.AUTOMATIC);
        byte[] otherKey = new byte[32]; otherKey[0] = 1;
        var wrongKeyService = new CertificateIssuanceService(new CipherCertificateClient(properties, JSON), repository,
                properties, new SecretBox(Base64.getEncoder().encodeToString(otherKey)), access,
                new ProviderPolicy(Provider.CIPHER), JSON, clock);
        assertThatThrownBy(() -> wrongKeyService.download(ready.operationId(), ready.download().token(), ACTOR)).hasMessage("SECRET_DECRYPTION_FAILED");
        assertThat(service.get(ready.operationId(), ACTOR).state()).isEqualTo(State.READY);
        assertThat(service.download(ready.operationId(), ready.download().token(), ACTOR)).isEqualTo(p12);
    }

    @Test void plaintextRemoteEndpointIsRejectedBeforeReservationOrKeyGeneration() {
        var insecure = new IssuanceProperties(true, "http://cipher.example.test", "secret", "test", 3,
                null, null, null, null, null, 0, List.of());
        assertThatThrownBy(() -> service(insecure, new ProviderPolicy(Provider.CIPHER))
                .create(ACTOR, "insecure", request(KeysType.SIGNATURE), Flow.AUTOMATIC))
                .hasMessage("CERTIFICATE_ISSUANCE_UNAVAILABLE");
        assertThat(generated).hasValue(0);
        assertThat(db.queryForObject("SELECT count(*) FROM esign.certificate_issuance_operations", Integer.class)).isZero();
    }

    @Test void concurrentDownloadsDeliverExactlyOnce() throws Exception {
        var ready = service.create(ACTOR, "concurrent-download", request(KeysType.SIGNATURE), Flow.AUTOMATIC);
        CountDownLatch start = new CountDownLatch(1);
        try (var workers = Executors.newFixedThreadPool(2)) {
            var task = (java.util.concurrent.Callable<Boolean>) () -> {
                start.await();
                try {
                    assertThat(service.download(ready.operationId(), ready.download().token(), ACTOR)).isEqualTo(p12);
                    return true;
                } catch (SigningProblem rejected) {
                    assertThat(rejected.code()).isEqualTo("CERTIFICATE_DOWNLOAD_UNAVAILABLE");
                    return false;
                }
            };
            var first = workers.submit(task); var second = workers.submit(task); start.countDown();
            assertThat(List.of(first.get(3, TimeUnit.SECONDS), second.get(3, TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder(true, false);
        }
        assertThat(service.get(ready.operationId(), ACTOR).state()).isEqualTo(State.DELIVERED);
    }

    private CertificateIssuanceService service(IssuanceProperties settings, ProviderPolicy policy) {
        return new CertificateIssuanceService(new CipherCertificateClient(settings, JSON), repository,
                settings, secrets, access, policy, JSON, clock);
    }

    private IssuanceProperties properties(Duration timeout, int limit) {
        return new IssuanceProperties(true, "http://127.0.0.1:" + server.getAddress().getPort(), "cipher-token",
                "test", 3, Duration.ofSeconds(1), timeout, Duration.ofMinutes(5), Duration.ofDays(7), Duration.ofMinutes(10), limit, List.of());
    }

    private void respond(HttpExchange exchange) throws Exception {
        assertThat(exchange.getRequestHeaders().getFirst("Authorization")).isEqualTo("Bearer cipher-token");
        String path = exchange.getRequestURI().getPath();
        byte[] requestBytes = exchange.getRequestBody().readAllBytes();
        JsonNode request = requestBytes.length == 0 ? null : JSON.readTree(requestBytes);
        if (request != null) assertThat(exchange.getRequestHeaders().getFirst("Content-Type")).isEqualTo("application/json");
        Object response;
        if (path.endsWith("/keyGenerator")) {
            assertThat(exchange.getRequestMethod()).isEqualTo("POST");
            generated.incrementAndGet(); generationStarted.countDown();
            if (behavior.get().equals("block-generation")) assertThat(generationRelease.await(3, TimeUnit.SECONDS)).isTrue();
            if (behavior.get().equals("stalled-body")) {
                exchange.sendResponseHeaders(200, 1000); exchange.getResponseBody().write('{'); exchange.getResponseBody().flush();
                generationRelease.await(2, TimeUnit.SECONDS); exchange.close(); return;
            }
            if (behavior.get().equals("oversized")) { send(exchange, 200, "x".repeat(1000)); return; }
            assertThat(request.path("certificateAccessSpecifier").asString()).isEqualTo("PUBLIC");
            assertThat(request.path("password").asString()).isEqualTo("chosen-password");
            Map<String, Object> generatedKeys = new LinkedHashMap<>();
            generatedKeys.put("keyContainerData", Base64.getEncoder().encodeToString(p12));
            generatedKeys.put("password", behavior.get().equals("changed-password") ? "different-upstream-password" : "chosen-password");
            String type = request.path("generatedKeysType").asString();
            if (!type.equals("AGREEMENT")) generatedKeys.put("signatureKeyPkcs10Request", signature.csr());
            if (!type.equals("SIGNATURE")) generatedKeys.put("agreementKeyPkcs10Request", agreement.csr());
            response = generatedKeys;
        } else if (path.endsWith("/keyContainer/certificate")) {
            assertThat(exchange.getRequestMethod()).isEqualTo("PUT");
            imported.incrementAndGet(); imports.add(request);
            assertThat(request.path("password").asString()).isEqualTo("chosen-password");
            response = Map.of("keyContainerData", Base64.getEncoder().encodeToString(p12));
        } else if (path.endsWith("/certificateRequest.signing")) {
            assertThat(exchange.getRequestMethod()).isEqualTo("POST");
            int count = registered.incrementAndGet();
            assertThat(request.path("requestFormat").asString()).isEqualTo("PKCS10");
            if (behavior.get().equals("fail-second-registration") && count == 2) {
                send(exchange, 503, "do not reveal chosen-password or cipher-token"); return;
            }
            response = Map.of("requestObjectId", request.path("requestData").asString().equals(signature.csr()) ? "signature-request" : "agreement-request");
        } else if (path.endsWith("/status")) {
            assertThat(exchange.getRequestMethod()).isEqualTo("GET");
            boolean published = path.contains("signature-request") || agreementPublished.get();
            response = Map.of("processingFinished", published, "processingSuccessful", true,
                    "extendedStatusCode", published ? "0x1008" : "0x1001", "extendedStatusDescription", "not forwarded chosen-password");
        } else if (path.endsWith("/certificate")) {
            assertThat(exchange.getRequestMethod()).isEqualTo("POST"); issued.incrementAndGet();
            assertThat(request.path("requestFormat").asString()).isEqualTo("PKCS10");
            String certificate = request.path("requestData").asString().equals(signature.csr()) ? signature.certificate() : agreement.certificate();
            if (behavior.get().equals("wrong-certificate")) certificate = agreement.certificate();
            response = Map.of("base64Data", certificate);
        } else if (path.contains("/certificate/")) {
            assertThat(exchange.getRequestMethod()).isEqualTo("GET");
            response = Map.of("base64Data", path.endsWith("signature-request") ? signature.certificate() : agreement.certificate());
        } else throw new AssertionError("unexpected Cipher route " + path);
        send(exchange, 200, JSON.writeValueAsString(response));
    }

    private static void send(HttpExchange exchange, int status, String body) throws Exception {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (var response = exchange.getResponseBody()) { response.write(bytes); }
    }

    private static IssueRequest request(KeysType type) { return request(type, Map.of()); }
    private static IssueRequest request(KeysType type, Map<String, String> extra) {
        return new IssueRequest("chosen-password", null, null, type,
                new UserInfo("User", "Test", "Test User", "1234567890", null, null, null), null, extra);
    }

    private static Fixture fixture(String name, int serial) throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA"); generator.initialize(1024);
        var keys = generator.generateKeyPair(); var subject = new X500Name("CN=" + name);
        var signer = new JcaContentSignerBuilder("SHA256withRSA").build(keys.getPrivate());
        byte[] csr = new JcaPKCS10CertificationRequestBuilder(subject, keys.getPublic()).build(signer).getEncoded();
        X509CertificateHolder certificate = new JcaX509v3CertificateBuilder(subject, BigInteger.valueOf(serial),
                Date.from(Instant.now().minusSeconds(60)), Date.from(Instant.now().plusSeconds(86400)), subject, keys.getPublic()).build(signer);
        return new Fixture(Base64.getEncoder().encodeToString(csr), Base64.getEncoder().encodeToString(certificate.getEncoded()), certificate, keys.getPrivate());
    }

    private record Fixture(String csr, String certificate, X509CertificateHolder holder, java.security.PrivateKey privateKey) {}
    private static final class MutableClock extends Clock {
        private Instant now = Instant.parse("2026-10-08T10:00:00Z");
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
        void advance(Duration duration) { now = now.plus(duration); }
    }
}
