package ua.obs.esign.issuance;

import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import tools.jackson.databind.ObjectMapper;
import ua.obs.esign.domain.ProviderPolicy;
import ua.obs.esign.domain.SigningActor;
import ua.obs.esign.domain.SigningProblem;
import ua.obs.esign.integration.SigningAccess;
import ua.obs.esign.security.SecretBox;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumMap;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import static ua.obs.esign.issuance.CipherCertificateClient.CipherFailure;
import static ua.obs.esign.issuance.IssuanceModels.*;
import static ua.obs.esign.issuance.IssuanceRepository.StoredOperation;

@Service
public class CertificateIssuanceService {
    private final CipherCertificateClient cipher;
    private final IssuanceRepository repository;
    private final IssuanceProperties properties;
    private final SecretBox secrets;
    private final SigningAccess access;
    private final ProviderPolicy policy;
    private final ObjectMapper json;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public CertificateIssuanceService(CipherCertificateClient cipher, IssuanceRepository repository,
                                      IssuanceProperties properties, SecretBox secrets, SigningAccess access,
                                      ProviderPolicy policy, ObjectMapper json, Clock clock) {
        this.cipher = cipher;
        this.repository = repository;
        this.properties = properties;
        this.secrets = secrets;
        this.access = access;
        this.policy = policy;
        this.json = json;
        this.clock = clock;
    }

    @ua.obs.esign.audit.AuditAttempt(action="CERTIFICATE_ISSUANCE_REQUESTED",operation="CREATE",resourceType="CERTIFICATE_ISSUANCE")
    public OperationResponse create(SigningActor actor, String idempotencyKey, IssueRequest request, Flow flow) {
        require(actor, "DOCUMENTS_CREATE", "CREATE", null);
        if (idempotencyKey == null || idempotencyKey.isBlank() || idempotencyKey.length() > 128)
            throw new SigningProblem(400, "CERTIFICATE_IDEMPOTENCY_KEY_REQUIRED");
        ResolvedRequest resolved = resolve(request);
        cipher.requireConfigured();
        // Verify the encryption key before an upstream side effect can generate private material.
        secrets.seal(new byte[0]);
        List<String> chain = chainCertificates();
        Instant now = clock.instant();
        IssuanceRepository.Reservation reservation = repository.reserve(actor, idempotencyKey, resolved, flow,
                now, now.plus(properties.operationTtl()), now.plus(properties.workTimeout()));
        UUID id = reservation.operation().id();
        if (!reservation.created()) return response(reservation.operation());
        try {
            CipherCertificateClient.GeneratedKeys generated = cipher.generate(resolved);
            Map<Purpose, String> csrs = validateGenerated(generated, resolved.type());
            String password = hasText(generated.password()) ? generated.password() : resolved.password();
            repository.generated(id, secrets.seal(decode(generated.keyContainerData())),
                    secrets.seal(password.getBytes(StandardCharsets.UTF_8)), secrets.seal(json.writeValueAsBytes(csrs)), clock.instant());
            if (hasText(generated.password()) && !generated.password().equals(resolved.password()))
                throw new CipherFailure(true, "CIPHER_CERTIFICATE_PASSWORD_MISMATCH");
            if (flow == Flow.AUTOMATIC) {
                List<IssuedCertificate> certificates = new ArrayList<>();
                for (Map.Entry<Purpose, String> csr : csrs.entrySet()) {
                    certificates.add(new IssuedCertificate(csr.getKey(), checkedCertificate(cipher.issue(resolved.cipId(), csr.getValue()), csr.getValue())));
                }
                String container = cipher.importCertificates(canonical(generated.keyContainerData()), password, withChain(certificates, chain));
                prepareDownload(id, certificates, decode(container), reservation.operation().workVersion());
            } else {
                List<RequestProgress> progress = new ArrayList<>();
                for (Map.Entry<Purpose, String> csr : csrs.entrySet()) {
                    String requestId = cipher.register(resolved.cipId(), csr.getValue());
                    if (!hasText(requestId) || requestId.length() > 255)
                        throw new CipherFailure(true, "CIPHER_CERTIFICATE_INVALID_RESPONSE");
                    progress.add(new RequestProgress(csr.getKey(), requestId.trim(), false, true, null, null));
                    // Keep every acknowledged request ID even if another registration has an unknown result.
                    repository.requests(id, progress, reservation.operation().workVersion(), clock.instant());
                }
                repository.pending(id, clock.instant());
            }
        } catch (CipherFailure failure) {
            repository.failed(id, failure.outcomeUnknown() ? State.AMBIGUOUS : State.FAILED, failure.code(), reservation.operation().workVersion(), clock.instant());
            throw new SigningProblem(502, failure.code());
        } catch (RuntimeException failure) {
            repository.failed(id, State.AMBIGUOUS, "CERTIFICATE_PROCESSING_INTERRUPTED", reservation.operation().workVersion(), clock.instant());
            if (failure instanceof SigningProblem problem) throw problem;
            throw new SigningProblem(503, "CERTIFICATE_PROCESSING_INTERRUPTED");
        }
        return response(repository.owned(id, actor));
    }

    public OperationResponse get(UUID id, SigningActor actor) {
        require(actor, "DOCUMENTS_READ", "READ", id);
        return response(repository.owned(id, actor));
    }

    @ua.obs.esign.audit.AuditAttempt(action="CERTIFICATE_REFRESH_STARTED",operation="UPDATE",resourceType="CERTIFICATE_ISSUANCE", resourceIndex=0)
    public OperationResponse refresh(UUID id, SigningActor actor) {
        require(actor, "DOCUMENTS_CREATE", "CREATE", id);
        cipher.requireConfigured();
        Instant now = clock.instant();
        IssuanceRepository.Work work = repository.begin(id, actor, State.REFRESHING, now, now.plus(properties.workTimeout()));
        if (!work.started()) return response(work.operation());
        try {
            List<RequestProgress> progress = new ArrayList<>();
            boolean failed = false;
            for (RequestProgress request : work.operation().requests()) {
                CipherCertificateClient.RequestStatus status = cipher.status(work.operation().cipId(), request.requestId());
                if (status.processingFinished() == null || status.processingSuccessful() == null)
                    throw new CipherFailure(false, "CIPHER_CERTIFICATE_INVALID_RESPONSE");
                if (status.extendedStatusCode() != null && !status.extendedStatusCode().matches("0x[0-9a-fA-F]{4,8}"))
                    throw new CipherFailure(false, "CIPHER_CERTIFICATE_INVALID_RESPONSE");
                progress.add(new RequestProgress(request.purpose(), request.requestId(), status.processingFinished(),
                        status.processingSuccessful(), status.extendedStatusCode(), null));
                // External descriptions can contain arbitrary request data; publish only stable status codes.
                failed |= status.processingFinished() && !status.processingSuccessful();
            }
            repository.requests(id, progress, work.operation().workVersion(), clock.instant());
            if (failed) repository.failed(id, State.FAILED, "CERTIFICATE_CA_REQUEST_FAILED", work.operation().workVersion(), clock.instant());
            else if (!progress.isEmpty() && progress.stream().allMatch(RequestProgress::downloadable)) {
                Map<Purpose, String> csrs = readCsrs(work.operation());
                List<IssuedCertificate> certificates = new ArrayList<>();
                for (RequestProgress request : progress) {
                    certificates.add(new IssuedCertificate(request.purpose(), checkedCertificate(
                            cipher.certificate(work.operation().cipId(), request.requestId()), csrs.get(request.purpose()))));
                }
                repository.ready(id, certificates, null, null, null, null, work.operation().workVersion(), clock.instant());
            } else repository.stillPending(id, work.operation().workVersion(), clock.instant());
        } catch (CipherFailure failure) {
            repository.refreshFailed(id, failure.code(), work.operation().workVersion(), clock.instant());
            throw new SigningProblem(502, failure.code());
        } catch (RuntimeException failure) {
            repository.refreshFailed(id, "CERTIFICATE_STATUS_REFRESH_FAILED", work.operation().workVersion(), clock.instant());
            if (failure instanceof SigningProblem problem) throw problem;
            throw new SigningProblem(503, "CERTIFICATE_STATUS_REFRESH_FAILED");
        }
        return response(repository.owned(id, actor));
    }

    @ua.obs.esign.audit.AuditAttempt(action="CERTIFICATE_IMPORT_STARTED",operation="UPDATE",resourceType="CERTIFICATE_ISSUANCE", resourceIndex=0)
    public OperationResponse importContainer(UUID id, SigningActor actor) {
        require(actor, "DOCUMENTS_CREATE", "CREATE", id);
        cipher.requireConfigured();
        List<String> chain = chainCertificates();
        Instant now = clock.instant();
        IssuanceRepository.Work work = repository.begin(id, actor, State.IMPORTING, now, now.plus(properties.workTimeout()));
        if (!work.started()) return response(work.operation());
        try {
            StoredOperation operation = work.operation();
            if (operation.originalContainer() == null || operation.password() == null || operation.certificates().isEmpty())
                throw new SigningProblem(409, "CERTIFICATE_CONTAINER_UNAVAILABLE");
            String container = Base64.getEncoder().encodeToString(secrets.open(operation.originalContainer()));
            String password = new String(secrets.open(operation.password()), StandardCharsets.UTF_8);
            String imported = cipher.importCertificates(container, password, withChain(operation.certificates(), chain));
            prepareDownload(id, operation.certificates(), decode(imported), work.operation().workVersion());
        } catch (CipherFailure failure) {
            repository.failed(id, failure.outcomeUnknown() ? State.AMBIGUOUS : State.FAILED, failure.code(), work.operation().workVersion(), clock.instant());
            throw new SigningProblem(502, failure.code());
        } catch (RuntimeException failure) {
            repository.failed(id, State.AMBIGUOUS, "CERTIFICATE_CONTAINER_IMPORT_INTERRUPTED", work.operation().workVersion(), clock.instant());
            if (failure instanceof SigningProblem problem) throw problem;
            throw new SigningProblem(503, "CERTIFICATE_CONTAINER_IMPORT_INTERRUPTED");
        }
        return response(repository.owned(id, actor));
    }

    public byte[] certificate(UUID id, Purpose purpose, SigningActor actor) {
        require(actor, "DOCUMENTS_READ", "READ", id);
        StoredOperation operation = repository.owned(id, actor);
        return operation.certificates().stream().filter(certificate -> certificate.purpose() == purpose)
                .findFirst().map(certificate -> decode(certificate.certificateBase64()))
                .orElseThrow(() -> new SigningProblem(409, "CERTIFICATE_NOT_READY"));
    }

    @ua.obs.esign.audit.AuditAttempt(action="CERTIFICATE_DELIVERED",operation="SUBMIT",resourceType="CERTIFICATE_ISSUANCE", resourceIndex=0)
    public byte[] download(UUID id, String token, SigningActor actor) {
        require(actor, "DOCUMENTS_READ", "READ", id);
        if (token == null || !token.matches("[A-Za-z0-9_-]{43}"))
            throw new SigningProblem(404, "CERTIFICATE_DOWNLOAD_UNAVAILABLE");
        return repository.consume(id, actor, sha256(token.getBytes(StandardCharsets.UTF_8)), clock.instant(), secrets::open);
    }

    @Scheduled(fixedDelayString = "${esign.issuance.cleanup-delay-ms:60000}")
    public void cleanupExpiredSecrets() { repository.cleanup(clock.instant()); }

    private void require(SigningActor actor, String feature, String action, UUID id) {
        policy.requireCipher();
        if (actor == null || actor.userId() == null || actor.profileId() == null || actor.clientId() == null)
            throw new SigningProblem(401, "CERTIFICATE_USER_CONTEXT_REQUIRED");
        access.require(actor, feature, action, "CERTIFICATE", id == null ? actor.clientId().toString() : id.toString());
    }

    private void prepareDownload(UUID id, List<IssuedCertificate> certificates, byte[] container, long workVersion) {
        if (container.length == 0) throw new CipherFailure(true, "CIPHER_CERTIFICATE_INVALID_RESPONSE");
        byte[] entropy = new byte[32];
        random.nextBytes(entropy);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(entropy);
        Instant now = clock.instant();
        repository.ready(id, certificates, secrets.seal(container), secrets.seal(token.getBytes(StandardCharsets.UTF_8)),
                sha256(token.getBytes(StandardCharsets.UTF_8)), now.plus(properties.downloadTtl()), workVersion, now);
    }

    private OperationResponse response(StoredOperation operation) {
        Download download = null;
        if (operation.state() == State.READY && operation.containerReady() && operation.token() != null
                && operation.expiresAt().isAfter(clock.instant()) && operation.downloadExpiresAt() != null
                && operation.downloadExpiresAt().isAfter(clock.instant())) {
            download = new Download(new String(secrets.open(operation.token()), StandardCharsets.UTF_8),
                    operation.downloadExpiresAt(), "client_certificate.p12", "application/x-pkcs12");
        }
        return new OperationResponse(operation.id(), operation.flow(), operation.state(), operation.requests(),
                operation.certificates(), download, operation.expiresAt(), operation.failureCode());
    }

    private ResolvedRequest resolve(IssueRequest request) {
        if (request == null || !hasText(request.password()) || request.password().length() > 1024)
            throw new SigningProblem(400, "CERTIFICATE_PASSWORD_REQUIRED");
        String cipId = hasText(request.cipId()) ? request.cipId().trim() : properties.cipId();
        Integer profileId = request.certificateProfileId() != null ? request.certificateProfileId() : properties.certificateProfileId();
        if (!hasText(cipId) || cipId.length() > 100 || profileId == null || profileId <= 0)
            throw new SigningProblem(400, "CERTIFICATE_PROFILE_REQUIRED");
        KeysType type = request.generatedKeysType() == null ? KeysType.SIGNATURE : request.generatedKeysType();
        Map<String, String> subject = new TreeMap<>();
        UserInfo user = request.userInfo();
        if (user != null) {
            put(subject, "SURNAME", user.surname()); put(subject, "GIVEN_NAME", user.givenName());
            put(subject, "COMMON_NAME", user.commonName()); put(subject, "DRFOU", user.drfou());
            put(subject, "MAIL", user.mail()); put(subject, "PASSPORT", user.passport());
            put(subject, "EXTERNAL_USER_ID", user.externalUserId());
        }
        OrganizationInfo organization = request.organizationInfo();
        if (organization != null) {
            put(subject, "ORGANIZATION_NAME", organization.organizationName()); put(subject, "EDRPOU", organization.edrpou());
            put(subject, "STREET_ADDRESS", organization.streetAddress()); put(subject, "STATE_OR_PROVINCE_NAME", organization.stateOrProvinceName());
        }
        if (request.additionalPkcs10Fields() != null) {
            if (request.additionalPkcs10Fields().size() > 50) throw new SigningProblem(400, "CERTIFICATE_SUBJECT_INVALID");
            request.additionalPkcs10Fields().forEach((key, value) -> put(subject, key, value));
        }
        if (subject.isEmpty()) throw new SigningProblem(400, "CERTIFICATE_SUBJECT_REQUIRED");
        Map<String, Object> payload = new TreeMap<>();
        payload.put("cipId", cipId); payload.put("certificateProfileId", profileId);
        payload.put("generatedKeysType", type.name()); payload.put("password", request.password()); payload.put("subject", subject);
        return new ResolvedRequest(request.password(), cipId, profileId, type, subject, sha256(json.writeValueAsBytes(payload)));
    }

    private Map<Purpose, String> validateGenerated(CipherCertificateClient.GeneratedKeys generated, KeysType type) {
        if (generated == null || !hasText(generated.keyContainerData()))
            throw new CipherFailure(true, "CIPHER_CERTIFICATE_INVALID_RESPONSE");
        Map<Purpose, String> csrs = new EnumMap<>(Purpose.class);
        if (type != KeysType.AGREEMENT) csrs.put(Purpose.SIGNATURE, checkedCsr(generated.signatureKeyPkcs10Request()));
        if (type != KeysType.SIGNATURE) csrs.put(Purpose.AGREEMENT, checkedCsr(generated.agreementKeyPkcs10Request()));
        return csrs;
    }

    private String checkedCsr(String value) {
        try {
            byte[] bytes = decode(value);
            new PKCS10CertificationRequest(bytes);
            return Base64.getEncoder().encodeToString(bytes);
        } catch (Exception invalid) {
            throw new CipherFailure(true, "CIPHER_CERTIFICATE_INVALID_RESPONSE");
        }
    }

    private String checkedCertificate(String value, String csr) {
        try {
            byte[] bytes = decode(value);
            X509CertificateHolder certificate = new X509CertificateHolder(bytes);
            PKCS10CertificationRequest request = new PKCS10CertificationRequest(decode(csr));
            if (!Arrays.equals(certificate.getSubjectPublicKeyInfo().getEncoded(), request.getSubjectPublicKeyInfo().getEncoded()))
                throw new IllegalArgumentException();
            return Base64.getEncoder().encodeToString(certificate.getEncoded());
        } catch (Exception invalid) {
            throw new CipherFailure(true, "CIPHER_CERTIFICATE_RESPONSE_KEY_MISMATCH");
        }
    }

    @SuppressWarnings("unchecked")
    private Map<Purpose, String> readCsrs(StoredOperation operation) {
        Map<String, String> stored = json.readValue(secrets.open(operation.csrs()), Map.class);
        Map<Purpose, String> result = new EnumMap<>(Purpose.class);
        stored.forEach((purpose, csr) -> result.put(Purpose.valueOf(purpose), csr));
        return result;
    }

    private List<String> chainCertificates() {
        try {
            List<String> result = new ArrayList<>();
            for (String certificate : properties.chainCertificates()) {
                result.add(Base64.getEncoder().encodeToString(new X509CertificateHolder(decode(certificate)).getEncoded()));
            }
            return result;
        } catch (Exception invalid) {
            throw new SigningProblem(503, "CERTIFICATE_CHAIN_CONFIGURATION_INVALID");
        }
    }

    private static List<String> withChain(List<IssuedCertificate> certificates, List<String> chain) {
        LinkedHashSet<String> result = new LinkedHashSet<>();
        certificates.forEach(certificate -> result.add(certificate.certificateBase64()));
        result.addAll(chain);
        return List.copyOf(result);
    }

    private byte[] decode(String value) {
        if (!hasText(value) || value.length() > (long) properties.maxResponseBytes())
            throw new CipherFailure(true, "CIPHER_CERTIFICATE_INVALID_RESPONSE");
        try { return Base64.getDecoder().decode(value.replaceAll("\\s+", "")); }
        catch (IllegalArgumentException invalid) { throw new CipherFailure(true, "CIPHER_CERTIFICATE_INVALID_RESPONSE"); }
    }

    private String canonical(String value) { return Base64.getEncoder().encodeToString(decode(value)); }
    private static boolean hasText(String value) { return value != null && !value.isBlank(); }
    private static void put(Map<String, String> subject, String key, String value) {
        if (hasText(key) && hasText(value)) {
            if (key.length() > 100 || value.length() > 2048) throw new SigningProblem(400, "CERTIFICATE_SUBJECT_INVALID");
            subject.put(key.trim(), value.trim());
        }
    }
    private static String sha256(byte[] value) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value)); }
        catch (Exception unavailable) { throw new IllegalStateException("SHA256_UNAVAILABLE"); }
    }
}
