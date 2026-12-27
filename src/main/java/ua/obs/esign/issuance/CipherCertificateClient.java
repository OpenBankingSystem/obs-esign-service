package ua.obs.esign.issuance;

import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;
import ua.obs.esign.domain.SigningProblem;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

@Component
public class CipherCertificateClient {
    private final IssuanceProperties properties;
    private final ObjectMapper json;
    private final HttpClient http;

    public CipherCertificateClient(IssuanceProperties properties, ObjectMapper json) {
        this.properties = properties;
        this.json = json;
        this.http = HttpClient.newBuilder().connectTimeout(properties.connectTimeout())
                .followRedirects(HttpClient.Redirect.NEVER).build();
    }

    public GeneratedKeys generate(IssuanceModels.ResolvedRequest request) {
        return call("POST", "/ro-jcmp/api/v1/keyGenerator", Map.of(
                "cipId", request.cipId(), "certificateProfileId", request.certificateProfileId(),
                "generatedKeysType", request.type().name(), "password", request.password(),
                "dataForPkcs10", request.subject(), "certificateAccessSpecifier", "PUBLIC"), GeneratedKeys.class, true);
    }

    public String issue(String cipId, String csr) {
        return call("POST", cip(cipId) + "/certificate", csr(csr), CertificateData.class, true).base64Data();
    }

    public String register(String cipId, String csr) {
        return call("POST", cip(cipId) + "/certificateRequest.signing", csr(csr), RegisteredRequest.class, true).requestObjectId();
    }

    public RequestStatus status(String cipId, String requestId) {
        return call("GET", cip(cipId) + "/certificateRequest.signing/" + segment(requestId) + "/status",
                null, RequestStatus.class, false);
    }

    public String certificate(String cipId, String requestId) {
        return call("GET", cip(cipId) + "/certificate/" + segment(requestId), null, CertificateData.class, false).base64Data();
    }

    public String importCertificates(String container, String password, List<String> certificates) {
        return call("PUT", "/ro-jcmp/api/v1/keyGenerator/keyContainer/certificate",
                Map.of("keyContainerData", container, "password", password, "certificates", certificates),
                ImportedContainer.class, true).keyContainerData();
    }

    private <T> T call(String method, String path, Object body, Class<T> responseType, boolean mutation) {
        requireConfigured();
        CompletableFuture<HttpResponse<byte[]>> pending = null;
        try {
            String base = properties.baseUrl().replaceAll("/+$", "");
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path))
                    .timeout(properties.requestTimeout()).header("Accept", "application/json")
                    .header("Authorization", "Bearer " + properties.token());
            if (body == null) request.GET();
            else request.header("Content-Type", "application/json")
                    .method(method, HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(body)));
            pending = http.sendAsync(request.build(), response -> new LimitedBody(properties.maxResponseBytes()));
            HttpResponse<byte[]> response = pending.get(properties.requestTimeout().toMillis(), TimeUnit.MILLISECONDS);
            int code = response.statusCode();
            if (code < 200 || code >= 300) {
                throw new CipherFailure(mutation && (code >= 500 || code == 408), "CIPHER_CERTIFICATE_UPSTREAM_REJECTED");
            }
            if (response.body().length == 0) throw new CipherFailure(mutation, "CIPHER_CERTIFICATE_INVALID_RESPONSE");
            T result = json.readValue(response.body(), responseType);
            if (result == null) throw new CipherFailure(mutation, "CIPHER_CERTIFICATE_INVALID_RESPONSE");
            return result;
        } catch (CipherFailure failure) {
            throw failure;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            if (pending != null) pending.cancel(true);
            throw new CipherFailure(mutation, "CIPHER_CERTIFICATE_INTERRUPTED");
        } catch (TimeoutException timeout) {
            if (pending != null) pending.cancel(true);
            throw new CipherFailure(mutation, "CIPHER_CERTIFICATE_TIMEOUT");
        } catch (ExecutionException | RuntimeException failure) {
            if (pending != null) pending.cancel(true);
            throw new CipherFailure(mutation, "CIPHER_CERTIFICATE_UNAVAILABLE");
        }
    }

    void requireConfigured() {
        if (!properties.enabled() || properties.baseUrl() == null || properties.baseUrl().isBlank()
                || properties.token() == null || properties.token().isBlank()) {
            throw new SigningProblem(503, "CERTIFICATE_ISSUANCE_UNAVAILABLE");
        }
        try {
            URI base = URI.create(properties.baseUrl());
            String host = base.getHost();
            boolean loopback = "localhost".equals(host) || "127.0.0.1".equals(host) || "[::1]".equals(host);
            if (!("https".equals(base.getScheme()) || "http".equals(base.getScheme()) && loopback)
                    || host == null || base.getRawUserInfo() != null || base.getRawQuery() != null
                    || base.getRawFragment() != null) throw new IllegalArgumentException();
        } catch (IllegalArgumentException invalid) {
            throw new SigningProblem(503, "CERTIFICATE_ISSUANCE_UNAVAILABLE");
        }
    }

    private static String cip(String cipId) { return "/ro-jcmp/api/v1/cip/" + segment(cipId); }
    private static String segment(String value) { return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20"); }
    private static Map<String, String> csr(String value) { return Map.of("requestData", value, "requestFormat", "PKCS10"); }

    public record GeneratedKeys(String keyContainerData, String password, String signatureKeyPkcs10Request,
                                String agreementKeyPkcs10Request) {
        @Override public String toString() { return "GeneratedKeys[redacted]"; }
    }
    public record RequestStatus(Boolean processingSuccessful, Boolean processingFinished,
                                String extendedStatusCode, String extendedStatusDescription) {}
    private record CertificateData(String base64Data) {}
    private record RegisteredRequest(String requestObjectId) {}
    private record ImportedContainer(String keyContainerData) {
        @Override public String toString() { return "ImportedContainer[redacted]"; }
    }

    public static final class CipherFailure extends RuntimeException {
        private final boolean outcomeUnknown;
        private final String code;
        CipherFailure(boolean outcomeUnknown, String code) {
            super(code, null, false, false);
            this.outcomeUnknown = outcomeUnknown;
            this.code = code;
        }
        public boolean outcomeUnknown() { return outcomeUnknown; }
        public String code() { return code; }
    }

    private static final class LimitedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final int maximum;
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private final CompletableFuture<byte[]> body = new CompletableFuture<>();
        private Flow.Subscription subscription;

        private LimitedBody(int maximum) { this.maximum = maximum; }
        @Override public CompletionStage<byte[]> getBody() { return body; }
        @Override public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(1);
        }
        @Override public void onNext(List<ByteBuffer> items) {
            for (ByteBuffer item : items) {
                if ((long) bytes.size() + item.remaining() > maximum) {
                    subscription.cancel();
                    body.completeExceptionally(new IllegalStateException("CIPHER_CERTIFICATE_RESPONSE_TOO_LARGE"));
                    return;
                }
                byte[] chunk = new byte[item.remaining()];
                item.get(chunk);
                bytes.writeBytes(chunk);
            }
            subscription.request(1);
        }
        @Override public void onError(Throwable throwable) { body.completeExceptionally(throwable); }
        @Override public void onComplete() { body.complete(bytes.toByteArray()); }
    }
}
