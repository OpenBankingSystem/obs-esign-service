package ua.obs.esign.crypto;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.bouncycastle.cms.CMSException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import ua.obs.esign.domain.ProviderPolicy;
import ua.obs.esign.domain.SigningProblem;

/** Cipher CaaS API v1 ticket protocol; request bodies are never logged or persisted. */
@Component
public final class CipherCryptoProvider implements CryptoProvider {
    private static final Logger LOG = LoggerFactory.getLogger(CipherCryptoProvider.class);
    private final CipherProperties properties;
    private final ObjectMapper mapper;
    private final ProviderPolicy policy;
    private final HttpClient client;

    public CipherCryptoProvider(CipherProperties properties, ObjectMapper mapper, ProviderPolicy policy) {
        this.properties = properties;
        this.mapper = mapper;
        this.policy = policy;
        this.client = HttpClient.newBuilder().connectTimeout(properties.connectTimeout())
                .followRedirects(HttpClient.Redirect.NEVER).build();
    }

    @Override
    public byte[] sign(byte[] content, byte[] keyContainer, String password) {
        policy.requireCipher();
        requireBytes(content);
        requireBytes(keyContainer);
        if (password == null || password.isEmpty()) throw new SigningProblem(400, "KEY_PASSWORD_REQUIRED");
        long deadline = deadline();
        String ticket = null;
        byte[] credentials = null;
        try {
            ticket = createSession(deadline);
            request("PUT", path(ticket, "/keyStore"), "application/octet-stream", keyContainer, deadline, false);
            request("POST", path(ticket, "/data"), "application/octet-stream", content, deadline, false);
            var options = new java.util.LinkedHashMap<String, String>();
            options.put("signatureType", "detached");
            options.put("cadesType", properties.cadesType());
            options.put("asicForm", "NONE");
            options.put("xadesType", "NONE");
            options.put("padesType", "NONE");
            options.put("embedCertificateType", "signerCert");
            options.put("dataToSignQualifier", "notSignedBefore");
            options.put("duplicateSign", "false");
            options.put("exclusiveTaskExecutor", "false");
            if (properties.caId() != null && !properties.caId().isBlank()) options.put("caId", properties.caId());
            request("PUT", path(ticket, "/option"), "application/json", json(options), deadline, false);
            credentials = json(Map.of("keyStorePassword", password));
            request("POST", path(ticket, "/ds/creator"), "application/json", credentials, deadline, false);
            while (request("GET", path(ticket, "/ds/creator"), null, null, deadline, true).statusCode() == 202)
                pause(deadline);
            HttpResponse<byte[]> response = request("GET", path(ticket, "/ds/data"), null, null, deadline, false);
            if (!response.headers().firstValue("Content-Type").orElse("")
                    .toLowerCase(java.util.Locale.ROOT).startsWith("application/octet-stream")
                    || response.body().length == 0) throw invalidResponse();
            return response.body();
        } finally {
            if (credentials != null) Arrays.fill(credentials, (byte) 0);
            deleteSession(ticket);
        }
    }

    @Override
    public Verification verify(byte[] content, byte[] signature, byte[] expectedCertificate) {
        requireBytes(content);
        requireBytes(signature);
        requireBytes(expectedCertificate);
        final CmsSignerBinding binding;
        try {
            binding = CmsSignerBinding.from(signature, expectedCertificate);
        } catch (IOException | CMSException | IllegalArgumentException e) {
            return new Verification(false, "SIGNER_CERTIFICATE_MISMATCH");
        }
        long deadline = deadline();
        String ticket = null;
        try {
            ticket = createSession(deadline);
            request("POST", path(ticket, "/data"), "application/octet-stream", content, deadline, false);
            request("POST", path(ticket, "/ds/data"), "application/octet-stream", signature, deadline, false);
            request("PUT", path(ticket, "/option"), "application/json", json(Map.of(
                    "signatureType", "detached", "dataTsVerifyOption", "verifyIfPresent",
                    "signatureTsVerifyOption", "verifyIfPresent")), deadline, false);
            request("POST", path(ticket, "/ds/verifier"), "text/plain", new byte[0], deadline, false);
            HttpResponse<byte[]> response = request("GET", path(ticket, "/ds/verifier"), null, null, deadline, true);
            if (response.statusCode() == 406) return new Verification(false, "SIGNATURE_INVALID");
            if (response.statusCode() != 200) throw invalidResponse();
            JsonNode results = parse(response.body()).path("verifyResults");
            if (!results.isArray() || results.size() != 1) return new Verification(false, "SIGNATURE_INVALID");
            for (JsonNode result : results) {
                if (!"SUCCESS".equals(result.path("status").asText())
                        || !result.path("isValid").isBoolean() || !result.path("isValid").booleanValue()
                        || !"DETACHED".equals(result.path("signatureType").asText())
                        || !timestampsValid(result)) return new Verification(false, "SIGNATURE_INVALID");
                if (!binding.matches(result.path("signerInfo")))
                    return new Verification(false, "SIGNER_CERTIFICATE_MISMATCH");
            }
            return new Verification(true, "VALID");
        } finally {
            deleteSession(ticket);
        }
    }

    private boolean timestampsValid(JsonNode result) {
        JsonNode contentTimestamp = result.path("contentTimestamp");
        if (!contentTimestamp.isMissingNode() && !contentTimestamp.isNull() && !timestampValid(contentTimestamp))
            return false;
        JsonNode signatures = result.path("signatureTimestamps");
        if (signatures.isMissingNode() || signatures.isNull()) return true;
        if (!signatures.isArray()) return false;
        for (JsonNode timestamp : signatures) if (!timestampValid(timestamp)) return false;
        return true;
    }

    private boolean timestampValid(JsonNode timestamp) {
        return timestamp.isObject() && timestamp.path("isValid").isBoolean()
                && timestamp.path("isValid").booleanValue() && timestamp.path("isFailure").isBoolean()
                && !timestamp.path("isFailure").booleanValue();
    }

    private String createSession(long deadline) {
        String ticket = parse(request("POST", "/ticket", "application/json", null, deadline, false).body())
                .path("ticketUuid").asText("");
        try {
            if (!UUID.fromString(ticket).toString().equalsIgnoreCase(ticket)) throw new IllegalArgumentException();
        } catch (IllegalArgumentException e) {
            throw invalidResponse();
        }
        return ticket;
    }

    private void deleteSession(String ticket) {
        if (ticket == null) return;
        try {
            request("DELETE", path(ticket, ""), null, null,
                    System.nanoTime() + properties.requestTimeout().toNanos(), false);
        } catch (SigningProblem e) {
            // Never log ticket UUIDs, credentials, key bytes, signed data, or upstream errors.
            LOG.warn("Cipher session cleanup failed; check Cipher session expiration and connectivity");
        }
    }

    private HttpResponse<byte[]> request(String method, String path, String contentType, byte[] body,
            long deadline, boolean operationStatus) {
        long remaining = deadline - System.nanoTime();
        if (remaining <= 0) throw timeout();
        try {
            HttpRequest.Builder builder = HttpRequest.newBuilder(baseUri(path))
                    .timeout(Duration.ofNanos(Math.min(remaining, properties.requestTimeout().toNanos())))
                    .header("Accept", path.endsWith("/ds/data") && method.equals("GET")
                            ? "application/octet-stream" : "application/json");
            if (contentType != null) builder.header("Content-Type", contentType);
            if (properties.token() != null && !properties.token().isBlank())
                builder.header("Authorization", "Bearer " + properties.token());
            HttpResponse<byte[]> response = sendWithinDeadline(builder.method(method, body == null
                            ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body)).build(),
                    Math.min(deadline, System.nanoTime() + properties.requestTimeout().toNanos()));
            int status = response.statusCode();
            if (status != 200 && !(method.equals("DELETE") && status == 204)
                    && !(operationStatus && (status == 202 && path.endsWith("/ds/creator")
                            || status == 406 && path.endsWith("/ds/verifier"))))
                throw new SigningProblem(status == 503 ? 503 : 502, "CIPHER_OPERATION_FAILED");
            return response;
        } catch (HttpTimeoutException e) {
            throw timeout();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SigningProblem(503, "CIPHER_OPERATION_INTERRUPTED");
        } catch (IOException | IllegalArgumentException e) {
            throw new SigningProblem(502, "CIPHER_CONNECTION_FAILED");
        }
    }

    private HttpResponse<byte[]> sendWithinDeadline(HttpRequest request, long deadline)
            throws IOException, InterruptedException {
        // JDK HttpRequest.timeout covers response headers. This future completes after the body,
        // so a slow/stalled response cannot bypass the request or total-operation deadline.
        CompletableFuture<HttpResponse<byte[]>> response = client.sendAsync(request,
                ignored -> new LimitedBodySubscriber(properties.maxResponseBytes()));
        try {
            long remaining = deadline - System.nanoTime();
            if (remaining <= 0) throw new TimeoutException();
            return response.get(remaining, TimeUnit.NANOSECONDS);
        } catch (TimeoutException e) {
            response.cancel(true);
            throw new HttpTimeoutException("Cipher request deadline exceeded");
        } catch (InterruptedException e) {
            response.cancel(true);
            throw e;
        } catch (ExecutionException e) {
            if (e.getCause() instanceof HttpTimeoutException timeout) throw timeout;
            throw new IOException("Cipher request failed");
        }
    }

    private URI baseUri(String path) {
        String base = properties.baseUrl();
        if (base == null || base.isBlank()) throw new SigningProblem(503, "CIPHER_NOT_CONFIGURED");
        try {
            URI uri = URI.create(base);
            String host = uri.getHost();
            boolean loopback = "localhost".equals(host) || "127.0.0.1".equals(host) || "[::1]".equals(host);
            if (host == null || uri.getUserInfo() != null || uri.getQuery() != null || uri.getFragment() != null
                    || !("https".equals(uri.getScheme()) || "http".equals(uri.getScheme()) && loopback))
                throw new IllegalArgumentException();
            return URI.create(base.replaceAll("/+$", "") + path);
        } catch (IllegalArgumentException e) {
            throw new SigningProblem(503, "CIPHER_CONFIGURATION_INVALID");
        }
    }

    private long deadline() { return System.nanoTime() + properties.operationTimeout().toNanos(); }
    private String path(String ticket, String suffix) { return "/ticket/" + ticket + suffix; }
    private byte[] json(Object value) {
        try { return mapper.writeValueAsBytes(value); }
        catch (RuntimeException e) { throw invalidResponse(); }
    }
    private JsonNode parse(byte[] value) {
        try {
            JsonNode node = mapper.readTree(value);
            if (node == null || !node.isObject()) throw invalidResponse();
            return node;
        } catch (RuntimeException e) { throw invalidResponse(); }
    }
    private void requireBytes(byte[] value) {
        if (value == null || value.length == 0) throw new SigningProblem(400, "CRYPTO_DATA_REQUIRED");
    }
    private void pause(long deadline) {
        long remaining = deadline - System.nanoTime();
        if (remaining <= 0) throw timeout();
        try { Thread.sleep(Duration.ofNanos(Math.min(remaining, properties.pollInterval().toNanos()))); }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SigningProblem(503, "CIPHER_OPERATION_INTERRUPTED");
        }
    }
    private SigningProblem timeout() { return new SigningProblem(504, "CIPHER_TIMEOUT"); }
    private SigningProblem invalidResponse() { return new SigningProblem(502, "CIPHER_RESPONSE_INVALID"); }

    /** Bound bytes before allocation; cancellation also stops an endless response body. */
    static final class LimitedBodySubscriber implements HttpResponse.BodySubscriber<byte[]> {
        private final int limit;
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private final CompletableFuture<byte[]> completed = new CompletableFuture<>();
        private Flow.Subscription subscription;
        LimitedBodySubscriber(int limit) { this.limit = limit; }
        @Override public CompletionStage<byte[]> getBody() { return completed; }
        @Override public void onSubscribe(Flow.Subscription value) { subscription = value; value.request(1); }
        @Override public void onNext(List<ByteBuffer> buffers) {
            long incoming = buffers.stream().mapToLong(ByteBuffer::remaining).sum();
            if (incoming > limit - bytes.size()) {
                subscription.cancel();
                completed.completeExceptionally(new IOException("Cipher response exceeds limit"));
                return;
            }
            for (ByteBuffer buffer : buffers) {
                byte[] chunk = new byte[buffer.remaining()];
                buffer.get(chunk);
                bytes.writeBytes(chunk);
            }
            subscription.request(1);
        }
        @Override public void onError(Throwable error) { completed.completeExceptionally(error); }
        @Override public void onComplete() { completed.complete(bytes.toByteArray()); }
    }
}
