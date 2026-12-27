package ua.obs.esign.integration;

import com.google.protobuf.Timestamp;
import io.grpc.ManagedChannel;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import jakarta.annotation.PreDestroy;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import ua.obs.esign.domain.SigningActor;
import ua.obs.esign.domain.SigningProblem;
import ua.obs.esign.integration.accesswire.CheckProfilePermissionRequest;
import ua.obs.esign.integration.accesswire.CorporateProfileAccessServiceGrpc;
import ua.obs.esign.integration.accesswire.ListAccessibleProfilesRequest;
import ua.obs.esign.integration.accesswire.ResolveProfileAccessRequest;
import ua.obs.esign.integration.authwire.AccessContextServiceGrpc;
import ua.obs.esign.integration.authwire.ResolveAccessContextRequest;

/** Auth and current Corporate Access decisions are authoritative; no local JWT/role bypass. */
@Component
public final class GrpcSigningAccess implements SigningAccess {
    private final ManagedChannel auth;
    private final ManagedChannel access;
    private final ExternalCalls calls;
    private final Clock clock;
    private final long deadlineMs;

    @Autowired
    public GrpcSigningAccess(DependencyProperties config, ExternalCalls calls, Clock clock) {
        this.calls = calls;
        this.clock = clock;
        this.deadlineMs = config.deadlineMs();
        auth = GrpcDependencyChannels.create(config.auth(), config.certificate(), config.privateKey(), config.ca(), 16384);
        ManagedChannel accessChannel;
        try { accessChannel = GrpcDependencyChannels.create(config.access(), config.certificate(), config.privateKey(), config.ca(), 131072); }
        catch (RuntimeException exception) { if (auth != null) auth.shutdownNow(); throw exception; }
        access = accessChannel;
    }

    GrpcSigningAccess(ManagedChannel auth, ManagedChannel access, ExternalCalls calls, Clock clock, long deadlineMs) {
        this.auth = auth; this.access = access; this.calls = calls; this.clock = clock; this.deadlineMs = deadlineMs;
    }

    @Override
    public SigningActor authenticate(String token, String workload) {
        if (token == null || token.isBlank() || token.length() > 8192 || token.chars().anyMatch(Character::isWhitespace))
            throw new SigningProblem(401, "INVALID_ACCESS_TOKEN");
        if (auth == null) throw unavailable();
        try {
            var result = calls.call(() -> AccessContextServiceGrpc.newBlockingStub(auth)
                    .withDeadlineAfter(deadlineMs, TimeUnit.MILLISECONDS).resolveAccessContext(
                            ResolveAccessContextRequest.newBuilder().setAccessToken(token)
                                    .setExpectedAudience("obs-corporate-api").build()));
            fresh(result.hasEvaluatedAt(), result.getEvaluatedAt());
            if (result.getAssurancePolicy().isBlank() || result.getAssurancePolicy().length() > 128)
                throw new IllegalArgumentException("Invalid assurance policy");
            return new SigningActor(identifier(result.getUserId()), identifier(result.getProfileId()),
                    identifier(result.getLegalEntityId()), token, workload, identifier(result.getSessionId()));
        } catch (StatusRuntimeException exception) {
            if (exception.getStatus().getCode() == Status.Code.UNAUTHENTICATED)
                throw new SigningProblem(401, "INVALID_ACCESS_TOKEN");
            throw unavailable();
        } catch (IllegalArgumentException exception) { throw new SigningProblem(503, "INVALID_ACCESS_CONTEXT"); }
    }

    @Override
    public java.util.List<ua.obs.esign.domain.SigningCompany> companies(SigningActor actor) {
        if (actor == null) throw new SigningProblem(401, "AUTHENTICATION_REQUIRED");
        if (access == null) throw unavailable();
        var result = new java.util.ArrayList<ua.obs.esign.domain.SigningCompany>(); var token = "";
        try {
            do {
                // Partial numbers would look complete, so too many companies are an error.
                if (result.size() >= 200) throw new SigningProblem(400, "TOO_MANY_COMPANIES");
                String next = token;
                var page = calls.call(() -> CorporateProfileAccessServiceGrpc.newBlockingStub(access).withDeadlineAfter(deadlineMs, TimeUnit.MILLISECONDS)
                        .listAccessibleProfiles(ListAccessibleProfilesRequest.newBuilder().setUserId(actor.userId().toString()).setPageSize(50).setPageToken(next).build()));
                for (var profile : page.getProfilesList()) result.add(new ua.obs.esign.domain.SigningCompany(new SigningActor(actor.userId(), identifier(profile.getProfileId()),
                        identifier(profile.getLegalEntityId()), actor.token(), actor.workload(), actor.sessionId()), profile.getLegalEntityDisplayName()));
                token = page.getNextPageToken();
            } while (!token.isEmpty());
            return result;
        } catch (StatusRuntimeException exception) { throw unavailable(); }
        catch (IllegalArgumentException exception) { throw new SigningProblem(503, "INVALID_ACCESS_DECISION"); }
    }

    @Override
    public void require(SigningActor actor, String feature, String action, String resourceType, String resourceId) {
        if (actor == null || actor.userId() == null || actor.profileId() == null || actor.clientId() == null)
            throw new SigningProblem(401, "AUTHENTICATION_REQUIRED");
        if (access == null) throw unavailable();
        try {
            var membership = calls.call(() -> CorporateProfileAccessServiceGrpc.newBlockingStub(access)
                    .withDeadlineAfter(deadlineMs, TimeUnit.MILLISECONDS).resolveProfileAccess(
                            ResolveProfileAccessRequest.newBuilder().setUserId(actor.userId().toString())
                                    .setProfileId(actor.profileId().toString()).build()));
            if (!membership.getAllowed() || !actor.userId().toString().equals(membership.getUserId())
                    || !actor.profileId().toString().equals(membership.getProfileId())
                    || !actor.clientId().toString().equals(membership.getLegalEntityId()))
                throw new SigningProblem(403, "ACCESS_DENIED");
            fresh(membership.hasEvaluatedAt(), membership.getEvaluatedAt());
            policy(membership.getPolicyRevision());
            var permission = calls.call(() -> CorporateProfileAccessServiceGrpc.newBlockingStub(access)
                    .withDeadlineAfter(deadlineMs, TimeUnit.MILLISECONDS).checkProfilePermission(
                            CheckProfilePermissionRequest.newBuilder().setUserId(actor.userId().toString())
                                    .setProfileId(actor.profileId().toString()).setLegalEntityId(actor.clientId().toString())
                                    .setFeatureCode(feature).setAction(action).setResourceType(resourceType)
                                    .setResourceId(resourceId).build()));
            if (!permission.getAllowed()) throw new SigningProblem(403, "ACCESS_DENIED");
            fresh(permission.hasEvaluatedAt(), permission.getEvaluatedAt());
            policy(permission.getPolicyRevision());
        } catch (StatusRuntimeException exception) { throw unavailable(); }
        catch (IllegalArgumentException exception) { throw new SigningProblem(503, "INVALID_ACCESS_DECISION"); }
    }

    private void fresh(boolean present, Timestamp timestamp) {
        if (!present || timestamp.getSeconds() < -62_135_596_800L || timestamp.getSeconds() > 253_402_300_799L
                || timestamp.getNanos() < 0 || timestamp.getNanos() > 999_999_999)
            throw new IllegalArgumentException("Invalid decision timestamp");
        Instant evaluatedAt = Instant.ofEpochSecond(timestamp.getSeconds(), timestamp.getNanos());
        Instant now = clock.instant();
        if (evaluatedAt.isBefore(now.minusSeconds(30)) || evaluatedAt.isAfter(now.plusSeconds(5)))
            throw new IllegalArgumentException("Stale decision timestamp");
    }

    private static void policy(String value) {
        if (value.isBlank() || value.length() > 128 || value.codePoints().anyMatch(Character::isISOControl))
            throw new IllegalArgumentException("Invalid policy revision");
    }

    private static UUID identifier(String value) {
        UUID id = UUID.fromString(value);
        if (id.version() != 7 || id.variant() != 2 || !id.toString().equals(value))
            throw new IllegalArgumentException("Auth identifiers must be UUID v7");
        return id;
    }

    private static SigningProblem unavailable() { return new SigningProblem(503, "ACCESS_SERVICE_UNAVAILABLE"); }
    @PreDestroy public void close() {
        if (auth != null) auth.shutdownNow();
        if (access != null) access.shutdownNow();
    }
}
