package ua.obs.esign.domain;

import java.util.UUID;
import com.fasterxml.jackson.annotation.JsonIgnore;

public record SigningActor(UUID userId, UUID profileId, UUID clientId, @JsonIgnore String token, String workload, UUID sessionId) {
    public SigningActor(UUID userId, UUID profileId, UUID clientId, String token, String workload) {
        this(userId, profileId, clientId, token, workload, null);
    }
    @Override public String toString() { return "SigningActor[userId=" + userId + ", clientId=" + clientId + "]"; }
}
