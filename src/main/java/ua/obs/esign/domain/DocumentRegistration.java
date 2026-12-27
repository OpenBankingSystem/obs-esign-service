package ua.obs.esign.domain;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
/** Only the allowlisted resource owner may supply authoritative bytes and signature requirements. */
public record DocumentRegistration(UUID clientId, String resourceType, String resourceId, long resourceRevision,
                                   String contentHash, byte[] content, String displayJson, List<UUID> requiredSigners,
                                   Instant expiresAt, String ownerWorkload, String idempotencyKey) {}
