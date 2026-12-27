package ua.obs.esign.domain;
import java.time.Instant;
import java.util.UUID;
public record KeyView(UUID id, UUID clientId, UUID userId, String thumbprint, String subject, String issuer,
                      String serialNumber, Instant validFrom, Instant validUntil, String state, long revision,
                      UUID approvedBy, Instant createdAt) {}
