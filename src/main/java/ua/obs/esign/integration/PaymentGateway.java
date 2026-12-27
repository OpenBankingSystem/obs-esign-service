package ua.obs.esign.integration;

import java.util.UUID;
import ua.obs.esign.domain.SigningActor;

/** Payment owns authoritative content and performs the final revision/hash comparison. */
public interface PaymentGateway {
    record PreparedPayment(UUID clientId, UUID paymentId, long revision, String contentHash, String displayJson) {}
    boolean configured();
    PreparedPayment read(SigningActor actor, UUID paymentId);
    /** A recurring payment order: one signature covers its whole schedule. */
    PreparedPayment readStandingOrder(SigningActor actor, UUID orderId);
    void authorizeStandingOrder(UUID clientId, UUID orderId, long revision, String contentHash, String reference);
    void authorize(UUID clientId, UUID paymentId, long revision, String contentHash, String reference, String idempotencyKey);
}
