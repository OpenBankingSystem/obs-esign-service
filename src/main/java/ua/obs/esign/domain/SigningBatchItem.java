package ua.obs.esign.domain;
import java.util.UUID;
/** Result for one payment or signing request of a batch: the request when it succeeded, otherwise a problem code. */
public record SigningBatchItem(UUID id, SigningRequestView request, String code) {}
