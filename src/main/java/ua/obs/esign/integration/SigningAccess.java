package ua.obs.esign.integration;

import ua.obs.esign.domain.SigningActor;

public interface SigningAccess {
    SigningActor authenticate(String token, String workload);
    /** Companies where the person is an active member now. */
    java.util.List<ua.obs.esign.domain.SigningCompany> companies(SigningActor actor);
    void require(SigningActor actor, String feature, String action, String resourceType, String resourceId);
}
