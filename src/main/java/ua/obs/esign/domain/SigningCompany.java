package ua.obs.esign.domain;
/** One company of the person; the actor carries the profile they have there. */
public record SigningCompany(SigningActor actor, String name) {}
