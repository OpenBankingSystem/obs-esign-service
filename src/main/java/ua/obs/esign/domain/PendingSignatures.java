package ua.obs.esign.domain;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
/** Open requests this person still has to sign, by company. truncated: only the requests that expire first are shown. */
public record PendingSignatures(int total,boolean truncated,List<Company> companies) {
    /** current: the company of this session. Requests of the others open only after switching to them. */
    public record Company(UUID companyId,String name,boolean current,List<Request> requests) {}
    /** available is false while another group of the matrix has to sign before this person. */
    public record Request(UUID id,String resourceType,String resourceId,Instant expiresAt,boolean available,boolean codeRequired) {}
}
