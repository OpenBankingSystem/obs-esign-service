package ua.obs.esign.transport;

import java.net.URI;
import java.util.Collections;
import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("esign.workloads")
public record WorkloadPermissions(Set<String> delegatedCallers, Set<String> documentOwners, Set<String> evidenceReaders) {
    public WorkloadPermissions {
        delegatedCallers = copy(delegatedCallers);
        documentOwners = copy(documentOwners);
        evidenceReaders = copy(evidenceReaders);
        if (!Collections.disjoint(delegatedCallers, documentOwners) || !Collections.disjoint(delegatedCallers, evidenceReaders)
                || !Collections.disjoint(documentOwners, evidenceReaders))
            throw new IllegalArgumentException("Signing workload responsibilities must use distinct identities");
    }

    static boolean validIdentity(String value) {
        try {
            var uri = URI.create(value);
            return value.length() <= 200 && "spiffe".equals(uri.getScheme()) && uri.getHost() != null
                    && uri.getUserInfo() == null && uri.getPort() == -1 && uri.getQuery() == null && uri.getFragment() == null
                    && uri.getPath() != null && !uri.getPath().isBlank();
        } catch (IllegalArgumentException | NullPointerException exception) { return false; }
    }

    private static Set<String> copy(Set<String> values) {
        if (values == null) return Set.of();
        if (values.stream().anyMatch(value -> !validIdentity(value)))
            throw new IllegalArgumentException("Workload allowlists must contain valid SPIFFE identities");
        return Set.copyOf(values);
    }
}
