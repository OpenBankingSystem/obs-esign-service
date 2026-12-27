package ua.obs.esign.domain;
import java.util.List;
import java.util.UUID;
/** Progress of one signature matrix group, as the matrix service reports it. */
public record ApprovalGroup(UUID id, String name, boolean otpRequired, int requiredSignatures, int collectedSignatures,
                            boolean completed, boolean available, List<UUID> members, List<UUID> remainingMembers) {}
