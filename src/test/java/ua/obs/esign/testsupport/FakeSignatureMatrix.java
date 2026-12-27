package ua.obs.esign.testsupport;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import ua.obs.esign.domain.ApprovalGroup;
import ua.obs.esign.domain.Inputs;
import ua.obs.esign.domain.SigningProblem;
import ua.obs.esign.integration.SignatureMatrix;

/** Sequential ALL groups, enough to exercise eSign against the matrix contract. */
public class FakeSignatureMatrix implements SignatureMatrix {
    public record Rule(UUID id, boolean otp, List<UUID> members) {}
    private static final class Started { UUID id, client, payment; long revision; String type, hash, state="OPEN"; Instant expires; List<Rule> rules; Map<UUID,Set<UUID>> signed=new HashMap<>(); }
    private final Map<UUID,Started> sessions=new LinkedHashMap<>();
    private final Set<String> evidence=new HashSet<>();
    public List<Rule> rules=List.of();
    public RuntimeException recordFailure;
    /** The matrix committed the signature but its reply was lost. */
    public boolean loseReply;
    /** Loses the reply to the n-th signature from now. */
    public int loseReplyAt;
    public int cancelled;
    public String lastOtp;

    public synchronized void clear() { sessions.clear(); evidence.clear(); loseReplyAt=0; }
    @Override public synchronized Session start(UUID clientId,String type,UUID paymentId,long revision,String contentHash,Instant expiresAt) {
        if (rules.isEmpty()) throw new SigningProblem(409,"SIGNATURE_MATRIX_NOT_CONFIGURED");
        for (var s:sessions.values()) if (s.type.equals(type) && s.payment.equals(paymentId) && s.revision==revision && !s.state.equals("CANCELLED")) return view(s);
        var s=new Started(); s.id=UUID.randomUUID(); s.type=type; s.client=clientId; s.payment=paymentId; s.revision=revision; s.hash=contentHash; s.expires=expiresAt; s.rules=rules;
        rules.forEach(rule -> s.signed.put(rule.id(),new HashSet<>())); sessions.put(s.id,s); return view(s);
    }
    @Override public synchronized Session read(UUID clientId,UUID sessionId) { return view(sessions.get(sessionId)); }
    @Override public synchronized Prepared prepare(UUID clientId,UUID sessionId,UUID groupId,UUID userId) {
        var s=sessions.get(sessionId); String payload=payload(s,groupId,userId);
        return new Prepared(payload,Inputs.hash(payload.getBytes(StandardCharsets.UTF_8)),s.rules.stream().anyMatch(r -> r.id().equals(groupId)&&r.otp()));
    }
    @Override public synchronized Session record(Evidence e) {
        if (recordFailure!=null) throw recordFailure;
        var s=sessions.get(e.sessionId());
        if (evidence.contains(e.evidenceId())) return view(s);
        if (!Inputs.hash(payload(s,e.groupId(),e.userId()).getBytes(StandardCharsets.UTF_8)).equals(e.payloadHash())) throw new SigningProblem(409,"SIGNATURE_EVIDENCE_REJECTED");
        boolean coded=s.rules.stream().anyMatch(r -> r.id().equals(e.groupId())&&r.otp());
        if (coded!=(e.otpVerificationId()!=null)) throw new SigningProblem(409,"SIGNATURE_CODE_REQUIRED");
        lastOtp=e.otpVerificationId();
        s.signed.get(e.groupId()).add(e.userId()); evidence.add(e.evidenceId());
        if (view(s).groups().stream().allMatch(ApprovalGroup::completed)) s.state="COMPLETED";
        if (loseReplyAt>0 && --loseReplyAt==0) throw new SigningProblem(503,"SIGNATURE_MATRIX_UNAVAILABLE");
        if (loseReply) { loseReply=false; throw new SigningProblem(503,"SIGNATURE_MATRIX_UNAVAILABLE"); }
        return view(s);
    }
    @Override public synchronized void cancel(UUID clientId,UUID sessionId) { sessions.get(sessionId).state="CANCELLED"; cancelled++; }

    private static String payload(Started s,UUID group,UUID user) {
        return String.join("\n","obs-signature-matrix-v1",s.client.toString(),s.id.toString(),"4",s.type,s.payment.toString(),
                Long.toString(s.revision),s.hash,group.toString(),user.toString());
    }
    private static Session view(Started s) {
        var groups=new ArrayList<ApprovalGroup>(); boolean available=true;
        for (var rule:s.rules) {
            var signed=s.signed.get(rule.id()); boolean done=signed.size()==rule.members().size();
            groups.add(new ApprovalGroup(rule.id(),"Group",rule.otp(),rule.members().size(),signed.size(),done,available&&!done,rule.members(),
                    rule.members().stream().filter(m -> !signed.contains(m)).toList()));
            available&=done;
        }
        return new Session(s.id,4,s.state,s.expires,groups);
    }
}
