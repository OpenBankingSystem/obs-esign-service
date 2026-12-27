package ua.obs.esign.application;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import ua.obs.esign.domain.*;
import ua.obs.esign.integration.SignatureMatrix;
import ua.obs.esign.integration.SigningAccess;

/** Shows what waits for the person in all their companies; signing itself still happens in the selected company. */
@Service
public class PendingSignatureQueries {
    private static final int LIMIT=200;
    private record Row(UUID id,UUID clientId,String type,String resourceId,Instant expires,UUID session,boolean signed) {}
    private final JdbcTemplate db;
    private final SigningAccess access;
    private final SignatureMatrix matrix;
    private final Clock clock;
    public PendingSignatureQueries(JdbcTemplate db,SigningAccess access,SignatureMatrix matrix,Clock clock) { this.db=db; this.access=access; this.matrix=matrix; this.clock=clock; }

    public PendingSignatures pending(SigningActor actor) {
        var companies=access.companies(actor);
        var ids=companies.stream().map(company -> company.actor().clientId().toString()).toList();
        var rows=ids.isEmpty()?List.<Row>of():db.query("SELECT r.id,r.client_id,r.resource_type,r.resource_id,r.expires_at,r.matrix_session_id,"
                +"EXISTS(SELECT 1 FROM esign.signatures s WHERE s.request_id=r.id AND s.user_id=?) OR EXISTS(SELECT 1 FROM esign.test_approvals t WHERE t.request_id=r.id AND t.user_id=?) AS signed "
                +"FROM esign.requests r WHERE r.state='OPEN' AND r.client_id=ANY(?::uuid[]) AND r.expires_at>? AND ?=ANY(r.required_signers) ORDER BY r.expires_at,r.id LIMIT "+(LIMIT+1),
                (r,n) -> new Row(r.getObject("id",UUID.class),r.getObject("client_id",UUID.class),r.getString("resource_type"),r.getString("resource_id"),
                        r.getTimestamp("expires_at").toInstant(),r.getObject("matrix_session_id",UUID.class),r.getBoolean("signed")),
                actor.userId(),actor.userId(),"{"+String.join(",",ids)+"}",Timestamp.from(clock.instant()),actor.userId());
        boolean truncated=rows.size()>LIMIT; if (truncated) rows=rows.subList(0,LIMIT);
        var byCompany=new HashMap<UUID,List<PendingSignatures.Request>>(); var actors=new HashMap<UUID,SigningActor>();
        companies.forEach(company -> actors.put(company.actor().clientId(),company.actor()));
        for (var row:rows) {
            var request=waiting(actors.get(row.clientId),row);
            if (request!=null) byCompany.computeIfAbsent(row.clientId,id -> new ArrayList<>()).add(request);
        }
        return new PendingSignatures(byCompany.values().stream().mapToInt(List::size).sum(),truncated,companies.stream().filter(company -> byCompany.containsKey(company.actor().clientId()))
                .map(company -> new PendingSignatures.Company(company.actor().clientId(),company.name(),company.actor().clientId().equals(actor.clientId()),List.copyOf(byCompany.get(company.actor().clientId())))).toList());
    }
    /** Null when the person has nothing left to sign there or may no longer sign it. */
    private PendingSignatures.Request waiting(SigningActor actor,Row row) {
        if (row.session==null && row.signed) return null;
        boolean money=SigningOperations.movesMoney(row.type);
        try { access.require(actor,money?"PAYMENTS_APPROVE":"DOCUMENTS_CREATE",money?"APPROVE":"CREATE",row.type,row.resourceId); }
        catch (SigningProblem denied) { if (denied.httpStatus()==403) return null; throw denied; }
        if (row.session==null) return new PendingSignatures.Request(row.id,row.type,row.resourceId,row.expires,true,false);
        var session=matrix.read(row.clientId,row.session);
        var own=session.groups().stream().filter(group -> group.remainingMembers().contains(actor.userId())).toList();
        if (!session.open() || own.isEmpty()) return null;
        var next=own.stream().filter(ApprovalGroup::available).findFirst();
        return new PendingSignatures.Request(row.id,row.type,row.resourceId,row.expires,next.isPresent(),next.orElse(own.getFirst()).otpRequired());
    }
}
