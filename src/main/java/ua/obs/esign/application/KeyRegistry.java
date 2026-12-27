package ua.obs.esign.application;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import ua.obs.esign.domain.*;
import ua.obs.esign.integration.SigningAccess;

@Service
public class KeyRegistry {
    private ua.obs.esign.audit.ServiceAudit auditEvents;
    @org.springframework.beans.factory.annotation.Autowired public void auditEvents(ua.obs.esign.audit.ServiceAudit auditEvents) { this.auditEvents=auditEvents; }

    private final JdbcTemplate db;
    private final TransactionTemplate tx;
    private final SigningAccess access;
    private final Clock clock;
    public KeyRegistry(JdbcTemplate db, TransactionTemplate tx, SigningAccess access, Clock clock) {
        this.db = db; this.tx = tx; this.access = access; this.clock = clock;
    }
    @ua.obs.esign.audit.AuditAttempt(action="SIGNING_KEY_SUBMITTED",operation="CREATE",resourceType="SIGNING_KEY")
    public KeyView submit(SigningActor actor, String certificateBase64) {
        access.require(actor, "DOCUMENTS_CREATE", "CREATE", "SIGN_KEY", "new");
        byte[] certificate = Inputs.base64(certificateBase64, 64 * 1024);
        var metadata = CertificateMetadata.parse(certificate); metadata.requireValid(clock.instant());
        return tx.execute(status -> {
            int inserted=db.update("INSERT INTO esign.keys(client_id,user_id,certificate,thumbprint,subject,issuer,serial_number,valid_from,valid_until,state,created_at) VALUES (?,?,?,?,?,?,?,?,?,'PENDING',?) ON CONFLICT (client_id,user_id,thumbprint) DO NOTHING",
                    actor.clientId(), actor.userId(), certificate, metadata.thumbprint(), metadata.subject(), metadata.issuer(), metadata.serialNumber(),
                    Timestamp.from(metadata.validFrom()), Timestamp.from(metadata.validUntil()), Timestamp.from(clock.instant()));
            var key = db.query("SELECT * FROM esign.keys WHERE client_id=? AND user_id=? AND thumbprint=?", KeyRegistry::map, actor.clientId(),actor.userId(), metadata.thumbprint()).getFirst();
            if (!key.userId().equals(actor.userId())) throw new SigningProblem(409, "CERTIFICATE_ALREADY_REGISTERED");
            if (inserted==1) event(actor.clientId(),key.id(),actor.userId(),actor.workload(),"KEY_SUBMITTED",null);
            // Submission is naturally idempotent by certificate and owner.
            return key;
        });
    }
    public List<KeyView> list(SigningActor actor, int page, int size) {
        access.require(actor, "DOCUMENTS_READ", "READ", "SIGN_KEY", "list");
        if (page < 0 || page > 10000 || size < 1 || size > 100) throw new SigningProblem(400, "INVALID_PAGE");
        return db.query("SELECT * FROM esign.keys WHERE client_id=? AND user_id=? ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?",
                KeyRegistry::map, actor.clientId(), actor.userId(), size, page * size);
    }
    public KeyView get(SigningActor actor, UUID id) {
        access.require(actor, "DOCUMENTS_READ", "READ", "SIGN_KEY", id.toString());
        var key = load(actor.clientId(), id, false);
        if (!key.userId().equals(actor.userId())) access.require(actor, "ACCESS_MANAGE", "MANAGE", "SIGN_KEY", id.toString());
        return key;
    }
    @ua.obs.esign.audit.AuditAttempt(action="SIGNING_KEY_CHANGED",operation="UPDATE",resourceType="SIGNING_KEY", resourceIndex=1)
    public KeyView change(SigningActor actor, UUID id, long expectedRevision, String operation, String reason) {
        if (expectedRevision < 1 || reason != null && (reason.length() > 512 || reason.codePoints().anyMatch(Character::isISOControl)))
            throw new SigningProblem(400, "INVALID_KEY_MUTATION");
        return tx.execute(status -> {
            var key = load(actor.clientId(), id, true);
            boolean managerOnly = List.of("approve", "reject", "unblock").contains(operation) || !key.userId().equals(actor.userId());
            access.require(actor, managerOnly ? "ACCESS_MANAGE" : "DOCUMENTS_CREATE", managerOnly ? "MANAGE" : "CREATE", "SIGN_KEY", id.toString());
            if (key.revision() != expectedRevision) throw new SigningProblem(409, "REVISION_CONFLICT");
            String next = switch (operation) {
                case "approve" -> {
                    if (!key.state().equals("PENDING")) throw state();
                    if (actor.userId().equals(key.userId())) throw new SigningProblem(403, "SELF_APPROVAL_DENIED");
                    if (!clock.instant().isBefore(key.validUntil()) || clock.instant().isBefore(key.validFrom())) throw new SigningProblem(409, "CERTIFICATE_NOT_CURRENT");
                    yield "APPROVED";
                }
                case "reject" -> { if (!key.state().equals("PENDING")) throw state(); yield "REJECTED"; }
                case "block" -> { if (!key.state().equals("APPROVED")) throw state(); yield "BLOCKED"; }
                case "unblock" -> { if (!key.state().equals("BLOCKED")) throw state(); yield "APPROVED"; }
                case "revoke" -> { if (!List.of("PENDING","APPROVED","BLOCKED").contains(key.state())) throw state(); yield "REVOKED"; }
                default -> throw new SigningProblem(400, "INVALID_KEY_OPERATION");
            };
            db.update("UPDATE esign.keys SET state=?, revision=revision+1, approved_by=CASE WHEN ?='approve' THEN ? ELSE approved_by END WHERE id=?", next, operation, actor.userId(), id);
            event(actor.clientId(), id, actor.userId(), actor.workload(), "KEY_" + operation.toUpperCase(java.util.Locale.ROOT), reason);
            return load(actor.clientId(), id, false);
        });
    }
    public byte[] usable(SigningActor actor, UUID id, boolean lock) {
        var key = load(actor.clientId(), id, lock);
        if (!key.userId().equals(actor.userId())) throw new SigningProblem(403, "KEY_OWNER_MISMATCH");
        if (!key.state().equals("APPROVED")) throw new SigningProblem(409, "KEY_NOT_APPROVED");
        if (clock.instant().isBefore(key.validFrom()) || !clock.instant().isBefore(key.validUntil())) throw new SigningProblem(409, "CERTIFICATE_NOT_CURRENT");
        return db.queryForObject("SELECT certificate FROM esign.keys WHERE id=?", byte[].class, id);
    }
    public void event(UUID clientId, UUID id, UUID actorId, String workload, String operation, String reason) {
        db.update("INSERT INTO esign.events(client_id,resource_id,actor_id,workload,operation,reason,occurred_at) VALUES(?,?,?,?,?,?,?)",
                clientId,id,actorId,workload,operation,reason,Timestamp.from(clock.instant()));
        {
            ua.obs.esign.audit.AuditContext context;
            if (actorId != null) {
                context=auditEvents.context();
                if (context.actorType()!=ua.obs.audit.api.v1.AuditActorType.AUDIT_ACTOR_TYPE_CUSTOMER_USER || !context.actorId().equals(actorId.toString()))
                    context=ua.obs.esign.audit.AuditContext.customer(actorId,null,clientId,null,"API");
                else context=context.withClient(clientId);
            } else context="payment-authorizer".equals(workload) ? ua.obs.esign.audit.AuditContext.system("payment-authorizer").withClient(clientId) : auditEvents.caller(workload,clientId);
            boolean key=operation.startsWith("KEY_");
            Long revision=key ? db.queryForObject("SELECT revision FROM esign.keys WHERE id=?",Long.class,id) : null;
            String op=operation.equals("KEY_SUBMITTED")||operation.equals("REQUEST_REGISTERED")?"CREATE":operation.contains("SIGNATURE")||operation.contains("APPROVAL")||operation.contains("AUTHORIZ")?"SIGN":operation.contains("REVOKE")||operation.contains("EXPIRED")?"CANCEL":"UPDATE";
            auditEvents.outcome(context,operation,op,key?"SIGNING_KEY":"SIGNING_REQUEST",id,revision,operation.endsWith("FAILED")?"FAILED":"SUCCESS",operation.endsWith("FAILED")?reason:null);
        }
    }
    public List<Event> history(SigningActor actor, UUID id, int page, int size) {
        get(actor,id);
        if (page < 0 || page > 10000 || size < 1 || size > 100) throw new SigningProblem(400,"INVALID_PAGE");
        return db.query("SELECT * FROM esign.events WHERE client_id=? AND resource_id=? ORDER BY occurred_at DESC,id DESC LIMIT ? OFFSET ?",
                (r,n) -> new Event(r.getObject("id",UUID.class),r.getObject("actor_id",UUID.class),r.getString("operation"),r.getString("reason"),r.getTimestamp("occurred_at").toInstant()),actor.clientId(),id,size,page*size);
    }
    public record Event(UUID id,UUID actorId,String operation,String reason,java.time.Instant occurredAt) {}
    private KeyView load(UUID clientId, UUID id, boolean lock) {
        var rows = db.query("SELECT * FROM esign.keys WHERE client_id=? AND id=?" + (lock ? " FOR UPDATE" : ""), KeyRegistry::map, clientId,id);
        if (rows.isEmpty()) throw new SigningProblem(404,"KEY_NOT_FOUND");
        return rows.getFirst();
    }
    private static SigningProblem state() { return new SigningProblem(409,"INVALID_KEY_STATE"); }
    private static KeyView map(ResultSet r, int n) throws SQLException {
        return new KeyView(r.getObject("id",UUID.class),r.getObject("client_id",UUID.class),r.getObject("user_id",UUID.class),r.getString("thumbprint"),
                r.getString("subject"),r.getString("issuer"),r.getString("serial_number"),r.getTimestamp("valid_from").toInstant(),r.getTimestamp("valid_until").toInstant(),
                r.getString("state"),r.getLong("revision"),r.getObject("approved_by",UUID.class),r.getTimestamp("created_at").toInstant());
    }
}
