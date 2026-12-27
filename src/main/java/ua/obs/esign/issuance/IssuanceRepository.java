package ua.obs.esign.issuance;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.ObjectMapper;
import ua.obs.esign.domain.SigningActor;
import ua.obs.esign.domain.SigningProblem;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.function.Function;

import static ua.obs.esign.issuance.IssuanceModels.*;

@Repository
public class IssuanceRepository {
    private ua.obs.esign.audit.ServiceAudit auditEvents;
    @org.springframework.beans.factory.annotation.Autowired public void auditEvents(ua.obs.esign.audit.ServiceAudit auditEvents) { this.auditEvents=auditEvents; }

    private static final String TABLE = "esign.certificate_issuance_operations";
    private final JdbcTemplate jdbc;
    private final TransactionTemplate transactions;
    private final ObjectMapper json;
    private final RowMapper<StoredOperation> rows;

    public IssuanceRepository(JdbcTemplate jdbc, PlatformTransactionManager manager, ObjectMapper json) {
        this.jdbc = jdbc;
        this.transactions = new TransactionTemplate(manager);
        this.json = json;
        rows = (rs, number) -> new StoredOperation(
                rs.getObject("id", UUID.class), rs.getObject("user_id", UUID.class),
                rs.getObject("profile_id", UUID.class), rs.getObject("client_id", UUID.class),
                rs.getString("payload_hash"), Flow.valueOf(rs.getString("flow")), State.valueOf(rs.getString("state")),
                rs.getString("cip_id"), rs.getInt("certificate_profile_id"), KeysType.valueOf(rs.getString("generated_keys_type")),
                Arrays.asList(json.readValue(rs.getString("requests"), RequestProgress[].class)),
                Arrays.asList(json.readValue(rs.getString("certificates"), IssuedCertificate[].class)),
                rs.getBoolean("container_ready"), rs.getBytes("original_container"), rs.getBytes("container_password"), rs.getBytes("csr_material"),
                rs.getBytes("final_container"), rs.getBytes("download_token"), rs.getString("download_token_hash"),
                instant(rs.getTimestamp("download_expires_at")), instant(rs.getTimestamp("expires_at")),
                instant(rs.getTimestamp("busy_until")), rs.getLong("work_version"), rs.getString("failure_code"));
    }

    Reservation reserve(SigningActor actor, String key, ResolvedRequest request, Flow flow, Instant now,
                        Instant expiresAt, Instant busyUntil) {
        return transactions.execute(status -> {
            UUID id = jdbc.queryForObject("SELECT uuidv7()", UUID.class);
            int inserted = jdbc.update("""
                    INSERT INTO esign.certificate_issuance_operations
                    (id,user_id,profile_id,client_id,idempotency_key,payload_hash,flow,state,cip_id,
                     certificate_profile_id,generated_keys_type,expires_at,busy_until,created_at,updated_at)
                    VALUES (?,?,?,?,?,?,?,'GENERATING',?,?,?,?,?,?,?)
                    ON CONFLICT (user_id,client_id,idempotency_key) DO NOTHING
                    """, id, actor.userId(), actor.profileId(), actor.clientId(), key, request.payloadHash(), flow.name(),
                    request.cipId(), request.certificateProfileId(), request.type().name(), timestamp(expiresAt),
                    timestamp(busyUntil), timestamp(now), timestamp(now));
            StoredOperation operation = jdbc.query("SELECT * FROM " + TABLE
                            + " WHERE user_id=? AND client_id=? AND idempotency_key=? FOR UPDATE", rows,
                    actor.userId(), actor.clientId(), key).getFirst();
            if (!operation.profileId().equals(actor.profileId())) throw new SigningProblem(404, "CERTIFICATE_OPERATION_NOT_FOUND");
            if (!operation.payloadHash().equals(request.payloadHash()) || operation.flow() != flow)
                throw new SigningProblem(409, "CERTIFICATE_IDEMPOTENCY_CONFLICT");
            if (inserted==1) auditState(operation,"CERTIFICATE_ISSUANCE_REQUESTED","CREATE","SUCCESS",null,false);
            return new Reservation(operation, inserted == 1);
        });
    }

    StoredOperation owned(UUID id, SigningActor actor) {
        List<StoredOperation> result = jdbc.query("SELECT * FROM " + TABLE
                        + " WHERE id=? AND user_id=? AND profile_id=? AND client_id=?", rows,
                id, actor.userId(), actor.profileId(), actor.clientId());
        if (result.isEmpty()) throw new SigningProblem(404, "CERTIFICATE_OPERATION_NOT_FOUND");
        return result.getFirst();
    }

    private StoredOperation locked(UUID id, SigningActor actor) {
        List<StoredOperation> result = jdbc.query("SELECT * FROM " + TABLE
                        + " WHERE id=? AND user_id=? AND profile_id=? AND client_id=? FOR UPDATE", rows,
                id, actor.userId(), actor.profileId(), actor.clientId());
        if (result.isEmpty()) throw new SigningProblem(404, "CERTIFICATE_OPERATION_NOT_FOUND");
        return result.getFirst();
    }

    void generated(UUID id, byte[] container, byte[] password, byte[] csrs, Instant now) {
        transactions.executeWithoutResult(status -> {
            changed(jdbc.update("UPDATE " + TABLE + " SET original_container=?,container_password=?,csr_material=?,updated_at=?"
                + " WHERE id=? AND state='GENERATING'", container, password, csrs, timestamp(now), id));
            auditById(id,"CERTIFICATE_KEYS_GENERATED","UPDATE","SUCCESS",null);
        });
    }

    void requests(UUID id, List<RequestProgress> progress, long workVersion, Instant now) {
        transactions.executeWithoutResult(status -> {
            changed(jdbc.update("UPDATE " + TABLE + " SET requests=CAST(? AS jsonb),updated_at=?"
                        + " WHERE id=? AND work_version=? AND state IN ('GENERATING','REFRESHING')",
                json.writeValueAsString(progress), timestamp(now), id, workVersion));
            auditById(id,"CERTIFICATE_REQUESTS_UPDATED","UPDATE","SUCCESS",null);
        });
    }

    void pending(UUID id, Instant now) {
        transactions.executeWithoutResult(status -> {
            changed(jdbc.update("UPDATE " + TABLE + " SET state='PENDING',busy_until=NULL,updated_at=?,failure_code=NULL"
                + " WHERE id=? AND state='GENERATING'", timestamp(now), id));
            auditById(id,"CERTIFICATE_ISSUANCE_SUBMITTED","SUBMIT","SUCCESS",null);
        });
    }

    Work begin(UUID id, SigningActor actor, State work, Instant now, Instant busyUntil) {
        return transactions.execute(status -> {
            StoredOperation operation = locked(id, actor);
            if (!operation.expiresAt().isAfter(now)) throw new SigningProblem(410, "CERTIFICATE_OPERATION_EXPIRED");
            if (operation.downloadExpiresAt() != null && !operation.downloadExpiresAt().isAfter(now))
                throw new SigningProblem(410, "CERTIFICATE_DOWNLOAD_EXPIRED");
            if (operation.flow() != Flow.MANUAL) throw new SigningProblem(409, "CERTIFICATE_OPERATION_FLOW_MISMATCH");
            if (operation.state() == State.DELIVERED || operation.state() == State.EXPIRED)
                throw new SigningProblem(410, "CERTIFICATE_OPERATION_EXPIRED");
            if (operation.state() == State.FAILED || operation.state() == State.AMBIGUOUS)
                throw new SigningProblem(409, "CERTIFICATE_OPERATION_REQUIRES_RECONCILIATION");
            if (operation.state() == State.REFRESHING && operation.busyUntil() != null
                    && !operation.busyUntil().isAfter(now)) {
                jdbc.update("UPDATE " + TABLE + " SET state='PENDING',busy_until=NULL,work_version=work_version+1 WHERE id=?", id);
                operation = locked(id, actor);
            }
            boolean allowed = work == State.REFRESHING ? operation.state() == State.PENDING
                    : operation.state() == State.READY && !operation.containerReady();
            if (work == State.IMPORTING && operation.state() == State.PENDING)
                throw new SigningProblem(409, "CERTIFICATE_NOT_READY");
            if (!allowed) return new Work(operation, false);
            jdbc.update("UPDATE " + TABLE + " SET state=?,busy_until=?,updated_at=?,failure_code=NULL,work_version=work_version+1 WHERE id=?",
                    work.name(), timestamp(busyUntil), timestamp(now), id);
            StoredOperation changed=locked(id,actor);
            auditState(changed,work==State.IMPORTING?"CERTIFICATE_IMPORT_STARTED":"CERTIFICATE_REFRESH_STARTED","UPDATE","SUCCESS",null,false);
            return new Work(changed, true);
        });
    }

    void ready(UUID id, List<IssuedCertificate> certificates, byte[] container, byte[] token,
               String tokenHash, Instant tokenExpiresAt, long workVersion, Instant now) {
        transactions.executeWithoutResult(status -> {
            changed(jdbc.update("UPDATE " + TABLE + " SET state='READY',certificates=CAST(? AS jsonb),"
                        + " final_container=?,download_token=?,download_token_hash=?,download_expires_at=?,"
                        + " container_ready=?,busy_until=NULL,failure_code=NULL,updated_at=?"
                        + " WHERE id=? AND work_version=? AND state IN ('GENERATING','REFRESHING','IMPORTING') AND expires_at>?",
                json.writeValueAsString(certificates), container, token, tokenHash, timestamp(tokenExpiresAt),
                container != null, timestamp(now), id, workVersion, timestamp(now)));
            auditById(id,"CERTIFICATE_ISSUED","CREATE","SUCCESS",null);
        });
    }

    void refreshFailed(UUID id, String failureCode, long workVersion, Instant now) {
        transactions.executeWithoutResult(status -> {
            int changed=jdbc.update("UPDATE " + TABLE + " SET state='PENDING',busy_until=NULL,failure_code=?,updated_at=?"
                + " WHERE id=? AND work_version=? AND state='REFRESHING'", failureCode, timestamp(now), id, workVersion);
            if (changed==1) auditById(id,"CERTIFICATE_REFRESH_FAILED","UPDATE","FAILED",failureCode);
        });
    }

    void stillPending(UUID id, long workVersion, Instant now) {
        transactions.executeWithoutResult(status -> {
            changed(jdbc.update("UPDATE " + TABLE + " SET state='PENDING',busy_until=NULL,failure_code=NULL,updated_at=?"
                + " WHERE id=? AND work_version=? AND state='REFRESHING'", timestamp(now), id, workVersion));
            auditById(id,"CERTIFICATE_ISSUANCE_PENDING","UPDATE","SUCCESS",null);
        });
    }

    void failed(UUID id, State state, String failureCode, long workVersion, Instant now) {
        transactions.executeWithoutResult(status -> {
            int changed=jdbc.update("UPDATE " + TABLE + " SET state=?,busy_until=NULL,failure_code=?,updated_at=?"
                        + " WHERE id=? AND work_version=? AND state IN ('GENERATING','REFRESHING','IMPORTING')",
                state.name(), failureCode, timestamp(now), id, workVersion);
            if (changed==1) auditById(id,"CERTIFICATE_ISSUANCE_FAILED","CREATE","FAILED",failureCode);
        });
    }

    byte[] consume(UUID id, SigningActor actor, String tokenHash, Instant now, Function<byte[], byte[]> decrypt) {
        return transactions.execute(status -> {
            StoredOperation operation = locked(id, actor);
            if (operation.state() != State.READY || !operation.containerReady()
                    || operation.tokenHash() == null || !operation.tokenHash().equals(tokenHash))
                throw new SigningProblem(404, "CERTIFICATE_DOWNLOAD_UNAVAILABLE");
            if (!operation.expiresAt().isAfter(now) || operation.downloadExpiresAt() == null
                    || !operation.downloadExpiresAt().isAfter(now))
                throw new SigningProblem(410, "CERTIFICATE_DOWNLOAD_EXPIRED");
            // A missing/rotated encryption key must not burn an otherwise valid one-time delivery.
            byte[] result = decrypt.apply(operation.finalContainer());
            jdbc.update("UPDATE " + TABLE + " SET state='DELIVERED',original_container=NULL,container_password=NULL,csr_material=NULL,"
                    + " final_container=NULL,download_token=NULL,download_token_hash=NULL,download_expires_at=NULL,"
                    + " busy_until=NULL,updated_at=? WHERE id=?", timestamp(now), id);
            auditState(operation,"CERTIFICATE_DELIVERED","SUBMIT","SUCCESS",null,false);
            return result;
        });
    }

    int cleanup(Instant now) {
        return transactions.execute(status -> {
            var interrupted=jdbc.query("UPDATE " + TABLE + " SET state='AMBIGUOUS',busy_until=NULL,"
                    + " failure_code='CERTIFICATE_WORK_INTERRUPTED',updated_at=?"
                    + " WHERE state IN ('GENERATING','IMPORTING') AND busy_until<=? RETURNING *",rows,timestamp(now),timestamp(now));
            interrupted.forEach(operation -> auditState(operation,"CERTIFICATE_WORK_INTERRUPTED","UPDATE","FAILED","CERTIFICATE_WORK_INTERRUPTED",true));
            var pending=jdbc.query("UPDATE " + TABLE + " SET state='PENDING',busy_until=NULL,work_version=work_version+1,updated_at=?"
                    + " WHERE state='REFRESHING' AND busy_until<=? RETURNING *",rows,timestamp(now),timestamp(now));
            pending.forEach(operation -> auditState(operation,"CERTIFICATE_REFRESH_RECOVERED","UPDATE","SUCCESS",null,true));
            var expired=jdbc.query("UPDATE " + TABLE + " SET state='EXPIRED',original_container=NULL,container_password=NULL,csr_material=NULL,"
                    + " final_container=NULL,download_token=NULL,download_token_hash=NULL,download_expires_at=NULL,"
                    + " busy_until=NULL,updated_at=? WHERE state NOT IN ('DELIVERED','EXPIRED')"
                    + " AND (expires_at<=? OR download_expires_at<=?) RETURNING *",rows,timestamp(now),timestamp(now),timestamp(now));
            expired.forEach(operation -> auditState(operation,"CERTIFICATE_ISSUANCE_EXPIRED","CANCEL","SUCCESS",null,true));
            return expired.size();
        });
    }

    private void auditById(UUID id,String action,String operation,String outcome,String reason) {
        auditState(jdbc.query("SELECT * FROM " + TABLE + " WHERE id=?",rows,id).getFirst(),action,operation,outcome,reason,false);
    }
    private void auditState(StoredOperation operation,String action,String kind,String outcome,String reason,boolean system) {
        {
            var context=system ? ua.obs.esign.audit.AuditContext.system("certificate-secret-cleaner") : auditEvents.context();
            if (context.actorType()==ua.obs.audit.api.v1.AuditActorType.AUDIT_ACTOR_TYPE_ANONYMOUS)
                context=ua.obs.esign.audit.AuditContext.customer(operation.userId(),operation.profileId(),operation.clientId(),null,"API");
            auditEvents.outcome(context.withClient(operation.clientId()),action,kind,"CERTIFICATE_ISSUANCE",operation.id(),operation.workVersion(),outcome,reason);
        }
    }

    private static void changed(int count) {
        if (count != 1) throw new SigningProblem(409, "CERTIFICATE_OPERATION_STATE_CHANGED");
    }
    private static Instant instant(Timestamp value) { return value == null ? null : value.toInstant(); }
    private static Timestamp timestamp(Instant value) { return value == null ? null : Timestamp.from(value); }

    record Reservation(StoredOperation operation, boolean created) {}
    record Work(StoredOperation operation, boolean started) {}
    record StoredOperation(UUID id, UUID userId, UUID profileId, UUID clientId, String payloadHash,
                           Flow flow, State state, String cipId, int certificateProfileId, KeysType type,
                           List<RequestProgress> requests, List<IssuedCertificate> certificates,
                           boolean containerReady, byte[] originalContainer, byte[] password, byte[] csrs, byte[] finalContainer,
                           byte[] token, String tokenHash, Instant downloadExpiresAt, Instant expiresAt,
                           Instant busyUntil, long workVersion, String failureCode) {
        @Override public String toString() { return "StoredOperation[id=" + id + ", state=" + state + "]"; }
    }
}
