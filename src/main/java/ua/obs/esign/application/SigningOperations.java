package ua.obs.esign.application;

import java.nio.charset.StandardCharsets;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.ObjectMapper;
import ua.obs.esign.crypto.CryptoProvider;
import ua.obs.esign.domain.*;
import ua.obs.esign.integration.PaymentGateway;
import ua.obs.esign.integration.SignatureMatrix;
import ua.obs.esign.integration.SigningAccess;
import ua.obs.esign.integration.SigningCodes;

/** Resource owners provide immutable content; users can only sign that stored content. */
@Service
public class SigningOperations {
    private static final String STANDING_ORDER = "STANDING_ORDER";
    /** Documents of other services that move the company's money or bind it, and changes of the matrix itself: its signature matrix decides who signs. */
    private static final Set<String> MATRIX_DOCUMENTS = Set.of("CURRENCY_EXCHANGE","DEPOSIT","ACQUIRING_MERCHANT","ACQUIRING_REFUND","SIGNATURE_MATRIX");
    /** Several people sign one payment, usually not at the same time. */
    private static final Duration PAYMENT_SIGNING_WINDOW = Duration.ofHours(24);
    /** Keeps the evidence sent to Payment and the bank within its response limit. */
    private static final int MAX_PAYMENT_SIGNATURES = 50;
    /** Also the most signatures one code may confirm. */
    private static final int MAX_BATCH = 50;
    private ua.obs.esign.audit.ServiceAudit auditEvents;
    @org.springframework.beans.factory.annotation.Autowired public void auditEvents(ua.obs.esign.audit.ServiceAudit auditEvents) { this.auditEvents=auditEvents; }

    private final JdbcTemplate db;
    private final TransactionTemplate tx;
    private final SigningAccess access;
    private final PaymentGateway payments;
    private final SignatureMatrix matrix;
    private final SigningCodes codes;
    private final KeyRegistry keys;
    private final CryptoProvider crypto;
    private final ProviderPolicy policy;
    private final TestSigningPolicy testSigning;
    private final Clock clock;
    private final ObjectMapper json;
    public SigningOperations(JdbcTemplate db, TransactionTemplate tx, SigningAccess access, PaymentGateway payments, SignatureMatrix matrix, SigningCodes codes,
                             KeyRegistry keys, CryptoProvider crypto, ProviderPolicy policy, Clock clock, ObjectMapper json,
                             TestSigningPolicy testSigning) {
        this.db=db; this.tx=tx; this.access=access; this.payments=payments; this.matrix=matrix; this.codes=codes; this.keys=keys; this.crypto=crypto; this.policy=policy; this.clock=clock; this.json=json;
        this.testSigning=testSigning;
    }
    @ua.obs.esign.audit.AuditAttempt(action="SIGNING_REQUEST_REGISTERED",operation="CREATE",resourceType="SIGNING_REQUEST", resourceIndex=1)
    public SigningRequestView createPayment(SigningActor actor, UUID paymentId, String idempotencyKey) { return open(actor,"PAYMENT",paymentId,idempotencyKey); }
    /** The whole schedule is signed once, by the same matrix as a single payment. */
    @ua.obs.esign.audit.AuditAttempt(action="SIGNING_REQUEST_REGISTERED",operation="CREATE",resourceType="SIGNING_REQUEST", resourceIndex=1)
    public SigningRequestView createStandingOrder(SigningActor actor, UUID orderId, String idempotencyKey) { return open(actor,STANDING_ORDER,orderId,idempotencyKey); }
    private SigningRequestView open(SigningActor actor, String type, UUID paymentId, String idempotencyKey) {
        Inputs.idempotency(idempotencyKey);
        access.require(actor,"PAYMENTS_APPROVE","APPROVE",type,paymentId.toString());
        var repeated = db.query("SELECT * FROM esign.requests WHERE client_id=? AND owner_workload=? AND idempotency_key=?",this::map,
                actor.clientId(),"payment:"+actor.userId(),idempotencyKey);
        if (!repeated.isEmpty()) {
            var previous = repeated.getFirst();
            if (!previous.type.equals(type) || !previous.resourceId.equals(paymentId.toString())) throw conflict();
            return personal(actor,previous);
        }
        var payment = type.equals(STANDING_ORDER) ? payments.readStandingOrder(actor,paymentId) : payments.read(actor,paymentId);
        // The second signer joins the request the first one opened.
        var opened=db.query("SELECT * FROM esign.requests WHERE client_id=? AND resource_type=? AND resource_id=? AND resource_revision=? AND state <> 'EXPIRED' AND matrix_session_id IS NOT NULL",
                this::map,payment.clientId(),type,paymentId.toString(),payment.revision());
        if (!opened.isEmpty() && !expired(opened.getFirst())) return personal(actor,opened.getFirst());
        var session=startMatrix(payment.clientId(),type,paymentId,payment.revision(),payment.contentHash(),clock.instant().plus(PAYMENT_SIGNING_WINDOW));
        registerInternal(new DocumentRegistration(payment.clientId(),type,paymentId.toString(),payment.revision(),payment.contentHash(),
                payment.displayJson().getBytes(StandardCharsets.UTF_8),payment.displayJson(),
                session.groups().stream().flatMap(group -> group.members().stream()).distinct().toList(),session.expiresAt(),
                "payment:"+actor.userId(),idempotencyKey),session);
        return personal(actor,db.query("SELECT * FROM esign.requests WHERE client_id=? AND matrix_session_id=?",this::map,payment.clientId(),session.id()).getFirst());
    }
    @ua.obs.esign.audit.AuditAttempt(action="SIGNING_REQUEST_REGISTERED",operation="CREATE",resourceType="SIGNING_REQUEST")
    public SigningRequestView register(DocumentRegistration registration) {
        requireDocument(registration);
        if (MATRIX_DOCUMENTS.contains(registration.resourceType())) throw new SigningProblem(400,"SIGNATURE_MATRIX_REQUIRED");
        return registerInternal(registration,null);
    }
    private static void requireDocument(DocumentRegistration registration) {
        if (registration == null || "PAYMENT".equals(registration.resourceType()) || STANDING_ORDER.equals(registration.resourceType())) throw new SigningProblem(400,"PAYMENT_REQUIRES_AUTHORITATIVE_READER");
        if (registration.content() == null || !Inputs.hash(registration.content()).equals(registration.contentHash())) throw new SigningProblem(400,"CONTENT_HASH_MISMATCH");
    }
    /** The company's signature matrix decides who signs, exactly as for a payment; the owner names no signers and reads the evidence itself. */
    @ua.obs.esign.audit.AuditAttempt(action="SIGNING_REQUEST_REGISTERED",operation="CREATE",resourceType="SIGNING_REQUEST")
    public SigningRequestView registerForMatrix(DocumentRegistration r) {
        requireDocument(r);
        if (r.requiredSigners()==null || !r.requiredSigners().isEmpty()) throw new SigningProblem(400,"MATRIX_CHOOSES_SIGNERS");
        validate(r,true); Inputs.idempotency(r.idempotencyKey());
        UUID resource=resourceId(r);
        var repeated=db.query("SELECT * FROM esign.requests WHERE client_id=? AND owner_workload=? AND idempotency_key=?",this::map,r.clientId(),r.ownerWorkload(),r.idempotencyKey());
        if (!repeated.isEmpty()) {
            var previous=repeated.getFirst();
            if (previous.session==null || !previous.signingHash.equals(Inputs.hash(envelope(r)))) throw conflict();
            return view(previous);
        }
        // Checked first: a second request for the same document must not touch the session that is being signed.
        if (db.query("SELECT * FROM esign.requests WHERE client_id=? AND resource_type=? AND resource_id=? AND resource_revision=? AND state <> 'EXPIRED'",
                this::map,r.clientId(),r.resourceType(),r.resourceId(),r.resourceRevision()).stream().anyMatch(row -> !expired(row))) throw new SigningProblem(409,"SIGNING_REQUEST_ALREADY_EXISTS");
        var session=startMatrix(r.clientId(),r.resourceType(),resource,r.resourceRevision(),r.contentHash(),r.expiresAt());
        return registerInternal(new DocumentRegistration(r.clientId(),r.resourceType(),r.resourceId(),r.resourceRevision(),r.contentHash(),r.content(),r.displayJson(),
                session.groups().stream().flatMap(group -> group.members().stream()).distinct().toList(),session.expiresAt(),r.ownerWorkload(),r.idempotencyKey()),session);
    }
    private static UUID resourceId(DocumentRegistration r) {
        try {
            var id=UUID.fromString(r.resourceId());
            if (id.version()==7 && id.toString().equals(r.resourceId())) return id;
        } catch (IllegalArgumentException malformed) { /* reported below */ }
        throw new SigningProblem(400,"INVALID_DOCUMENT_REGISTRATION");
    }
    private SignatureMatrix.Session startMatrix(UUID clientId, String type, UUID resourceId, long revision, String contentHash, Instant expiresAt) {
        var session=matrix.start(clientId,type,resourceId,revision,contentHash,expiresAt);
        // An old session with signatures belongs to a request that is only now expiring; its evidence cannot be reused.
        if (!session.open() || session.collected()>0) throw new SigningProblem(409,"SIGNING_REQUEST_ALREADY_EXISTS");
        String refusal=!codes.configured() && session.groups().stream().anyMatch(ApprovalGroup::otpRequired)?"SIGNATURE_OTP_UNAVAILABLE"
                :session.required()>MAX_PAYMENT_SIGNATURES?"TOO_MANY_REQUIRED_SIGNATURES":null;
        if (refusal!=null) {
            // Otherwise the corrected matrix would not apply until this session expires.
            matrix.cancel(clientId,session.id());
            throw new SigningProblem(409,refusal);
        }
        return session;
    }
    private SigningRequestView registerInternal(DocumentRegistration r, SignatureMatrix.Session session) {
        validate(r,session!=null); Inputs.idempotency(r.idempotencyKey());
        byte[] content = envelope(r);
        String fingerprint = Inputs.hash(json.writeValueAsBytes(List.of(Inputs.hash(content),r.requiredSigners().stream().map(UUID::toString).sorted().toList())));
        return tx.execute(status -> {
            db.execute((java.sql.Connection c) -> {
                try (var stmt=c.prepareStatement("SELECT pg_advisory_xact_lock(hashtextextended(?,0))")) {
                    stmt.setString(1,r.clientId()+":"+r.resourceType()+":"+r.resourceId()); stmt.execute();
                } return null;
            });
            var repeats=db.query("SELECT * FROM esign.requests WHERE client_id=? AND owner_workload=? AND idempotency_key=?",this::map,r.clientId(),r.ownerWorkload(),r.idempotencyKey());
            if (!repeats.isEmpty()) {
                if (!fingerprint.equals(repeats.getFirst().fingerprint)) throw conflict();
                return view(repeats.getFirst());
            }
            var existing=db.query("SELECT * FROM esign.requests WHERE client_id=? AND resource_type=? AND resource_id=? AND resource_revision=? AND state <> 'EXPIRED' FOR UPDATE",this::map,r.clientId(),r.resourceType(),r.resourceId(),r.resourceRevision());
            if (!existing.isEmpty()) {
                var previous=existing.getFirst();
                if (session!=null && session.id().equals(previous.session)) return view(previous);
                if (!expired(previous)) throw new SigningProblem(409,"SIGNING_REQUEST_ALREADY_EXISTS");
                db.update("UPDATE esign.requests SET state='EXPIRED' WHERE id=?",previous.id);
                keys.event(r.clientId(),previous.id,r.ownerWorkload().startsWith("payment:")?UUID.fromString(r.ownerWorkload().substring(8)):null,r.ownerWorkload(),"REQUEST_EXPIRED",null);
            }
            UUID id=db.queryForObject("INSERT INTO esign.requests(client_id,resource_type,resource_id,resource_revision,content_hash,signing_hash,content,display_json,required_signers,owner_workload,idempotency_key,fingerprint,created_at,expires_at,test_signing,matrix_session_id,matrix_revision) VALUES(?,?,?,?,?,?,?,?,?::uuid[],?,?,?,?,?,?,?,?) RETURNING id",
                    UUID.class,r.clientId(),r.resourceType(),r.resourceId(),r.resourceRevision(),r.contentHash(),Inputs.hash(content),content,r.displayJson(),
                    "{"+String.join(",",r.requiredSigners().stream().map(UUID::toString).toList())+"}",r.ownerWorkload(),r.idempotencyKey(),fingerprint,Timestamp.from(clock.instant()),Timestamp.from(r.expiresAt()),testSigning.enabled(),
                    session==null?null:session.id(),session==null?null:session.matrixRevision());
            keys.event(r.clientId(),id,r.ownerWorkload().startsWith("payment:")?UUID.fromString(r.ownerWorkload().substring(8)):null,r.ownerWorkload(),"REQUEST_REGISTERED",null);
            return view(load(r.clientId(),id,false));
        });
    }
    public SigningRequestView get(SigningActor actor, UUID id) {
        var request=load(actor.clientId(),id,false); readAccess(actor,request); return personal(actor,request);
    }
    @ua.obs.esign.audit.AuditAttempt(action="SIGNATURE_VERIFIED",operation="SIGN",resourceType="SIGNING_REQUEST", resourceIndex=1)
    public SigningRequestView sign(SigningActor actor, UUID id, UUID keyId, String containerBase64, String password, String code, String idempotencyKey) {
        policy.requireCipher(); Inputs.idempotency(idempotencyKey);
        if (keyId==null || keyId.version()!=7) throw new SigningProblem(400,"INVALID_KEY_ID");
        String fingerprint=Inputs.hash(("sign:"+id+":"+keyId).getBytes(StandardCharsets.UTF_8));
        var request=load(actor.clientId(),id,false); signingAccess(actor,request); requireRealRequest(request);
        settle(request);
        if (replayed(actor,id,idempotencyKey,fingerprint)) return current(request);
        requireOpen(actor,request); byte[] cert=keys.usable(actor,keyId,false);
        if (password == null || password.isEmpty() || password.length()>1024) throw new SigningProblem(400,"INVALID_CONTAINER_PASSWORD");
        byte[] container=Inputs.base64(containerBase64,1024*1024);
        byte[] signature; var approval=approval(actor,request);
        try { signature=crypto.sign(approval.content,container,password); }
        finally { Arrays.fill(container,(byte)0); }
        return verifyAndSave(actor,request,approval,code,keyId,cert,signature,idempotencyKey,fingerprint);
    }
    @ua.obs.esign.audit.AuditAttempt(action="SIGNATURE_VERIFIED",operation="SIGN",resourceType="SIGNING_REQUEST", resourceIndex=1)
    public SigningRequestView addSignature(SigningActor actor, UUID id, UUID keyId, String signatureBase64, String code, String idempotencyKey) {
        Inputs.idempotency(idempotencyKey);
        if (keyId==null || keyId.version()!=7) throw new SigningProblem(400,"INVALID_KEY_ID");
        byte[] signature=Inputs.base64(signatureBase64,4*1024*1024);
        String fingerprint=Inputs.hash(("verify:"+id+":"+keyId+":"+Inputs.hash(signature)).getBytes(StandardCharsets.UTF_8));
        var request=load(actor.clientId(),id,false); signingAccess(actor,request); requireRealRequest(request);
        settle(request);
        if (replayed(actor,id,idempotencyKey,fingerprint)) return current(request);
        requireOpen(actor,request);
        return verifyAndSave(actor,request,approval(actor,request),code,keyId,keys.usable(actor,keyId,false),signature,idempotencyKey,fingerprint);
    }
    private SigningRequestView verifyAndSave(SigningActor actor, Row initial, Approval approval, String code, UUID keyId, byte[] cert, byte[] signature, String idem, String fingerprint) {
        requireRealRequest(initial);
        var verification=crypto.verify(approval.content,signature,cert);
        if (!verification.valid()) throw new SigningProblem(422,"SIGNATURE_INVALID");
        return save(actor,initial,approval,confirmCode(actor,initial,approval,code,idem),keyId,cert,signature,idem,fingerprint);
    }
    private SigningRequestView save(SigningActor actor, Row initial, Approval approval, String confirmed, UUID keyId, byte[] cert, byte[] signature, String idem, String fingerprint) {
        tx.executeWithoutResult(status -> {
            var request=load(actor.clientId(),initial.id,true);
            signingAccess(actor,request);
            if (replayed(actor,initial.id,idem,fingerprint)) return;
            requireOpen(actor,request);
            byte[] current=keys.usable(actor,keyId,true);
            if (!Arrays.equals(current,cert)) throw new SigningProblem(409,"CERTIFICATE_CHANGED");
            Integer previous=db.queryForObject("SELECT count(*) FROM esign.signatures WHERE request_id=? AND user_id=? AND group_id IS NOT DISTINCT FROM ?::uuid",Integer.class,initial.id,actor.userId(),approval.groupId);
            if (previous != null && previous>0) throw new SigningProblem(409,"USER_ALREADY_SIGNED");
            db.update("INSERT INTO esign.signatures(request_id,key_id,client_id,user_id,signature,provider,idempotency_key,fingerprint,verified_at,group_id,signed_content,matrix_payload_hash,matrix_recorded,otp_verification_id) VALUES(?,?,?,?,?,?,?,?,?,?::uuid,?,?,?,?)",
                    initial.id,keyId,actor.clientId(),actor.userId(),signature,policy.provider().name(),idem,fingerprint,Timestamp.from(clock.instant()),
                    approval.groupId,approval.groupId==null?null:approval.content,approval.payloadHash,approval.groupId==null,confirmed);
            if (approval.groupId==null && count(initial.id)==request.signers.size()) db.update("UPDATE esign.requests SET state='VERIFIED' WHERE id=?",initial.id);
            keys.event(actor.clientId(),initial.id,actor.userId(),actor.workload(),"SIGNATURE_VERIFIED",null);
        });
        settle(initial);
        return current(initial);
    }
    /** Sandbox approval: deliberately stores no CMS, certificate or claim of cryptographic validity. */
    @ua.obs.esign.audit.AuditAttempt(action="TEST_APPROVAL_RECORDED",operation="SIGN",resourceType="SIGNING_REQUEST", resourceIndex=1)
    public SigningRequestView testSign(SigningActor actor, UUID id, String code, String idempotencyKey) {
        testSigning.requireEnabled(); Inputs.idempotency(idempotencyKey);
        var initial=load(actor.clientId(),id,false); signingAccess(actor,initial);
        if (!initial.testSigning) throw new SigningProblem(409,"NOT_A_TEST_REQUEST");
        settle(initial);
        boolean repeated=!db.query("SELECT 1 FROM esign.test_approvals WHERE client_id=? AND user_id=? AND idempotency_key=?",(r,n) -> 1,actor.clientId(),actor.userId(),idempotencyKey).isEmpty();
        Approval approval; String confirmed;
        if (repeated) { approval=null; confirmed=null; }
        else { requireOpen(actor,initial); approval=approval(actor,initial); confirmed=confirmCode(actor,initial,approval,code,idempotencyKey); }
        return saveTest(actor,initial,approval,confirmed,idempotencyKey);
    }
    private SigningRequestView saveTest(SigningActor actor, Row initial, Approval approval, String confirmed, String idempotencyKey) {
        UUID id=initial.id;
        tx.executeWithoutResult(status -> {
            var request=load(actor.clientId(),id,true); signingAccess(actor,request);
            String fingerprint=Inputs.hash(("test:"+id+":"+actor.userId()+":"+request.signingHash).getBytes(StandardCharsets.UTF_8));
            var repeats=db.query("SELECT request_id,fingerprint FROM esign.test_approvals WHERE client_id=? AND user_id=? AND idempotency_key=?",
                    (r,n) -> List.of(r.getObject("request_id",UUID.class).toString(),r.getString("fingerprint")),actor.clientId(),actor.userId(),idempotencyKey);
            if (!repeats.isEmpty()) {
                if (!repeats.getFirst().getFirst().equals(id.toString()) || !repeats.getFirst().get(1).equals(fingerprint)) throw conflict();
                return;
            }
            requireOpen(actor,request);
            Integer previous=db.queryForObject("SELECT count(*) FROM esign.test_approvals WHERE request_id=? AND user_id=? AND group_id IS NOT DISTINCT FROM ?::uuid",Integer.class,id,actor.userId(),approval.groupId);
            if (previous != null && previous>0) throw new SigningProblem(409,"USER_ALREADY_SIGNED");
            db.update("INSERT INTO esign.test_approvals(request_id,client_id,user_id,idempotency_key,fingerprint,approved_at,group_id,signed_content,matrix_payload_hash,matrix_recorded,otp_verification_id) VALUES(?,?,?,?,?,?,?::uuid,?,?,?,?)",
                    id,actor.clientId(),actor.userId(),idempotencyKey,fingerprint,Timestamp.from(clock.instant()),
                    approval.groupId,approval.groupId==null?null:approval.content,approval.payloadHash,approval.groupId==null,confirmed);
            if (approval.groupId==null && count(request)==request.signers.size()) db.update("UPDATE esign.requests SET state='TEST_VERIFIED' WHERE id=?",id);
            keys.event(actor.clientId(),id,actor.userId(),actor.workload(),"TEST_APPROVAL_RECORDED",null);
        });
        settle(initial);
        return current(initial);
    }
    @ua.obs.esign.audit.AuditAttempt(action="SIGNING_REQUEST_REGISTERED",operation="CREATE",resourceType="SIGNING_REQUEST")
    public List<SigningBatchItem> createPayments(SigningActor actor, List<UUID> paymentIds, String idempotencyKey) {
        Inputs.idempotency(idempotencyKey);
        return each(paymentIds,"SIGNING_REQUEST_REGISTERED",id -> createPayment(actor,id,itemKey(idempotencyKey,id)));
    }
    @ua.obs.esign.audit.AuditAttempt(action="PAYMENT_AUTHORIZED",operation="SIGN",resourceType="SIGNING_REQUEST")
    public List<SigningBatchItem> authorizeAll(SigningActor actor, List<UUID> requestIds) {
        return each(requestIds,"PAYMENT_AUTHORIZED",id -> authorize(actor,id));
    }
    @ua.obs.esign.audit.AuditAttempt(action="SIGNATURE_VERIFIED",operation="SIGN",resourceType="SIGNING_REQUEST")
    public List<SigningBatchItem> addSignatures(SigningActor actor, List<OfferedSignature> offered, String code, String idempotencyKey) {
        if (offered==null || offered.stream().anyMatch(Objects::isNull)) throw invalidBatch();
        var ids=offered.stream().map(OfferedSignature::requestId).toList(); batch(ids);
        var byId=new HashMap<UUID,OfferedSignature>(); offered.forEach(value -> byId.put(value.requestId(),value));
        return signAll(actor,ids,code,idempotencyKey,"SIGNATURE_VERIFIED",id -> {
            var value=byId.get(id); byte[] signature=Inputs.base64(value.signatureBase64(),4*1024*1024);
            return candidate(actor,id,value.keyId(),"verify:"+id+":"+value.keyId()+":"+Inputs.hash(signature),idempotencyKey,signature);
        },item -> verified(item));
    }
    /** The container and password are used for every request of this call and are never stored. */
    @ua.obs.esign.audit.AuditAttempt(action="SIGNATURE_VERIFIED",operation="SIGN",resourceType="SIGNING_REQUEST")
    public List<SigningBatchItem> signAll(SigningActor actor, List<UUID> requestIds, UUID keyId, String containerBase64, String password, String code, String idempotencyKey) {
        policy.requireCipher(); batch(requestIds);
        if (password==null || password.isEmpty() || password.length()>1024) throw new SigningProblem(400,"INVALID_CONTAINER_PASSWORD");
        byte[] container=Inputs.base64(containerBase64,1024*1024);
        try {
            return signAll(actor,requestIds,code,idempotencyKey,"SIGNATURE_VERIFIED",id -> candidate(actor,id,keyId,"sign:"+id+":"+keyId,idempotencyKey,null),item -> {
                byte[] copy=container.clone();
                try { item.signature=crypto.sign(item.approval.content,copy,password); } finally { Arrays.fill(copy,(byte)0); }
                verified(item);
            });
        } finally { Arrays.fill(container,(byte)0); }
    }
    @ua.obs.esign.audit.AuditAttempt(action="TEST_APPROVAL_RECORDED",operation="SIGN",resourceType="SIGNING_REQUEST")
    public List<SigningBatchItem> testSignAll(SigningActor actor, List<UUID> requestIds, String code, String idempotencyKey) {
        testSigning.requireEnabled(); batch(requestIds);
        return signAll(actor,requestIds,code,idempotencyKey,"TEST_APPROVAL_RECORDED",id -> {
            var request=load(actor.clientId(),id,false); signingAccess(actor,request);
            if (!request.testSigning) throw new SigningProblem(409,"NOT_A_TEST_REQUEST");
            settle(request);
            var item=new Candidate(request,itemKey(idempotencyKey,id));
            if (!item.restore("esign.test_approvals",actor)) { requireOpen(actor,request); item.approval=approval(actor,request); }
            return item;
        },item -> { });
    }

    /** One signature of a batch on its way from the checks to the database. */
    private final class Candidate {
        final Row request; final String idem; String fingerprint; UUID keyId; byte[] cert, signature; Approval approval; boolean saved; String otp; SigningProblem problem;
        Candidate(Row request, String idem) { this.request=request; this.idem=idem; }
        /** A repeated batch must send MFA the same list, so signatures saved the first time stay in it. */
        boolean restore(String table, SigningActor actor) {
            var rows=db.query("SELECT request_id,group_id,matrix_payload_hash,otp_verification_id FROM "+table+" WHERE client_id=? AND user_id=? AND idempotency_key=?",
                    (r,n) -> { if (!request.id.equals(r.getObject("request_id",UUID.class))) throw conflict();
                        return new Approval(r.getObject("group_id",UUID.class),null,r.getString("matrix_payload_hash"),r.getString("otp_verification_id")!=null); },actor.clientId(),actor.userId(),idem);
            if (rows.isEmpty()) return false;
            approval=rows.getFirst(); return saved=true;
        }
    }
    private Candidate candidate(SigningActor actor, UUID id, UUID keyId, String fingerprint, String idempotencyKey, byte[] signature) {
        if (keyId==null || keyId.version()!=7) throw new SigningProblem(400,"INVALID_KEY_ID");
        var request=load(actor.clientId(),id,false); signingAccess(actor,request); requireRealRequest(request);
        settle(request);
        var item=new Candidate(request,itemKey(idempotencyKey,id)); item.keyId=keyId; item.signature=signature; item.fingerprint=Inputs.hash(fingerprint.getBytes(StandardCharsets.UTF_8));
        if (replayed(actor,id,item.idem,item.fingerprint)) { item.restore("esign.signatures",actor); return item; }
        requireOpen(actor,request); item.cert=keys.usable(actor,keyId,false); item.approval=approval(actor,request);
        return item;
    }
    private void verified(Candidate item) {
        if (!crypto.verify(item.approval.content,item.signature,item.cert).valid()) throw new SigningProblem(422,"SIGNATURE_INVALID");
    }
    /** Everything is checked before the code is used up; a wrong code saves nothing. */
    private List<SigningBatchItem> signAll(SigningActor actor, List<UUID> ids, String code, String idempotencyKey, String action,
            java.util.function.Function<UUID,Candidate> prepare, java.util.function.Consumer<Candidate> verify) {
        Inputs.idempotency(idempotencyKey);
        var items=new LinkedHashMap<UUID,Candidate>(); var problems=new HashMap<UUID,String>();
        for (UUID id:ids) {
            try { items.put(id,prepare.apply(id)); }
            catch (SigningProblem problem) { if (problem.httpStatus()>=500) throw problem; problems.put(id,problem.code()); }
        }
        // Signature checks are remote calls to the crypto provider and dominate the time.
        try (var workers=java.util.concurrent.Executors.newFixedThreadPool(8,Thread.ofVirtual().factory())) {
            for (var item:items.values()) if (!item.saved) workers.submit(() -> {
                try { verify.accept(item); }
                catch (SigningProblem problem) { item.problem=problem; }
                catch (RuntimeException unexpected) { item.problem=new SigningProblem(503,"CRYPTO_PROVIDER_UNAVAILABLE"); }
            });
        }
        for (var item:items.values()) if (item.problem!=null && item.problem.httpStatus()>=500) throw item.problem;
        var coded=items.values().stream().filter(item -> item.problem==null && item.approval.codeRequired).toList();
        if (coded.stream().anyMatch(item -> !item.saved)) {
            requireCode(code);
            var confirmed=codes.confirmAll(coded.stream().map(item -> new SigningCodes.Confirmation(actor.userId(),item.request.clientId,item.request.session,item.approval.groupId,item.approval.payloadHash,item.request.expires)).toList(),
                    code,"esign-batch:"+Inputs.hash((actor.userId()+":"+idempotencyKey).getBytes(StandardCharsets.UTF_8)));
            for (int i=0;i<coded.size();i++) { coded.get(i).otp=confirmed.get(i); if (confirmed.get(i)==null && !coded.get(i).saved) coded.get(i).problem=new SigningProblem(409,"SIGNATURE_GROUP_NOT_AVAILABLE"); }
        } else if (code!=null && coded.isEmpty() && items.values().stream().anyMatch(item -> item.problem==null)) throw new SigningProblem(400,"SIGNATURE_CODE_NOT_EXPECTED");
        items.forEach((id,item) -> { if (item.problem!=null) problems.put(id,item.problem.code()); });
        problems.values().forEach(reason -> auditEvents.denied(auditEvents.context(),action,"SIGN",reason));
        var results=new HashMap<UUID,SigningBatchItem>();
        for (var result:each(ids.stream().filter(id -> !problems.containsKey(id)).toList(),action,id -> {
            var item=items.get(id);
            if (item.saved) return current(item.request);
            return item.keyId==null?saveTest(actor,item.request,item.approval,item.otp,item.idem):save(actor,item.request,item.approval,item.otp,item.keyId,item.cert,item.signature,item.idem,item.fingerprint);
        },true)) results.put(result.id(),result);
        return ids.stream().map(id -> results.getOrDefault(id,new SigningBatchItem(id,null,problems.get(id)))).toList();
    }
    private List<SigningBatchItem> each(List<UUID> ids, String action, java.util.function.Function<UUID,SigningRequestView> operation) {
        batch(ids); return each(ids,action,operation,false);
    }
    /** After an outage the rest is not attempted: every further call would only wait for its own timeout. */
    private List<SigningBatchItem> each(List<UUID> ids, String action, java.util.function.Function<UUID,SigningRequestView> operation, boolean started) {
        var results=new ArrayList<SigningBatchItem>(); boolean stopped=false;
        for (UUID id:ids) {
            if (stopped) { results.add(new SigningBatchItem(id,null,"NOT_ATTEMPTED")); continue; }
            try { results.add(new SigningBatchItem(id,operation.apply(id),null)); }
            catch (SigningProblem problem) {
                if (problem.httpStatus()==401 || problem.httpStatus()>=500 && results.isEmpty() && !started) throw problem;
                stopped=problem.httpStatus()>=500;
                auditEvents.denied(auditEvents.context(),action,"SIGN",problem.code());
                results.add(new SigningBatchItem(id,null,problem.code()));
            }
        }
        return results;
    }
    private static void batch(List<UUID> ids) {
        if (ids==null || ids.isEmpty() || ids.size()>MAX_BATCH || ids.stream().anyMatch(id -> id==null || id.version()!=7) || Set.copyOf(ids).size()!=ids.size()) throw invalidBatch();
    }
    private static SigningProblem invalidBatch() { return new SigningProblem(400,"INVALID_SIGNING_BATCH"); }
    private static String itemKey(String key, UUID id) { return "batch:"+Inputs.hash((key+":"+id).getBytes(StandardCharsets.UTF_8)); }

    /** Commit authorization intent before the remote mutation so an ambiguous response remains recoverable. */
    @ua.obs.esign.audit.AuditAttempt(action="PAYMENT_AUTHORIZED",operation="SIGN",resourceType="SIGNING_REQUEST", resourceIndex=1)
    public SigningRequestView authorize(SigningActor actor, UUID id) {
        var request=load(actor.clientId(),id,false); signingAccess(actor,request);
        if (request.testSigning) testSigning.requireEnabled();
        if (!request.type.equals("PAYMENT") && !request.type.equals(STANDING_ORDER)) throw new SigningProblem(409,"NOT_A_PAYMENT_REQUEST");
        if (request.state.equals(state(request,"AUTHORIZED"))) return view(request);
        settle(request);
        tx.executeWithoutResult(status -> {
            var current=load(actor.clientId(),id,true);
            signingAccess(actor,current);
            if (List.of(state(current,"AUTHORIZING"),state(current,"AUTHORIZED")).contains(current.state)) return;
            if (!current.state.equals(state(current,"VERIFIED")) || expired(current)) throw new SigningProblem(409,"REQUEST_NOT_VERIFIED");
            if (current.testSigning) {
                testSigning.requireEnabled();
                if (count(current)!=requiredCount(current)) throw new SigningProblem(409,"TEST_APPROVALS_INCOMPLETE");
            } else {
                var certificates=db.query("SELECT k.state,k.valid_from,k.valid_until FROM esign.signatures s JOIN esign.keys k ON k.id=s.key_id WHERE s.request_id=? ORDER BY k.id FOR UPDATE OF k",
                        (r,n) -> r.getString("state").equals("APPROVED") && !clock.instant().isBefore(r.getTimestamp("valid_from").toInstant()) && clock.instant().isBefore(r.getTimestamp("valid_until").toInstant()),id);
                if (certificates.isEmpty() || certificates.size()!=requiredCount(current) || certificates.contains(false)) throw new SigningProblem(409,"SIGNING_KEY_NO_LONGER_USABLE");
            }
            if (expired(current)) throw new SigningProblem(409,"REQUEST_EXPIRED");
            db.update("UPDATE esign.requests SET state=?,next_authorization_at=? WHERE id=?",state(current,"AUTHORIZING"),Timestamp.from(clock.instant()),id);
            keys.event(actor.clientId(),id,actor.userId(),actor.workload(),current.testSigning?"TEST_AUTHORIZATION_COMMITTED":"PAYMENT_AUTHORIZATION_COMMITTED",null);
        });
        completeAuthorization(load(actor.clientId(),id,false));
        return view(load(actor.clientId(),id,false));
    }
    private void completeAuthorization(Row request) {
        if (!request.state.equals(state(request,"AUTHORIZING"))) return;
        if (request.testSigning) testSigning.requireEnabled();
        String reference=(request.testSigning?"esign-test:":"esign:")+request.id;
        try {
            if (request.type.equals(STANDING_ORDER)) payments.authorizeStandingOrder(request.clientId,UUID.fromString(request.resourceId),request.revision,request.contentHash,reference);
            else payments.authorize(request.clientId,UUID.fromString(request.resourceId),request.revision,request.contentHash,reference,reference);
        } catch (SigningProblem problem) {
            if (List.of("PAYMENT_REVISION_CONFLICT","PAYMENT_AUTHORIZATION_CONFLICT","PAYMENT_NOT_FOUND").contains(problem.code())) {
                tx.executeWithoutResult(status -> {
                    int changed=db.update("UPDATE esign.requests SET state=?,authorization_failure=?,next_authorization_at=NULL WHERE id=? AND state=?",state(request,"AUTHORIZATION_FAILED"),problem.code(),request.id,state(request,"AUTHORIZING"));
                    if (changed==1) keys.event(request.clientId,request.id,null,"payment-authorizer","PAYMENT_AUTHORIZATION_FAILED",problem.code());
                });
                throw problem;
            }
            tx.executeWithoutResult(status -> {
                int changed=db.update("UPDATE esign.requests SET authorization_attempts=authorization_attempts+1,next_authorization_at=? WHERE id=? AND state=?",Timestamp.from(clock.instant().plusSeconds(60)),request.id,state(request,"AUTHORIZING"));
                if (changed==1) auditEvents.outcome(ua.obs.esign.audit.AuditContext.system("payment-authorizer").withClient(request.clientId),"PAYMENT_AUTHORIZATION_RETRIED","SUBMIT","SIGNING_REQUEST",request.id,null,"FAILED",problem.code());
            });
            throw problem;
        }
        tx.executeWithoutResult(status -> {
            int changed=db.update("UPDATE esign.requests SET state=? WHERE id=? AND state=?",state(request,"AUTHORIZED"),request.id,state(request,"AUTHORIZING"));
            if (changed==1) keys.event(request.clientId,request.id,null,"payment-authorizer",request.testSigning?"TEST_PAYMENT_AUTHORIZED":"PAYMENT_AUTHORIZED",null);
        });
    }
    @org.springframework.scheduling.annotation.Scheduled(fixedDelayString="${esign.authorization.reconcile-delay-ms:10000}")
    public void reconcilePendingAuthorizations() {
        if (!payments.configured()) return;
        var pending=db.query("SELECT * FROM esign.requests WHERE state IN ('AUTHORIZING','TEST_AUTHORIZING') AND next_authorization_at<=? AND (test_signing=false OR ?) ORDER BY next_authorization_at,id LIMIT 20",this::map,Timestamp.from(clock.instant()),testSigning.enabled());
        for (var request:pending) {
            try { completeAuthorization(request); }
            catch (SigningProblem ignored) { /* Stable remote idempotency key; next pass can recover lost responses. */ }
        }
    }
    public AuthorizationEvidence authorization(UUID clientId, UUID id) {
        var request=load(clientId,id,false);
        if (request.testSigning) testSigning.requireEnabled();
        if (!List.of(state(request,"VERIFIED"),state(request,"AUTHORIZING"),state(request,"AUTHORIZED")).contains(request.state)
                || request.state.equals(state(request,"VERIFIED")) && expired(request)) throw new SigningProblem(409,"REQUEST_NOT_VERIFIED");
        var evidence=request.testSigning?List.<AuthorizationEvidence.Signature>of():db.query("SELECT s.user_id,s.key_id,s.signature,s.verified_at,s.group_id,s.signed_content,k.certificate FROM esign.signatures s JOIN esign.keys k ON k.id=s.key_id WHERE s.request_id=? ORDER BY s.user_id,s.id",
                (r,n) -> new AuthorizationEvidence.Signature(r.getObject("user_id",UUID.class),r.getObject("key_id",UUID.class),Base64.getEncoder().encodeToString(r.getBytes("certificate")),Base64.getEncoder().encodeToString(r.getBytes("signature")),r.getTimestamp("verified_at").toInstant(),
                        r.getObject("group_id",UUID.class),r.getBytes("signed_content")),id);
        var approvals=request.testSigning?db.query("SELECT user_id,approved_at,group_id,signed_content FROM esign.test_approvals WHERE request_id=? ORDER BY user_id,id",
                (r,n) -> new AuthorizationEvidence.TestApproval(r.getObject("user_id",UUID.class),r.getTimestamp("approved_at").toInstant(),
                        r.getObject("group_id",UUID.class),r.getBytes("signed_content")),id):List.<AuthorizationEvidence.TestApproval>of();
        return new AuthorizationEvidence(id,clientId,request.type,request.resourceId,request.revision,request.contentHash,request.signingHash,request.state,evidence,
                Base64.getEncoder().encodeToString(request.content),request.testSigning,approvals,
                request.session,request.matrixRevision);
    }
    /** A completed matrix session is a final decision, so only its authorization is still outstanding. */
    private boolean expired(Row row) {
        return !authorizationState(row.state) && !(row.session!=null && row.state.equals(state(row,"VERIFIED")))
                && !clock.instant().isBefore(row.expires);
    }
    /** The matrix service already counted the signatures of a verified payment. */
    private int requiredCount(Row row) { return row.session==null?row.signers.size():count(row); }

    private Approval approval(SigningActor actor,Row row) {
        return row.session==null?new Approval(null,row.content,null,false):approval(actor,row,matrix.read(row.clientId,row.session));
    }
    /** Every group needs its own signature, over bytes that name the group, the signer and the session. */
    private Approval approval(SigningActor actor,Row row,SignatureMatrix.Session session) {
        if (!session.open() || session.matrixRevision()!=row.matrixRevision) throw new SigningProblem(409,"REQUEST_NOT_OPEN");
        var own=session.groups().stream().filter(group -> group.members().contains(actor.userId())).toList();
        if (own.isEmpty()) throw new SigningProblem(403,"NOT_A_REQUIRED_SIGNER");
        var group=own.stream().filter(candidate -> candidate.available() && candidate.remainingMembers().contains(actor.userId())).findFirst()
                .orElseThrow(() -> new SigningProblem(409,own.stream().noneMatch(candidate -> candidate.remainingMembers().contains(actor.userId()))
                        ?"USER_ALREADY_SIGNED":"SIGNATURE_GROUP_NOT_AVAILABLE"));
        var prepared=matrix.prepare(row.clientId,row.session,group.id(),actor.userId());
        String expected=String.join("\n","obs-signature-matrix-v1",row.clientId.toString(),row.session.toString(),Long.toString(row.matrixRevision),
                row.type,row.resourceId,Long.toString(row.revision),row.contentHash,group.id().toString(),actor.userId().toString());
        byte[] payload=expected.getBytes(StandardCharsets.UTF_8);
        if (!prepared.payload().equals(expected) || !prepared.payloadHash().equals(Inputs.hash(payload)))
            throw new SigningProblem(503,"INVALID_SIGNATURE_MATRIX_RESPONSE");
        var fields=new LinkedHashMap<String,Object>(json.readValue(row.content,new tools.jackson.core.type.TypeReference<LinkedHashMap<String,Object>>() {}));
        fields.put("schema","obs-esign-envelope-v2"); fields.put("matrixPayloadBase64",Base64.getEncoder().encodeToString(payload));
        return new Approval(group.id(),json.writeValueAsBytes(fields),prepared.payloadHash(),prepared.otpRequired());
    }

    /** Runs after the signature itself was verified, so a broken signature does not use up the code. */
    private String confirmCode(SigningActor actor,Row row,Approval approval,String code,String idempotencyKey) {
        if (!approval.codeRequired) {
            if (code!=null) throw new SigningProblem(400,"SIGNATURE_CODE_NOT_EXPECTED");
            return null;
        }
        requireCode(code);
        String key="esign:"+Inputs.hash((row.id+":"+approval.groupId+":"+actor.userId()+":"+idempotencyKey).getBytes(StandardCharsets.UTF_8));
        return codes.confirm(new SigningCodes.Confirmation(actor.userId(),row.clientId,row.session,approval.groupId,approval.payloadHash,row.expires),code,key);
    }

    private static void requireCode(String code) {
        if (code==null) throw new SigningProblem(409,"SIGNATURE_CODE_REQUIRED");
        if (!code.matches("[0-9]{6}")) throw new SigningProblem(400,"INVALID_SIGNATURE_CODE_FORMAT");
    }

    private record Pending(UUID id,UUID groupId,UUID userId,String payloadHash,Instant at,String otp) {}
    /** Reports stored signatures to the matrix. After an unknown outcome the row stays and is reported again. */
    private void settle(Row request) {
        if (request.session==null) return;
        String table=request.testSigning?"esign.test_approvals":"esign.signatures", time=request.testSigning?"approved_at":"verified_at";
        var pending=db.query("SELECT id,group_id,user_id,matrix_payload_hash,otp_verification_id,"+time+" AS at FROM "+table+" WHERE request_id=? AND NOT matrix_recorded ORDER BY id",
                (r,n) -> new Pending(r.getObject("id",UUID.class),r.getObject("group_id",UUID.class),r.getObject("user_id",UUID.class),r.getString("matrix_payload_hash"),r.getTimestamp("at").toInstant(),r.getString("otp_verification_id")),request.id);
        SigningProblem refused=null;
        for (var item:pending) {
            SignatureMatrix.Session session; SigningProblem refusal=null;
            try {
                session=matrix.record(new SignatureMatrix.Evidence(request.clientId,request.session,item.groupId,item.userId,
                        (request.testSigning?"esign-test:":"esign:")+item.id,item.payloadHash,item.at,item.otp));
            } catch (SigningProblem problem) {
                if (problem.httpStatus()>=500) throw problem;
                refusal=refused=problem; session=matrix.read(request.clientId,request.session);
            }
            boolean accepted=refusal==null, completed=session.completed(); String code=accepted?null:refusal.code();
            tx.executeWithoutResult(status -> {
                var current=load(request.clientId,request.id,true);
                int changed=accepted?db.update("UPDATE "+table+" SET matrix_recorded=true WHERE id=? AND NOT matrix_recorded",item.id)
                        :db.update("DELETE FROM "+table+" WHERE id=? AND NOT matrix_recorded",item.id);
                if (changed==1 && !accepted) keys.event(request.clientId,request.id,item.userId,"signature-matrix","SIGNATURE_FAILED",code);
                Integer left=db.queryForObject("SELECT count(*) FROM "+table+" WHERE request_id=? AND NOT matrix_recorded",Integer.class,request.id);
                if (completed && left!=null && left==0 && current.state.equals("OPEN"))
                    db.update("UPDATE esign.requests SET state=? WHERE id=?",state(current,"VERIFIED"),request.id);
            });
        }
        if (refused!=null) throw refused;
    }
    @org.springframework.scheduling.annotation.Scheduled(fixedDelayString="${esign.authorization.reconcile-delay-ms:10000}")
    public void reconcilePendingSignatures() {
        // Recent rows belong to a request that is still being served.
        var before=Timestamp.from(clock.instant().minusSeconds(5));
        var rows=db.query("SELECT * FROM esign.requests WHERE id IN (SELECT request_id FROM esign.signatures WHERE NOT matrix_recorded AND verified_at<? "
                +"UNION SELECT request_id FROM esign.test_approvals WHERE NOT matrix_recorded AND approved_at<?) ORDER BY id LIMIT 20",this::map,before,before);
        for (var row:rows) {
            try { settle(row); }
            catch (SigningProblem ignored) { /* Unknown outcomes stay pending; refusals are already recorded. */ }
        }
    }
    private void requireOpen(SigningActor actor,Row request) {
        if (!request.state.equals("OPEN") || !clock.instant().isBefore(request.expires)) throw new SigningProblem(409,"REQUEST_NOT_OPEN");
        if (!request.signers.contains(actor.userId())) throw new SigningProblem(403,"NOT_A_REQUIRED_SIGNER");
    }
    private boolean replayed(SigningActor actor,UUID id,String idem,String fingerprint) {
        var rows=db.query("SELECT request_id,fingerprint FROM esign.signatures WHERE client_id=? AND user_id=? AND idempotency_key=?",
                (r,n) -> List.of(r.getObject("request_id",UUID.class).toString(),r.getString("fingerprint")),actor.clientId(),actor.userId(),idem);
        if (rows.isEmpty()) return false;
        if (!rows.getFirst().getFirst().equals(id.toString()) || !rows.getFirst().get(1).equals(fingerprint)) throw conflict();
        return true;
    }
    private void readAccess(SigningActor actor,Row row) {
        access.require(actor,movesMoney(row.type)?"PAYMENTS_READ":"DOCUMENTS_READ","READ",row.type,row.resourceId);
    }
    private void signingAccess(SigningActor actor,Row row) {
        access.require(actor,movesMoney(row.type)?"PAYMENTS_APPROVE":"DOCUMENTS_CREATE",movesMoney(row.type)?"APPROVE":"CREATE",row.type,row.resourceId);
    }
    /** Currency exchange orders and deposit instructions are registered as documents, but signing one moves the company's money. */
    static boolean movesMoney(String type) { return type.equals("PAYMENT") || type.equals(STANDING_ORDER) || MATRIX_DOCUMENTS.contains(type); }
    private byte[] envelope(DocumentRegistration r) {
        var fields=new LinkedHashMap<String,Object>();
        fields.put("schema","obs-esign-envelope-v1"); fields.put("clientId",r.clientId().toString()); fields.put("resourceType",r.resourceType());
        fields.put("resourceId",r.resourceId()); fields.put("resourceRevision",r.resourceRevision()); fields.put("contentHash",r.contentHash());
        fields.put("payloadBase64",Base64.getEncoder().encodeToString(r.content()));
        if (testSigning.enabled()) fields.put("signingMode","TEST");
        return json.writeValueAsBytes(fields);
    }
    private void validate(DocumentRegistration r,boolean matrixSigners) {
        if (r.clientId()==null || r.clientId().version()!=7 || r.resourceType()==null || !r.resourceType().matches("[A-Z][A-Z0-9_]{0,63}")
                || r.resourceId()==null || !r.resourceId().matches("[A-Za-z0-9_.:-]{1,128}") || r.resourceRevision()<1
                || r.contentHash()==null || !r.contentHash().matches("[a-f0-9]{64}") || r.content()==null || r.content().length==0 || r.content().length>2*1024*1024
                || r.displayJson()==null || r.displayJson().length()>2*1024*1024 || r.ownerWorkload()==null || r.ownerWorkload().isBlank() || r.ownerWorkload().length()>255
                || r.requiredSigners()==null || !matrixSigners && r.requiredSigners().isEmpty() || !matrixSigners && r.requiredSigners().size()>16 || new HashSet<>(r.requiredSigners()).size()!=r.requiredSigners().size()
                || r.requiredSigners().stream().anyMatch(id -> id==null || id.version()!=7) || r.expiresAt()==null
                || !clock.instant().isBefore(r.expiresAt()) || r.expiresAt().isAfter(clock.instant().plus(Duration.ofDays(1)))) throw new SigningProblem(400,"INVALID_DOCUMENT_REGISTRATION");
    }
    private Row load(UUID clientId,UUID id,boolean lock) {
        var rows=db.query("SELECT * FROM esign.requests WHERE client_id=? AND id=?"+(lock?" FOR UPDATE":""),this::map,clientId,id);
        if (rows.isEmpty()) throw new SigningProblem(404,"SIGNING_REQUEST_NOT_FOUND"); return rows.getFirst();
    }
    private int count(UUID id) { return db.queryForObject("SELECT count(*) FROM esign.signatures WHERE request_id=?",Integer.class,id); }
    private int count(Row row) {
        return row.testSigning?db.queryForObject("SELECT count(*) FROM esign.test_approvals WHERE request_id=?",Integer.class,row.id):count(row.id);
    }
    private static String state(Row row,String value) { return (row.testSigning?"TEST_":"")+value; }
    private static boolean authorizationState(String value) {
        return List.of("AUTHORIZING","AUTHORIZED","AUTHORIZATION_FAILED","TEST_AUTHORIZING","TEST_AUTHORIZED","TEST_AUTHORIZATION_FAILED").contains(value);
    }
    private static void requireRealRequest(Row row) {
        if (row.testSigning) throw new SigningProblem(409,"TEST_REQUEST_REQUIRES_TEST_APPROVAL");
    }
    private SigningRequestView view(Row r) {
        return view(r,List.of(),null);
    }
    private SigningRequestView current(Row row) { return view(load(row.clientId,row.id,false)); }
    /** For payments also shows group progress and the exact bytes this user signs next. */
    private SigningRequestView personal(SigningActor actor,Row row) {
        if (row.session==null) return view(row);
        var session=matrix.read(row.clientId,row.session);
        Approval approval=null;
        if (row.state.equals("OPEN") && !expired(row)) {
            try { approval=approval(actor,row,session); }
            catch (SigningProblem problem) { if (problem.httpStatus()>=500) throw problem; }
        }
        return view(row,session.groups(),approval);
    }
    private SigningRequestView view(Row r,List<ApprovalGroup> groups,Approval approval) {
        String state=expired(r) ? "EXPIRED" : r.state; byte[] content=approval==null?r.content:approval.content;
        return new SigningRequestView(r.id,r.clientId,r.type,r.resourceId,r.revision,r.contentHash,approval==null?r.signingHash:Inputs.hash(content),Base64.getEncoder().encodeToString(content),r.displayJson,r.signers,state,count(r),r.expires,r.testSigning,
                groups,approval==null?null:approval.groupId);
    }
    private Row map(ResultSet r,int n) throws SQLException {
        return new Row(r.getObject("id",UUID.class),r.getObject("client_id",UUID.class),r.getString("resource_type"),r.getString("resource_id"),r.getLong("resource_revision"),r.getString("content_hash"),r.getString("signing_hash"),r.getBytes("content"),r.getString("display_json"),Arrays.asList((UUID[])r.getArray("required_signers").getArray()),r.getString("state"),r.getTimestamp("expires_at").toInstant(),r.getString("fingerprint"),r.getBoolean("test_signing"),r.getObject("matrix_session_id",UUID.class),r.getLong("matrix_revision"));
    }
    private record Row(UUID id,UUID clientId,String type,String resourceId,long revision,String contentHash,String signingHash,byte[] content,String displayJson,List<UUID> signers,String state,Instant expires,String fingerprint,boolean testSigning,UUID session,long matrixRevision) {}
    /** Without a group the signer covers the request envelope itself. */
    private record Approval(UUID groupId,byte[] content,String payloadHash,boolean codeRequired) {}
    private static SigningProblem conflict() { return new SigningProblem(409,"IDEMPOTENCY_CONFLICT"); }
}
