package ua.obs.esign;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.net.URI;
import java.net.http.*;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.ObjectMapper;
import ua.obs.esign.application.*;
import ua.obs.esign.crypto.CryptoProvider;
import ua.obs.esign.domain.*;
import ua.obs.esign.integration.*;
import ua.obs.esign.testsupport.FakeSignatureMatrix;
import ua.obs.esign.testsupport.TlsTestMaterial;

@org.springframework.test.context.TestPropertySource(properties="obs.audit.relay-enabled=false")
@SpringBootTest(webEnvironment=SpringBootTest.WebEnvironment.RANDOM_PORT,properties={
        "spring.grpc.server.port=0", "management.tracing.enabled=false", "management.otlp.metrics.export.enabled=false"})
@DirtiesContext(classMode=DirtiesContext.ClassMode.AFTER_CLASS)
class SigningRuntimeIntegrationTest {
    private static final PostgreSQLContainer DATABASE=new PostgreSQLContainer("postgres:18-alpine");
    private static final UUID USER=UUID.fromString("01991df1-1000-7000-8000-000000000001");
    private static final UUID PROFILE=UUID.fromString("01991df1-1000-7000-8000-000000000002");
    private static final UUID CLIENT=UUID.fromString("01991df1-1000-7000-8000-000000000003");
    private static final UUID MANAGER=UUID.fromString("01991df1-1000-7000-8000-000000000004");
    private static final UUID OTHER=UUID.fromString("01991df1-1000-7000-8000-000000000005");
    private static final SigningActor ACTOR=new SigningActor(USER,PROFILE,CLIENT,"valid","rest");
    private static final SigningActor APPROVER=new SigningActor(MANAGER,PROFILE,CLIENT,"manager","rest");
    private static TlsTestMaterial pki;
    private static TlsTestMaterial.Leaf server,signer;
    static {
        try { DATABASE.start(); pki=new TlsTestMaterial(); server=pki.leaf("server"); signer=pki.leaf("signer"); }
        catch(Exception e) { throw new ExceptionInInitializerError(e); }
    }
    @DynamicPropertySource static void properties(DynamicPropertyRegistry r) {
        r.add("spring.datasource.url",DATABASE::getJdbcUrl); r.add("spring.datasource.username",DATABASE::getUsername); r.add("spring.datasource.password",DATABASE::getPassword);
        r.add("spring.ssl.bundle.pem.esign-server.keystore.certificate",()->server.certificate().toString());
        r.add("spring.ssl.bundle.pem.esign-server.keystore.private-key",()->server.key().toString());
        r.add("spring.ssl.bundle.pem.esign-server.truststore.certificate",()->pki.authority.toString());
    }
    @Autowired SigningOperations operations;
    @Autowired ua.obs.esign.audit.ServiceAudit auditEvents;
    @Autowired KeyRegistry keys;
    @Autowired JdbcTemplate db;
    @Autowired ObjectMapper json;
    @Autowired org.springframework.transaction.support.TransactionTemplate tx;
    @Autowired java.time.Clock clock;
    @Autowired TestSigningPolicy testSigning;
    @org.springframework.beans.factory.annotation.Value("${local.server.port}") int port;
    @MockitoBean SigningAccess access;
    @MockitoBean PaymentGateway payments;
    @MockitoBean CryptoProvider crypto;
    @Autowired FakeSignatureMatrix matrix;
    @MockitoBean SigningCodes codes;
    @org.springframework.boot.test.context.TestConfiguration static class MatrixConfiguration {
        @org.springframework.context.annotation.Bean @org.springframework.context.annotation.Primary FakeSignatureMatrix fakeMatrix() { return new FakeSignatureMatrix(); }
    }
    private static final UUID ACCOUNTING=UUID.fromString("00000000-0000-4000-8000-000000000001");
    private static final UUID MANAGEMENT=UUID.fromString("00000000-0000-4000-8000-000000000002");
    @BeforeEach void resetState() {
        db.execute("TRUNCATE esign.audit_outbox,esign.requests,esign.keys,esign.events CASCADE"); reset(access,payments,crypto,codes);
        matrix.rules=List.of(new FakeSignatureMatrix.Rule(ACCOUNTING,false,List.of(USER))); matrix.recordFailure=null; matrix.loseReply=false; matrix.cancelled=0; matrix.clear();
        when(access.authenticate("valid","rest")).thenReturn(ACTOR);
        when(crypto.verify(any(),any(),any())).thenReturn(new CryptoProvider.Verification(true,"VALID"));
        when(crypto.sign(any(),any(),any())).thenReturn(new byte[]{1,2,3});
    }
    @AfterAll static void shutdown() throws Exception { DATABASE.stop(); pki.close(); }
    private String certificate() throws Exception {
        try(var reader=java.nio.file.Files.newBufferedReader(signer.certificate()); var pem=new org.bouncycastle.openssl.PEMParser(reader)) {
            return Base64.getEncoder().encodeToString(((org.bouncycastle.cert.X509CertificateHolder)pem.readObject()).getEncoded());
        }
    }
    private KeyView approvedKey() throws Exception {
        var key=keys.submit(ACTOR,certificate()); return keys.change(APPROVER,key.id(),key.revision(),"approve",null);
    }
    private SigningRequestView document(List<UUID> signers) {
        byte[] bytes="Test document".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        return operations.register(new DocumentRegistration(CLIENT,"DOCUMENT","document-1",4,Inputs.hash(bytes),bytes,"{}",signers,
                Instant.now().plusSeconds(600),"spiffe://obs.test/documents","register"));
    }
    @Test void registryParsesCertificateAndEnforcesTenantOwnerApprovalAndRevision() throws Exception {
        var key=keys.submit(ACTOR,certificate());
        assertThat(key.state()).isEqualTo("PENDING"); assertThat(key.thumbprint()).hasSize(64);
        keys.submit(ACTOR,certificate());
        assertThat(db.queryForObject("SELECT count(*) FROM esign.audit_outbox WHERE payload::jsonb->>'action'='KEY_SUBMITTED'",Long.class)).isEqualTo(1);
        assertThat(db.queryForObject("SELECT payload FROM esign.audit_outbox",String.class)).doesNotContain(certificate(),key.subject(),key.thumbprint());
        assertThat(keys.submit(ACTOR,certificate()).id()).isEqualTo(key.id());
        assertThatThrownBy(()->keys.change(ACTOR,key.id(),1,"approve",null)).isInstanceOf(SigningProblem.class).hasMessage("SELF_APPROVAL_DENIED");
        var approved=keys.change(APPROVER,key.id(),1,"approve","Reviewed identity");
        assertThat(approved.state()).isEqualTo("APPROVED"); assertThat(approved.revision()).isEqualTo(2);
        assertThatThrownBy(()->keys.change(APPROVER,key.id(),1,"block",null)).hasMessage("REVISION_CONFLICT");
        assertThatThrownBy(()->keys.get(new SigningActor(USER,PROFILE,OTHER,"valid","rest"),key.id())).hasMessage("KEY_NOT_FOUND");
        assertThat(keys.change(ACTOR,key.id(),2,"revoke","Compromised").state()).isEqualTo("REVOKED");
        assertThatThrownBy(()->keys.usable(ACTOR,key.id(),false)).hasMessage("KEY_NOT_APPROVED");
    }
    @Test void signatureBindsStoredEnvelopeAndInvalidOrBlockedKeyNeverAddsEvidence() throws Exception {
        var key=approvedKey(); var request=document(List.of(USER));
        var content=Base64.getDecoder().decode(request.contentBase64());
        assertThat(new String(content,java.nio.charset.StandardCharsets.UTF_8)).contains("obs-esign-envelope-v1",CLIENT.toString(),"document-1");
        when(crypto.verify(any(),any(),any())).thenReturn(new CryptoProvider.Verification(false,"INVALID"));
        assertThatThrownBy(()->operations.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"bad")).hasMessage("SIGNATURE_INVALID");
        assertThat(operations.get(ACTOR,request.id()).signatureCount()).isZero();
        when(crypto.verify(any(),any(),any())).thenReturn(new CryptoProvider.Verification(true,"VALID"));
        var signed=operations.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"signature");
        assertThat(signed.state()).isEqualTo("VERIFIED");
        assertThat(operations.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"signature").signatureCount()).isEqualTo(1);
        assertThatThrownBy(()->operations.addSignature(ACTOR,request.id(),key.id(),"AQIE",null,"signature")).hasMessage("IDEMPOTENCY_CONFLICT");
        verify(crypto,times(2)).verify(eq(content),any(),any());
        assertThat(operations.authorization(CLIENT,request.id()).signatures()).hasSize(1);
        keys.change(ACTOR,key.id(),2,"block",null);
        assertThatThrownBy(()->keys.usable(ACTOR,key.id(),false)).hasMessage("KEY_NOT_APPROVED");
    }
    @Test void paymentAuthorizationUsesAuthoritativeHashRevisionAndStableRetryKey() throws Exception {
        var key=approvedKey(); String hash="a".repeat(64);
        when(payments.read(ACTOR,OTHER)).thenReturn(new PaymentGateway.PreparedPayment(CLIENT,OTHER,8,hash,"{\"purpose\":\"Payment\"}"));
        var request=operations.createPayment(ACTOR,OTHER,"payment-request");
        operations.sign(ACTOR,request.id(),key.id(),"AQID","password",null,"sign");
        assertThat(operations.createPayment(ACTOR,OTHER,"payment-request").id()).isEqualTo(request.id());
        doThrow(new SigningProblem(503,"PAYMENT_UNAVAILABLE")).doNothing().when(payments).authorize(any(),any(),anyLong(),any(),any(),any());
        assertThatThrownBy(()->operations.authorize(ACTOR,request.id())).hasMessage("PAYMENT_UNAVAILABLE");
        assertThat(operations.get(ACTOR,request.id()).state()).isEqualTo("AUTHORIZING");
        // The committed decision must reconcile even after the delivery window or key status changes.
        db.update("UPDATE esign.requests SET expires_at=now()-interval '1 minute' WHERE id=?",request.id());
        keys.change(ACTOR,key.id(),2,"block",null);
        when(payments.configured()).thenReturn(true);
        db.update("UPDATE esign.requests SET next_authorization_at=now()-interval '1 minute' WHERE id=?",request.id());
        operations.reconcilePendingAuthorizations();
        assertThat(operations.get(ACTOR,request.id()).state()).isEqualTo("AUTHORIZED");
        operations.authorize(ACTOR,request.id());
        verify(payments,times(2)).authorize(CLIENT,OTHER,8,hash,"esign:"+request.id(),"esign:"+request.id());
        verify(payments,times(1)).read(ACTOR,OTHER);
    }
    @Test void expiredRequestCanBeReissuedWithoutLosingItsHistoricalEvidence() throws Exception {
        var old=document(List.of(USER));
        db.update("UPDATE esign.requests SET expires_at=now()-interval '1 minute' WHERE id=?",old.id());
        assertThat(operations.get(ACTOR,old.id()).state()).isEqualTo("EXPIRED");
        byte[] bytes="Test document".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        var renewed=operations.register(new DocumentRegistration(CLIENT,"DOCUMENT","document-1",4,Inputs.hash(bytes),bytes,"{}",List.of(USER),
                Instant.now().plusSeconds(600),"spiffe://obs.test/documents","register-new"));
        assertThat(renewed.id()).isNotEqualTo(old.id()); assertThat(renewed.state()).isEqualTo("OPEN");
        assertThat(operations.get(ACTOR,old.id()).state()).isEqualTo("EXPIRED");
    }
    @Test void definitePaymentConflictEndsReconciliation() throws Exception {
        var key=approvedKey();
        when(payments.read(ACTOR,OTHER)).thenReturn(new PaymentGateway.PreparedPayment(CLIENT,OTHER,8,"a".repeat(64),"{}"));
        var request=operations.createPayment(ACTOR,OTHER,"request");
        operations.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"signature");
        doThrow(new SigningProblem(409,"PAYMENT_REVISION_CONFLICT")).when(payments).authorize(any(),any(),anyLong(),any(),any(),any());
        assertThatThrownBy(()->operations.authorize(ACTOR,request.id())).hasMessage("PAYMENT_REVISION_CONFLICT");
        assertThat(operations.get(ACTOR,request.id()).state()).isEqualTo("AUTHORIZATION_FAILED");
        when(payments.configured()).thenReturn(true); operations.reconcilePendingAuthorizations();
        verify(payments,times(1)).authorize(any(),any(),anyLong(),any(),any(),any());
    }
    @Test void exchangeOrderNeedsTheMatrixAndPaymentApproval() throws Exception {
        var key=approvedKey(); byte[] bytes="{}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        matrix.rules=List.of(new FakeSignatureMatrix.Rule(ACCOUNTING,false,List.of(USER)),new FakeSignatureMatrix.Rule(MANAGEMENT,false,List.of(MANAGER)));
        // The owner cannot name the signer itself: one person would then bypass the second signature.
        assertThatThrownBy(()->operations.register(new DocumentRegistration(CLIENT,"CURRENCY_EXCHANGE",OTHER.toString(),2,Inputs.hash(bytes),bytes,"{}",List.of(USER),
                EXPIRES,"spiffe://obs.test/currency-exchange","named"))).hasMessage("SIGNATURE_MATRIX_REQUIRED");
        var request=operations.registerForMatrix(new DocumentRegistration(CLIENT,"CURRENCY_EXCHANGE",OTHER.toString(),2,Inputs.hash(bytes),bytes,"{}",List.of(),
                EXPIRES,"spiffe://obs.test/currency-exchange","exchange"));
        doThrow(new SigningProblem(403,"ACCESS_DENIED")).when(access).require(ACTOR,"PAYMENTS_APPROVE","APPROVE","CURRENCY_EXCHANGE",OTHER.toString());
        assertThatThrownBy(()->operations.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"denied")).hasMessage("ACCESS_DENIED");
        doNothing().when(access).require(ACTOR,"PAYMENTS_APPROVE","APPROVE","CURRENCY_EXCHANGE",OTHER.toString());
        assertThat(operations.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"signed").state()).as("the second group has not signed").isEqualTo("OPEN");
        assertThatThrownBy(()->operations.authorization(CLIENT,request.id())).hasMessage("REQUEST_NOT_VERIFIED");
        operations.get(ACTOR,request.id());
        verify(access).require(ACTOR,"PAYMENTS_READ","READ","CURRENCY_EXCHANGE",OTHER.toString());
        verify(access,never()).require(any(),eq("DOCUMENTS_CREATE"),any(),eq("CURRENCY_EXCHANGE"),any());
    }
    @Test void signersOfTheMatrixAndNobodyNamedByTheOwnerSignItsChange() throws Exception {
        byte[] bytes="{}".getBytes(java.nio.charset.StandardCharsets.UTF_8); var key=approvedKey();
        matrix.rules=List.of(new FakeSignatureMatrix.Rule(ACCOUNTING,false,List.of(USER)),new FakeSignatureMatrix.Rule(MANAGEMENT,false,List.of(MANAGER)));
        assertThatThrownBy(()->operations.register(new DocumentRegistration(CLIENT,"SIGNATURE_MATRIX",OTHER.toString(),1,Inputs.hash(bytes),bytes,"{}",List.of(USER),
                EXPIRES,"spiffe://obs.test/matrix","named"))).hasMessage("SIGNATURE_MATRIX_REQUIRED");
        var request=operations.registerForMatrix(new DocumentRegistration(CLIENT,"SIGNATURE_MATRIX",OTHER.toString(),1,Inputs.hash(bytes),bytes,"{}",List.of(),
                EXPIRES,"spiffe://obs.test/matrix","change"));
        assertThat(operations.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"change-signed").state()).isEqualTo("OPEN");
        // The right to approve payments, not only to create documents.
        verify(access,atLeastOnce()).require(ACTOR,"PAYMENTS_APPROVE","APPROVE","SIGNATURE_MATRIX",OTHER.toString());
    }
    @Test void pendingSubmissionCannotReserveSomeoneElsesCertificate() throws Exception {
        var first=keys.submit(ACTOR,certificate());
        var second=keys.submit(APPROVER,certificate());
        assertThat(first.id()).isNotEqualTo(second.id());
        var approved=keys.change(ACTOR,second.id(),1,"approve",null);
        assertThat(approved.state()).isEqualTo("APPROVED");
        assertThatThrownBy(()->keys.change(APPROVER,first.id(),1,"approve",null)).isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class);
    }
    @Test void twoDistinctRequiredUsersAndCurrentAccessAreRequired() throws Exception {
        var key=approvedKey(); var request=document(List.of(USER,MANAGER));
        assertThat(operations.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"first").state()).isEqualTo("OPEN");
        assertThatThrownBy(()->operations.addSignature(APPROVER,request.id(),key.id(),"AQID",null,"second")).hasMessage("KEY_OWNER_MISMATCH");
        doThrow(new SigningProblem(403,"ACCESS_DENIED")).when(access).require(eq(ACTOR),any(),any(),any(),any());
        assertThatThrownBy(()->operations.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"first")).hasMessage("ACCESS_DENIED");
    }
    @Test void concurrentExactSignatureRetriesStoreOneEvidenceRecord() throws Exception {
        var key=approvedKey(); var request=document(List.of(USER));
        var barrier=new java.util.concurrent.CyclicBarrier(2);
        when(crypto.verify(any(),any(),any())).thenAnswer(invocation->{ barrier.await(5,java.util.concurrent.TimeUnit.SECONDS); return new CryptoProvider.Verification(true,"VALID"); });
        try(var executor=java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()) {
            var first=executor.submit(()->operations.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"concurrent"));
            var second=executor.submit(()->operations.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"concurrent"));
            assertThat(first.get(10,java.util.concurrent.TimeUnit.SECONDS).state()).isEqualTo("VERIFIED");
            assertThat(second.get(10,java.util.concurrent.TimeUnit.SECONDS).state()).isEqualTo("VERIFIED");
        }
        assertThat(operations.get(ACTOR,request.id()).signatureCount()).isEqualTo(1);
    }
    @Test void actualHttpRejectsMissingInvalidTokensAndAllowsCapabilities() throws Exception {
        var http=HttpClient.newHttpClient(); var url=URI.create("http://localhost:"+port+"/api/v1/esign/capabilities");
        assertThat(http.send(HttpRequest.newBuilder(url).GET().build(),HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(401);
        doThrow(new SigningProblem(401,"INVALID_ACCESS_TOKEN")).when(access).authenticate("invalid","rest");
        assertThat(http.send(HttpRequest.newBuilder(url).header("Authorization","Bearer invalid").GET().build(),HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(401);
        var response=http.send(HttpRequest.newBuilder(url).header("Authorization","Bearer valid").GET().build(),HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(200); assertThat(response.body()).contains("CIPHER");
    }

    @Test void browserSignatureInIitModeRequiresValidEvidenceBeforeAuthorizingPayment() throws Exception {
        var iit=new SigningOperations(db,tx,access,payments,matrix,codes,keys,crypto,new ProviderPolicy(Provider.IIT),clock,json,testSigning); iit.auditEvents(auditEvents);
        var key=approvedKey(); String hash="b".repeat(64);
        when(payments.read(ACTOR,OTHER)).thenReturn(new PaymentGateway.PreparedPayment(CLIENT,OTHER,9,hash,"{\"purpose\":\"Оплата з ПДВ\"}"));
        var request=iit.createPayment(ACTOR,OTHER,"iit-request");
        assertThatThrownBy(()->iit.authorize(ACTOR,request.id())).hasMessage("REQUEST_NOT_VERIFIED");
        assertThatThrownBy(()->iit.sign(ACTOR,request.id(),key.id(),"AQID","password",null,"iit-server"))
                .hasMessage("CIPHER_PROVIDER_REQUIRED");
        verify(crypto,never()).sign(any(),any(),any());
        when(crypto.verify(any(),any(),any())).thenReturn(new CryptoProvider.Verification(false,"INVALID"));
        assertThatThrownBy(()->iit.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"iit-signature"))
                .hasMessage("SIGNATURE_INVALID");
        assertThat(iit.get(ACTOR,request.id()).signatureCount()).isZero();
        verify(payments,never()).authorize(any(),any(),anyLong(),any(),any(),any());
        when(crypto.verify(any(),any(),any())).thenReturn(new CryptoProvider.Verification(true,"VALID"));
        assertThat(iit.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"iit-signature").state()).isEqualTo("VERIFIED");
        assertThat(db.queryForObject("SELECT provider FROM esign.signatures WHERE request_id=?",String.class,request.id())).isEqualTo("IIT");
        verify(crypto,times(2)).verify(eq(Base64.getDecoder().decode(request.contentBase64())),eq(new byte[]{1,2,3}),
                eq(Base64.getDecoder().decode(certificate())));
        assertThat(iit.authorize(ACTOR,request.id()).state()).isEqualTo("AUTHORIZED");
        verify(payments).authorize(CLIENT,OTHER,9,hash,"esign:"+request.id(),"esign:"+request.id());
    }

    @Test void iitBrowserChannelPreservesAccessAndApprovedKeyRequirements() throws Exception {
        var iit=new SigningOperations(db,tx,access,payments,matrix,codes,keys,crypto,new ProviderPolicy(Provider.IIT),clock,json,testSigning); iit.auditEvents(auditEvents);
        var pending=keys.submit(ACTOR,certificate());
        when(payments.read(ACTOR,OTHER)).thenReturn(new PaymentGateway.PreparedPayment(CLIENT,OTHER,1,"c".repeat(64),"{}"));
        var request=iit.createPayment(ACTOR,OTHER,"iit-guard-request");
        assertThatThrownBy(()->iit.addSignature(ACTOR,request.id(),pending.id(),"AQID",null,"pending"))
                .hasMessage("KEY_NOT_APPROVED");
        keys.change(APPROVER,pending.id(),pending.revision(),"approve",null);
        doThrow(new SigningProblem(403,"ACCESS_DENIED")).when(access).require(eq(ACTOR),any(),any(),any(),any());
        assertThatThrownBy(()->iit.addSignature(ACTOR,request.id(),pending.id(),"AQID",null,"denied"))
                .hasMessage("ACCESS_DENIED");
        verify(crypto,never()).verify(any(),any(),any());
    }

    private SigningOperations sandbox() {
        var environment=new org.springframework.mock.env.MockEnvironment(); environment.setActiveProfiles("test");
        var service=new SigningOperations(db,tx,access,payments,matrix,codes,keys,crypto,new ProviderPolicy(Provider.IIT),clock,json,
                new TestSigningPolicy(true,environment)); service.auditEvents(auditEvents); return service;
    }

    @Test void sandboxApprovalNeedsNoKeyOrCryptoAndRemainsExplicitlyTestOnly() {
        var sandbox=sandbox();
        when(payments.read(ACTOR,OTHER)).thenReturn(new PaymentGateway.PreparedPayment(CLIENT,OTHER,3,"d".repeat(64),"{\"purpose\":\"Тест\"}"));
        var request=sandbox.createPayment(ACTOR,OTHER,"test-request");
        assertThat(request.testSigning()).isTrue();
        assertThat(new String(Base64.getDecoder().decode(request.contentBase64()),java.nio.charset.StandardCharsets.UTF_8))
                .contains("\"signingMode\":\"TEST\"");
        assertThatThrownBy(()->sandbox.authorize(ACTOR,request.id())).hasMessage("REQUEST_NOT_VERIFIED");
        var approved=sandbox.testSign(ACTOR,request.id(),null,"test-approval");
        assertThat(approved.state()).isEqualTo("TEST_VERIFIED");
        assertThat(sandbox.testSign(ACTOR,request.id(),null,"test-approval").signatureCount()).isEqualTo(1);
        var evidence=sandbox.authorization(CLIENT,request.id());
        assertThat(evidence.testSigning()).isTrue(); assertThat(evidence.signatures()).isEmpty();
        assertThat(evidence.testApprovals()).extracting(AuthorizationEvidence.TestApproval::userId).containsExactly(USER);
        assertThat(evidence.testApprovals().getFirst().signedContent()).isEqualTo(Base64.getDecoder().decode(request.contentBase64()));
        assertThat(Inputs.hash(Base64.getDecoder().decode(evidence.signedContentBase64()))).isEqualTo(evidence.signingHash());
        assertThat(db.queryForObject("SELECT count(*) FROM esign.keys",Integer.class)).isZero();
        assertThat(db.queryForObject("SELECT count(*) FROM esign.signatures",Integer.class)).isZero();
        assertThat(sandbox.authorize(ACTOR,request.id()).state()).isEqualTo("TEST_AUTHORIZED");
        verify(payments).authorize(CLIENT,OTHER,3,"d".repeat(64),"esign-test:"+request.id(),"esign-test:"+request.id());
        verifyNoInteractions(crypto);
    }

    @Test void disablingSandboxNeverPromotesTestApprovalsIntoVerifiedSignatures() {
        var sandbox=sandbox();
        when(payments.read(ACTOR,OTHER)).thenReturn(new PaymentGateway.PreparedPayment(CLIENT,OTHER,3,"d".repeat(64),"{}"));
        var request=sandbox.createPayment(ACTOR,OTHER,"sandbox-request");
        sandbox.testSign(ACTOR,request.id(),null,"sandbox-approval");
        assertThatThrownBy(()->operations.testSign(ACTOR,request.id(),null,"blocked")).hasMessage("TEST_SIGNING_DISABLED");
        assertThatThrownBy(()->operations.addSignature(ACTOR,request.id(),USER,"AQID",null,"real-signature"))
                .hasMessage("TEST_REQUEST_REQUIRES_TEST_APPROVAL");
        assertThatThrownBy(()->operations.authorize(ACTOR,request.id())).hasMessage("TEST_SIGNING_DISABLED");
        assertThatThrownBy(()->operations.authorization(CLIENT,request.id())).hasMessage("TEST_SIGNING_DISABLED");
        assertThat(operations.get(ACTOR,request.id()).state()).isEqualTo("TEST_VERIFIED");
        verifyNoInteractions(crypto); verify(payments,never()).authorize(any(),any(),anyLong(),any(),any(),any());
    }

    @Test void sandboxEndpointCannotApproveRealRequestOrBypassCurrentAccess() {
        var real=document(List.of(USER)); var sandbox=sandbox();
        assertThatThrownBy(()->sandbox.testSign(ACTOR,real.id(),null,"real-request")).hasMessage("NOT_A_TEST_REQUEST");
        byte[] bytes="Sandbox document".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        var request=sandbox.register(new DocumentRegistration(CLIENT,"DOCUMENT","sandbox-document",1,Inputs.hash(bytes),bytes,"{}",
                List.of(USER,MANAGER),Instant.now().plusSeconds(600),"spiffe://obs.test/documents","test-document"));
        assertThatThrownBy(()->sandbox.testSign(new SigningActor(USER,PROFILE,OTHER,"valid","rest"),request.id(),null,"foreign"))
                .hasMessage("SIGNING_REQUEST_NOT_FOUND");
        assertThat(sandbox.testSign(ACTOR,request.id(),null,"first-test").state()).isEqualTo("OPEN");
        doThrow(new SigningProblem(403,"ACCESS_DENIED")).when(access).require(eq(APPROVER),any(),any(),any(),any());
        assertThatThrownBy(()->sandbox.testSign(APPROVER,request.id(),null,"second-test")).hasMessage("ACCESS_DENIED");
        assertThat(sandbox.get(ACTOR,request.id()).signatureCount()).isEqualTo(1);
        verifyNoInteractions(crypto);
    }

    @Test void bodyEndpointReturnsExactStoredUtf8AndDisabledTestEndpointRejects() throws Exception {
        var request=document(List.of(USER)); var http=HttpClient.newHttpClient();
        var uri=URI.create("http://localhost:"+port+"/api/v1/esign/requests/"+request.id());
        var response=http.send(HttpRequest.newBuilder(URI.create(uri+"/body")).header("Authorization","Bearer valid").GET().build(),HttpResponse.BodyHandlers.ofByteArray());
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo(Base64.getDecoder().decode(request.contentBase64()));
        assertThat(response.headers().firstValue("X-Signing-Hash")).contains(request.signingHash());
        assertThat(response.headers().firstValue("X-Test-Signing")).contains("false");
        var denied=http.send(HttpRequest.newBuilder(URI.create(uri+"/test-signature")).header("Authorization","Bearer valid")
                .header("Idempotency-Key","http-test").POST(HttpRequest.BodyPublishers.noBody()).build(),HttpResponse.BodyHandlers.ofString());
        assertThat(denied.statusCode()).isEqualTo(409); assertThat(denied.body()).contains("TEST_SIGNING_DISABLED");
    }

    private void paymentReady() {
        for (var actor:List.of(ACTOR,APPROVER))
            when(payments.read(actor,OTHER)).thenReturn(new PaymentGateway.PreparedPayment(CLIENT,OTHER,8,"a".repeat(64),"{\"purpose\":\"Payment\"}"));
    }
    private static String text(SigningRequestView view) { return new String(Base64.getDecoder().decode(view.contentBase64()),java.nio.charset.StandardCharsets.UTF_8); }

    @Test void paymentCollectsEveryMatrixGroupInOrderBeforeAuthorization() throws Exception {
        paymentReady(); var sandbox=sandbox();
        matrix.rules=List.of(new FakeSignatureMatrix.Rule(ACCOUNTING,false,List.of(USER)),new FakeSignatureMatrix.Rule(MANAGEMENT,false,List.of(USER,MANAGER)));
        var opened=sandbox.createPayment(ACTOR,OTHER,"first");
        assertThat(opened.signingGroupId()).isEqualTo(ACCOUNTING);
        assertThat(text(opened)).contains("obs-esign-envelope-v2","matrixPayloadBase64");
        var joined=sandbox.createPayment(APPROVER,OTHER,"second");
        assertThat(joined.id()).isEqualTo(opened.id()); assertThat(joined.signingGroupId()).isNull();
        assertThatThrownBy(()->sandbox.testSign(APPROVER,opened.id(),null,"early")).hasMessage("SIGNATURE_GROUP_NOT_AVAILABLE");

        assertThat(sandbox.testSign(ACTOR,opened.id(),null,"one").state()).isEqualTo("OPEN");
        assertThatThrownBy(()->sandbox.authorize(ACTOR,opened.id())).hasMessage("REQUEST_NOT_VERIFIED");
        var next=sandbox.get(ACTOR,opened.id());
        assertThat(next.signingGroupId()).isEqualTo(MANAGEMENT); assertThat(next.signingHash()).isNotEqualTo(opened.signingHash());
        assertThat(sandbox.testSign(ACTOR,opened.id(),null,"two").state()).isEqualTo("OPEN");
        assertThatThrownBy(()->sandbox.testSign(ACTOR,opened.id(),null,"three")).hasMessage("USER_ALREADY_SIGNED");
        assertThat(sandbox.testSign(APPROVER,opened.id(),null,"last").state()).isEqualTo("TEST_VERIFIED");

        // The decision is final even when the last signer finished just before the window closed.
        db.update("UPDATE esign.requests SET expires_at=now()-interval '1 minute' WHERE id=?",opened.id());
        assertThat(sandbox.authorize(APPROVER,opened.id()).state()).isEqualTo("TEST_AUTHORIZED");
        var evidence=sandbox.authorization(CLIENT,opened.id());
        assertThat(evidence.testApprovals()).hasSize(3).allSatisfy(a -> assertThat(a.signedContent()).isNotEmpty());
        assertThat(evidence.testApprovals()).extracting(AuthorizationEvidence.TestApproval::groupId).containsExactlyInAnyOrder(ACCOUNTING,MANAGEMENT,MANAGEMENT);
        assertThat(evidence.matrixSessionId()).isNotNull(); assertThat(evidence.matrixRevision()).isEqualTo(4);
    }

    @Test void cryptographicSignatureCoversTheGroupEnvelope() throws Exception {
        paymentReady(); var key=approvedKey(); var request=operations.createPayment(ACTOR,OTHER,"request");
        byte[] bytes=Base64.getDecoder().decode(request.contentBase64());
        assertThat(operations.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"signature").state()).isEqualTo("VERIFIED");
        verify(crypto).verify(eq(bytes),any(),any());
        assertThat(operations.authorization(CLIENT,request.id()).signatures().getFirst().signedContent()).isEqualTo(bytes);
    }

    @Test void paymentCannotBeOpenedWithoutUsableMatrix() {
        paymentReady(); matrix.rules=List.of();
        assertThatThrownBy(()->operations.createPayment(ACTOR,OTHER,"none")).hasMessage("SIGNATURE_MATRIX_NOT_CONFIGURED");
        matrix.rules=List.of(new FakeSignatureMatrix.Rule(ACCOUNTING,true,List.of(USER)));
        assertThatThrownBy(()->operations.createPayment(ACTOR,OTHER,"otp")).hasMessage("SIGNATURE_OTP_UNAVAILABLE");
        assertThat(matrix.cancelled).isEqualTo(1);
        assertThat(db.queryForObject("SELECT count(*) FROM esign.requests",Integer.class)).isZero();
        matrix.rules=List.of(new FakeSignatureMatrix.Rule(ACCOUNTING,false,List.of(MANAGER)));
        var request=operations.createPayment(ACTOR,OTHER,"outsider");
        assertThat(request.signingGroupId()).isNull();
        assertThatThrownBy(()->operations.addSignature(ACTOR,request.id(),USER,"AQID",null,"outsider")).hasMessage("NOT_A_REQUIRED_SIGNER");
    }

    @Test void lostMatrixReplyIsReportedAgainAndRefusalRemovesTheSignature() {
        paymentReady(); var sandbox=sandbox(); var request=sandbox.createPayment(ACTOR,OTHER,"request");
        matrix.recordFailure=new SigningProblem(409,"SIGNATURE_GROUP_NOT_AVAILABLE");
        assertThatThrownBy(()->sandbox.testSign(ACTOR,request.id(),null,"refused")).hasMessage("SIGNATURE_GROUP_NOT_AVAILABLE");
        assertThat(sandbox.get(ACTOR,request.id()).signatureCount()).isZero();
        matrix.recordFailure=null; matrix.loseReply=true;
        assertThatThrownBy(()->sandbox.testSign(ACTOR,request.id(),null,"lost")).hasMessage("SIGNATURE_MATRIX_UNAVAILABLE");
        assertThat(sandbox.get(ACTOR,request.id()).state()).isEqualTo("OPEN");
        db.update("UPDATE esign.test_approvals SET approved_at=approved_at-interval '10 seconds'");
        sandbox.reconcilePendingSignatures();
        assertThat(sandbox.get(ACTOR,request.id()).state()).isEqualTo("TEST_VERIFIED");
        assertThat(sandbox.testSign(ACTOR,request.id(),null,"lost").signatureCount()).isEqualTo(1);
    }

    @Test void groupWithCodeNeedsAFreshConfirmationThatIsPassedToTheMatrix() {
        paymentReady(); var sandbox=sandbox(); when(codes.configured()).thenReturn(true);
        matrix.rules=List.of(new FakeSignatureMatrix.Rule(ACCOUNTING,true,List.of(USER)));
        var request=sandbox.createPayment(ACTOR,OTHER,"coded");
        assertThat(request.groups().getFirst().otpRequired()).isTrue();
        assertThatThrownBy(()->sandbox.testSign(ACTOR,request.id(),null,"none")).hasMessage("SIGNATURE_CODE_REQUIRED");
        assertThatThrownBy(()->sandbox.testSign(ACTOR,request.id(),"12ab56","format")).hasMessage("INVALID_SIGNATURE_CODE_FORMAT");
        when(codes.confirm(any(),eq("000000"),any())).thenThrow(new SigningProblem(422,"SIGNATURE_CODE_INVALID"));
        assertThatThrownBy(()->sandbox.testSign(ACTOR,request.id(),"000000","wrong")).hasMessage("SIGNATURE_CODE_INVALID");
        assertThat(sandbox.get(ACTOR,request.id()).signatureCount()).isZero();
        when(codes.confirm(any(),eq("123456"),any())).thenReturn("verification-1");
        assertThat(sandbox.testSign(ACTOR,request.id(),"123456","right").state()).isEqualTo("TEST_VERIFIED");
        assertThat(matrix.lastOtp).isEqualTo("verification-1");
        assertThat(sandbox.testSign(ACTOR,request.id(),"123456","right").signatureCount()).isEqualTo(1);
        var bound=org.mockito.ArgumentCaptor.forClass(SigningCodes.Confirmation.class);
        verify(codes,times(1)).confirm(bound.capture(),eq("123456"),any());
        assertThat(bound.getValue().groupId()).isEqualTo(ACCOUNTING); assertThat(bound.getValue().userId()).isEqualTo(USER);
    }

    @Test void invalidSignatureDoesNotUseUpTheCodeAndUnexpectedCodeIsRefused() throws Exception {
        paymentReady(); when(codes.configured()).thenReturn(true); var key=approvedKey();
        var plain=document(List.of(USER));
        assertThatThrownBy(()->operations.addSignature(ACTOR,plain.id(),key.id(),"AQID","123456","unexpected")).hasMessage("SIGNATURE_CODE_NOT_EXPECTED");
        matrix.rules=List.of(new FakeSignatureMatrix.Rule(ACCOUNTING,true,List.of(USER)));
        var request=operations.createPayment(ACTOR,OTHER,"coded");
        when(crypto.verify(any(),any(),any())).thenReturn(new CryptoProvider.Verification(false,"INVALID"));
        assertThatThrownBy(()->operations.addSignature(ACTOR,request.id(),key.id(),"AQID","123456","bad")).hasMessage("SIGNATURE_INVALID");
        verify(codes,never()).confirm(any(),any(),any());
        when(crypto.verify(any(),any(),any())).thenReturn(new CryptoProvider.Verification(true,"VALID"));
        when(codes.confirm(any(),any(),any())).thenReturn("verification-2");
        assertThat(operations.addSignature(ACTOR,request.id(),key.id(),"AQID","123456","good").state()).isEqualTo("VERIFIED");
        assertThat(db.queryForObject("SELECT otp_verification_id FROM esign.signatures",String.class)).isEqualTo("verification-2");
    }

    private List<UUID> readyPayments(int count) {
        var ids=new ArrayList<UUID>();
        for (int i=1;i<=count;i++) {
            var id=UUID.fromString("01991df1-1000-7000-8000-0000000001"+String.format("%02d",i)); ids.add(id);
            for (var actor:List.of(ACTOR,APPROVER)) when(payments.read(actor,id)).thenReturn(new PaymentGateway.PreparedPayment(CLIENT,id,2,"e".repeat(64),"{\"purpose\":\"Payment\"}"));
        }
        return ids;
    }
    private static List<UUID> requests(List<SigningBatchItem> items) { return items.stream().map(item -> item.request().id()).toList(); }

    @Test void batchIsSignedWithOneCodeAndARetrySendsMfaTheSameList() {
        var sandbox=sandbox(); when(codes.configured()).thenReturn(true);
        matrix.rules=List.of(new FakeSignatureMatrix.Rule(ACCOUNTING,true,List.of(USER)));
        var opened=sandbox.createPayments(ACTOR,readyPayments(3),"open"); var ids=requests(opened);
        assertThat(opened).allMatch(item -> item.code()==null).allSatisfy(item -> assertThat(item.request().signingGroupId()).isEqualTo(ACCOUNTING));
        assertThat(requests(sandbox.createPayments(ACTOR,readyPayments(3),"open"))).isEqualTo(ids);
        assertThatThrownBy(()->sandbox.testSignAll(ACTOR,ids,null,"no-code")).hasMessage("SIGNATURE_CODE_REQUIRED");
        when(codes.confirmAll(any(),eq("000000"),any())).thenThrow(new SigningProblem(422,"SIGNATURE_CODE_INVALID"));
        assertThatThrownBy(()->sandbox.testSignAll(ACTOR,ids,"000000","wrong")).hasMessage("SIGNATURE_CODE_INVALID");
        assertThat(db.queryForObject("SELECT count(*) FROM esign.test_approvals",Integer.class)).isZero();
        when(codes.confirmAll(any(),eq("123456"),any())).thenReturn(List.of("v1","v2","v3"));
        // The matrix keeps the second signature but its reply is lost, so the third is not attempted.
        matrix.loseReplyAt=2;
        var partial=sandbox.testSignAll(ACTOR,ids,"123456","sign");
        assertThat(partial).extracting(SigningBatchItem::code).containsExactly(null,"SIGNATURE_MATRIX_UNAVAILABLE","NOT_ATTEMPTED");
        var retried=sandbox.testSignAll(ACTOR,ids,"123456","sign");
        assertThat(retried).allSatisfy(item -> assertThat(item.request().state()).isEqualTo("TEST_VERIFIED"));
        var lists=org.mockito.ArgumentCaptor.forClass(List.class); var keysSent=org.mockito.ArgumentCaptor.forClass(String.class);
        verify(codes,times(2)).confirmAll(lists.capture(),eq("123456"),keysSent.capture());
        assertThat(lists.getAllValues().get(1)).isEqualTo(lists.getAllValues().get(0)); assertThat(keysSent.getAllValues().stream().distinct()).hasSize(1);
        assertThat(sandbox.authorizeAll(ACTOR,ids)).allSatisfy(item -> assertThat(item.request().state()).isEqualTo("TEST_AUTHORIZED"));
        verify(payments,times(3)).authorize(any(),any(),anyLong(),any(),any(),any());
    }

    @Test void oneBadSignatureDoesNotStopTheBatch() throws Exception {
        var key=approvedKey(); var ids=requests(operations.createPayments(ACTOR,readyPayments(3),"open"));
        when(crypto.verify(any(),eq(new byte[]{9,9,9}),any())).thenReturn(new CryptoProvider.Verification(false,"INVALID"));
        var offered=List.of(new OfferedSignature(ids.get(0),key.id(),"AQID"),new OfferedSignature(ids.get(1),key.id(),"CQkJ"),new OfferedSignature(ids.get(2),key.id(),"AQID"));
        var signed=operations.addSignatures(ACTOR,offered,null,"sign");
        assertThat(signed).extracting(SigningBatchItem::code).containsExactly(null,"SIGNATURE_INVALID",null);
        assertThat(signed).extracting(SigningBatchItem::id).isEqualTo(ids);
        assertThatThrownBy(()->operations.addSignatures(ACTOR,List.of(offered.get(1),offered.get(1)),null,"twice")).hasMessage("INVALID_SIGNING_BATCH");
        assertThat(operations.addSignatures(ACTOR,offered.subList(0,1),null,"other")).extracting(SigningBatchItem::code).containsExactly("REQUEST_NOT_OPEN");
    }

    @Test void containerSignsEveryRequestAndOutsidersAreReportedPerPayment() throws Exception {
        var key=approvedKey(); var payments3=readyPayments(3); var ids=requests(operations.createPayments(ACTOR,payments3.subList(0,2),"open"));
        doThrow(new SigningProblem(403,"ACCESS_DENIED")).when(access).require(ACTOR,"PAYMENTS_APPROVE","APPROVE","PAYMENT",payments3.get(1).toString());
        var signed=operations.signAll(ACTOR,ids,key.id(),"AQID","password",null,"container");
        assertThat(signed).extracting(SigningBatchItem::code).containsExactly(null,"ACCESS_DENIED");
        assertThat(signed.getFirst().request().state()).isEqualTo("VERIFIED");
        verify(crypto,times(1)).sign(any(),any(),eq("password"));
        assertThat(operations.createPayments(ACTOR,payments3,"more")).extracting(SigningBatchItem::code).containsExactly(null,"ACCESS_DENIED",null);
    }

    @Test void standingOrderIsSignedByTheMatrixWithACodeAndAuthorizedInPayment() {
        var sandbox=sandbox(); when(codes.configured()).thenReturn(true); when(codes.confirm(any(),any(),any())).thenReturn("v1");
        matrix.rules=List.of(new FakeSignatureMatrix.Rule(ACCOUNTING,true,List.of(USER)));
        when(payments.readStandingOrder(ACTOR,OTHER)).thenReturn(new PaymentGateway.PreparedPayment(CLIENT,OTHER,2,"f".repeat(64),"{\"schedule\":{}}"));
        var request=sandbox.createStandingOrder(ACTOR,OTHER,"order");
        assertThat(request.resourceType()).isEqualTo("STANDING_ORDER"); assertThat(text(request)).contains("\"resourceType\":\"STANDING_ORDER\"");
        verify(access).require(ACTOR,"PAYMENTS_APPROVE","APPROVE","STANDING_ORDER",OTHER.toString());
        assertThatThrownBy(()->sandbox.testSign(ACTOR,request.id(),null,"none")).hasMessage("SIGNATURE_CODE_REQUIRED");
        assertThat(sandbox.testSign(ACTOR,request.id(),"123456","sign").state()).isEqualTo("TEST_VERIFIED");
        assertThat(sandbox.authorize(ACTOR,request.id()).state()).isEqualTo("TEST_AUTHORIZED");
        verify(payments).authorizeStandingOrder(CLIENT,OTHER,2,"f".repeat(64),"esign-test:"+request.id());
        verify(payments,never()).authorize(any(),any(),anyLong(),any(),any(),any());
        // A payment with the same identifier is another resource, and nobody else may register either kind.
        when(payments.read(ACTOR,OTHER)).thenReturn(new PaymentGateway.PreparedPayment(CLIENT,OTHER,2,"f".repeat(64),"{}"));
        assertThatThrownBy(()->sandbox.createPayment(ACTOR,OTHER,"order")).hasMessage("IDEMPOTENCY_CONFLICT");
        assertThat(sandbox.createPayment(ACTOR,OTHER,"payment").id()).isNotEqualTo(request.id());
        byte[] bytes="{}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        assertThatThrownBy(()->sandbox.register(new DocumentRegistration(CLIENT,"STANDING_ORDER",OTHER.toString(),1,Inputs.hash(bytes),bytes,"{}",List.of(USER),Instant.now().plusSeconds(60),"spiffe://obs.test/documents","x")))
                .hasMessage("PAYMENT_REQUIRES_AUTHORITATIVE_READER");
    }

    @Test void depositInstructionIsSignedByTheMatrixAndReadByItsOwner() throws Exception {
        var key=approvedKey(); when(codes.configured()).thenReturn(true); when(codes.confirm(any(),any(),any())).thenReturn("v1");
        matrix.rules=List.of(new FakeSignatureMatrix.Rule(ACCOUNTING,true,List.of(USER)),new FakeSignatureMatrix.Rule(MANAGEMENT,false,List.of(USER)));
        var resource=UUID.fromString("019f1234-1234-7234-8234-123456789abc");
        assertThatThrownBy(()->operations.register(deposit(resource.toString(),List.of(USER),"fixed"))).hasMessage("SIGNATURE_MATRIX_REQUIRED");
        assertThatThrownBy(()->operations.registerForMatrix(deposit(resource.toString(),List.of(USER),"named"))).hasMessage("MATRIX_CHOOSES_SIGNERS");
        assertThatThrownBy(()->operations.registerForMatrix(deposit("deposit-1",List.of(),"text"))).hasMessage("INVALID_DOCUMENT_REGISTRATION");
        var request=operations.registerForMatrix(deposit(resource.toString(),List.of(),"open"));
        assertThat(request.requiredSigners()).containsExactly(USER);
        assertThat(operations.registerForMatrix(deposit(resource.toString(),List.of(),"open")).id()).isEqualTo(request.id());
        assertThatThrownBy(()->operations.registerForMatrix(deposit(resource.toString(),List.of(),"second"))).hasMessage("SIGNING_REQUEST_ALREADY_EXISTS");
        assertThatThrownBy(()->operations.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"no-code")).hasMessage("SIGNATURE_CODE_REQUIRED");
        assertThat(operations.addSignature(ACTOR,request.id(),key.id(),"AQID","123456","first").state()).isEqualTo("OPEN");
        assertThatThrownBy(()->operations.authorization(CLIENT,request.id())).hasMessage("REQUEST_NOT_VERIFIED");
        assertThat(operations.addSignature(ACTOR,request.id(),key.id(),"AQID",null,"next").state()).isEqualTo("VERIFIED");
        verify(access,atLeastOnce()).require(ACTOR,"PAYMENTS_APPROVE","APPROVE","DEPOSIT",resource.toString());
        assertThatThrownBy(()->operations.authorize(ACTOR,request.id())).hasMessage("NOT_A_PAYMENT_REQUEST");
        var evidence=operations.authorization(CLIENT,request.id());
        assertThat(evidence.matrixSessionId()).isNotNull();
        assertThat(evidence.signatures()).hasSize(2).allSatisfy(signature -> assertThat(new String(signature.signedContent(),java.nio.charset.StandardCharsets.UTF_8)).contains("matrixPayloadBase64"));
    }
    @Autowired PendingSignatureQueries pending;
    @Test void pendingSignaturesOfAllCompaniesShowOnlyWhatThisPersonStillHasToSign() throws Exception {
        var key=approvedKey(); when(codes.configured()).thenReturn(true);
        var elsewhere=new SigningActor(USER,USER,OTHER,"valid","rest");
        when(access.companies(ACTOR)).thenReturn(List.of(new SigningCompany(ACTOR,"Перша"),new SigningCompany(elsewhere,"Друга")));
        matrix.rules=List.of(new FakeSignatureMatrix.Rule(ACCOUNTING,false,List.of(MANAGER)),new FakeSignatureMatrix.Rule(MANAGEMENT,true,List.of(USER)));
        var behind=operations.registerForMatrix(deposit("019f1234-1234-7234-8234-1234567890a1",List.of(),"behind"));
        matrix.rules=List.of(new FakeSignatureMatrix.Rule(ACCOUNTING,false,List.of(USER)));
        var ready=operations.registerForMatrix(deposit("019f1234-1234-7234-8234-1234567890a2",List.of(),"ready"));
        byte[] bytes="{}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        var foreign=operations.register(new DocumentRegistration(OTHER,"DOCUMENT","paper",1,Inputs.hash(bytes),bytes,"{}",List.of(USER),EXPIRES,"spiffe://obs.test/documents","foreign"));
        operations.register(new DocumentRegistration(CLIENT,"DOCUMENT","not-mine",1,Inputs.hash(bytes),bytes,"{}",List.of(MANAGER),EXPIRES,"spiffe://obs.test/documents","other-person"));
        var found=pending.pending(ACTOR);
        assertThat(found.total()).isEqualTo(3); assertThat(found.truncated()).isFalse();
        assertThat(found.companies()).extracting(PendingSignatures.Company::name).containsExactly("Перша","Друга");
        assertThat(found.companies()).extracting(PendingSignatures.Company::current).containsExactly(true,false);
        assertThat(found.companies().getFirst().requests()).filteredOn(PendingSignatures.Request::available).extracting(PendingSignatures.Request::id).containsExactly(ready.id());
        assertThat(found.companies().getFirst().requests()).filteredOn(request -> !request.available()).singleElement().satisfies(request -> {
            assertThat(request.id()).isEqualTo(behind.id()); assertThat(request.codeRequired()).isTrue(); });
        operations.addSignature(ACTOR,ready.id(),key.id(),"AQID",null,"done");
        doThrow(new SigningProblem(403,"ACCESS_DENIED")).when(access).require(elsewhere,"DOCUMENTS_CREATE","CREATE","DOCUMENT","paper");
        assertThat(pending.pending(ACTOR).companies()).singleElement().satisfies(company -> assertThat(company.requests()).extracting(PendingSignatures.Request::id).containsExactly(behind.id()));
        doNothing().when(access).require(elsewhere,"DOCUMENTS_CREATE","CREATE","DOCUMENT","paper");
        when(access.companies(ACTOR)).thenReturn(List.of(new SigningCompany(ACTOR,"Перша")));
        assertThat(pending.pending(ACTOR).companies()).flatExtracting(PendingSignatures.Company::requests).extracting("id").doesNotContain(foreign.id());
        try (var http=java.net.http.HttpClient.newHttpClient()) {
            var response=http.send(java.net.http.HttpRequest.newBuilder(java.net.URI.create("http://localhost:"+port+"/api/v1/esign/pending")).header("Authorization","Bearer valid").build(),java.net.http.HttpResponse.BodyHandlers.ofString());
            assertThat(response.statusCode()).isEqualTo(200); assertThat(response.body()).contains("Перша");
        }
    }
    private static DocumentRegistration deposit(String resource,List<UUID> signers,String key) {
        byte[] bytes="{\"amountMinor\":100}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        return new DocumentRegistration(CLIENT,"DEPOSIT",resource,2,Inputs.hash(bytes),bytes,"{}",signers,EXPIRES,"spiffe://obs.test/deposit",key);
    }
    private static final Instant EXPIRES=Instant.now().plusSeconds(3600);
}
