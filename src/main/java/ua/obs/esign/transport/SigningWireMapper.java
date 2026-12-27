package ua.obs.esign.transport;

import com.google.protobuf.Timestamp;
import java.time.Instant;
import java.util.UUID;
import ua.obs.esign.api.v1.SigningRequest;
import ua.obs.esign.api.v1.VerifiedSignature;
import ua.obs.esign.domain.AuthorizationEvidence;
import ua.obs.esign.domain.SigningProblem;
import ua.obs.esign.domain.SigningRequestView;

final class SigningWireMapper {
    private SigningWireMapper() {}

    static SigningRequest request(SigningRequestView value) {
        var request = SigningRequest.newBuilder().setId(value.id().toString()).setClientId(value.clientId().toString())
                .setResourceType(value.resourceType()).setResourceId(value.resourceId()).setResourceRevision(value.resourceRevision())
                .setContentHash(value.contentHash()).setSigningHash(value.signingHash()).setContentBase64(value.contentBase64())
                .setDisplayJson(value.displayJson()).addAllRequiredSigners(value.requiredSigners().stream().map(UUID::toString).toList())
                .setState(value.state()).setSignatureCount(value.signatureCount()).setExpiresAt(timestamp(value.expiresAt()))
                .setTestSigning(value.testSigning()).addAllGroups(value.groups().stream().map(group ->
                        ua.obs.esign.api.v1.ApprovalGroup.newBuilder().setId(group.id().toString()).setName(group.name())
                                .setRequiredSignatures(group.requiredSignatures()).setCollectedSignatures(group.collectedSignatures())
                                .setCodeRequired(group.otpRequired()).setCompleted(group.completed()).setAvailable(group.available())
                                .addAllRemainingMembers(group.remainingMembers().stream().map(UUID::toString).toList()).build()).toList());
        if (value.signingGroupId() != null) request.setSigningGroupId(value.signingGroupId().toString());
        return request.build();
    }

    static ua.obs.esign.api.v1.AuthorizationEvidence evidence(AuthorizationEvidence value) {
        var evidence = ua.obs.esign.api.v1.AuthorizationEvidence.newBuilder().setRequestId(value.requestId().toString())
                .setClientId(value.clientId().toString()).setResourceType(value.resourceType()).setResourceId(value.resourceId())
                .setResourceRevision(value.resourceRevision()).setContentHash(value.contentHash()).setSigningHash(value.signingHash())
                .setState(value.state()).addAllSignatures(value.signatures().stream().map(SigningWireMapper::signature).toList())
                .setSignedContent(com.google.protobuf.ByteString.copyFrom(java.util.Base64.getDecoder().decode(value.signedContentBase64())))
                .setTestSigning(value.testSigning()).addAllTestApprovals(value.testApprovals().stream().map(SigningWireMapper::approval).toList());
        if (value.matrixSessionId() != null) evidence.setMatrixSessionId(value.matrixSessionId().toString())
                .setMatrixRevision(value.matrixRevision());
        return evidence.build();
    }

    private static VerifiedSignature signature(AuthorizationEvidence.Signature value) {
        var signature = VerifiedSignature.newBuilder().setUserId(value.userId().toString()).setKeyId(value.keyId().toString())
                .setCertificateBase64(value.certificateBase64()).setSignatureBase64(value.signatureBase64())
                .setVerifiedAt(timestamp(value.verifiedAt()));
        if (value.groupId() != null) signature.setGroupId(value.groupId().toString())
                .setSignedContent(com.google.protobuf.ByteString.copyFrom(value.signedContent()));
        return signature.build();
    }

    private static ua.obs.esign.api.v1.TestApproval approval(AuthorizationEvidence.TestApproval value) {
        var approval = ua.obs.esign.api.v1.TestApproval.newBuilder().setUserId(value.userId().toString())
                .setApprovedAt(timestamp(value.approvedAt()));
        if (value.groupId() != null) approval.setGroupId(value.groupId().toString())
                .setSignedContent(com.google.protobuf.ByteString.copyFrom(value.signedContent()));
        return approval.build();
    }

    static UUID uuid(String value) {
        try {
            UUID id = UUID.fromString(value);
            if (id.version() != 7 || id.variant() != 2 || !id.toString().equals(value)) throw invalid();
            return id;
        } catch (IllegalArgumentException | NullPointerException exception) { throw invalid(); }
    }

    static Instant instant(boolean present, Timestamp value) {
        if (!present || value.getSeconds() < -62_135_596_800L || value.getSeconds() > 253_402_300_799L
                || value.getNanos() < 0 || value.getNanos() > 999_999_999) throw invalid();
        return Instant.ofEpochSecond(value.getSeconds(), value.getNanos());
    }

    private static Timestamp timestamp(Instant value) {
        return Timestamp.newBuilder().setSeconds(value.getEpochSecond()).setNanos(value.getNano()).build();
    }

    private static SigningProblem invalid() { return new SigningProblem(400, "INVALID_REQUEST"); }
}
