# Cipher certificate issuance

This module implements Cipher RO-jCMP key generation, automatic and manual certificate issuance, import into PKCS#12, and authenticated one-time container delivery. It supports `SIGNATURE`, `AGREEMENT`, and `SIGNATURE_AND_AGREEMENT`. Both certificate requests are registered and tracked for the combined type.

The authoritative `esign.features.provider` toggle must be `CIPHER`. `IIT` returns `501 CIPHER_PROVIDER_REQUIRED` for these operations. CA certificate issuance and revocation through an IIT UI library are not implemented.

Every route requires the existing gateway token and user/profile/client context. Corporate Access is checked using `DOCUMENTS_CREATE/CREATE` for issuance, refresh and import, and `DOCUMENTS_READ/READ` for reads and downloads. Operations are bound to all three owner IDs. A download token alone cannot retrieve a container. All responses use `Cache-Control: no-store`.

## HTTP routes

All paths start with `/api/v1/esign/certificates`.

| Method | Path | Behavior |
| --- | --- | --- |
| POST | `/issue` | Automatic issuance; returns public certificates and a container download token. |
| POST | `/manual/operations` | Register all requested CSRs; returns the operation and separate CA request IDs. |
| GET | `/operations/{operationId}` | Read persisted state, public certificates and an unexpired download token. |
| GET | `/manual/operations/{operationId}` | Alias for the persisted operation read. |
| POST | `/manual/operations/{operationId}:refresh` | Fetch every CA request status; fetch public certificates when all are available. |
| POST | `/manual/operations/{operationId}/import` | Import issued certificates and configured chain into the generated container; return download metadata. |
| GET | `/operations/{operationId}/certificate/SIGNATURE` | Download the public signature certificate as DER. |
| GET | `/operations/{operationId}/certificate/AGREEMENT` | Download the public agreement certificate as DER. |
| GET | `/operations/{operationId}/key-container` | Consume the container; requires `X-Download-Token` header. |

Both create routes require an `Idempotency-Key` header of at most 128 characters. The key is scoped to user and client, and a retry with another profile cannot retrieve an earlier operation. Repeated identical requests return the existing operation without generating another key. Changed payload or flow returns `409 CERTIFICATE_IDEMPOTENCY_CONFLICT`. Fingerprints use a canonical sorted subject map.

Example create body:

```json
{
  "password": "chosen-container-password",
  "generatedKeysType": "SIGNATURE_AND_AGREEMENT",
  "userInfo": {
    "surname": "Коваленко",
    "givenName": "Олена Іванівна",
    "commonName": "Коваленко Олена Іванівна",
    "drfou": "1234567890"
  },
  "organizationInfo": {
    "organizationName": "Приклад",
    "edrpou": "12345678"
  }
}
```

`cipId` and `certificateProfileId` can override configured defaults. `additionalPkcs10Fields` supplies profile-specific subject fields. Blank subject values are omitted. `password` protects the generated PKCS#12 container. A nonblank password returned by Cipher must equal the requested password; otherwise the operation fails closed as `AMBIGUOUS` with `CIPHER_CERTIFICATE_PASSWORD_MISMATCH`. An omitted upstream password falls back to the requested value. This ensures the UI knows the password of every delivered container.

An operation response contains `operationId`, `flow`, `state`, `requests`, `certificates`, optional `download`, `expiresAt`, and an optional stable `failureCode`. `certificates` contains `{purpose, certificateBase64}` public DER certificates. `download` contains `{token, expiresAt, fileName, contentType}`. The token is sent in a header on download to keep it out of URLs.

Manual flow: create → periodically call refresh → wait until `READY` → import → download once. Status `0x1001` is generated, `0x1008` published, and `0x2002` actual. Only published or actual successful requests are downloaded. The refresh response exposes stable CA codes, rather than arbitrary upstream descriptions. A terminal failed CA request produces `FAILED`. No background task sends repeated registration requests; clients control status refresh.

Issuance does **not** automatically approve or register a signing key. Submit the returned public signature certificate explicitly through the signing-key registry, then follow its approval process. An agreement certificate is for encryption/key agreement. Registry blocking/revocation is local: the available RO-jCMP reference does not provide a CA revoke endpoint.

## State, delivery, and recovery

The operation is reserved in PostgreSQL before the first upstream mutation. Concurrent requests with the same key cannot both generate keys. A lost response, timeout, interrupted worker, invalid response after an upstream mutation, or lost persistence acknowledgement produces `AMBIGUOUS`; retrying the same idempotency key never repeats the mutation. Operators must reconcile with Cipher using persisted operation and acknowledged request IDs before deciding whether another issuance is appropriate.

Work states are `GENERATING`, `REFRESHING`, and `IMPORTING`. Each claimed worker has a monotonic version; reclaimed refresh work cannot be overwritten by results or errors from an earlier worker. Manual registration produces `PENDING`; downloaded public certificates produce `READY`, and import prepares the container token. Container consumption atomically locks the operation, verifies owner/state/token/TTL, decrypts successfully, changes it to `DELIVERED`, and removes all encrypted private material and the token. A decryption/key configuration error rolls back consumption so an operator can restore the correct key and retry. A second successful download returns `404 CERTIFICATE_DOWNLOAD_UNAVAILABLE`. As with any one-time download, a disconnected client after consumption cannot reuse that token.

Passwords, generated containers, CSR material, and delivery tokens are encrypted with the common AES-256-GCM `SecretBox`. The delivery lookup stores only a SHA-256 token hash. Public certificates and CA request/status metadata are not secret. Cleanup removes private material after operation expiry or token expiry, sets `EXPIRED`, and marks abandoned mutation work `AMBIGUOUS`. Expired read-only refresh work can safely return to `PENDING`. The generated public certificate must match its CSR's public key before it can be imported or returned.

The module does not log request bodies, private material, passwords, download tokens, or upstream error bodies. Error responses contain stable service codes. Cipher bearer tokens and encryption keys must be supplied by deployment secrets.

## Configuration

```yaml
esign:
  features:
    provider: CIPHER
  secrets:
    key: ${ESIGN_SECRET_KEY:} # Base64, exactly 32 bytes, shared SecretBox key
  issuance:
    enabled: ${ESIGN_ISSUANCE_ENABLED:false}
    base-url: ${ESIGN_ISSUANCE_URL:}
    token: ${ESIGN_ISSUANCE_TOKEN:}
    cip-id: ${ESIGN_ISSUANCE_CIP_ID:}
    certificate-profile-id: ${ESIGN_ISSUANCE_PROFILE_ID:0} # Supply the actual configured Cipher profile ID
    connect-timeout: 3s
    request-timeout: 20s
    work-timeout: 5m
    operation-ttl: 7d
    download-ttl: 10m
    max-response-bytes: 8388608
    cleanup-delay-ms: 60000
    chain-certificates: [] # Base64 DER X.509 CA certificates
```

Configuration is bound directly from Spring properties/environment. Issuance is disabled until explicitly configured. HTTPS is required for the Cipher endpoint; HTTP is accepted only for `localhost`, `127.0.0.1`, or `[::1]` protocol fixtures. Invalid/missing endpoint, bearer token, or secret key fails before key generation. Redirects are disabled. Requests have connection and complete-response deadlines, and response size is bounded. No automatic HTTP retry is applied to mutation endpoints.

## Upstream contract

Every request uses `Authorization: Bearer <token>` and JSON.

| Method and Cipher path | Request / response |
| --- | --- |
| POST `/ro-jcmp/api/v1/keyGenerator` | `{cipId,certificateProfileId,generatedKeysType,password,dataForPkcs10,certificateAccessSpecifier:"PUBLIC"}` → `{keyContainerData,password,signatureKeyPkcs10Request,agreementKeyPkcs10Request}` |
| POST `/ro-jcmp/api/v1/cip/{cipId}/certificate` | `{requestData:<Base64 CSR>,requestFormat:"PKCS10"}` → `{base64Data}` |
| POST `/ro-jcmp/api/v1/cip/{cipId}/certificateRequest.signing` | Same CSR request → `{requestObjectId}` |
| GET `/ro-jcmp/api/v1/cip/{cipId}/certificateRequest.signing/{requestId}/status` | → `{processingSuccessful,processingFinished,extendedStatusCode,extendedStatusDescription}` |
| GET `/ro-jcmp/api/v1/cip/{cipId}/certificate/{requestId}` | → `{base64Data}` |
| PUT `/ro-jcmp/api/v1/keyGenerator/keyContainer/certificate` | `{keyContainerData,password,certificates:[<Base64 DER>]}` → `{keyContainerData}` |

Certificate issuance is separate from document/payment cryptographic signing. No live Cipher calls are performed by tests.
