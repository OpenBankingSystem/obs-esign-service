# Cipher CaaS integration

The adapter implements the official **Cipher Cloud / Шифр-CaaS API v1** ticket protocol. Set `esign.cipher.base-url` to the deployment's API root, including `/ccs/api/v1`. The public documentation's development URL is an example, not an application default.

Sources checked on 2026-10-08:

- [Cipher product page](https://www.cipher.com.ua/uk/products/cipher-caas), linking the [official API documentation](https://docs.cipher.com.ua/x/5ICD).
- [Create a session](https://docs.cipher.com.ua/pages/viewpage.action?pageId=8618227), [delete a session](https://docs.cipher.com.ua/pages/viewpage.action?pageId=8618230).
- [Upload the binary key container](https://docs.cipher.com.ua/pages/viewpage.action?pageId=11206952).
- [Set session options](https://docs.cipher.com.ua/pages/viewpage.action?pageId=8618232).
- [Upload binary content](https://docs.cipher.com.ua/pages/viewpage.action?pageId=8618238) and [upload binary signature](https://docs.cipher.com.ua/pages/viewpage.action?pageId=8618263).
- [Initiate signature creation](https://docs.cipher.com.ua/pages/viewpage.action?pageId=8618382), [poll signature creation](https://docs.cipher.com.ua/pages/viewpage.action?pageId=8618244), [download the binary signature](https://docs.cipher.com.ua/pages/viewpage.action?pageId=8618257).
- [Initiate verification](https://docs.cipher.com.ua/pages/viewpage.action?pageId=8618266), [obtain verification results](https://docs.cipher.com.ua/pages/viewpage.action?pageId=8618268).

The Confluence documentation is also publicly readable through `/rest/api/content/{pageId}?expand=body.storage`.

## Detached signing

| Order | Method and path relative to API root | Body / response |
|---|---|---|
| 1 | `POST /ticket` | Empty body; JSON `ticketUuid` |
| 2 | `PUT /ticket/{uuid}/keyStore` | Exact key-container bytes, `application/octet-stream` |
| 3 | `POST /ticket/{uuid}/data` | Exact content bytes, `application/octet-stream` |
| 4 | `PUT /ticket/{uuid}/option` | JSON options below |
| 5 | `POST /ticket/{uuid}/ds/creator` | JSON `{"keyStorePassword":"…"}` |
| 6 | `GET /ticket/{uuid}/ds/creator` | Poll `202` until `200`, within the operation deadline |
| 7 | `GET /ticket/{uuid}/ds/data` | Nonempty `application/octet-stream` signature |
| 8 | `DELETE /ticket/{uuid}` | Always attempted in `finally` |

Options explicitly select `signatureType=detached`, `asicForm=NONE`, `xadesType=NONE`, `padesType=NONE`, `dataToSignQualifier=notSignedBefore`, `embedCertificateType=signerCert`, `duplicateSign=false`, and `exclusiveTaskExecutor=false`. `cadesType` defaults to `CADES_X_LONG` and can be set to `CADES_BES`, `CADES_T`, or `CADES_E_T`. `caId` is included only when configured.

An individual signature record contains one CMS signer. Multiple authorized signers create separate signature records over the same immutable resource version. The resource service verifies each created signature before accepting it.

## Detached verification and signer binding

1. Parse the detached CMS envelope and registered DER certificate with Bouncy Castle. Require exactly one CMS signer, a matching CMS signer identifier, and exactly one embedded matching certificate whose complete DER equals the registered certificate. Reject attached envelopes and mismatches before a remote call.
2. Create a ticket. Upload the exact original content to `/data` and exact signature to `/ds/data`, both using `POST application/octet-stream`.
3. `PUT /option` with `signatureType=detached`, `dataTsVerifyOption=verifyIfPresent`, and `signatureTsVerifyOption=verifyIfPresent`.
4. Initiate verification with `POST /ds/verifier`, `Content-Type: text/plain`, empty body.
5. Read `GET /ds/verifier`. Its response is blocking according to the official API. HTTP `406` means an invalid signature; unexpected failures are dependency errors.
6. Require exactly one result with `status=SUCCESS`, Boolean `isValid=true`, and `signatureType=DETACHED`. Present timestamps must be valid with `isFailure=false`. Require the verified signer's hexadecimal serial and public key to match the registered DER certificate. For DSTU certificates, support Cipher's documented public-key octets inside the DER OCTET STRING contained in SubjectPublicKeyInfo's BIT STRING.
7. Always attempt ticket deletion.

Caller-provided names, tax identifiers, serials, or thumbprints never establish the signer identity. The serial is parsed as a hexadecimal integer, so harmless whitespace, letter case, and leading zeroes are handled consistently. Public keys are compared as bytes. CMS certificate matching prevents substituting a different certificate with the same issuer and serial.

## Configuration and operational limits

| Property under `esign.cipher` | Default |
|---|---|
| `base-url` | Unset; crypto operations report `CIPHER_NOT_CONFIGURED` |
| `token` | Optional Bearer token |
| `connect-timeout` | `3s` |
| `request-timeout` | `30s` |
| `operation-timeout` | `60s` |
| `poll-interval` | `200ms` |
| `max-response-bytes` | `10485760` |
| `cades-type` | `CADES_X_LONG` |
| `ca-id` | Optional |

TLS is required for a configured remote Cipher server; plain HTTP is supported only on loopback for local development and protocol tests. Redirects are disabled to prevent forwarding credentials. Every HTTP request has a deadline that covers headers and complete body receipt, every response is bounded while reading, and asynchronous creation has a total deadline. The body deadline uses a timed asynchronous-response future with cancellation because the JDK's `HttpRequest.timeout` alone stops timing when response headers arrive. There are no automatic signing retries.

Private key containers and passwords are sent only to the configured Cipher endpoint for the request. Password JSON bytes are cleared after the operation. Upstream response bodies, errors, ticket UUIDs, documents, key containers, and passwords are never logged. Application dependency errors expose stable codes only. If deletion fails, a sanitized warning is emitted; configure Cipher's session expiration as a fallback cleanup mechanism.

Selecting `esign.features.provider=IIT` enables browser-produced detached CMS uploads and payment authorization. Cipher remains the explicit server verification provider in both modes; it verifies the exact stored bytes and registered certificate binding. Server-side key-container signing and certificate issuance require the CIPHER channel and return `CIPHER_PROVIDER_REQUIRED` in IIT mode. No private IIT key or password is submitted to this service.

## Verification coverage

`CipherCryptoProviderTest` uses a real local HTTP server and generated RSA DER certificates / real detached CMS envelopes. It exercises exact byte uploads, signature tampering, same issuer/serial with a different key, attached-envelope rejection, serial normalization, returned public-key mismatch, failed/additional verification results, invalid timestamps, binary key upload, asynchronous creation, deadlines, bounded responses, sanitized upstream failures, cleanup on success and failure, and IIT selection.

A configured real Cipher instance and a real supported key container are needed for deployment smoke tests, including DSTU algorithms, CA trust, OCSP, and timestamp-service availability. The mock tests do not prove those external deployment settings.
