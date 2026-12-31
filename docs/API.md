# REST і підписувані дані

Усі маршрути під `/api/v1/esign` вимагають `Authorization: Bearer <corporate-context-token>`. ID — UUIDv7. `Idempotency-Key` для підпису й платежу: 1..128 символів `A-Za-z0-9_.:-`. Ідентичність компанії та користувача бере Auth.

| Метод і шлях | Призначення / body |
| --- | --- |
| `GET /capabilities` | Обраний провайдер і можливості |
| `POST /keys` | `{"certificateBase64":"<DER>"}`; сервер розбирає публічний сертифікат |
| `GET /keys?page=0&size=50` | Власні ключі користувача; size 1..100 |
| `GET /keys/{id}` | Власний ключ або керований ключ компанії |
| `POST /keys/{id}/approve` | `{"expectedRevision":1,"reason":"Reviewed"}`; manager, інший користувач |
| `POST /keys/{id}/reject` | Погоджувач відхиляє PENDING |
| `POST /keys/{id}/block` | Власник або manager блокує APPROVED |
| `POST /keys/{id}/unblock` | Manager повертає BLOCKED до APPROVED |
| `POST /keys/{id}/revoke` | Власник або manager локально відкликає PENDING/APPROVED/BLOCKED |
| `GET /keys/{id}/history?page=0&size=50` | Аудит цього ключа |
| `POST /payments/{paymentId}/requests` | Body відсутній; потрібний `Idempotency-Key`. Авторитетне читання READY платежу |
| `GET /requests/{id}` | Точні bytes для підпису (`contentBase64`), display JSON, вимоги, стан |
| `GET /requests/{id}/body` | Точний збережений UTF-8 JSON, без пересеріалізації; `X-Signing-Hash` і `X-Test-Signing` |
| `POST /requests/{id}/sign` | `{"keyId":"<uuid>","containerBase64":"<container>","password":"<password>"}`; `Idempotency-Key` |
| `POST /requests/{id}/signatures` | `{"keyId":"<uuid>","signatureBase64":"<detached CMS>"}`; `Idempotency-Key` |
| `POST /requests/{id}/test-signature` | Тільки TEST: body відсутній; `Idempotency-Key`; погодження без ключа, сертифіката і CMS |
| `POST /requests/{id}/authorize-payment` | Body відсутній; виконує/повторює авторизацію після збору підписів |

Для всіх мутацій ключа використовується той самий body `expectedRevision`/`reason`. Публічний сертифікат для погодження повинен бути чинним і дозволяти digital signature/non-repudiation. Не можна використати CA-сертифікат. Ліміти: DER 64 KiB, контейнер 1 MiB, CMS 4 MiB, документ 2 MiB, до 16 різних необхідних користувачів.

Загальні документи реєструються тільки через mTLS `RegisterDocument`: власник надає company/type/id/revision, оригінальні bytes, SHA-256 цих bytes, display JSON, перелік користувачів, строк до доби та idempotency key. `PAYMENT` зарезервований для авторитетного читача Payment; підмінити його реєстрацією заборонено. З `use_signature_matrix` підписантів визначає матриця компанії, а `required_signers` має бути порожнім; для `CURRENCY_EXCHANGE`, `DEPOSIT`, `ACQUIRING_MERCHANT` і `ACQUIRING_REFUND` це обов'язково.

Сервіс повертає підписуваний UTF-8 JSON envelope з фіксованим порядком полів:

```json
{"schema":"obs-esign-envelope-v1","clientId":"<company>","resourceType":"DOCUMENT","resourceId":"document-1","resourceRevision":4,"contentHash":"<owner SHA-256>","payloadBase64":"<owner bytes>"}
```

Підписуйте декодований `contentBase64` із GET відповіді. Не збирайте цей JSON самостійно: пробіли, порядок, encoding й escaping мають криптографічне значення. Для платежу `contentHash` — хеш PaymentCodec, а payload — display JSON від авторитетного Payment API. `signingHash` завжди SHA-256 bytes самого envelope. Підпис detached, один CMS signer у кожному записі; CMS має містити його публічний сертифікат.

`GET /requests/{id}/body` повертає ті самі bytes без JSON-обгортки відповіді. Збережіть їх як файл або підписуйте `contentBase64`; форматування для перегляду не можна використати як заміну оригіналу. [Повний приклад гривневого платежу](examples/README.md) містить точне тіло, його Base64, декодовані реквізити й хеші.

Міжсервісний `ReadAuthorization` повертає `signed_content` (bytes), `signing_hash`, публічні сертифікати й detached CMS кожного підписанта. Payment перевіряє прив'язку evidence до інструкції й передає `signed_content` у банківський `signed_body` без змін. Банківський конектор має використати саме ці bytes для JSON body та перевірки CMS; назви банківських HTTP заголовків/полів для підписів потребують його контракту.

Платіжний consumer contract включає `domestic` (вид платежу, порядок переказу, код валюти, ознака/ставка/сума ПДВ) та `regulatory`. Ці поля зберігаються у display JSON та payload підписуваного envelope, включно з явно заданими false/0.

Стани: `OPEN → VERIFIED → AUTHORIZING → AUTHORIZED` для платежу; остаточна відмова Payment дає `AUTHORIZATION_FAILED`; `OPEN → VERIFIED` для інших документів. До прийняття наміру авторизації закінчення строку дає `EXPIRED`. Прострочений запит можна замінити новим idempotency key, зберігаючи історію. Перепідписати вже підписаний запит тим самим користувачем з іншим ключем повтору не можна. Повтор того самого ключа/intent повертає поточний збережений стан без нового Cipher виклику; інший intent повертає 409.

Типові HTTP помилки: 400 некоректний запит; 401 токен; 403 доступ/необхідний підписант/самопогодження; 404 чужий або відсутній ресурс; 409 ревізія/стан/ідемпотентність; 422 невалідний підпис; 501 серверне підписання/випуск вимагають CIPHER; 502/503/504 зовнішня помилка/недоступність/таймаут. Body містить тільки стабільний `code`; секрети та raw upstream errors не повертаються. Відповіді мають `Cache-Control: no-store`.

gRPC еквіваленти та міжсервісне отримання evidence описані в `src/main/proto/obs/esign/v1/esign.proto`. Consumer snapshots Auth, Access і Payment мають оригінальні wire package/method/field numbers; змінено тільки Java namespace.

У режимі `IIT` браузер підписує декодований `contentBase64` та подає тільки CMS і `keyId` до `/signatures`. Сервер перевіряє його через Cipher за тими самими правилами, що й серверний підпис. Ознаки engine, КЕП/УЕП, QSCD чи відомості про особу, передані клієнтом, не впливають на довіру. `/capabilities` повертає `verificationProvider: "CIPHER"`, `signatureVerification: true`, а також `serverSigning`/`uiSigningImplemented` для вибраного каналу. Ці можливості вимагають налаштованого Cipher endpoint.

## Тестове погодження

`ESIGN_TEST_SIGNING_ENABLED=true` дозволено тільки з активним профілем `dev` або `test`; активні `prod`/`production` забороняють запуск із цим прапорцем. Типове значення — `false`. `/capabilities.testSigning` повідомляє цей режим. Нові запити мають `testSigning=true` та додаткове поле `"signingMode":"TEST"` у точному envelope; його `signingHash` відрізняється від звичайного тіла.

`POST /requests/{id}/test-signature` записує поточного необхідного користувача й час погодження, перевіряє його актуальний доступ та ідемпотентність, але не викликає ІІТ/Cipher і не створює фіктивний CMS. `signatureCount` у TEST-запиті рахує ці погодження. Реальні `/sign` і `/signatures` для такого запиту відхиляються. Тестовий endpoint не приймає звичайних запитів.

Платіжний шлях: `OPEN → TEST_VERIFIED → TEST_AUTHORIZING → TEST_AUTHORIZED`; остаточна відмова дає `TEST_AUTHORIZATION_FAILED`. Авторизація передає `esign-test:<requestId>`. Evidence має `test_signing=true`, точні bytes і окремі `test_approvals`; список криптографічних `signatures` порожній. Payment також потребує `PAYMENT_TEST_SIGNING_ENABLED=true` і профілю `dev`/`test`. Відправлення залишається окремим `/submit` та потребує налаштованого тестового банківського конектора.

Після вимкнення прапорців TEST-запит не стає реальним підписом: тестова авторизація/evidence та відправлення відхиляються. Для перевірки реальним ключем потрібний новий звичайний запит. Якщо тестовий платіж уже авторизовано, створіть новий платіж: збережений намір авторизації не замінюється. Для ще не авторизованого запиту дочекайтеся закінчення строку та використайте новий `Idempotency-Key`. [Послідовність тестового API](iit-browser.md#тестовий-режим-без-приватного-ключа).
