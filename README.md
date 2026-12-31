# OBS eSign Service

Підписи документів і платежів через Cipher REST або браузерний ІІТ, реєстр публічних сертифікатів та автоматичний/ручний випуск ключових контейнерів. Java 25, Spring Boot 4.0.11, Spring gRPC 1.0.3, PostgreSQL 18, Flyway; один Maven-проєкт і виконуваний JAR. Власна схема `esign`, жодних звернень до таблиць інших сервісів.

## Реалізовані потоки

- Реєстрація DER-сертифіката з серверним розбором, погодження іншим користувачем, відхилення, блокування, розблокування, локальне відкликання й історія. Один активний сертифікат може бути прив'язаний лише до одного користувача компанії. Публічна подача на розгляд не резервує сертифікат назавжди за першим заявником.
- Автоматичний випуск Cipher RO-jCMP: генерація → випуск signature/agreement сертифікатів → перевірка відповідності CSR → імпорт у контейнер → одноразове завантаження власником.
- Ручний випуск: генерація → окремі CA-запити для кожного призначення → refresh статусу → отримання сертифікатів → імпорт → одноразове завантаження. Невідомий результат операції фіксується як `AMBIGUOUS` без повторного випуску.
- Підписання Cipher CaaS через ticket/keyStore/data/option/ds/creator, отримання detached CMS і його обов'язкова перевірка. Можна також подати вже створений detached CMS на перевірку.
- Незмінний запит на підпис від довіреного власника документа: точний вміст, компанія, тип, ID, ревізія, хеш і перелік необхідних користувачів. Кожен користувач додає окремий підпис; `VERIFIED` настає лише після всіх необхідних підписів.
- Платіж читається з `obs-payment-service` у стані `READY`. Після підпису окрема команда авторизації передає точні `clientId/paymentId/revision/contentHash` та посилання `esign:<requestId>` у `AuthorizePayment`. Намір авторизації зберігається до мережевого виклику; повтор і фонове відновлення використовують той самий ключ.
- Перегляд точного JSON body через `/requests/{id}/body`; міжсервісне evidence містить ті самі bytes для банківського конектора. [Повний приклад](docs/examples/README.md).
- Окреме тестове погодження без приватного ключа, сертифіката й CMS: `ESIGN_TEST_SIGNING_ENABLED=true` тільки у `dev`/`test`, endpoint `/test-signature`, стани `TEST_*` і reference `esign-test:`. Payment та тестовий конектор мають явно дозволити цей режим; типово він вимкнений.

Відкликання й блокування змінюють допуск ключа в OBS. Відкликання в самому КНЕДП/CA не виконується: такого протоколу немає у наданому RO-jCMP прикладі. Погоджувач перевіряє зв'язок особи та компанії із сертифікатом; створення підпису додатково доводить володіння приватним ключем. Перевірка довіри ланцюжка, відкликання й позначок часу покладається на налаштований Cipher CaaS.

## Перемикач Cipher / ІІТ

`ESIGN_PROVIDER=CIPHER` дозволяє серверне підписання та випуск контейнерів через Cipher. `ESIGN_PROVIDER=IIT` дозволяє створення запитів, приймання браузерного detached CMS та авторизацію платежу. Приватний ключ і пароль у цьому потоці залишаються в браузері. Серверний `/sign` і випуск контейнерів у режимі IIT повертають `501 CIPHER_PROVIDER_REQUIRED`.

Перевірка CMS для обох режимів виконується налаштованим Cipher CaaS: точний envelope, один signer, прив’язка до погодженого DER-сертифіката, перевірка довіри та відкликання. `/capabilities` окремо повертає `provider` і `verificationProvider=CIPHER`; значення `uiSigningImplemented=true` у режимі IIT означає підтримку браузерного каналу. `provider` у збереженому підписі позначає налаштований канал, а не криптографічний доказ назви SDK. Перемикач застосовується при перезапуску.

[Інтеграція ІІТ у браузері](docs/iit-browser.md) описує точні API, погодження сертифіката та окреме відправлення після підпису. Автоматична класифікація КЕП/УЕП і платіжна матриця кількох підписантів ще не реалізовані; клієнт не може заявити рівень підпису як довірений факт.

## Контракти

- [REST API та підписуваний envelope](docs/API.md)
- [Випуск сертифікатів і стани операцій](docs/certificate-issuance.md)
- [Офіційні Cipher REST протоколи та перевірка CMS](docs/cipher-protocol.md)
- gRPC: [`obs.esign.v1.EsignService`](src/main/proto/obs/esign/v1/esign.proto)

Сервіс підписує **envelope** `obs-esign-envelope-v1`, який містить ідентичність документа та його payload. `signingHash` — SHA-256 точних підписуваних bytes. `contentHash` платежу береться з Payment; його канонічне кодування не дублюється тут. UI має підписувати `contentBase64`, отриманий від цього сервісу, без пересеріалізації чи підміни реквізитів.

Платіжний API поки не надає політики груп підписантів: платіжний маршрут вимагає одного поточного користувача з `PAYMENTS_APPROVE/APPROVE`. Для інших документів список користувачів задає довірений власник через gRPC. Банківські групи, кворуми, суми/ролі та MFA потребують окремого авторитетного контракту; вони не виводяться з кількості завантажених сертифікатів.

## Доступ та збереження

REST — Bearer token → Auth → перевірений user/profile/client → свіжі membership/permission перевірки Corporate Access. `clientId/userId` не приймаються як довірені поля користувацького запиту. Ключі компанії погоджує користувач із `ACCESS_MANAGE/MANAGE`; самопогодження заборонене. Використано наявні `DOCUMENTS_CREATE/CREATE`, `DOCUMENTS_READ/READ`, `PAYMENTS_READ/READ`, `PAYMENTS_APPROVE/APPROVE`. Окремих ESIGN/SIGN прав у поточному каталозі Access немає. Заявка на обмін валюти (`CURRENCY_EXCHANGE`) реєструється як документ, але читається з `PAYMENTS_READ/READ` і підписується з `PAYMENTS_APPROVE/APPROVE`, як платіж.

gRPC вимагає mTLS та єдиний SPIFFE URI SAN. Окремі, непересічні списки `delegated-callers`, `document-owners`, `evidence-readers`. Evidence readers — довірені міжсервісні споживачі з доступом до всіх компаній; власне клієнтське обмеження вони забезпечують у своєму API.

Публічний DER, підписи, незмінні envelope та аудит зберігаються в PostgreSQL. Приватний контейнер і пароль звичайної операції підписання передаються тільки Cipher та не записуються в БД. Секрети випуску тимчасово зберігаються AES-256-GCM за зовнішнім ключем; після завантаження/TTL очищаються. Завантаження перевіряє користувача, профіль, компанію, строк і токен, та атомарно споживається один раз. Токени Auth не зберігаються.

Запит підписання платежу діє 15 хвилин. Після закінчення строку можна створити новий запит із новим `Idempotency-Key`; попередній зберігається як історія. Після збереження `AUTHORIZING` рішення вже прийняте за чинними ключами й доступом: наступні блокування/закінчення строку не перешкоджають відновленню того самого мережевого результату. Стан `AUTHORIZED` фіксується після підтвердження Payment. Фонове відновлення перевіряє до 20 намірів кожні 10 секунд; після відмови повтор відкладається на хвилину. Підтверджена відсутність платежу або конфлікт його ревізії/стану завершує спробу як `AUTHORIZATION_FAILED` без фонових повторів. Тимчасовий SQL conflict повторюється; інший вміст не авторизується.

## Збірка та запуск

Для запуску потрібен SunJSSE з `X25519MLKEM768` (перевірено на Temurin 25.0.5.1). [Спільна політика TLS 1.3](../obs-tls/README.md) забороняє класичний обмін ключами. Перед прямим викликом Maven виконайте `mvn -f ../obs-tls/pom.xml install`.

Потрібні Maven, JDK 25 і запущений Docker. Тести використовують ізольований PostgreSQL 18, тимчасові TLS-сертифікати та локальні HTTP/gRPC fixtures; зовнішній Cipher і банк не викликаються.

```bash
JAVA_HOME=/opt/homebrew/opt/openjdk@25 ./scripts/verify.sh
docker build -f Dockerfile -t obs-esign-service:0.1.0 ..
export ESIGN_DB_PASSWORD='local-password'
docker compose up -d postgres
export ESIGN_DB_URL='jdbc:postgresql://localhost:5437/obs_esign'
export ESIGN_DB_USERNAME='obs_esign'
# Далі встановіть PEM paths, адреси й секрети інтеграцій.
SPRING_PROFILES_ACTIVE=dev java -jar target/obs-esign-service-0.1.0-SNAPSHOT.jar
```

HTTP:8080 через TLS ingress; gRPC:9090 з обов'язковим mTLS. Health/liveness/readiness доступні без Bearer; readiness перевіряє БД.

| Змінні | Призначення |
| --- | --- |
| `ESIGN_DB_URL`, `ESIGN_DB_USERNAME`, `ESIGN_DB_PASSWORD` | Власна PostgreSQL БД |
| `ESIGN_TLS_CERTIFICATE`, `ESIGN_TLS_PRIVATE_KEY`, `ESIGN_TLS_CA` | Серверний PEM certificate/key і CA gRPC клієнтів |
| `ESIGN_AUTH_ADDRESS`, `ESIGN_ACCESS_ADDRESS`, `ESIGN_PAYMENT_ADDRESS` | gRPC targets зовнішніх сервісів |
| `ESIGN_DEPENDENCY_TLS_CERTIFICATE`, `ESIGN_DEPENDENCY_TLS_PRIVATE_KEY`, `ESIGN_DEPENDENCY_TLS_CA` | Ідентичність Auth/Access і авторизатора Payment |
| `ESIGN_PAYMENT_READ_TLS_CERTIFICATE`, `ESIGN_PAYMENT_READ_TLS_PRIVATE_KEY` | Окрема ідентичність читача Payment |
| `ESIGN_DELEGATED_CALLERS`, `ESIGN_DOCUMENT_OWNERS`, `ESIGN_EVIDENCE_READERS` | Вхідні SPIFFE allowlists |
| `ESIGN_CIPHER_URL`, `ESIGN_CIPHER_TOKEN`, `ESIGN_CIPHER_CA_ID` | Cipher CaaS REST base URL, Bearer token, необов'язковий CA selector |
| `ESIGN_ISSUANCE_ENABLED`, `ESIGN_ISSUANCE_URL`, `ESIGN_ISSUANCE_TOKEN`, `ESIGN_ISSUANCE_CIP_ID`, `ESIGN_ISSUANCE_PROFILE_ID` | Окремий Cipher RO-jCMP випуск; за замовчуванням вимкнений |
| `ESIGN_SECRET_KEY` | Base64 від 32 random bytes AES-256; обов'язковий для випуску |
| `ESIGN_PROVIDER` | `CIPHER` або `IIT` |
| `ESIGN_TEST_SIGNING_ENABLED` | Тестові погодження без криптографії; типово `false`, лише `dev`/`test` |

CA chain випуску налаштовується як список Base64 DER у `esign.issuance.chain-certificates`. Матеріал AES ключа зберігайте у secret manager; його заміна потребує перевидачі або міграції незавершених зашифрованих операцій.

**Важливо для Payment:** його `delegated-callers` і `authorizers` не перетинаються. Тому читання й авторизація тут мають різні клієнтські сертифікати. Головну ідентичність додайте до `PAYMENT_AUTHORIZERS`, `AUTH_SESSION_READERS`, `ACCESS_RESOURCE_CALLERS`; читацьку — до `PAYMENT_DELEGATED_CALLERS`. Деплой цих allowlists і підключення UI/власників документів не змінюються автоматично цим репозиторієм.

Live сумісність конкретного Cipher deployment, DSTU-контейнера, КНЕДП, OCSP і TSP ще потребує перевірки з налаштованим середовищем. Збірка й локальні протокольні тести підтверджують код та контракти, але не доступність зовнішніх інтеграцій.

### Transactional audit

Mutations append protobuf JSON audit events to `esign.audit_outbox` in their local database transaction. A local relay publishes to `obs.audit.events.v1` with idempotence and broker acknowledgements; retry preserves event IDs. Rejected attempts are written independently after business rollback. Plain reads and idempotency replays do not append mutation events.

Kafka brokers use `spring.kafka.bootstrap-servers` (`AUDIT_KAFKA_BOOTSTRAP_SERVERS`). Standard `spring.kafka` TLS/SASL configuration applies. `obs.audit.relay-enabled=false` pauses publishing while durable audit writes remain active. `scripts/verify.sh` installs the sibling audit API contract before verification. Build the container from the banking directory: `docker build -f obs-esign-service/Dockerfile .`.

Audit implementation and operating controls: [docs/AUDIT.md](docs/AUDIT.md).

### Підписання платежу за матрицею

`POST /payments/{id}/requests` відкриває сесію в `obs-signature-matrix-service` на 24 години. Наступні підписанти викликають той самий маршрут і отримують той самий запит.

- `groups` показує прогрес груп. `signingGroupId` — група, за яку поточний користувач може підписати зараз; `contentBase64`, `signingHash` і `/body` тоді містять байти саме для цієї групи та людини.
- За кожну групу потрібен окремий підпис. Людина з двох груп підписує двічі, перечитавши запит між підписами.
- Запит стає `VERIFIED`, коли матриця завершила сесію. Після цього він не прострочується й чекає `authorize-payment`.
- Підпис спершу зберігається тут, потім передається матриці. Якщо її відповідь втрачено, фонове завдання повторює передачу; остаточна відмова видаляє підпис.
- Тестові погодження в `dev`/`test` також рахуються матрицею, з evidence `esign-test:`.

**Код з автентифікатора.** Якщо в групи `otpRequired: true`, разом із підписом передайте `code` (шість цифр): у `/signatures`, `/sign` або `/test-signature`. eSign спершу перевіряє підпис, потім передає код до `obs-mfa-service` і лише після підтвердження зберігає підпис. MFA сам повідомляє матрицю, тому eSign не може заявити про код, якого не було.

- Код діє один раз на всю систему: код, використаний для входу або іншого підпису, не підійде. Для другої групи дочекайтеся наступного коду.
- Новий код — новий `Idempotency-Key`. Після 503 повторіть той самий запит із тим самим кодом і ключем.
- `code` для групи без цієї вимоги відхиляється: `SIGNATURE_CODE_NOT_EXPECTED`.

Помилки матриці: `SIGNATURE_MATRIX_NOT_CONFIGURED`, `TOO_MANY_REQUIRED_SIGNATURES` (понад 50), `SIGNATURE_GROUP_NOT_AVAILABLE`, `NOT_A_REQUIRED_SIGNER`, `SIGNATURE_MATRIX_UNAVAILABLE`. Помилки коду: `SIGNATURE_CODE_REQUIRED`, `SIGNATURE_CODE_INVALID` (422), `SIGNATURE_CODE_LOCKED` (429, десять помилок поспіль разом із входом блокують на 5 хвилин), `SIGNATURE_CODE_NOT_ENROLLED` (автентифікатор не підключено), `SIGNATURE_CODE_UNAVAILABLE`. `SIGNATURE_OTP_UNAVAILABLE` означає, що група вимагає код, а `ESIGN_MFA_ADDRESS` не задано.

Адреса — `ESIGN_SIGNATURE_MATRIX_ADDRESS`, сертифікат той самий, що й `ESIGN_DEPENDENCY_TLS_*`. **Без адреси платежі не підписуються.** SPIFFE identity eSign додайте до `SIGNATURE_OWNERS`, `SIGNATURE_READERS` і `SIGNATURE_SIGNERS`. Адреса MFA — `ESIGN_MFA_ADDRESS`, сертифікат той самий; identity eSign додайте до `MFA_SIGNING_CALLERS`. Порядок розгортання: матриця, MFA, Payment, eSign.

### Підписання пакета

Одна дія користувача на 1–50 платежів. Кожен платіж має власний запит, підпис і доказ для банку; згода банку на спільний підпис не потрібна.

| Маршрут `/api/v1/esign/batch` | Тіло |
| --- | --- |
| `POST /requests` | `{paymentIds}` — відкрити або приєднатися до запитів |
| `POST /signatures` | `{signatures: [{requestId, keyId, signatureBase64}], code}` |
| `POST /sign` | `{requestIds, keyId, containerBase64, password, code}` — серверний підпис Cipher |
| `POST /test-signatures` | `{requestIds, code}` — лише тестовий режим |
| `POST /authorize-payments` | `{requestIds}` |

Усі, крім останнього, потребують `Idempotency-Key`. Відповідь — список `{id, request, code}` у порядку запиту; `code` — причина відмови для цього платежу.

- **Один код на всю порцію.** Спершу перевіряються всі підписи, потім код. Неправильний код не зберігає жодного підпису.
- Помилка одного платежу не зупиняє інші. Після недоступності сервісу решта отримує `NOT_ATTEMPTED`: повторіть той самий запит із тим самим ключем і кодом.
- Якщо людина підписує за дві групи, повторіть `/requests` і підпишіть порцію ще раз з новим кодом.
- Gateway чекає відповідь 20 секунд. Якщо Cipher повільний, зменште порцію.

### Підписання регулярних платежів

`POST /standing-orders/{id}/requests` відкриває запит на розпорядження у стані READY. Далі все як для платежу: матриця, код, приєднання інших підписантів, `authorize-payment`. Один комплект підписів діє на весь розклад. Тип ресурсу в Access, матриці й конверті — `STANDING_ORDER`; потрібне право `PAYMENTS_APPROVE/APPROVE`.

### Підписання документів інших сервісів за матрицею

Власник документа може передати в `RegisterDocument` поле `use_signature_matrix = true`. Тоді підписантів визначає матриця компанії, а не власник: `required_signers` має бути порожнім, `resource_id` — UUIDv7. Підпис, код з автентифікатора і приєднання інших підписантів працюють як для платежу. Власник сам читає доказ через `ReadAuthorization` після `VERIFIED`; `authorize-payment` тут не потрібен.

Так підписуються заявки на обмін валюти (`CURRENCY_EXCHANGE`), депозити (`DEPOSIT`), заявки на еквайринг (`ACQUIRING_MERCHANT`), повернення покупцям (`ACQUIRING_REFUND`) і зміни самої матриці підписів (`SIGNATURE_MATRIX`); право — `PAYMENTS_APPROVE/APPROVE`. Без матриці ці типи відхиляються: `SIGNATURE_MATRIX_REQUIRED`. Інші помилки: `MATRIX_CHOOSES_SIGNERS`, `SIGNING_REQUEST_ALREADY_EXISTS`. Identity сервісів депозитів і матриці додайте до `ESIGN_DOCUMENT_OWNERS`; зміну матриці застосовує сама матриця з останнім підписом, доказів вона не читає. Для депозитів додайте також окремий сертифікат для доказів до `ESIGN_EVIDENCE_READERS`.

### Чекає на мій підпис

`GET /api/v1/esign/pending` показує відкриті запити, які людина ще має підписати, у всіх її компаніях: `companies[].requests[]` з `resourceType`, `resourceId`, `expiresAt`. `current` позначає компанію цієї сесії: запити інших компаній відкриваються після переходу до них. `available: false` — спершу має підписати інша група; `codeRequired` — потрібен код з автентифікатора. Право на підпис перевіряється окремо для кожного запиту. Показано не більш як 200 запитів, що спливають першими; `truncated` означає, що є ще.

Підписати можна лише після перемикання на потрібну компанію. Якщо платіж скасували після відкриття підпису, запит лишається у списку, доки не спливе (до 24 годин). Платежі, для яких підпис ще ніхто не відкрив, рахує `GET /api/v1/payments/companies`.
