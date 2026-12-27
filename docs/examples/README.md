# Точне JSON-тіло гривневого платежу

Приклад згенеровано поточними `PaymentWireMapper`, protobuf JSON printer, `PaymentCodec` та `SigningOperations.envelope`. Ідентифікатори й реквізити демонстраційні. Це приклад контракту OBS; банк має погодити цю схему або надати свою перед підписанням.

| Файл | Вміст |
| --- | --- |
| [uah-body.json](uah-body.json) | Повне реальне підписуване тіло, 1134 UTF-8 bytes, без кінцевого переведення рядка |
| [uah-body.base64.txt](uah-body.base64.txt) | Ті самі bytes у Base64 — приклад `contentBase64` |
| [uah-payload.json](uah-payload.json) | Декодований `payloadBase64`: реквізити платежу для читання |
| [uah-body.test.json](uah-body.test.json) | Точне тестове тіло, 1155 bytes, з `"signingMode":"TEST"` |
| [uah-body.test.base64.txt](uah-body.test.base64.txt) | Base64 тестового тіла |
| [hashes.json](hashes.json) | `contentHash`, обидва `signingHash` і довжини тіл |

Реальні реквізити цього прикладу: документ №42 від 2026-10-11, дата валютування 2026-10-11, контрагент, звичайний порядок, UAH/980, IBAN `UA713223130000026000999010090`, «ТОВ Одержувач», призначення «Оплата за договором №42, у т.ч. ПДВ 20%». `amountMinor="120000"` — 1200,00 грн; ПДВ включений, ставка 20%, `vatAmountMinor="20000"` — 200,00 грн. Поля int64 у protobuf JSON передаються рядками для збереження точності.

Криптографічний CMS покриває **весь `uah-body.json`**, включно з компанією, ID/ревізією платежу, хешем і `payloadBase64`. Підпис лише `uah-payload.json` не є підписом цього envelope. `contentHash` обчислюється канонічним `PaymentCodec`; він не є SHA-256 JSON payload. `signingHash` — SHA-256 точних bytes envelope:

```text
real: 660d959b50efb2e9df7c7383a8522838b20c56f17746e2584e229848336b9fbb
test: c130ffbf3460d492a05dce62b3f065252e8bad9b1d80726e12402d58a89348ec
```

У реальному запиті використовуйте body з `GET /api/v1/esign/requests/{id}/body` або Base64-декодований `contentBase64`. CMS зберігається окремо. `ReadAuthorization.signed_content` та `SubmitPaymentBankRequest.signed_body` містять **ті самі bytes**. Конектор має передати їх як HTTP JSON body, якщо це погоджена схема банку; detached CMS і DER передаються відповідно до окремого банківського контракту. Не форматуйте, не пересеріалізуйте й не підміняйте тіло реквізитами з UI.

`resourceRevision=2` — підписана ревізія `READY`; наступні авторизація й відправлення змінюють lifecycle revision, зберігаючи незмінні реквізити та тіло. TEST body не має криптографічного підпису: окремі погодження дозволено передавати тільки у явно налаштоване тестове середовище. Після вимкнення тестового режиму вони не перетворюються на звичайні підписи.
