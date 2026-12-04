# Задачи за библиотеката `starken-e2ee`

Този файл описва установени липси и проблеми, открити при интеграцията с Telex.
Изпращането от браузъра остава блокирано до изпълнение на изискванията за
протокола и проверката му.

## Изпълнени

### Maven публикация за Java услугата

- **Статус:** Завършено. Maven публикациите включват JVM артефактите на
  `backend-java` и транзитивните модули; общата команда публикува всички в
  Maven Local.
- **Проверка:** Успешна локална публикация и Maven resolution с транзитивни
  зависимости.
- **Източници:** [backend-java build](backend-java/build.gradle.kts),
  [Gradle build](build.gradle.kts), [Java backend](docs/backend-java.md).

### ML-KEM и PQXDH-style установяване на сесия

- **Статус:** Имплементирано. Добавени са общият ML-KEM-768 API, JVM/Wasm
  провайдърите, V2 хибридно X3DH+ML-KEM установяване, подписани еднократни KEM
  prekey-и, защитено съхранение и backend bundle validation/assembly.
- **Проверка:** FIPS 203 key-generation KAT и общ детерминистичен ML-KEM
  interoperability vector; protocol handshake, tampering и prekey lifecycle
  тестове минават на JVM и Wasm/Node.
- **Release gate:** Независим криптографски преглед трябва да мине преди
  production употреба.
- **Източници:** [Cryptography](docs/cryptography.md),
  [Protocol core](docs/protocol-core.md), [план на клиента](../../../.github/specs/web-client/plan.md).

### Затваряне на IndexedDB store

- **Статус:** Завършено. `openBrowserBlobStore()` връща `BrowserBlobStore` с
  suspending `close()`. Затварянето изчаква активните транзакции и потвърденото
  освобождаване на Web Lock-а; cleanup при отмяна и грешка при отваряне също
  освобождава ресурсите.
- **Източници:** [IndexedDbBlobBackend.kt](storage-indexeddb/src/wasmJsMain/kotlin/dev/starken/e2ee/storage/idb/IndexedDbBlobBackend.kt),
  [Build and testing](docs/build-and-testing.md).

### Браузърни тестове за IndexedDB и Web Locks

- **Статус:** Завършено. Браузърни runtime тестове за запис/повторно отваряне,
  rollback на неуспешна транзакция, блокиране на втори писател и освобождаване на
  заключването при затваряне минаха в ChromeHeadless. И Node/Wasm тестът също
  мина с `:storage-indexeddb:wasmJsNodeTest`. Браузърният тест се пуска с
  `.\gradlew.bat :storage-indexeddb:wasmJsBrowserTest '-Pe2ee.wasm.browserTests=true'`.
- **Източници:** [Build and testing](docs/build-and-testing.md),
  [Persistence](docs/persistence.md).

### Parser fuzzing

- **Статус:** Добавен е детерминистичен fuzz/regression тест за всички публични
  wire декодери: валидни V1/V2 фикстури, мутации, truncation, trailing data и
  1 000 входа с фиксиран seed. Проверява се, че невалидните входове се отхвърлят
  чрез `ProtocolError`, а при приемане кодирането остава канонично. JVM и
  Wasm/Node тестовете минаха.
- **Ограничение:** Детерминистичният corpus е регресионна защита, не
  coverage-guided или дългосрочен fuzzing процес.
- **Източници:** [Build and testing](docs/build-and-testing.md),
  [DecoderFuzzTest](protocol-core/src/commonTest/kotlin/dev/starken/e2ee/protocol/DecoderFuzzTest.kt).

## Отворени

### Независим криптографски преглед

- **Оставащ release gate:** Независим външен криптографски преглед на протокола
  и имплементацията. Вътрешни проверки и тестове не могат да удостоверят този
  gate или да ги представят като външен одит.
- **Източници:** [Build and testing](docs/build-and-testing.md),
  [Cryptography](docs/cryptography.md).

## Граници, които не са дефекти на библиотеката

- Клиентът трябва да осигури защитено създаване, съхранение и възстановяване на
  главния ключ за локалното състояние; библиотеката приема предоставен ключ.
- Java услугата трябва да реализира автентикация, API и атомично съхранение и
  консумиране на публичните еднократни prekeys. `backend-java` предоставя
  валидатори и bundle assembly помощници, а не готова услуга.
- Android, iOS и desktop интеграцията са извън текущия обхват.
