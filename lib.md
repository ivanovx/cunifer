# Задачи за библиотеката `starken-e2ee`

Този файл проследява установените интеграционни проблеми и оставащите release
изисквания. Независимият криптографски одит е умишлено отложен до приключване на
интеграцията и не е част от изпълнената работа.

## Изпълнени

### JVM тест за backend ML-KEM bundle

- **Статус:** Тестът за подписан еднократен ML-KEM prekey е самостоятелен и се
  изпълнява от JVM test runner-а.
- **Проверка:** `:backend-java:jvmTest`.
- **Източник:** [BackendApiTest](backend-java/src/jvmTest/kotlin/dev/starken/e2ee/backend/BackendApiTest.kt).

### Maven публикация за Java услугата

- **Статус:** JVM артефактите на `backend-java` и транзитивните модули се
  публикуват в Maven Local.
- **Източници:** [backend-java build](backend-java/build.gradle.kts),
  [Gradle build](build.gradle.kts), [Java backend](docs/backend-java.md).

### ML-KEM и PQXDH-style установяване на сесия

- **Статус:** Имплементирани са общият ML-KEM-768 API, JVM/Wasm провайдърите,
  V2 хибридно X3DH+ML-KEM установяване, подписани еднократни KEM prekey-и и
  backend bundle validation/assembly.
- **Проверки:** FIPS 203 key-generation KAT, interoperability vector и
  протоколни handshake/prekey тестове.
- **Източници:** [Cryptography](docs/cryptography.md),
  [Protocol core](docs/protocol-core.md).

### Затваряне на IndexedDB store и browser runtime

- **Статус:** `openBrowserBlobStore()` връща store с suspending `close()`;
  затварянето изчаква активните транзакции и освобождава Web Lock-а. Browser
  runtime тестовете покриват persistence, rollback, конкурентен writer и
  освобождаване на lock.
- **Източници:** [IndexedDbBlobBackend](storage-indexeddb/src/wasmJsMain/kotlin/dev/starken/e2ee/storage/idb/IndexedDbBlobBackend.kt),
  [Build and testing](docs/build-and-testing.md).

### Изричен избор на криптографски suite

- **Статус:** `JvmCryptoSuite.create()` изисква изричен `AeadKind`; няма
  подразбиращ се JVM suite, различен от Wasm. Документацията описва избора и
  interoperability изискването.
- **Източници:** [JvmCryptoSuite](crypto-provider-jvm/src/jvmMain/kotlin/dev/starken/e2ee/crypto/jvm/JvmCryptoSuite.kt),
  [Cryptography](docs/cryptography.md), [Client integration](docs/client-integration.md).

### Възстановяване на незавършено публикуване на prekeys

- **Статус:** Еднократните classical и ML-KEM ключове се записват атомарно с
  трайни pending upload записи. Те се връщат отново след рестарт, докато
  приложението не потвърди приемането им от сървъра; потвърждението не изтрива
  private prekey.
- **Проверка:** JVM/common тестове покриват повторен опит, рестарт и
  acknowledgement.
- **Източници:** [PreKeyManager](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/PreKeyManager.kt),
  [PreKeyStore](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/PreKeyStore.kt),
  [Client integration](docs/client-integration.md).

### Атомарно доверие и приемане на първоначално съобщение

- **Статус:** Persistent commit записва сесията, skipped keys, консумирането на
  еднократните prekey-и и новата remote identity в една транзакция. Първото
  доверие към identity се проверява и записва атомарно, включително при
  конкурентни handshake-и.
- **Storage договор:** Persistent адаптерите трябва да споделят същия
  `BlobStore` екземпляр и обща транзакция. Неподдържаните persistent комбинации
  отказват fail-closed; само вградените in-memory стореве позволяват volatile
  development/test път.
- **Проверки:** Тестове покриват конкурентно първо доверие, rollback при storage
  failure, повторна доставка и различни BlobStore екземпляри.
- **Източници:** [ProtocolEngine](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/ProtocolEngine.kt),
  [PersistentSessionStore](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/storage/PersistentSessionStore.kt),
  [Persistence](docs/persistence.md).

### Трайно изпращане и получаване

- **Статус:** Добавени са `encryptForOutbox` и `decryptToInbox`, peer-scoped
  message ID, digest, обвързан с payload и `appContext`, идемпотентни повторни
  опити, acknowledgement и изрично изтриване на tombstone. Persistent
  реализацията записва ratchet state и ciphertext/plaintext в една транзакция,
  включително при първоначален prekey handshake; payload-ите са криптирани при
  съхранение.
- **Граници:** Мрежовото изпращане, server acceptance и app-level трайното
  обработване остават отговорност на клиента. При fan-out acknowledgement и
  retry се управляват независимо за всеки peer.
- **Проверки:** Тестове покриват еднакъв retry, различен payload/context,
  acknowledgement/tombstone, рестарт, initial-prekey доставка и rollback.
- **Източници:** [ProtocolEngine](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/ProtocolEngine.kt),
  [TransactionalDeliverySessionStore](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/TransactionalDeliverySessionStore.kt),
  [Client integration](docs/client-integration.md).

### Parser fuzzing и runtime validation

- **Статус:** Детерминистичният parser regression corpus остава за бързи
  JVM/Wasm проверки. Добавен е Jazzer coverage-guided fuzz тест с валидни V1/V2
  seed-ове и GitHub Actions workflow за JVM/browser runtime тестове и
  планиран fuzz run.
- **Проверки:** Jazzer regression test мина; browser и Wasm/Node runtime тестове
  са изпълнявани. CI workflow-ът е конфигуриран, но това само по себе си не
  твърди, че remote workflow вече е изпълнен.
- **Граница:** Нито fuzz тестовете, нито runtime suite заменят независим одит.
- **Източници:** [CoverageGuidedDecoderFuzzTest](protocol-core/src/jvmTest/kotlin/dev/starken/e2ee/protocol/CoverageGuidedDecoderFuzzTest.kt),
  [Validation workflow](.github/workflows/validation.yml),
  [Build and testing](docs/build-and-testing.md).

## Отложено

### Независим криптографски одит

- **Статус:** Съзнателно отложен до приключване на интеграционната фаза и преди
  production употреба. Това е външен release gate, а не промяна, която може да
  бъде удостоверена с вътрешни тестове.
- **Обхват:** Независим преглед на протокола и имплементацията; не е извършен
  или заявен в тази работа.
- **Източници:** [Cryptography](docs/cryptography.md),
  [Build and testing](docs/build-and-testing.md).

## Граници, които не са дефекти на библиотеката

- Клиентът трябва да осигури защитено създаване, съхранение и възстановяване на
  главния ключ за локалното състояние; библиотеката приема предоставен ключ.
- Java услугата трябва да реализира автентикация, API и атомично съхранение и
  консумиране на публичните еднократни prekeys. `backend-java` предоставя
  валидатори и bundle assembly помощници, а не готова услуга.
- Android, iOS и desktop интеграцията са извън текущия обхват.
