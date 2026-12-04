# Задачи за библиотеката `starken-e2ee`

Този файл описва установени липси и проблеми, открити при интеграцията с Telex.
Изпращането от браузъра остава блокирано до изпълнение на изискванията за
протокола и проверката му.

## Изпълнени

### JVM тест за backend ML-KEM bundle

- **Проблем:** Тестът за подписан еднократен ML-KEM prekey беше вложен в друг
  тест и не се изпълняваше като самостоятелен тест.
- **Статус:** Преместен е като отделен тест; JVM backend тестовете минават.
- **Източник:** [BackendApiTest](backend-java/src/jvmTest/kotlin/dev/starken/e2ee/backend/BackendApiTest.kt).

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

Следните проблеми са установени при интеграцията или чрез преглед на кода;
списъкът не е пълен одит на библиотеката.

### Неатомарно приемане на първоначално съобщение

- **Проблем:** При `acceptNewSession()` сесията и пропуснатите ключове се
  записват преди консумирането на еднократните prekey-и и записването на
  идентичността. Това са отделни операции, включително при `PersistentState`.
  При срив или грешка между тях може да остане частично записано състояние,
  без plaintext-ът да е върнат на приложението.
- **Нужно:** Транзакционен commit на сесията, пропуснатите ключове, консумирането
  на prekey-ите и доверието; изрично дефинирана обработка за стореве, които не
  поддържат такава транзакция. Да се добавят тестове с отказ на всяка стъпка,
  рестарт и повторна доставка.
- **Източници:** [ProtocolEngine](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/ProtocolEngine.kt),
  [PersistentSessionStore](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/storage/PersistentSessionStore.kt),
  [PersistentPreKeyStore](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/storage/PersistentPreKeyStore.kt).

### Едновременно първо доверяване към устройства на един потребител

- **Риск, установен по кода:** Доверието е по потребител, но заключването на
  сесиите е по устройство. При паралелно първо установяване с различни ключове
  за устройства на един потребител две проверки могат да видят `FIRST_USE`;
  последващите записи на идентичност не са условни и могат да се презапишат.
- **Нужно:** Атомарно проверяване и записване на първата идентичност за
  потребителя, включително при паралелни входящи и изходящи handshake-и.
  Да се добавят конкурентни тестове за различни и еднакви идентичности.
- **Източници:** [PreKeyBundleValidator](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/PreKeyBundleValidator.kt),
  [ProtocolEngine](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/ProtocolEngine.kt),
  [PersistentIdentityKeyStore](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/storage/PersistentIdentityKeyStore.kt).

### Възстановяване на незавършено публикуване на prekeys

- **Проблем:** `PreKeyManager.maintain()` записва частните еднократни ключове
  преди да върне публичния материал за качване. Ако клиентът прекъсне преди
  да запази или качи резултата, `PreKeyStore` няма API за изброяване на тези
  ключове и възстановяване на заявката. Следващо попълване създава нови ключове,
  докато неизползваните локални записи остават.
- **Нужно:** Надежден lifecycle за генериране, трайно запазване на заявката,
  повторно качване и безопасно почистване, без да се премахват ключове, които
  сървърът може вече да е предоставил на друг клиент.
- **Източници:** [PreKeyManager](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/PreKeyManager.kt),
  [PreKeyStore](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/PreKeyStore.kt).

### Трайно изпращане и получаване

- **Ограничение:** `encrypt()` записва напредналата сесия преди да върне
  ciphertext-а, а при успешно `decrypt()` състоянието се записва преди
  plaintext-ът да бъде върнат. Публичният API не предлага обща транзакция с
  outbox или inbox на приложението. При прекъсване в този интервал приложението
  може да загуби резултата; повторното криптиране създава ново ratchet състояние.
- **Нужно:** Да се проектира и тества интерфейс за атомарно запазване на
  протоколното състояние и резултата за доставка, с ясна обработка на
  дублиране, повторен опит, отказ на storage и частичен fan-out. Мрежовата
  доставка и идентификаторите на съобщения остават отговорност на приложението.
- **Източници:** [ProtocolEngine](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/ProtocolEngine.kt),
  [FanOutExecutor](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/FanOutExecutor.kt),
  [Client integration](docs/client-integration.md).

### Нетранзакционни адаптери за сесии

- **Ограничение:** Ако подаденият `SessionStore` не е
  `TransactionalSessionStore`, библиотеката записва пропуснатите ключове и
  сесията последователно, а не в една транзакция. Прекъсване или storage грешка
  между операциите може да остави частичен резултат. Вградените persistent
  сесии използват транзакционния път.
- **Нужно:** Да се дефинира безопасен договор за custom сторевете и да се
  проверят отказите между отделните записи; да се прецени изискване за
  транзакционен стор вместо неатомарния fallback.
- **Източници:** [ProtocolEngine](protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/ProtocolEngine.kt),
  [Persistence](docs/persistence.md).

### Различни подразбиращи се криптографски suite-и

- **Проблем при интеграция:** `JvmCryptoSuite.create()` по подразбиране избира
  suite 1, а Wasm provider-ът използва suite 2. Те не се договарят автоматично,
  затова потребител на JVM API трябва изрично да избере
  `AeadKind.CHACHA20_POLY1305` за съвместимост с браузъра.
- **Нужно:** Да се прецени общ безопасен default или изрична конфигурация без
  двусмислен default, с JVM/Wasm interoperability тест за избрания договор.
- **Източник:** [Cryptography](docs/cryptography.md#suite-selection-and-interoperability).

### По-широко fuzz и browser runtime покритие

- **Ограничение:** Наличният parser fuzz тест е ограничен детерминистичен
  corpus, а browser runtime тестовете за IndexedDB и Web Locks са opt-in.
  Node/Wasm тестовете не заместват изпълнение в браузър.
- **Нужно:** Coverage-guided и продължителен fuzzing на декодерите и редовно
  изпълнение на browser runtime тестовете; резултатите не заместват външен одит.
- **Източник:** [Build and testing](docs/build-and-testing.md#validation-boundaries).

### Независим криптографски преглед

- **Планиран етап:** След първите интеграционни тестове и преди production
  употреба е необходим независим външен криптографски преглед на протокола и
  имплементацията. Вътрешните проверки и тестове не заместват външния одит.
- **Източници:** [Build and testing](docs/build-and-testing.md),
  [Cryptography](docs/cryptography.md).

## Граници, които не са дефекти на библиотеката

- Клиентът трябва да осигури защитено създаване, съхранение и възстановяване на
  главния ключ за локалното състояние; библиотеката приема предоставен ключ.
- Java услугата трябва да реализира автентикация, API и атомично съхранение и
  консумиране на публичните еднократни prekeys. `backend-java` предоставя
  валидатори и bundle assembly помощници, а не готова услуга.
- Android, iOS и desktop интеграцията са извън текущия обхват.
