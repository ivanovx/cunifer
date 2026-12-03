# starken-e2ee

Бързо ръководство за клиента: [docs/CLIENT_QUICKSTART.md](docs/CLIENT_QUICKSTART.md)

Signal-style E2EE ядро (X3DH + Double Ratchet + sender keys) на Kotlin Multiplatform.
Базирано на спецификациите `01-core-spec`, `02-inner-crypto`, `03-E2EE-protocol`.

## Стек (към 27.11.2026)

| Компонент | Версия |
|---|---|
| Kotlin | 2.4.21 |
| Gradle | 9.9.2 (препоръчан patch; 9.9.0/9.9.1 имат публикувани security fix-ове) |
| kotlinx-coroutines | 1.11.0 |
| SQLDelight | 2.3.2 (март 2026; съвместимостта с Kotlin 2.4.x не е проверена — при проблем опитай по-нова версия) |
| JUnit | 6.1.3 |
| JDK | 17+ (jvmTarget 17) |

Версиите са в `gradle/libs.versions.toml`. Преди първия build ги сверете с официалните страници.

## Старт

```bash
gradle wrapper --gradle-version 9.9.2   # еднократно, генерира ./gradlew
./gradlew build
./gradlew build -Pe2ee.werror=true      # warnings as errors (за CI)
```

## Модули

| Модул | Роля |
|---|---|
| `:crypto-core` | Само примитиви: `SecretBytes`, `DomainContext`, интерфейси (`KeyAgreement`, `Signer`, `AeadCipher`, ...), `HkdfSha256` в чист Kotlin. Не знае за сесии/peer-ове. |
| `:crypto-provider-jvm` | JCA провайдър: X25519, Ed25519, HMAC-SHA256, AES-256-GCM / ChaCha20-Poly1305. |
| `:protocol-core` | `ProtocolError`, `ProtocolLimits`, `RatchetKdf`, `RatchetChain`, `SkippedKeyCache`, `SessionLockManager`. |
| `:storage-sqldelight` | `BlobStore` върху SQLite през SQLDelight (JVM; Android/native — добави таргет и драйвер). Една таблица, схемата се създава идемпотентно. |
| `:backend-java` | Java-приятен API за backend: `BundleVerifier` (проверка на качени bundles + закачена идентичност), `BundleAssembler` (добавя one-time prekey), `PacketInspector`, `LinkingValidator`. Блокиращ, без корутини, без ключове на сървъра. |
| `:crypto-conformance` | Общи known-answer тестове (RFC 4231/5869/7748/8032/8439 + независимо изчислени вектори), които минава ВСЕКИ провайдър. |
| `:crypto-provider-wasm` | (само браузър) Kotlin/Wasm провайдър върху libsodium: X25519, Ed25519, HKDF, SHA-512, ChaCha20-Poly1305 (suiteId 2). |
| `:storage-indexeddb` | (само браузър) `BlobBackend` върху IndexedDB + Web Lock (един писател между табовете) + `openBrowserBlobStore`. |
| `build-logic` | Convention plugin `e2ee.kmp-library` (explicit API, JVM 17, JUnit Platform). |

Native/FFI провайдър (`:crypto-native`) се добавя по-късно зад същите интерфейси.

## Дизайнерски решения

- **Commit след автентикация (spec §6.4):** `RatchetChain.advanceTo` работи върху копие и връща `ChainAdvance`; състоянието се записва само след успешен AEAD decrypt.
- **`SkippedKeyCache.get` + `remove` вместо `getAndRemove`:** иначе фалшифициран пакет може да изгори истински пропуснат ключ.
- **Domain separation:** всеки KDF/подпис минава през `DomainContext` с каноничен кодиран `info` (версия, purpose, дължини).
- **`suiteId`** в `CryptoSuite` е предвиден за обвързване в AAD (cipher suite downgrade protection).
- **Wire формат:** big-endian, фиксиран header от 43 байта (виж KDoc на `WirePacket`), строг декодер: проверка на размер преди парсване, дължини срещу оставащи байтове преди заделяне, без trailing байтове, golden vector в тестовете.
- **AAD:** инективно кодиране (всяко поле с променлива дължина е length-prefixed), обвързва версия, suiteId, посока (sender→recipient), идентичностни ключове, целия header и app context.
- **Multi-device (модел на Signal):** един идентичен ключ на потребител, споделен между всичките му устройства. Доверието (`IdentityKeyStore`) е по `userId` и пази И ДВАТА ключа (Ed25519 + X25519): ново устройство на доверен потребител със същата идентичност е `TRUSTED` без нов TOFU, устройство с друг ключ е `UNTRUSTED_CHANGED_KEY`, собствените устройства се сравняват с локалната идентичност. Сесии, prekeys, registrationId и подписи на bundle са по устройство (`PeerAddress`). Компромис: компрометирано устройство разкрива идентичния ключ; алтернатива за по-късно — ключ на устройство, заверен от акаунтен ключ.
- **Идентичност:** два ключа — Ed25519 (подписи) и X25519 (DH в X3DH и safety number). DH ключът е вързан към подписващия чрез подписа на signed prekey. XEdDSA (един ключ) остава възможна бъдеща алтернатива.
- **Bundle валидация:** структура/версия/suite/адрес/възраст -> валидност на DH ключовете (DH с еднократен ключ, нискоредовите се отхвърлят) -> домейн-свързан подпис -> trust решение. Нищо не се записва, one-time prekey не се консумира; `recordIdentity` се вика след успешен handshake.
- **Safety numbers — съвместими със Signal** (SHA-512, 5200 итерации, версия 0, ключ с type byte 0x05); проверени с публичния вектор на libsignal. За реално съвпадение с Signal клиент подавай X25519 идентичния ключ (`IdentityPublicKeys.dhKey`) и същия stable identifier (E.164/ACI), не Ed25519 ключа.
- **Device linking:** новото устройство праща ефемерен X25519 ключ (QR, 58 байта); основното извежда ключ през HKDF (обвързан с linkId и двата ключа) и шифрова идентичността с AEAD; заявката има срок (5 мин, skew 60 с); сесията е еднократна; получените ключове се проверяват за консистентност без извеждане на публичен ключ. QR трябва да се предава по неподменяем канал (сканиране отблизо).
- **Fan-out:** получател = всички негови устройства + останалите устройства на подателя (без текущото). Липсващ списък с устройства е грешка (`DeviceListUnavailable`), не празен план. `registrationId` разпознава пререгистрирано устройство → сесията е `STALE_SESSION`. Грешка на едно устройство не прекъсва останалите.
- **X3DH + Double Ratchet:** DH1–DH4 по Signal, `SK = HKDF(0xFF*32 || DH...)` с контекст, вързващ suite, идентичните ключове, EK и prekeys. Initiator проверява bundle (§6.2); отговарящата страна проверява подпис на инициатора (вързан към НЕЙНОТО устройство), trust, и чак след успешен AEAD консумира one-time prekey и записва идентичността.
- **Първо съобщение:** докато инициаторът не получи отговор, всяко съобщение е `PreKeyMessage`; повторно доставено първо съобщение се разпознава по X3DH ефемерния ключ и минава по обикновения път.
- **Сесии:** `SessionRecord` = текуща + ограничен архив (`maxArchivedSessions`). При дешифриране се пробват всички; успешната става текуща (така се решават едновременно инициирани сесии и закъснели съобщения след повторно установяване).
- **Commit ред (дешифриране):** пропуснати ключове в кеша -> запис на сесията -> консумиране на one-time prekey -> запис на идентичността; всяка стъпка е идемпотентна. Стореве за сесии и кеш са отделни интерфейси, затова не са една транзакция (виж Milestone 5).
- **Известно свойство на X3DH:** без one-time prekey първото съобщение може да бъде преиграно от нападател, докато signed prekey-ят съществува (след съобщение по обикновения път replay се хваща от броячите).
- **Сторидж:** всичко стои върху `BlobStore` (транзакционен key-value). Логиката (формат, шифроване, изселване, атомарност) се тества без SQL върху `InMemoryBlobStore`; SQLDelight модулът е тънък адаптер. Стойностите са шифровани с `AeadAtRestProtector`: за всеки blob нова случайна сол -> HKDF -> отделен ключ и nonce; AAD вързва blob-а към "таблица|ключ" (не може да се размени между редове). Главният ключ идва от приложението (Android Keystore, Keychain, ...).
- **Атомарност:** `PersistentSessionStore.commit` записва сесията и промените в кеша на пропуснатите ключове в една транзакция; `ProtocolEngine` го ползва автоматично, когато сесийният стор е `TransactionalSessionStore`. Кеш с TTL по стенен часовник и изселване на най-старите; пропуснатите ключове на изтрита сесия се чистят.
- **Ограничения на сторидж слоя:** (1) не се засича връщане на ЦЯЛАТА база към по-стар валиден snapshot; (2) JVM/JCA не позволява надеждно зануляване на ключове в паметта; (3) SQLDelight транзакциите са блокиращи — вика се от IO диспечер; (4) за файлови бази още не са настроени SQLite pragma-и (WAL, synchronous) — виж Milestone 6.
- **Nonce:** извлича се детерминирано от еднократния message key => уникален по конструкция.

## Roadmap

1. **(готово)** Скелет, `:crypto-core`, JVM провайдър, `RatchetChain`, кеш, lock manager, тестове.
2. **(готово)** Wire формат (`WirePacket`, `BinaryWriter`/`BinaryReader`), `AadBuilder`, `MessageCipher`.
3. **(готово)** `IdentityKeyPair`, `IdentityKeyStore`, `PreKeyStore`, `PreKeyBundle` (подпис + валидация §6.1–6.2), safety numbers.
3a. **(готово)** Device linking (provisioning), списък на устройства (`DeviceDirectory`, `DeviceListReconciler`) и fan-out (`FanOutPlanner`, `FanOutExecutor`).
3b. **(готово)** Жизнен цикъл на prekeys: `PreKeyManager` (ротация на signed prekey, срок на задържане, попълване на one-time prekeys по брой от сървъра, монотонни ID-та), `ProtocolEngine.resetSession`, `ProtocolEngine.acceptIdentityChange`.
4. **(готово)** X3DH (`PreKeyMessage`, инициатор и отговаряща страна), пълен Double Ratchet (`SessionState`, DH ratchet стъпка), `SessionStore`, `ProtocolEngine` — край до край, с разбъркани/загубени/подправени съобщения.
5. **(готово)** Постоянен сторидж: версиониран двоичен формат (`StateCodec`), шифроване в покой (`AeadAtRestProtector`), `BlobStore` с транзакции, `PersistentState` (сесии + пропуснати ключове в ЕДНА транзакция, prekeys, идентичности, устройства), SQLDelight модул.
6. Sender keys + epochs (групи); media/attachment ключове.
7. **(частично)** Платформи: Kotlin/Wasm за браузърния клиент (`:crypto-provider-wasm`, `:storage-indexeddb`, wasm таргет на `:crypto-core`/`:protocol-core`) — виж раздела "Платформи". Клиентът е Kotlin, затова JS/TS фасада НЕ е нужна (ползва се директно Kotlin API). Общият тест на engine-а (`CrossPlatformEngineTest`) върви и на JVM, и на Wasm. Остава: пренасяне на останалите jvmTest тестове в общ код, Android и native таргети.
8. Тест вектори, fuzzing на парсера, property-based тестове, външен криптографски одит преди продукционна употреба.

## Платформи: JVM (backend) и Kotlin/Wasm (браузър)

| Къде | Какво се ползва |
|---|---|
| Backend (Java/JVM) | `:backend-java` (Java-приятен API върху `:protocol-core` + `:crypto-provider-jvm`). Сървърът не държи ключове и не дешифрира: отхвърля невалидни bundles/пакети и сглобява bundles за изтегляне. Пълният engine на JVM (`:storage-sqldelight`) е само за ботове/сервизни акаунти — не е нужен за обикновен сървър. |
| Клиент (Kotlin/Wasm) | `:crypto-core`, `:protocol-core` (wasmJs таргет), `:crypto-provider-wasm`, `:storage-indexeddb`; `ProtocolEngine` се ползва директно от Kotlin. |
| WebRTC (Rust) | Не ползва тази библиотека: медията се шифрова от клиентите, а сървърът (SFU) само препраща кадри. Ключовете за медия ще се разпространяват през двустранните сесии (етап 'групи/медия'); Rust страната ще трябва най-много да чете публичния хедър на кадъра за маршрутизиране. |

**Решения и причини**
- **Един cipher suite между платформите: suiteId 2 (ChaCha20-Poly1305).** libsodium в WASM няма AES-GCM; JVM по подразбиране ползва suite 1 (AES). Клиент и backend трябва да са на един и същ suite (`JvmCryptoSuite.create(AeadKind.CHACHA20_POLY1305)` от JVM страна) — иначе пакетите се отхвърлят с ясна грешка, защото suiteId е вързан в AAD и подписите.
- **Синхронни интерфейси, асинхронна инициализация.** libsodium.js е синхронен СЛЕД `await ready`, затова интерфейсите на примитивите остават синхронни; `SodiumCryptoSuite.create()` е `suspend` и се вика веднъж при старт. (WebCrypto не е избран: той е само асинхронен, а нашите интерфейси са синхронни.)
- **Сторидж в браузъра:** IndexedDB е само асинхронен, затова `CachingBlobStore` държи състоянието в паметта и записва всяка транзакция като ЕДИН атомарен IndexedDB commit; при провал паметта не се променя. Тази логика се тества на JVM и Node с `FakeBlobBackend`.
- **Един писател:** `IndexedDbBlobBackend.open` взема изключителен Web Lock; втори таб получава `StorageError`. Без това два таба биха разминали ratchet състоянието и биха преизползвали ключове.
- **Кросплатформена проверка:** `CryptoConformance` се изпълнява от JVM и от Wasm провайдъра — ако минават и двата, платформите са бит по бит съвместими (Ed25519 е детерминиран; HKDF рамката е проверена срещу независим Python код).

**Ограничения и неща за внимание**
- Kotlin/Wasm е Beta (официалната страница за стабилност); API и tooling може да се променят.
- В WASM паметта и JS буферите не може да се гарантира зануляване на тайните (ограничение на платформата, както JCA на JVM).
- Тежката криптография върви в главната нишка; за продукция препоръчително целият engine да се хоства във Web Worker (API-то е `suspend`, така че преместването не променя контракта).
- **Главен ключ за защита в покой в браузъра е отворен въпрос:** `AeadAtRestProtector` иска 32-байтов ключ от приложението. Варианти: ключ от парола (Argon2 през libsodium `crypto_pwhash`), WebAuthn PRF, ключ, доставен от сървъра след вход. Само пазене на суров ключ в IndexedDB защитава слабо (същият origin).
- Режими на build: `-Pe2ee.wasm=false` изключва wasm таргетите и браузърните модули (напр. на CI без Node).
- `:storage-indexeddb` НЕ е тестван в Node (няма IndexedDB/Web Locks) — изисква браузърен тест.

### Java backend (`:backend-java`)
```java
BundleVerifier verifier = new BundleVerifier();               // разрешени suite 1 и 2
VerifiedBundle v = verifier.verifyUpload(
    bundleBytes, authUserId, authDeviceId, System.currentTimeMillis(),
    pinnedIdentitySigningKey, pinnedIdentityDhKey);          // закачената идентичност на акаунта (по желание, може null)

byte[] forFetcher = BundleAssembler.withOneTimePreKey(storedBundleBytes, otpId, otpPublicKey);
PacketInfo info = PacketInspector.inspect(payloadBytes);      // само метаданни; хвърля ProtocolError при боклук
LinkingValidator.checkLinkingRequest(requestBytes);
```
- `verifyUpload` проверява: версия, разрешен suite, адрес = автентикирания потребител/устройство, възраст на signed prekey, валидност на ключовете и подпис; с закачени ключове отхвърля чужда идентичност (`UntrustedIdentity`).
- Всички методи хвърлят подтипове на `ProtocolError` (проверени изключения в Java). Класовете са thread-safe (без споделено състояние).
- Препоръка за сървъра: на акаунт закачай идентичния ключ при първата регистрация и подавай закачените ключове при всяко следващо качване.

## Сравнение с Signal libsignal

Съпоставката е с upstream [`signalapp/libsignal`](https://github.com/signalapp/libsignal/tree/b248c7c0fff748b3a105cdd224e9205144996b6c), проверен на 03.12.2026. Това са две отделни реализации, а не взаимозаменяеми библиотеки.

| Област | Този проект | `signalapp/libsignal` |
|---|---|---|
| Цел и обхват | Kotlin Multiplatform библиотека за собствен E2EE протокол; фокус върху 1:1 сесии, устройства и storage за приложение. | Rust реализацията и Java, Swift и TypeScript обвивки, използвани от официалните Signal приложения и сървъри. [README на libsignal](https://github.com/signalapp/libsignal/blob/b248c7c0fff748b3a105cdd224e9205144996b6c/README.md) изрично казва, че употребата извън Signal не се поддържа. |
| Криптография и протокол | X3DH + Double Ratchet, с отделни Ed25519 signing и X25519 DH идентични ключове. Използва собствени KDF контексти, cipher-suite IDs и wire формати ([`X3dh.kt`](./protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/X3dh.kt), [`Identity.kt`](./protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/Identity.kt), [`WirePacket.kt`](./protocol-core/src/commonMain/kotlin/dev/starken/e2ee/protocol/WirePacket.kt)). | Има собствени типове, handshake-и, message формати и state serialization. В проверения upstream `main` има и [PQXDH с ML-KEM](https://github.com/signalapp/libsignal/blob/b248c7c0fff748b3a105cdd224e9205144996b6c/rust/protocol/src/pqxdh.rs), [Triple Ratchet/SPQR](https://github.com/signalapp/libsignal/blob/b248c7c0fff748b3a105cdd224e9205144996b6c/rust/protocol/src/triple_ratchet.rs) и [групови sender keys](https://github.com/signalapp/libsignal/blob/b248c7c0fff748b3a105cdd224e9205144996b6c/rust/protocol/src/group_cipher.rs). |
| Съвместимост | Не е wire-съвместим с Signal и не може да общува с официалните Signal клиенти. Съвпадението при X3DH/Double Ratchet означава сходен подход, не идентични формати или ключове. Safety number-ът е отделно реализиран съвместимо. | Използва протоколните формати и API-та на Signal; API и вътрешни bridge слоеве могат да се променят. |
| Платформи и storage | JVM и Kotlin/Wasm; включва SQLite и IndexedDB адаптери. Android/native таргетите и браузърният runtime тест на IndexedDB остават работа. | Rust ядро с Java, Swift и TypeScript/native интеграции; приложението интегрира libsignal със собственото си съхранение чрез предоставените store интерфейси. |
| Зрялост | Build-ът и тестовете минават, включително с warnings-as-errors. Това проверява имплементацията спрямо наличните тестове, но не е криптографски одит. Fuzz/property тестовете и външният одит още липсват. | Значително по-голям и дългогодишно използван проект със собствени тестови и release процеси; външната употреба все пак не се поддържа официално. |

**Избор:** ако изискването е съвместимост със Signal — използвай официалния libsignal, след като оцениш поддръжката и лиценза. Ако целта е собствен E2EE протокол в Kotlin приложение, тази библиотека предлага по-пряка Kotlin интеграция и готови storage адаптери, но протоколът остава отделен и преди продукционна употреба изисква липсващите тестове и независим криптографски одит.

**Лиценз:** този проект е Apache 2.0 ([`LICENSE`](./LICENSE)); libsignal е AGPL-3.0 ([лицензът на libsignal](https://github.com/signalapp/libsignal/blob/b248c7c0fff748b3a105cdd224e9205144996b6c/LICENSE)). Преди включване на libsignal в разпространяван продукт направи лицензионна проверка.

## Статус и отворени решения

**Реализирано (локално проверено с `./gradlew build --no-parallel` и `./gradlew build -Pe2ee.werror=true --no-parallel`):** примитиви и две
провайдър-реализации (JCA, libsodium/Wasm) с общи known-answer тестове; wire формати; подписани prekey bundles и валидация;
X3DH + Double Ratchet; сесии с архив; постоянен шифрован сторидж (SQLite, IndexedDB); много устройства (свързване, списък,
fan-out); жизнен цикъл на prekeys; Java API за backend; общи тестове на engine-а за JVM и Wasm.

**Чака ТВОЕ решение (променя формати на диска/по wire-а — по-евтино е сега):**
1. XEdDSA (един идентичен ключ, истинска съвместимост на safety number със Signal) срещу сегашните два ключа.
2. Споделен идентичен ключ между устройствата (модел на Signal) срещу ключ на устройство, заверен от акаунтен ключ.
3. Главен ключ за защита в покой в браузъра (парола+Argon2 / WebAuthn PRF / ключ от сървъра).

**Остава като работа:** групови съобщения (sender keys, epochs) и ключове за медия; fuzzing на парсерите и property-based
тестове; официални тест вектори (Wycheproof); външен криптографски одит (задължителен преди реални потребители);
Android и native таргети; браузърен тест на IndexedDB; пренасяне на останалите jvmTest тестове в общ код;
CI и публикуване; блокираща/`CompletableFuture` обвивка на engine-а за Java ботове (само ако потрябва).
