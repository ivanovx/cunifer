# starken-e2ee

Signal-style E2EE ядро (X3DH + Double Ratchet + sender keys) на Kotlin Multiplatform.
Базирано на спецификациите `01-core-spec`, `02-inner-crypto`, `03-E2EE-protocol`.

## Стек (към 27.11.2026)

| Компонент | Версия |
|---|---|
| Kotlin | 2.4.21 |
| Gradle | 9.9.2 (препоръчан patch; 9.9.0/9.9.1 имат публикувани security fix-ове) |
| kotlinx-coroutines | 1.11.0 |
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
| `build-logic` | Convention plugin `e2ee.kmp-library` (explicit API, JVM 17, JUnit Platform). |

Native/FFI провайдър (`:crypto-native`) се добавя по-късно зад същите интерфейси.

## Дизайнерски решения

- **Commit след автентикация (spec §6.4):** `RatchetChain.advanceTo` работи върху копие и връща `ChainAdvance`; състоянието се записва само след успешен AEAD decrypt.
- **`SkippedKeyCache.get` + `remove` вместо `getAndRemove`:** иначе фалшифициран пакет може да изгори истински пропуснат ключ.
- **Domain separation:** всеки KDF/подпис минава през `DomainContext` с каноничен кодиран `info` (версия, purpose, дължини).
- **`suiteId`** в `CryptoSuite` е предвиден за обвързване в AAD (cipher suite downgrade protection).
- **Nonce:** извлича се детерминирано от еднократния message key => уникален по конструкция.

## Roadmap

1. **(готово)** Скелет, `:crypto-core`, JVM провайдър, `RatchetChain`, кеш, lock manager, тестове.
2. Wire формат (`WirePacket`, детерминиран бинарен енкодинг) + `AAD` билдър (версия, suiteId, адреси, counters).
3. Identity/PreKey модели, `PreKeyBundle` подпис/валидация (§6.1–6.2), safety numbers.
4. X3DH, пълен Double Ratchet (`SessionState`, DH ratchet стъпка, `ProtocolEngine`).
5. Store интерфейси (`suspend`) + атомарен commit на сесия + skipped keys; SQLDelight имплементация.
6. Sender keys + epochs (групи); media/attachment ключове.
7. Native провайдър (Rust/libsodium през C interop) и native таргети (linuxX64, macosArm64, iosArm64, androidTarget).
8. Тест вектори, fuzzing на парсера, property-based тестове, външен криптографски одит преди продукционна употреба.
