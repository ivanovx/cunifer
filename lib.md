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

## Отворени

### ML-KEM и PQXDH-style установяване на сесия

- **Липса:** Библиотеката има класически X3DH-style протокол и класически
  Double Ratchet, но няма ML-KEM интерфейс/провайдър или PQXDH-style handshake.
- **Необходимо:** Поддържан стандартизиран ML-KEM за Kotlin/Wasm, документиран
  и прегледан transcript/KDF, версиониран wire формат и общи known-answer и
  протоколни тестове. Да не се пише собствена ML-KEM примитивна реализация.
- **Напредък:** Добавени са общият ML-KEM-768 API, JVM/Wasm провайдърите,
  V2 хибридно X3DH+ML-KEM установяване, подписани еднократни KEM prekey-и,
  защитено съхранение и backend bundle validation/assembly.
- **Проверка:** FIPS 203 key-generation KAT и общ детерминистичен ML-KEM
  interoperability vector; protocol handshake, tampering и prekey lifecycle
  тестове минават на JVM и Wasm/Node.
- **Остава:** Независим криптографски преглед преди production употреба.
- **Източници:** [Cryptography](docs/cryptography.md),
  [Protocol core](docs/protocol-core.md), [план на клиента](../../../.github/specs/web-client/plan.md).

### Затваряне на IndexedDB store

- **Състояние:** Завършено. `openBrowserBlobStore()` връща `BrowserBlobStore` с
  suspending `close()`. Затварянето изчаква активните транзакции преди да освободи
  Web Lock-а; cleanup при отмяна и грешка при отваряне също освобождава ресурси.
- **Източници:** [IndexedDbBlobBackend.kt](storage-indexeddb/src/wasmJsMain/kotlin/dev/starken/e2ee/storage/idb/IndexedDbBlobBackend.kt),
  [Build and testing](docs/build-and-testing.md).

### Браузърни тестове за IndexedDB и Web Locks

- **Състояние:** Добавени браузърни runtime тестове за запис/повторно отваряне,
  rollback на неуспешна транзакция, блокиране на втори писател и освобождаване на
  заключването при затваряне. Пускат се с
  `.\gradlew.bat :storage-indexeddb:wasmJsBrowserTest -Pe2ee.wasm.browserTests=true`.
- **Източници:** [Build and testing](docs/build-and-testing.md),
  [Persistence](docs/persistence.md).

### Независима проверка и fuzzing

- **Липса на проверка:** Съществуващите тестове не са независим криптографски
  одит; parser fuzzing не е част от текущата проверка.
- **Необходимо:** Независим преглед на протокола и имплементацията и fuzz тестове
  за публичните декодери преди production употреба.
- **Източници:** [Build and testing](docs/build-and-testing.md),
  [Cryptography](docs/cryptography.md).

## Граници, които не са дефекти на библиотеката

- Клиентът трябва да осигури защитено създаване, съхранение и възстановяване на
  главния ключ за локалното състояние; библиотеката приема предоставен ключ.
- Java услугата трябва да реализира автентикация, API и атомично съхранение и
  консумиране на публичните еднократни prekeys. `backend-java` предоставя
  валидатори и bundle assembly помощници, а не готова услуга.
- Android, iOS и desktop интеграцията са извън текущия обхват.
