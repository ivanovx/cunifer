# Клиент (Kotlin/Wasm): как се връзва всичко

> Фрагментите са илюстративни: не са компилирани тук. `nowMillis()` е часовникът на приложението (стенен, в милисекунди),
> `api` е вашият слой към сървъра. Имената на типовете са от модулите в това хранилище.

## 1. Стартиране (веднъж)

```kotlin
val suite = SodiumCryptoSuite.create()                   // suspend; зарежда libsodium; suiteId = 2
val blobs = openBrowserBlobStore("e2ee-$userId")         // IndexedDB + кеш + Web Lock (един таб/прозорец)
val masterKey: SecretBytes = obtainMasterKey()           // ОТ ПРИЛОЖЕНИЕТО (парола/WebAuthn PRF/сървър) — виж README
val protector = AeadAtRestProtector(suite, masterKey)

val identities = PersistentIdentityKeyStore.open(
    blobs, protector, PeerAddress(userId, deviceId), registrationId,
) { IdentityKeyPair.generate(suite) }                    // първия път създава, после чете записаното
val state = PersistentState(blobs, protector) { nowMillis() }

val engine = ProtocolEngine(suite, identities, state.preKeys, state.sessions, state.skippedKeys, { nowMillis() })
val prekeys = PreKeyManager(suite, identities, state.preKeys) { nowMillis() }
val planner = FanOutPlanner(identities, state.devices, state.sessions)
```
Ако друг таб вече държи състоянието, `openBrowserBlobStore` хвърля `ProtocolError.StorageError` — покажи "отворено в друг прозорец".

## 2. Регистрация и поддръжка на prekeys (при старт и на няколко часа)

```kotlin
val serverCount = api.oneTimePreKeyCount()               // колко още има сървърът за това устройство
val m = prekeys.maintain(serverCount)
m.signedPreKeyBundle?.let { api.uploadBundle(it) }       // нов signed prekey (подписан bundle без one-time prekey)
if (m.newOneTimePreKeys.isNotEmpty()) api.uploadOneTimePreKeys(m.newOneTimePreKeys.map { it.id to it.publicKey })
// при първа регистрация или повторно качване: prekeys.currentSignedPreKeyBundle()
```

## 3. Изпращане към потребител (всички негови устройства + моите други)

```kotlin
val plan = planner.plan(recipientUserId)                 // DeviceListUnavailable, ако списъкът не е известен
for (target in plan.needingSession) {
    val bundle = PreKeyBundle.decode(api.fetchBundle(target.address))   // сървърът добавя one-time prekey
    engine.establishSession(target.address, bundle)      // валидира bundle и доверие; UntrustedIdentity при смяна на ключ
}
val result = FanOutExecutor().execute(plan.addresses) { engine.encrypt(it, plaintext) }
api.send(result.successes)                               // result.failures — повторен опит/съобщение за грешка
```

## 4. Получаване

```kotlin
val plaintext = engine.decrypt(fromAddress, packetBytes) // и обикновени, и първи (PreKeyMessage) съобщения
```
`ProtocolError` подтиповете са безопасни за логване (без ключове и съдържание).

## 5. Списък с устройства (при всяка промяна от сървъра)

```kotlin
DeviceListReconciler(state.devices, state.sessions).reconcile(userId, freshDevices)   // чисти сесии на премахнати/пререгистрирани
```

## 6. Свързване на ново устройство

Ново устройство:
```kotlin
val session = DeviceLinkInitiator(suite).start(nowMillis())
showQr(session.request.encode())                         // 58 байта
val provisioned = session.accept(ProvisioningEnvelope.decode(api.waitForEnvelope()))
// после: PersistentIdentityKeyStore.open(blobs, protector, provisioned.address, newRegistrationId) { provisioned.identity }
```
Основно устройство (след сканиране на QR):
```kotlin
val envelope = DeviceLinkAuthorizer(suite).authorize(LinkingRequest.decode(qrBytes), identity, myAddress, assignedDeviceId, nowMillis())
api.sendEnvelope(envelope.encode())
```
QR кодът трябва да стигне до основното устройство по канал, който нападателят не може да подмени (сканиране отблизо).

## 7. Смяна на идентичност на събеседник

```kotlin
try { engine.establishSession(address, bundle) } catch (e: ProtocolError.UntrustedIdentity) {
    val number = SafetyNumberGenerator(suite.sha512).generate(myStableId, myIdentity.dh.publicKey, theirStableId, theirDhKey)
    // покажи number.formatted(); при потвърждение от потребителя:
    engine.acceptIdentityChange(userId, newIdentityKeys, devicesOfThatUser)
}
```
Safety number се смята върху X25519 идентичния ключ (`IdentityPublicKeys.dhKey`) и стабилен идентификатор (E.164/ACI).

## 8. Ресет на повредена сесия
`engine.resetSession(peerAddress)`, после нов `establishSession`.

## Backend (Java)
Виж "Java backend" в README: `BundleVerifier`, `BundleAssembler`, `PacketInspector`, `LinkingValidator`.
