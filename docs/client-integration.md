# Client Integration

This guide shows how an application composes the library's protocol engine with its chosen provider and persistence adapter. Account authentication, network APIs, user prompts, master-key management, retries, and message delivery remain application responsibilities.

## Initialize a JVM client

The following is a composition sketch; place it in an application-owned suspend initialization path and supply secure identity/master-key handling.

```kotlin
val suite = JvmCryptoSuite.create(AeadKind.CHACHA20_POLY1305)
val blobs = SqliteBlobStores.file(databasePath)
val protector = AeadAtRestProtector(suite, masterKey)

val identities = PersistentIdentityKeyStore.open(
    blobs = blobs,
    protector = protector,
    localAddress = PeerAddress(userId, deviceId),
    newRegistrationId = registrationId,
    newIdentity = { IdentityKeyPair.generate(suite) },
)
val state = PersistentState(blobs, protector, nowMillis = ::currentTimeMillis)

val engine = ProtocolEngine(
    suite,
    identities,
    state.preKeys,
    state.sessions,
    state.skippedKeys,
    ::currentTimeMillis,
)
val preKeyManager = PreKeyManager(suite, identities, state.preKeys, nowMillis = ::currentTimeMillis)
val fanOutPlanner = FanOutPlanner(identities, state.devices, state.sessions)
```

Use suite 2 (`AeadKind.CHACHA20_POLY1305`) when communicating with the default Wasm provider. `JvmCryptoSuite.create()` without an argument selects suite 1 (AES-256-GCM). See [Cryptography](cryptography.md#suite-selection-and-interoperability).

For browser applications, initialize `SodiumCryptoSuite.create()` once, then use `openBrowserBlobStore(name)` and the same protocol composition. Keep the returned `BrowserBlobStore` open for the lifetime of the client and call its suspending `close()` during logout or shutdown; this waits for active transactions and releases the Web Lock. The default browser factory requires a Web Lock and fails rather than sharing a writer across tabs.

## Publish and maintain prekeys

On initial setup and periodically, query the server for the authoritative remaining classical one-time-prekey count and call `PreKeyManager.maintain(count)`. To publish post-quantum prekeys, also pass the server's one-time ML-KEM count. The method stores newly generated private keys locally before returning public upload material.

```kotlin
val maintenance = preKeyManager.maintain(
    api.remainingOneTimePreKeyCount(),
    api.remainingOneTimeMlKemPreKeyCount(),
)
maintenance.signedPreKeyBundle?.let(api::uploadSignedPreKeyBundle)
if (maintenance.newOneTimePreKeys.isNotEmpty()) {
    api.uploadOneTimePreKeys(maintenance.newOneTimePreKeys)
}
if (maintenance.newOneTimeMlKemPreKeys.isNotEmpty()) {
    api.uploadOneTimeMlKemPreKeys(maintenance.newOneTimeMlKemPreKeys)
}
```

The host validates each uploaded KEM prekey, then assembles a V2 fetch bundle with `BundleAssembler.withOneTimeMlKemPreKey`; it may add a classical one-time prekey afterward. A fetched V2 bundle chooses the hybrid handshake and does not fall back silently to V1. If a signed prekey was not rotated but the server needs the current bundle re-published, use `currentSignedPreKeyBundle()`. The application must make uploads idempotent and refresh both server counts before retrying; the library does not make network calls.

## Establish sessions and send to devices

Obtain the recipient's device list and bundles through the application service. Reconcile fresh device data before planning fan-out. For every planned address without a current session, fetch and decode a bundle, then call `establishSession`.

```kotlin
DeviceListReconciler(state.devices, state.sessions).reconcile(recipientUserId, freshDevices)
val plan = fanOutPlanner.plan(recipientUserId)

for (target in plan.needingSession) {
    val bundle = PreKeyBundle.decode(api.fetchBundle(target.address))
    engine.establishSession(target.address, bundle)
}

val encrypted = FanOutExecutor().execute(plan.addresses) { address ->
    engine.encrypt(address, plaintext, appContext)
}
api.sendPackets(encrypted.successes)
// encrypted.failures maps each failed device address to its ProtocolError.
```

`FanOutPlanner` includes the recipient's devices and, by default, the sender's other devices for self-sync. An unknown device list is an error, not an empty recipient list. `FanOutExecutor` bounds concurrency at eight by default; per-target `ProtocolError` values are returned in `failures`, while unrelated exceptions propagate.

## Receive messages

Pass the transport-validated sender address, encoded packet, and the same application context used for encryption:

```kotlin
val plaintext = engine.decrypt(senderAddress, packetBytes, appContext)
```

The engine handles both ordinary `WirePacket` messages and initial `PreKeyMessage` messages. Only deliver plaintext to application code after `decrypt` returns successfully. Treat protocol errors as failed input and do not silently retry with altered identity or context.

## Identity changes and user confirmation

When a bundle presents a changed remote identity, `establishSession` raises `ProtocolError.UntrustedIdentity`. Present the change through the application's trusted UI flow. After explicit user approval, call `acceptIdentityChange(userId, newIdentity, affectedDevices)`; this resets those device sessions and records the new trusted identity. Never auto-accept changed identity keys.

The project also provides `SafetyNumberGenerator`; it uses the X25519 identity key and stable account identifiers. The application's identifier normalization must match the product's identity model.

## Link a new device

The new device creates a `LinkingSession` and transfers its encoded request through an authenticated, non-substitutable pairing channel such as an in-person QR scan. The primary device validates and authorizes the request, then the new device authenticates the returned envelope.

```kotlin
// New device
val linking = DeviceLinkInitiator(suite).start(nowMillis())
showPairingCode(linking.request.encode())

// Primary device, after scanning the request
val envelope = DeviceLinkAuthorizer(suite).authorize(
    request = LinkingRequest.decode(scannedBytes),
    primaryIdentity = identities.getLocalIdentity(),
    primaryAddress = identities.getLocalAddress(),
    newDeviceId = assignedDeviceId,
    nowMillis = nowMillis(),
)
api.sendProvisioningEnvelope(envelope.encode())

// New device, after receiving the relayed envelope
val provisioned = linking.accept(ProvisioningEnvelope.decode(envelopeBytes))
```

The relay sees the opaque request/envelope bytes but does not learn the identity private keys. The application must authenticate the pairing channel, assign device IDs, and persist the provisioned identity using `PersistentIdentityKeyStore.open`.

## Error, lifecycle, and security responsibilities

- Keep the identity store, master key, provider, and persistent store lifecycle aligned; close `IdentityKeyPair`/identity-store objects when no longer needed.
- Handle `ProtocolError` explicitly. Do not log plaintext, key material, ciphertext, or raw protocol packets.
- Supply wall-clock milliseconds for expiry and TTL checks; protect against device clock manipulation where the product requires it.
- Keep network sender authentication and packet delivery separate from protocol decryption.
- Provide durable backups and recovery policy for the encrypted store and master key. The library cannot recover state if either is lost.
- `:backend-java` helpers only inspect/validate server-visible bytes; they do not provide the service endpoints used in these examples.

For Java server-side validation, see [Java backend](backend-java.md). For record persistence and browser constraints, see [Persistence](persistence.md).
