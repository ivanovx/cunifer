# Protocol Core

`:protocol-core` contains the pairwise E2EE API and protocol state machine. Its public types remain in `dev.starken.e2ee.protocol`; internal X3DH and ratchet services are in dedicated domain packages.

## Public surface and class model

`ProtocolEngine` is the main application-facing facade. Its core operations are `establishSession`, `encrypt`, `decrypt`, `encryptForOutbox`, `decryptToInbox`, `resetSession`, `acceptIdentityChange`, and `hasSession`. The engine delegates crypto operations to the injected `CryptoSuite` and state operations to store interfaces.

<!-- mermaid-checked: all class identifiers are unique and relationships use valid Mermaid classDiagram syntax -->
```mermaid
classDiagram
    class ProtocolEngine
    class X3dh
    class SessionRatchetService
    class PreKeyBundleValidator
    class PreKeyBundleVerifier
    class MessageCipher
    class CryptoSuite
    class IdentityKeyStore
    class PreKeyStore
    class SessionStore
    class TransactionalSessionStore
    class TransactionalDeliverySessionStore
    class SkippedKeyCache
    class SessionRecord
    class SessionState
    class RatchetChain
    class PendingPreKey
    class PreKeyBundle
    class PreKeyMessage
    class WirePacket
    class PairwiseContext

    ProtocolEngine --> X3dh : creates initial secret
    ProtocolEngine --> SessionRatchetService : delegates ratchet work
    ProtocolEngine --> PreKeyBundleValidator : validates remote bundle
    ProtocolEngine --> IdentityKeyStore : loads and records identity
    ProtocolEngine --> PreKeyStore : reads and consumes prekeys
    ProtocolEngine --> SessionStore : saves session records
    SessionRatchetService --> SkippedKeyCache : reads skipped keys
    SessionRatchetService --> MessageCipher : encrypts and authenticates
    SessionRatchetService --> CryptoSuite : performs DH
    PreKeyBundleValidator --> PreKeyBundleVerifier : checks bundle
    PreKeyBundleVerifier --> CryptoSuite : verifies keys and signature
    SessionRecord *-- SessionState : current and archived
    SessionState *-- RatchetChain : send and receive chains
    SessionState --> PendingPreKey : first-message metadata
    PreKeyBundle --> PreKeyMessage : contributes handshake inputs
    PreKeyMessage *-- WirePacket : contains first encrypted packet
    MessageCipher --> PairwiseContext : constructs authenticated context
    SessionStore <|.. TransactionalSessionStore
    TransactionalSessionStore <|.. TransactionalDeliverySessionStore
```

`SessionRatchetService`, `X3dh`, and the `SkippedEntry`/`ConsumedKey`/`SessionOutcome` transfer models are internal. Public store interfaces and models retain their existing FQCNs for compatibility.

## Session establishment and first message

1. The initiating application obtains a signed `PreKeyBundle` from its own service. A V1 bundle uses classical X3DH; a V2 bundle includes a signed one-time ML-KEM-768 prekey and selects the hybrid handshake without silent downgrade.
2. `PreKeyBundleValidator` checks version, suite, expected device address, signed-prekey age and clock skew, DH public keys, signature, and identity trust.
3. `ProtocolEngine.establishSession` derives the X3DH secret for V1 or mixes X3DH and ML-KEM secrets through the V2 transcript KDF, initializes the initiator's ratchet state, and persists the new session. Any existing session is archived up to `ProtocolLimits.maxArchivedSessions`.
4. While `PendingPreKey` remains set, outbound encrypted payloads are wrapped in a signed `PreKeyMessage`. The ratchet state is saved before packet bytes are returned.
5. The responder validates the prekey message signature and trust, loads its signed and optional one-time prekeys, derives the V1 or V2 secret, and attempts to authenticate/decrypt the inner `WirePacket`.
6. Only after successful AEAD authentication does the responder commit session state and skipped keys, atomically consume the classical and/or ML-KEM one-time prekeys, and record a new trusted identity.
7. Receiving a reply clears the initiator's pending-prekey metadata; later packets use the ordinary `WirePacket` form.

<!-- mermaid-checked: every participant uses `participant Id as "Label"`, no \n in aliases/messages/notes, every alt/opt/loop closed by end, no `:` inside any alias -->
```mermaid
sequenceDiagram
    participant AppA as "Initiator application"
    participant EngineA as "ProtocolEngine A"
    participant Relay as "Application relay"
    participant EngineB as "ProtocolEngine B"
    participant StoreB as "Responder stores"
    participant CryptoB as "Responder CryptoSuite"

    AppA->>Relay: Request recipient prekey bundle
    Relay-->>AppA: Signed bundle and optional one-time prekey
    AppA->>EngineA: establishSession with bundle
    EngineA->>EngineA: Validate address signature age keys and trust
    alt Bundle rejected or identity untrusted
        EngineA-->>AppA: Return typed ProtocolError
    else Bundle accepted
        EngineA->>EngineA: Derive X3DH secret and initialize session
        EngineA->>EngineA: Persist session with pending prekey metadata
        AppA->>EngineA: Encrypt first payload
        EngineA->>EngineA: Ratchet encrypt and sign PreKeyMessage
        EngineA->>EngineA: Persist advanced state before returning bytes
        EngineA-->>AppA: Return encoded PreKeyMessage
        AppA->>Relay: Send opaque packet
        Relay->>EngineB: Deliver packet with transport sender address
        EngineB->>EngineB: Decode packet and verify sender signature
        EngineB->>StoreB: Evaluate identity trust and load prekeys
        EngineB->>CryptoB: Derive responder X3DH secret
        EngineB->>EngineB: Ratchet decrypt inner WirePacket
        alt AEAD authentication fails
            EngineB-->>Relay: Return error without state commit
        else AEAD authentication succeeds
            EngineB->>StoreB: Atomically commit session skipped keys prekey consumption and identity
            EngineB-->>Relay: Return plaintext to application
        end
    end
```

The relay is an application-owned boundary in this diagram; it is not implemented by this repository. Initial prekey-message acceptance requires `TransactionalInboundSessionStore`; the persistent implementation requires its identity, session, skipped-key, and prekey adapters to share one `BlobStore`. Unsupported persistent adapters fail with `ProtocolError.AtomicStorageRequired`. The in-memory adapter combination is volatile and intended for tests/development.

## Durable message delivery

`encryptForOutbox(peer, messageId, plaintext, appContext)` and `decryptToInbox(from, messageId, packet, appContext)` commit protocol state and the corresponding ciphertext/plaintext together through `TransactionalDeliverySessionStore`. The ID is scoped to the peer and must be 1-256 UTF-8 bytes. The request digest binds both payload and application context. A retry with the same ID and digest returns the pending stored payload without advancing the ratchet; a changed request raises `DeliveryIdConflict`. After acknowledgement, the payload is removed but the tombstone remains until explicitly forgotten, and a retry raises `DeliveryAlreadyAcknowledged`. `loadOutgoing` and `loadIncoming` recover pending deliveries by ID. The application remains responsible for network transport, server acceptance, durable handling of returned plaintext, and per-device fan-out acknowledgements.

The initial prekey delivery path stores the inbox plaintext in the same transaction as the session, skipped keys, one-time prekey consumption, and trusted identity. `PersistentSessionStore` encrypts inbox/outbox payloads and tombstones at rest; delivery payloads are bounded by `ProtocolLimits.maxPacketBytes + 4 KiB` to allow packet framing overhead. The legacy `encrypt` and `decrypt` methods retain their original return behavior and are not coordinated with application-owned delivery state.

## Message ratchet and authentication behavior

`encrypt` serializes operations per peer with `SessionLockManager`, derives a one-time message seed from the sending chain, constructs the packet header and pairwise AAD, encrypts, and persists the advanced state before returning bytes.

`decrypt` first applies bounded packet decoding, then locks the peer session. It tries the current session and archived sessions. The ratchet works on a copy; a skipped-key hit is authenticated before the cache entry is removed. With a normal chain advance, the engine derives the candidate key and skipped keys, authenticates the packet, then commits the candidate state. Authentication or validation failure does not release plaintext or commit the candidate state.

<!-- mermaid-checked: every participant uses `participant Id as "Label"`, no \n in aliases/messages/notes, every alt/opt/loop closed by end, no `:` inside any alias -->
```mermaid
sequenceDiagram
    participant App as "Receiving application"
    participant Engine as "ProtocolEngine"
    participant Lock as "Per peer lock"
    participant Cache as "Skipped key cache"
    participant Ratchet as "Session ratchet"
    participant Store as "Session store"
    participant Cipher as "MessageCipher"

    App->>Engine: decrypt sender packet and app context
    Engine->>Engine: Decode packet and check version and suite
    Engine->>Lock: Acquire sender session lock
    Engine->>Store: Load current and archived sessions
    Engine->>Cache: Look up key for packet ratchet key and counter
    alt Skipped key exists
        Engine->>Cipher: Authenticate packet with cached seed
        alt Authentication fails
            Cipher-->>Engine: Raise authentication error
            Engine-->>App: Return error and keep cache entry
        else Authentication succeeds
            Engine->>Cache: Remove consumed skipped key
            Engine-->>App: Return plaintext
        end
    else No skipped key
        Engine->>Ratchet: Work on candidate session copy
        Ratchet->>Cipher: Derive message key and authenticate
        alt Authentication fails
            Cipher-->>Ratchet: Raise authentication error
            Ratchet-->>Engine: Discard candidate state
            Engine-->>App: Return error without commit
        else Authentication succeeds
            Cipher-->>Ratchet: Return plaintext and candidate changes
            Engine->>Store: Commit state and skipped key changes
            Engine-->>App: Return plaintext
        end
    end
```

## Wire and handshake objects

| Type | Role |
|---|---|
| `PreKeyBundle` | Signed public identity and signed-prekey material; an optional one-time prekey can be attached for a fetch |
| `PreKeyMessage` | Initial-message envelope with the sender's public identity, ephemeral key, prekey identifiers, signature, and inner packet |
| `WirePacket` | Ordinary pairwise ratchet packet |
| `InboundPacket` | Parses the packet type and delegates to `PreKeyMessage` or `WirePacket` decoding |
| `PairwiseContext` / `AadBuilder` | Binds direction, peer addresses, identity DH keys, header, suite, version, and application context into AEAD AAD |
| `BinaryReader` / `BinaryWriter` | Strict big-endian and length-prefixed codecs used by wire and storage formats |

### Wire compatibility contract

`WirePacket` version 1 has a 43-byte authenticated header: version (1 byte), suite ID (1), packet type (1), ratchet public key (32), previous-chain counter (4), and message counter (4). The encoded packet then contains a 4-byte ciphertext length followed by ciphertext and AEAD tag. The nonce is not transmitted; message-key expansion derives it.

`PreKeyMessage` uses packet type 2 and contains a length-prefixed inner V1 `WirePacket`. Its V2 outer format carries the selected one-time ML-KEM prekey ID and 1,088-byte encapsulation ciphertext; the initiator's signature covers both. The V2 transcript KDF mixes the 32-byte X3DH result and 32-byte ML-KEM shared secret and binds the sender/recipient addresses and registration IDs, identity and DH keys, signed-prekey data, KEM key ID/public key/ciphertext, and suite under the V2 `pqxdh/shared-secret` domain. V1 bundles and packets retain their original encoding; the ordinary Double Ratchet packet remains V1 in this release. These custom formats are not Signal wire formats.

The V2 bundle retains the existing signed-prekey signature and adds a separate identity signature over the one-time ML-KEM key and its ID, bound to the device address, registration ID, and identity keys. A V2 bundle without a valid signed KEM prekey is rejected. ML-KEM decapsulation has implicit rejection, so ciphertext alteration is detected when the inner packet fails AEAD authentication; the one-time private key is not consumed before that authentication succeeds. The engine serializes use of a KEM key ID, and the built-in persistent store consumes the classical and ML-KEM keys in one transaction. Persistent session records are written as storage V2 and older V1 session records remain readable.

## Prekey maintenance

`PreKeyManager.maintain(serverOneTimePreKeyCount, serverOneTimeMlKemPreKeyCount)` rotates the signed prekey when due, removes retained signed prekeys past the retention period, and replenishes classical one-time prekeys. If the optional ML-KEM server count is supplied, it also replenishes signed one-time ML-KEM-768 prekeys. Generated private material is stored locally before upload material is returned to the caller; omitting the ML-KEM count leaves existing V1-only maintenance unchanged.

| Default policy | Value |
|---|---:|
| Signed-prekey rotation interval | 7 days |
| Signed-prekey retention | 30 days |
| One-time-prekey low watermark | 20 |
| One-time-prekey target server count | 100 |
| One-time ML-KEM prekeys | Same watermarks when ML-KEM count is supplied |
| Maximum generated batch | 1,000 |

The application is responsible for uploading the returned bundle and one-time public keys and for supplying the current server-side counts on subsequent calls. The service can use `BundleAssembler.withOneTimeMlKemPreKey` to attach an available signed KEM prekey to a V1 signed-prekey bundle, then optionally attach a classical one-time prekey. `currentSignedPreKeyBundle()` supports initial publication or re-publication.

## Device, trust, and fan-out features

### Device linking

`DeviceLinkInitiator.start()` creates a one-time ephemeral X25519 key pair and a `LinkingRequest` suitable for transfer by QR. `DeviceLinkAuthorizer.authorize()` on the primary device checks version, suite, request age, and clock skew, derives a shared secret, and encrypts the account identity into a `ProvisioningEnvelope`. The new device calls `LinkingSession.accept()` to authenticate/decrypt the envelope and verify identity-key consistency. The server may relay request and envelope bytes but does not learn the identity private keys.

The default request age is five minutes with one minute of clock skew. The request's encoded size is 58 bytes. The application must provide an authenticated, non-substitutable pairing channel and assign the new device ID.

<!-- mermaid-checked: every participant uses `participant Id as "Label"`, no \n in aliases/messages/notes, every alt/opt/loop closed by end, no `:` inside any alias -->
```mermaid
sequenceDiagram
    participant NewDevice as "New device"
    participant Primary as "Primary device"
    participant Relay as "Application relay"

    NewDevice->>NewDevice: Create ephemeral key and link request
    NewDevice->>Primary: Transfer request through verified QR pairing
    Primary->>Primary: Check request version suite and age
    Primary->>Primary: Derive shared key and encrypt identity payload
    Primary->>Relay: Submit opaque provisioning envelope
    Relay->>NewDevice: Relay envelope bytes
    NewDevice->>NewDevice: Authenticate envelope and verify identity consistency
    NewDevice->>NewDevice: Persist provisioned identity in application storage
```

### Device directory and fan-out

`DeviceListReconciler` validates a fresh device list (32 devices by default), deletes sessions for removed or re-registered devices, and persists the sorted list. `FanOutPlanner` constructs recipient and optional self-sync targets, marks each `READY`, `NEEDS_SESSION`, or `STALE_SESSION`, and treats an unavailable device list as an error. `FanOutExecutor` encrypts with bounded concurrency (8 by default), collects per-target `ProtocolError` failures, and propagates unrelated exceptions.

Identity trust is stored per user, while sessions and prekeys are device-scoped via `PeerAddress(userId, deviceId)`. A key change can be rejected by policy and later accepted explicitly with `acceptIdentityChange`, which resets sessions for the supplied devices before recording the new identity.

## Limits and errors

`ProtocolLimits.DEFAULT` bounds packet size (1 MiB), skipped messages per chain (1,000), total cached skipped keys (2,000), lock wait (5 seconds), skipped-key TTL (7 days), and archived sessions per peer (5). `ProtocolError` is a sealed hierarchy for trust, parsing, handshake, replay, authentication, storage, and timeout failures. Its messages are designed not to include keys, plaintext, nonces, or raw packets.

The repository does not implement group sender-key encryption, group session persistence, media encryption, or a full server. A group AAD encoder alone does not provide a group messaging protocol.
