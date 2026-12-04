# Persistence and Data Architecture

The protocol's persistence layer is a transactional key-value store, not an ORM-backed relational domain model. Domain state is encoded as versioned byte records and stored behind `BlobStore`; platform adapters provide the durable backend.

## Database Configuration

| Module / adapter | Storage | Runtime | Transaction behavior |
|---|---|---|---|
| `InMemoryBlobStore` | Process memory | Common code | Serialized in-memory transaction; intended for tests and development |
| `:storage-sqldelight` | SQLite `kv(tbl, k, v)` table | JVM SQLite JDBC driver | SQLDelight transaction with serialized access |
| `:storage-indexeddb` | IndexedDB object store `kv` | Kotlin/Wasm browser runtime | One IndexedDB read-write transaction per commit |

The SQLite file factory applies WAL journaling and `synchronous=FULL`; a separate in-memory SQLite factory is provided for tests. The schema is created idempotently. There is no Flyway/Liquibase migration chain: the SQLDelight schema defines the single key-value table.

## Data Ownership per Module

| Module / class | Records owned | Codec / protection | Notes |
|---|---|---|---|
| `PersistentIdentityKeyStore` | Local identity, registration ID, remote user identities | `StateCodec` and `AtRestProtector` | Opened independently from `PersistentState`; trust records are keyed by user |
| `PersistentSessionStore` | Current and archived pairwise sessions, session index, durable inbox/outbox payloads and idempotency tombstones | `StateCodec` and versioned delivery codec; sensitive records encrypted at rest | Implements `TransactionalDeliverySessionStore` |
| `PersistentSkippedKeyCache` | Out-of-order message keys, expiry and eviction metadata | Message-key payload encrypted; expiry/sequence metadata kept in the row header | Shares `SkippedKeyTable` with session commits |
| `PersistentPreKeyStore` | Signed and one-time private prekeys; prekey ID counters | Prekey records encrypted; monotonically allocated IDs in `meta` | One-time keys are removed only after authenticated session establishment |
| `PersistentDeviceDirectory` | Device IDs and registration IDs by user | `StateCodec` and `AtRestProtector` | Contains directory metadata, not a remote network client |
| `SqlDelightBlobStore` | Generic `(table, key, value)` entries | Stores opaque bytes | Does not interpret protocol records |
| `IndexedDbBlobBackend` | Generic `(table/key, Uint8Array)` entries | Stores opaque bytes | Acquires an exclusive Web Lock by default |

## Entity Model

There are no JPA, Hibernate, or SQLDelight domain entities. The runtime model is key/value records. The following diagram represents logical namespaces, not separate SQL tables; SQLite stores all namespaces in one physical `kv` table.

<!-- mermaid-checked: no \n, no em-dash/en-dash, no {} in labels, subgraphs are id["label"], arrows are -->|"label"|, all subgraphs closed by end, ids unique -->
```mermaid
flowchart LR
    State["PersistentState facade"]
    IdentityStore["PersistentIdentityKeyStore"]
    Sessions["sessions namespace"]
    SessionIndex["session_index namespace"]
    Skipped["skipped namespace"]
    Signed["signed_prekeys namespace"]
    OneTime["onetime_prekeys namespace"]
    Identity["identity namespace"]
    RemoteIdentity["remote_identities namespace"]
    Devices["devices namespace"]
    Inbox["protocol_inbox namespace"]
    Outbox["protocol_outbox namespace"]
    Meta["meta namespace"]
    BlobStoreNode["BlobStore transaction"]
    Protector["AtRestProtector"]

    State -->|"exposes"| Sessions
    State -->|"exposes"| SessionIndex
    State -->|"exposes"| Skipped
    State -->|"exposes"| Signed
    State -->|"exposes"| OneTime
    State -->|"exposes"| Devices
    Sessions -->|"owns"| Inbox
    Sessions -->|"owns"| Outbox
    IdentityStore -->|"owns"| Identity
    IdentityStore -->|"owns"| RemoteIdentity
    Sessions -->|"stored through"| BlobStoreNode
    SessionIndex -->|"stored through"| BlobStoreNode
    Skipped -->|"stored through"| BlobStoreNode
    Signed -->|"stored through"| BlobStoreNode
    OneTime -->|"stored through"| BlobStoreNode
    Identity -->|"stored through"| BlobStoreNode
    RemoteIdentity -->|"stored through"| BlobStoreNode
    Devices -->|"stored through"| BlobStoreNode
    Inbox -->|"stored through"| BlobStoreNode
    Outbox -->|"stored through"| BlobStoreNode
    Meta -->|"stored through"| BlobStoreNode
    Sessions -->|"sensitive payload encrypted by"| Protector
    Skipped -->|"message key encrypted by"| Protector
    Signed -->|"private key record encrypted by"| Protector
    OneTime -->|"private key record encrypted by"| Protector
    Identity -->|"identity record encrypted by"| Protector
    RemoteIdentity -->|"identity record encrypted by"| Protector
    Devices -->|"device record encrypted by"| Protector
    Inbox -->|"delivery payload encrypted by"| Protector
    Outbox -->|"delivery payload encrypted by"| Protector
```

`PersistentState` exposes sessions, skipped keys, prekeys, and devices. `PersistentIdentityKeyStore.open()` is separate because it creates or loads the local account identity and must be explicitly configured by the application.

## Storage Class Diagram

<!-- mermaid-checked: all class identifiers are unique and relationships use valid Mermaid classDiagram syntax -->
```mermaid
classDiagram
    class BlobStore
    class BlobTransaction
    class BlobBackend
    class InMemoryBlobStore
    class CachingBlobStore
    class SqlDelightBlobStore
    class SqliteBlobStores
    class IndexedDbBlobBackend
    class PersistentState
    class PersistentSessionStore
    class PersistentSkippedKeyCache
    class PersistentPreKeyStore
    class PersistentDeviceDirectory
    class PersistentIdentityKeyStore
    class TransactionalSessionStore
    class AtRestProtector
    class AeadAtRestProtector
    class StateCodec

    BlobStore ..> BlobTransaction : runs transaction
    BlobStore <|.. InMemoryBlobStore
    BlobStore <|.. CachingBlobStore
    CachingBlobStore --> BlobBackend : loads and commits
    BlobStore <|.. SqlDelightBlobStore
    BlobBackend <|.. IndexedDbBlobBackend
    SqliteBlobStores ..> SqlDelightBlobStore : creates
    PersistentState *-- PersistentSessionStore
    PersistentState *-- PersistentSkippedKeyCache
    PersistentState *-- PersistentPreKeyStore
    PersistentState *-- PersistentDeviceDirectory
    IdentityKeyStore <|.. PersistentIdentityKeyStore
    TransactionalSessionStore <|.. PersistentSessionStore
    SessionStore <|.. TransactionalSessionStore
    PersistentSessionStore --> StateCodec : serializes
    PersistentSessionStore --> AtRestProtector : seals records
    PersistentPreKeyStore --> AtRestProtector : seals records
    AtRestProtector <|.. AeadAtRestProtector
```

## Key-value schema and record formats

The SQLDelight schema is one row per `(tbl, k)` pair with a binary value. IndexedDB uses one object store and a composite string key formed from `table/key`. The logical namespaces are `sessions`, `session_index`, `skipped`, `signed_prekeys`, `onetime_prekeys`, `identity`, `remote_identities`, `devices`, `protocol_inbox`, `protocol_outbox`, and `meta`.

`StateCodec` writes version-1 big-endian binary records. It covers session records and archived states, prekey records, local and remote identities, and device lists. Decoders enforce bounds and full consumption; unknown versions, malformed lengths, and trailing data become `ProtocolError.StorageError`. The exact encoding is a persistence compatibility contract.

The `session_index` contains the current remote registration ID used by `FanOutPlanner` to detect device re-registration. The `meta` namespace contains allocation counters and skipped-key sequence metadata. Skipped-key rows include plaintext expiry/sequence metadata and an encrypted message-key payload.

## At-rest encryption

`AeadAtRestProtector` copies a 32-byte application-provided master key. For each value it generates a fresh 16-byte salt, derives a separate 32-byte AEAD key and 12-byte nonce using the configured suite's KDF, and authenticates a context containing the storage table and key.

The stored sealed value is:

```text
version u8 | salt[16] | AEAD ciphertext and tag
```

The context is authenticated as AAD, preventing a valid encrypted value from being moved to another table/key without detection. The application is responsible for secure master-key creation, storage, rotation, backup, and recovery. Wiping the protector does not erase copies already made by a platform crypto provider.

## Caching Strategy and Transaction Semantics

`CachingBlobStore` loads the backend into an in-memory cache. Each transaction executes synchronously against an overlay while holding a mutex. It commits the overlay's changes to the backend once, then applies them to memory only after the backend commit succeeds; failures leave the cache unchanged.

`PersistentSessionStore` commits ordinary session and skipped-key changes in one `BlobStore` transaction. Its initial-handshake path also commits the session, skipped keys, one-time prekey consumption, and remote identity together, but only when `PersistentPreKeyStore` and `PersistentIdentityKeyStore` use the exact same `BlobStore` instance. Custom persistent adapters must implement `TransactionalInboundSessionStore`; `ProtocolEngine` rejects unsupported combinations with `ProtocolError.AtomicStorageRequired` and never uses an ordered partial-write fallback. The built-in in-memory combination is permitted only as volatile test/development storage; it is not crash-durable.

`encryptForOutbox` atomically commits the advanced session and encrypted payload; `decryptToInbox` atomically commits the receive state and plaintext, including on the initial prekey message. Both use a peer-scoped application message ID and a SHA-512 digest binding the payload and application context. Repeating an ID with the same request returns the pending stored payload without another ratchet advance; a different request conflicts. Acknowledgement clears the payload while retaining the digest tombstone until the application explicitly forgets it. Inbox/outbox payloads and digests are encrypted at rest and bounded by `ProtocolLimits.maxPacketBytes + 4 KiB` to allow for packet framing. The ordinary `encrypt`/`decrypt` methods do not provide this app-delivery transaction.

`PersistentPreKeyStore` commits a generated one-time private prekey and its public upload record in the same transaction. The upload record is retained across restarts until the application explicitly acknowledges the server's acceptance; acknowledgement removes only the upload record, never the private prekey.

The skipped-key cache is bounded by `maxCachedSkippedKeys` and `skippedKeyTtlMillis`. TTL uses the application's wall clock so that it survives process restarts. Expired entries are removed during access or cache updates; oldest entries are evicted when the configured capacity is exceeded.

## Platform adapters

### SQLite / SQLDelight

`SqlDelightBlobStore` implements `BlobStore` with serialized SQLDelight transactions. Its driver is blocking, so callers should invoke persistence from an appropriate IO context. `SqliteBlobStores.file(path)` creates the schema and configures WAL plus full synchronous commits. `SqliteBlobStores.inMemory()` is intended for tests.

### IndexedDB

`IndexedDbBlobBackend` is a Wasm-only `BlobBackend`. It stores opaque byte arrays in a single IndexedDB object store and applies each batch through one read-write transaction. `openBrowserBlobStore(name)` returns a `BrowserBlobStore` that combines the backend with `CachingBlobStore`.

Exclusive Web Locks are required by default. Opening a store fails if another tab owns the lock or if the Web Locks API is unavailable. `requireExclusiveLock = false` is intended only for controlled tests or environments where a second writer is impossible. `BrowserBlobStore.close()` is suspending: it waits for active transactions, closes the database connection, then releases the lock. Browser runtime tests cover persistence across reopen, transaction rollback, competing writers, and lock release.

## Data classification and limitations

The library stores cryptographic identity and private prekey/session material. User identifiers and device IDs may be personal data depending on the consuming application. It does not store message plaintext or general profile, health, or payment-card entities. Encrypted persistence depends on the application supplying and protecting a strong master key.

At-rest encryption does not protect against a compromised running process, malicious same-origin JavaScript, an application that logs secret data, or full database rollback to an older valid snapshot. SQL schema and binary record formats require explicit migrations if they change.
