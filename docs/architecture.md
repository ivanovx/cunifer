# Project Architecture

This document maps the repository from its application boundary through protocol, cryptographic, and storage layers. It describes the current implementation rather than the earlier design proposals in the repository.

## Application Architecture

The project is a Kotlin Multiplatform library, not a complete messaging application or server. Consumer applications select a crypto provider and storage adapter, then compose the protocol API with their own account, network, and UI code.

<!-- mermaid-checked: no \n, no em-dash/en-dash, no {} in labels, subgraphs are id["label"], arrows are -->|"label"|, all subgraphs closed by end, ids unique -->
```mermaid
flowchart TD
    subgraph Consumers["Application consumers"]
        JvmApp["JVM application"]
        BrowserApp["Kotlin Wasm browser application"]
        ServerApp["Java server integration"]
    end
    subgraph Protocol["Protocol layer"]
        Engine["ProtocolEngine"]
        Stores["Identity and protocol store ports"]
        BackendHelpers["Backend validation helpers"]
    end
    subgraph Crypto["Crypto layer"]
        Suite["CryptoSuite contract"]
        Jca["JVM provider using JCA"]
        Sodium["Wasm provider using libsodium"]
    end
    subgraph Persistence["Persistence adapters"]
        Memory["In-memory BlobStore"]
        Sqlite["SQLDelight SQLite adapter"]
        IndexedDb["IndexedDB backend with Web Lock"]
    end
    Relay["Application-owned network and relay"]

    JvmApp -->|"composes"| Engine
    BrowserApp -->|"composes"| Engine
    Engine -->|"uses"| Suite
    Engine -->|"persists through"| Stores
    Suite -->|"implemented by"| Jca
    Suite -->|"implemented by"| Sodium
    Stores -->|"backed by"| Memory
    Stores -->|"backed by"| Sqlite
    Stores -->|"backed by"| IndexedDb
    ServerApp -->|"calls"| BackendHelpers
    BackendHelpers -.->|"parses and validates"| Engine
    JvmApp -->|"application transport"| Relay
    BrowserApp -->|"application transport"| Relay
```

The dotted backend edge means that server helpers reuse protocol types and validation code. `:backend-java` does not provide HTTP endpoints, a database schema for account data, a relay, or message decryption.

### Technology Stack Summary

| Layer | Technology | Version or target | Purpose |
|---|---|---|---|
| Language | Kotlin Multiplatform | 2.4.21 | Shared protocol and crypto contracts |
| Build | Gradle Wrapper | 9.3.0 | Reproducible project build |
| Common async APIs | kotlinx.coroutines | 1.11.0 | Suspendable protocol and storage contracts |
| JVM crypto | JCA | JDK 17+ | X25519, Ed25519, HMAC, SHA-512, AEAD, and secure random |
| Browser crypto | Kotlin/Wasm and libsodium wrappers | libsodium-wrappers-sumo 0.7.15 | Browser provider; ChaCha20-Poly1305 suite |
| JVM persistence | SQLDelight and SQLite JDBC | SQLDelight 2.3.2 | Transactional key-value database |
| Browser persistence | IndexedDB and Web Locks | Browser APIs | Async persistence with a single-writer guard |
| Test execution | kotlin.test, JUnit Platform | JUnit BOM 6.1.3 | Common, JVM, and Wasm Node tests |

Dependency declarations are maintained in `gradle/libs.versions.toml` and module Gradle build files. See [Build and testing](build-and-testing.md) for the module-specific dependency map.

### Data Storage and External Services

The protocol uses a transactional key-value abstraction. JVM consumers can use an in-memory implementation or the SQLDelight SQLite adapter; browser consumers can use the IndexedDB adapter. Sensitive persistent values are protected by `AtRestProtector`, which receives a master key from the application. Network transport, account authentication, server-side bundle storage, device-list APIs, and message delivery are outside this repository.

### Key Architectural Decisions

- The protocol depends on the platform-neutral `CryptoSuite` and storage interfaces; platform code is supplied by provider and adapter modules.
- Public protocol and crypto types remain in their established packages to preserve Kotlin and Java-facing fully qualified names. Internal handshake and ratchet services are in `protocol.domain.handshake` and `protocol.domain.session`.
- The server helper module validates and inspects public protocol data. It does not own private identity keys or decrypt messages.

## Module Dependency Map

Solid arrows are production module dependencies. Dotted arrows are test-only or build-configuration relationships.

<!-- mermaid-checked: no \n, no em-dash/en-dash, no {} in labels, subgraphs are id["label"], arrows are -->|"label"|, all subgraphs closed by end, ids unique -->
```mermaid
flowchart LR
    mCryptoCore[":crypto-core"]
    mProtocol[":protocol-core"]
    mJvm[":crypto-provider-jvm"]
    mWasm[":crypto-provider-wasm"]
    mSql[":storage-sqldelight"]
    mIdb[":storage-indexeddb"]
    mBackend[":backend-java"]
    mConformance[":crypto-conformance"]
    mBuild["build-logic"]

    mProtocol -->|"crypto API"| mCryptoCore
    mJvm -->|"provider API"| mCryptoCore
    mWasm -->|"provider API"| mCryptoCore
    mSql -->|"protocol storage API"| mProtocol
    mIdb -->|"protocol storage API"| mProtocol
    mBackend -->|"public protocol API"| mProtocol
    mBackend -->|"JVM crypto implementation"| mJvm
    mJvm -.->|"conformance tests"| mConformance
    mWasm -.->|"conformance tests"| mConformance
    mProtocol -.->|"JVM test provider"| mJvm
    mProtocol -.->|"Wasm test provider"| mWasm
    mCryptoCore -.->|"KMP conventions"| mBuild
    mProtocol -.->|"KMP conventions"| mBuild
    mJvm -.->|"KMP conventions"| mBuild
    mWasm -.->|"KMP conventions"| mBuild
    mSql -.->|"KMP conventions"| mBuild
    mIdb -.->|"KMP conventions"| mBuild
    mBackend -.->|"KMP conventions"| mBuild
```

`:crypto-provider-wasm` and `:storage-indexeddb` are included unless the build is invoked with `-Pe2ee.wasm=false`. `:crypto-conformance` is shared test code, not a production crypto provider.

## Component Relationships

This view shows the central runtime collaborators. Application-specific transport and server storage are deliberately excluded.

<!-- mermaid-checked: no \n, no em-dash/en-dash, no {} in labels, subgraphs are id["label"], arrows are -->|"label"|, all subgraphs closed by end, ids unique -->
```mermaid
flowchart LR
    subgraph PublicApi["Public protocol API"]
        EngineNode["ProtocolEngine"]
        PrekeyApi["PreKeyManager and PreKeyFactory"]
        DeviceApi["Device linking and fan-out"]
    end
    subgraph DomainLogic["Internal domain services"]
        Handshake["X3dh"]
        Ratchet["SessionRatchetService"]
        Validator["PreKeyBundleValidator"]
        Cipher["MessageCipher"]
    end
    subgraph Ports["Protocol ports"]
        IdentityPort["IdentityKeyStore"]
        PrekeyPort["PreKeyStore"]
        SessionPort["SessionStore"]
        SkippedPort["SkippedKeyCache"]
        DevicePort["DeviceDirectory"]
    end
    subgraph Adapters["Storage adapters"]
        Persistent["Persistent protocol stores"]
        PersistentIdentity["PersistentIdentityKeyStore"]
        Blob["BlobStore"]
        PlatformStore["SQLite or IndexedDB backend"]
    end
    CryptoNode["CryptoSuite"]

    EngineNode -->|"orchestrates"| Handshake
    EngineNode -->|"delegates message steps"| Ratchet
    EngineNode -->|"validates bundles"| Validator
    Ratchet -->|"seals and opens"| Cipher
    Handshake -->|"uses key agreement and KDF"| CryptoNode
    Cipher -->|"uses AEAD and KDF"| CryptoNode
    EngineNode -->|"loads identity and prekeys"| IdentityPort
    EngineNode -->|"loads and consumes keys"| PrekeyPort
    EngineNode -->|"persists sessions"| SessionPort
    Ratchet -->|"uses skipped keys"| SkippedPort
    DeviceApi -->|"uses device index"| DevicePort
    PersistentIdentity -->|"implements"| IdentityPort
    Persistent -->|"implements ports"| PrekeyPort
    Persistent -->|"implements ports"| SessionPort
    Persistent -->|"implements ports"| SkippedPort
    Persistent -->|"uses"| Blob
    PersistentIdentity -->|"uses"| Blob
    Blob -->|"backed by"| PlatformStore
```

### Module Inventory

| Module | Source sets / platform | Responsibility | Main dependencies |
|---|---|---|---|
| `:crypto-core` | `commonMain`, JVM, Wasm | Primitive interfaces, key wrappers, domain-separated KDF context, HKDF-SHA256 implementation | No external runtime crypto library |
| `:crypto-provider-jvm` | JVM | JCA implementations and `JvmCryptoSuite` factory | `:crypto-core`; `:crypto-conformance` in tests |
| `:crypto-provider-wasm` | Wasm JS | libsodium-backed `SodiumCryptoSuite` and primitive implementations | `:crypto-core`, coroutines, npm libsodium package |
| `:protocol-core` | Common, JVM, Wasm JS | Pairwise protocol, wire codecs, stores/ports, device utilities, persistence core | `:crypto-core`, coroutines |
| `:storage-sqldelight` | Common API, JVM driver | SQLDelight-backed SQLite implementation of `BlobStore` | `:protocol-core`, SQLDelight runtime and SQLite JDBC driver |
| `:storage-indexeddb` | Wasm JS | IndexedDB `BlobBackend`, optional Web Lock, browser store factory | `:protocol-core`, coroutines |
| `:backend-java` | Common API, JVM | Java-callable upload validation, bundle assembly, packet inspection, and linking validation | `:protocol-core`, JVM provider |
| `:crypto-conformance` | Common test support | Known-answer and cross-provider contract checks | `:crypto-core`, Kotlin test |
| `build-logic` | Gradle included build | KMP/JVM 17, Wasm target, explicit API, warnings-as-errors conventions | Kotlin Gradle plugins |

## Layer Boundaries

1. **Application integration:** owns user authentication, identity/account lifecycle, network delivery, retries, UI trust prompts, master-key provisioning, and calls to `ProtocolEngine`.
2. **Protocol API and domain:** owns pairwise session establishment, ratchet state transitions, packet parsing, trust policy decisions, prekey lifecycle, device-linking payloads, and fan-out planning.
3. **Crypto abstraction:** defines primitive contracts and value types without choosing a platform implementation.
4. **Provider and persistence adapters:** bind those contracts to JCA/libsodium and SQLite/IndexedDB.
5. **Java backend helpers:** validate opaque client-submitted protocol objects; they do not participate in client-side session state.

### Current implementation boundary

Implemented message encryption is pairwise. `AadBuilder` includes a group-context encoding helper, but the repository does not contain a group sender-key state machine or group encryption/decryption API. Media and attachment encryption, Android-specific adapters, Native targets, and server transport are not part of the current implementation.
