# starken-e2ee

`starken-e2ee` is a Kotlin Multiplatform library for building a custom pairwise end-to-end encrypted messaging system. It provides protocol and cryptographic APIs, JVM and Kotlin/Wasm crypto providers, persistence adapters, and Java server-side validation helpers.

> **Compatibility:** This project is not the official Signal `libsignal` project, is not wire-compatible with Signal, and is not a drop-in replacement for `libsignal` or Signal clients.

## Features

- X3DH-style session establishment and a Double Ratchet message flow.
- Signed prekey bundles, one-time prekeys, identity trust decisions, and safety-number utilities.
- Multi-device reconciliation, fan-out planning, and device-linking payloads.
- Common crypto contracts with a JVM JCA provider and a Wasm libsodium provider.
- Encrypted-at-rest protocol state behind a transactional key-value storage API, with SQLite and IndexedDB adapters.
- Java-callable backend helpers for bundle validation, packet inspection, and linking-message parsing.

The implementation does not include group sender-key encryption, media encryption, a messaging server, Android or Kotlin/Native providers, or a supported integration with Signal clients. See [Project architecture](docs/architecture.md) and [Protocol core](docs/protocol-core.md) for precise boundaries.

## Build

Requirements: JDK 17 or newer. The checked-in Gradle wrapper is the supported build entry point.

Windows:

```powershell
.\gradlew.bat build
.\gradlew.bat build -Pe2ee.werror=true
```

macOS/Linux:

```shell
./gradlew build
./gradlew build -Pe2ee.werror=true
```

To omit Wasm targets in an environment without the Wasm/Node toolchain, add `-Pe2ee.wasm=false`. That does not validate browser modules. More commands and test boundaries are in [Build and testing](docs/build-and-testing.md).

## Modules

| Module | Purpose |
|---|---|
| `:crypto-core` | Platform-neutral crypto contracts, key wrappers, domain contexts, and common KDF code |
| `:crypto-provider-jvm` | JVM JCA implementation for X25519, Ed25519, hashing, KDF, AEAD, and secure random |
| `:crypto-provider-wasm` | Kotlin/Wasm provider backed by libsodium |
| `:protocol-core` | Pairwise protocol, packet codecs, session state, trust, prekeys, linking, and device utilities |
| `:storage-sqldelight` | JVM SQLite `BlobStore` adapter |
| `:storage-indexeddb` | Wasm browser IndexedDB backend with an exclusive Web Lock by default |
| `:backend-java` | Java-facing bundle, packet, and linking validation helpers |
| `:crypto-conformance` | Shared provider conformance tests |
| `build-logic` | Gradle conventions and target configuration |

Wasm-only modules are included by default and can be excluded with `-Pe2ee.wasm=false`.

## Documentation

The complete, English-language documentation is in [`docs/`](docs/README.md):

- [Project architecture](docs/architecture.md) - layers, module dependencies, and component relationships
- [Cryptography](docs/cryptography.md) - primitive contracts, providers, suites, and key handling
- [Protocol core](docs/protocol-core.md) - session establishment, message flows, wire objects, and device features
- [Persistence](docs/persistence.md) - logical storage model, at-rest protection, SQLite, and IndexedDB
- [Java backend](docs/backend-java.md) - server-side helper APIs and validation boundaries
- [Build and testing](docs/build-and-testing.md) - versions, commands, test coverage, and limitations
- [Client integration](docs/client-integration.md) - application-owned initialization and usage flows

## Comparison with `signalapp/libsignal`

The official [`signalapp/libsignal`](https://github.com/signalapp/libsignal) is the protocol implementation used by Signal's applications and services. This repository is a separate Kotlin implementation with its own API, state model, encodings, and wire formats.

| Area | `starken-e2ee` | `signalapp/libsignal` |
|---|---|---|
| Intended use | A custom E2EE implementation for Kotlin-based applications | Signal's own applications and services; consult upstream guidance for supported use |
| Protocol compatibility | Custom X3DH-style and Double Ratchet implementation; custom packet and state formats | Signal's protocol formats and library APIs |
| Interoperability | Does not interoperate with official Signal clients | Interoperates within the Signal ecosystem |
| Platform approach | Kotlin Multiplatform with JVM and Wasm providers, plus SQLite and IndexedDB adapters | Rust core with language bindings and integrations maintained upstream |
| Scope | Pairwise sessions, device utilities, persistence primitives, and backend validation helpers | Broader protocol and product requirements, including protocol features not implemented here |
| Assurance | Repository tests cover implemented behavior but are not an independent security audit | Mature upstream project; its maintainers define supported integration and release practices |

Shared terminology or use of related protocol concepts does not make the two implementations compatible. Do not select this project when compatibility with Signal is a requirement. Before production use, review the implementation and its limitations, add application-specific security controls, and obtain an independent cryptographic assessment.

## License

This project is distributed under the Apache License 2.0; see [`LICENSE`](LICENSE). The upstream `libsignal` project has its own license and terms. Evaluate each project's license independently before distribution.
