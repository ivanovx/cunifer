# Documentation

This documentation describes the implementation in this repository. It distinguishes implemented behavior from integration responsibilities and planned work.

## Reading guide

| Document | Contents |
|---|---|
| [Project architecture](architecture.md) | Runtime layers, module dependency graph, module inventory, and component relationships |
| [Cryptography](cryptography.md) | Primitive contracts, key types, JVM and Wasm providers, and conformance tests |
| [Protocol core](protocol-core.md) | Public API, session model, wire formats, prekeys, devices, and protocol flows |
| [Persistence](persistence.md) | Blob storage ports, encrypted state, SQLite and IndexedDB adapters |
| [Java backend](backend-java.md) | Server-side validation and packet inspection helpers |
| [Build and testing](build-and-testing.md) | Versions, targets, dependencies, test coverage, and build commands |
| [Client integration](client-integration.md) | Application-owned initialization, prekey publication, sessions, and multi-device fan-out |

The root [README](../README.md) is the project entry point. Source code is the authority for exact API signatures and protocol behavior.

## Scope and compatibility

This is a custom Kotlin Multiplatform E2EE library inspired by Signal protocol concepts. It is not the official Signal `libsignal` project, is not wire-compatible with Signal clients, and is not a drop-in replacement for `libsignal`.

The current implementation provides pairwise X3DH-style session establishment, a Double Ratchet message flow, multi-device utilities, device linking, encrypted persistence primitives, and a Java backend helper module. A group sender-key encryption protocol, media encryption, Android-specific storage, and Kotlin/Native crypto providers are not implemented here.

## Documentation conventions

- Mermaid diagrams describe the code that exists today; conceptual diagrams are labeled as such.
- The application supplies account authentication, network transport, server APIs, and the master key for at-rest encryption.
- Persistent record encodings and wire encodings are compatibility contracts. Do not change them without an explicit migration or protocol-version plan.
- Security properties described here are implementation intent, not an independent security audit or production-readiness guarantee.
