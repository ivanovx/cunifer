# Build and Testing

The repository is a Gradle Kotlin Multiplatform project. The wrapper and version catalog are the source of truth for build-tool and dependency versions.

## Toolchain and versions

| Component | Version or target |
|---|---|
| Kotlin | 2.4.21 |
| Gradle Wrapper | 9.3.0 |
| JVM bytecode target | 17 |
| kotlinx.coroutines | 1.11.0 |
| SQLDelight | 2.3.2 |
| libsodium wrappers | 0.7.15 |
| `@noble/post-quantum` | 0.7.1 |
| Bouncy Castle `bcprov-jdk18on` | 1.87 |
| JUnit BOM | 6.1.3 |

The Wasm build uses the configured Node.js toolchain. A JVM-only environment can omit the browser modules using `-Pe2ee.wasm=false`; doing so does not validate Wasm compilation or tests.

## Modules and dependency direction

<!-- mermaid-checked: no \n, no em-dash/en-dash, no {} in labels, subgraphs are id["label"], arrows are -->|"label"|, all subgraphs closed by end, ids unique -->
```mermaid
flowchart LR
    CryptoCore[":crypto-core"]
    Protocol[":protocol-core"]
    Jvm[":crypto-provider-jvm"]
    Wasm[":crypto-provider-wasm"]
    Sql[":storage-sqldelight"]
    Idb[":storage-indexeddb"]
    Backend[":backend-java"]
    Conformance[":crypto-conformance"]
    BuildLogic["build-logic"]

    Protocol -->|"crypto contracts"| CryptoCore
    Jvm -->|"implements"| CryptoCore
    Wasm -->|"implements"| CryptoCore
    Sql -->|"persistence API"| Protocol
    Idb -->|"persistence API"| Protocol
    Backend -->|"uses protocol API"| Protocol
    Backend -->|"uses JVM provider"| Jvm
    Jvm -.->|"tests"| Conformance
    Wasm -.->|"tests"| Conformance
    Protocol -.->|"test provider"| Jvm
    Protocol -.->|"test provider"| Wasm
    CryptoCore -.->|"build conventions"| BuildLogic
    Protocol -.->|"build conventions"| BuildLogic
    Jvm -.->|"build conventions"| BuildLogic
    Wasm -.->|"build conventions"| BuildLogic
    Sql -.->|"build conventions"| BuildLogic
    Idb -.->|"build conventions"| BuildLogic
    Backend -.->|"build conventions"| BuildLogic
```

`:crypto-provider-wasm` and `:storage-indexeddb` are included unless the build property disables Wasm. `:crypto-conformance` supplies shared provider contract checks; it is not a production dependency.

## Build commands

On Windows, run from the repository root:

```powershell
.\gradlew.bat build
.\gradlew.bat build -Pe2ee.werror=true
.\gradlew.bat publishJvmLibrariesToMavenLocal
```

The second command enables warnings-as-errors for the project conventions. To build without the Wasm modules:

```powershell
.\gradlew.bat build -Pe2ee.wasm=false
```

On macOS or Linux, use `./gradlew` with the same arguments. No separate wrapper generation step is needed when using the checked-in wrapper.

The Maven publication command publishes `:backend-java` and the JVM artifacts it depends on to Maven Local. See [Java backend](backend-java.md) for Maven coordinates and a dependency example.

## Test layout

| Module | Test focus |
|---|---|
| `:crypto-core` | Common value types, encoding, constant-time helpers, and KDF behavior |
| `:crypto-provider-jvm` | JCA primitives, AES-GCM/ChaCha20-Poly1305, and shared crypto-conformance checks |
| `:crypto-provider-wasm` | libsodium-backed primitives and shared crypto-conformance checks under Wasm/Node |
| `:protocol-core` | Common protocol behavior plus JVM/Wasm engine tests, deterministic parser fuzzing, bundle validation, ratchet, persistence, devices, and fan-out |
| `:storage-sqldelight` | SQLite adapter and transaction behavior |
| `:storage-indexeddb` | Browser-only adapter; Wasm/Node compile checks plus IndexedDB/Web Locks browser runtime tests |
| `:backend-java` | JVM backend helper validation and packet inspection |

`build` runs the configured verification tasks for included modules. Browser tests are opt-in locally; run `.\gradlew.bat :storage-indexeddb:wasmJsBrowserTest '-Pe2ee.wasm.browserTests=true'` in an environment with Chrome. CI runs this task on pushes and pull requests. `CoverageGuidedDecoderFuzzTest` uses Jazzer with the deterministic fixtures as seeds; scheduled CI runs coverage-guided fuzzing for up to 15 minutes, while normal test runs replay the regression seeds. These checks do not imply an independent cryptographic audit. To discover the exact platform task names for a particular Gradle/Kotlin plugin environment, run `.\gradlew.bat tasks --all`.

## Validation boundaries

- JVM and Wasm provider conformance tests check against the vectors included in this repository; they are not formal verification.
- Wasm tests under Node do not exercise browser IndexedDB or Web Locks; run the opt-in browser task for that coverage.
- `DecoderFuzzTest` runs deterministic random and mutation inputs against the public wire decoders on JVM and Wasm/Node. This bounded regression corpus is not a long-running coverage-guided fuzzer.
- Build success does not establish wire compatibility with Signal, production readiness, or resistance to an independent security review.
- Group sender-key state, media encryption, Android/native providers, and external cryptographic review are not part of the current validation set.

See [Project architecture](architecture.md), [Cryptography](cryptography.md), [Protocol core](protocol-core.md), and [Persistence](persistence.md) for what each module implements.
