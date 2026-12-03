# Cryptography

The cryptographic layer separates stable primitive contracts from platform implementations. Protocol code receives a `CryptoSuite`; the application chooses a provider and must use compatible suite IDs on communicating peers.

## `:crypto-core`

`crypto-core` contains common Kotlin APIs and small platform-independent implementations. It does not access sessions, peers, databases, or browser APIs.

<!-- mermaid-checked: all class identifiers are unique and relationships use valid Mermaid classDiagram syntax -->
```mermaid
classDiagram
    class CryptoSuite
    class KeyAgreement
    class Signer
    class SignatureVerifier
    class KeyDerivationFunction
    class Sha512
    class AeadCipher
    class SecureRandomSource
    class HkdfSha256
    class HmacSha256
    class DomainContext
    class SecretBytes
    class PublicKeyBytes
    class KeyPairBytes

    CryptoSuite *-- KeyAgreement
    CryptoSuite *-- Signer
    CryptoSuite *-- SignatureVerifier
    CryptoSuite *-- KeyDerivationFunction
    CryptoSuite *-- Sha512
    CryptoSuite *-- AeadCipher
    CryptoSuite *-- SecureRandomSource
    KeyDerivationFunction <|.. HkdfSha256
    HkdfSha256 --> HmacSha256
    KeyAgreement --> KeyPairBytes
    KeyPairBytes *-- SecretBytes
    KeyPairBytes --> PublicKeyBytes
    KeyDerivationFunction --> DomainContext
    AeadCipher --> SecretBytes
```

### Primitive contracts and value types

| Type | Responsibility |
|---|---|
| `KeyAgreement` | Generate key pairs and compute shared X25519 secrets |
| `Signer`, `SignatureVerifier` | Sign and verify Ed25519 payloads with an explicit `DomainContext` |
| `KeyDerivationFunction` | Derive secret output from `SecretBytes` and a domain context |
| `HkdfSha256`, `HmacSha256` | Common HKDF-SHA256 composition and HMAC contract |
| `AeadCipher` | Authenticated encryption/decryption; implementations use a 32-byte key, 12-byte nonce, and 16-byte tag |
| `Sha512`, `SecureRandomSource` | Hashing and cryptographically secure random bytes |
| `DomainContext` | Versioned purpose/context/salt encoding used for KDF and signature separation |
| `SecretBytes` | Mutable secret-byte owner with copy, scoped access, equality helper, and explicit wipe/close |
| `PublicKeyBytes`, `KeyPairBytes` | Defensive public-key wrapper and owned private/public key pair |
| `Bytes`, `ConstantTime`, `ProtocolVersion`, `DomainPurposes` | Encoding, comparison, protocol version, and purpose constants |

`DomainContext.encodeInfo()` length-prefixes purpose and context data. `signingPayload()` binds signatures to a domain. A new context or purpose should be introduced deliberately; changing an existing encoding can invalidate signatures and stored protocol state.

## Provider modules

### JVM provider

`:crypto-provider-jvm` maps the interfaces to Java Cryptography Architecture implementations.

<!-- mermaid-checked: all class identifiers are unique and relationships use valid Mermaid classDiagram syntax -->
```mermaid
classDiagram
    class CryptoSuite
    class JvmCryptoSuite
    class JcaX25519KeyAgreement
    class JcaEd25519Signer
    class JcaEd25519Verifier
    class JcaHmacSha256
    class JcaSha512
    class JcaAeadCipher
    class AeadKind
    class JcaSecureRandomSource
    class KeyAgreement
    class Signer
    class SignatureVerifier
    class AeadCipher

    JvmCryptoSuite ..> CryptoSuite : creates
    JvmCryptoSuite ..> AeadKind : selects AEAD
    KeyAgreement <|.. JcaX25519KeyAgreement
    Signer <|.. JcaEd25519Signer
    SignatureVerifier <|.. JcaEd25519Verifier
    AeadCipher <|.. JcaAeadCipher
    CryptoSuite --> JcaX25519KeyAgreement
    CryptoSuite --> JcaEd25519Signer
    CryptoSuite --> JcaEd25519Verifier
    CryptoSuite --> JcaAeadCipher
    CryptoSuite --> JcaHmacSha256
    CryptoSuite --> JcaSha512
    CryptoSuite --> JcaSecureRandomSource
```

`JvmCryptoSuite.create()` defaults to AES-256-GCM. `AeadKind.CHACHA20_POLY1305` selects ChaCha20-Poly1305 instead. The provider assigns suite ID 1 to AES-256-GCM and suite ID 2 to ChaCha20-Poly1305.

### Wasm provider

`:crypto-provider-wasm` uses `libsodium-wrappers-sumo`. `SodiumCryptoSuite.create()` is suspending because it awaits libsodium initialization. It returns suite ID 2 with X25519, Ed25519, HKDF-SHA256, SHA-512, ChaCha20-Poly1305, and a libsodium-backed random source. The browser application should initialize this once before use.

The provider's public structure corresponds to the JVM provider: `SodiumKeyAgreement`, `SodiumEd25519Signer`, `SodiumEd25519Verifier`, `SodiumHmacSha256`, `SodiumSha512`, `SodiumChaCha20Poly1305`, and `SodiumRandomSource`.

<!-- mermaid-checked: all class identifiers are unique and relationships use valid Mermaid classDiagram syntax -->
```mermaid
classDiagram
    class CryptoSuite
    class SodiumCryptoSuite
    class SodiumKeyAgreement
    class SodiumEd25519Signer
    class SodiumEd25519Verifier
    class SodiumHmacSha256
    class SodiumSha512
    class SodiumChaCha20Poly1305
    class SodiumRandomSource
    class KeyAgreement
    class Signer
    class SignatureVerifier
    class AeadCipher

    SodiumCryptoSuite ..> CryptoSuite : creates after initialization
    KeyAgreement <|.. SodiumKeyAgreement
    Signer <|.. SodiumEd25519Signer
    SignatureVerifier <|.. SodiumEd25519Verifier
    AeadCipher <|.. SodiumChaCha20Poly1305
    SodiumCryptoSuite --> SodiumKeyAgreement
    SodiumCryptoSuite --> SodiumEd25519Signer
    SodiumCryptoSuite --> SodiumEd25519Verifier
    SodiumCryptoSuite --> SodiumHmacSha256
    SodiumCryptoSuite --> SodiumSha512
    SodiumCryptoSuite --> SodiumChaCha20Poly1305
    SodiumCryptoSuite --> SodiumRandomSource
```

## Suite selection and interoperability

The suite ID is written into bundles and packets and is bound into signed or authenticated protocol contexts. It is not dynamically negotiated. A sender and recipient must be configured for compatible suites before exchanging bundles.

| Suite ID | Key agreement | Signatures | KDF / digest | AEAD | Available provider |
|---:|---|---|---|---|---|
| 1 | X25519 | Ed25519 | HKDF-SHA256 / SHA-512 | AES-256-GCM | JVM |
| 2 | X25519 | Ed25519 | HKDF-SHA256 / SHA-512 | ChaCha20-Poly1305 | JVM and Wasm |

For JVM-to-Wasm interoperability, configure the JVM provider with `AeadKind.CHACHA20_POLY1305`. `JvmCryptoSuite.create()` without an argument selects suite 1 and therefore is not compatible with the Wasm default suite.

## Conformance tests

`:crypto-conformance` contains shared checks used by both providers. They include known-answer vectors for HMAC-SHA256, SHA-512, X25519, Ed25519, HKDF, and ChaCha20-Poly1305, along with AEAD tampering/AAD behavior and random-source checks. JVM tests additionally exercise AES-GCM. These tests establish compatibility against the included vectors; they are not a formal verification or a substitute for an independent security audit.

## Key and memory handling

- `SecretBytes` owns its internal array and provides explicit wiping. Callers remain responsible for closing long-lived key-pair and identity objects.
- Ciphertext, public-key, and signature getters generally return defensive copies.
- JCA and Wasm/JavaScript memory management do not provide a universal guarantee that every transient copy of secret material is erased.
- The application supplies the at-rest master key. This repository does not define password derivation, hardware-backed key storage, account recovery, or key synchronization.
- No provider, protocol, or release in this repository is represented as independently audited.
