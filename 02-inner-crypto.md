# Inner Cryptographic Module & Protocol Abstraction Specification (Kotlin + Native-Ready)

This specification defines the **inner cryptographic module** (`:crypto-core`), its **high-level protocol abstractions**, **class and behavioral diagrams**, **performance guidelines**, and **detailed signing and validation procedures** for a Kotlin-first E2EE engine designed to transition cleanly toward Native execution.

---

## 1. Architectural Overview & Module Boundaries

To keep cryptographic operations fast, auditable, and portable across JVM, Android, and Native runtimes, the architecture is split into three distinct layers:

1. **Inner Cryptographic Layer (`:crypto-core`):** Pure primitives (`X25519`, `Ed25519`, `HKDF-SHA256` / `HKDF-SHA512`, `AES-256-GCM` / `ChaCha20-Poly1305`, CSPRNG), strongly typed key/nonce wrappers, domain-separated KDF constants, and buffer-oriented operations. Zero awareness of sessions, peers, network transport, or database schemas.
2. **Protocol Abstraction Layer (`:protocol-core`):** Session lifecycle state machine, X3DH-style asynchronous handshake, Double Ratchet state advancement (`RK`, `CKs`, `CKr`, `DHs`, `DHr`, `PN`, `Ns`, `Nr`), bounded skipped-message-key caching, and explicit storage/trust interfaces.
3. **Runtime & Native Bridge Layer (`:crypto-native` / FFI):** Swappable implementations of primitive interfaces backed by JVM providers initially and Native code (JNI / C FFI / Rust) on hot paths or buffer operations without changing `:protocol-core` contracts.

### Core Design Principles for Performance & Safety

* **Zero Protocol Concepts in `:crypto-core`:** Never pass `SessionId`, `PeerAddress`, or `PreKeyBundle` into primitive functions; operate on raw/typed byte spans and explicit domain labels.
* **Buffer Reuse & Offset/Length Windows:** Support offset/length slices and pre-allocated output buffers on hot paths (`aeadEncrypt`, `aeadDecrypt`, `hkdf`) to reduce heap churn and garbage collection pressure.
* **Minimize Cross-Boundary FFI Calls:** Batch multi-step derivations where sensible and use flat binary layouts or direct byte buffers when crossing Kotlin-to-Native boundaries.
* **Strict Nonce & Key Hygiene:** Never reuse a nonce under the same key. Derive unique nonces deterministically from per-message keys/counters or generate non-repeating nonces per key scope, and wipe temporary key buffers after use.
* **Domain Separation Everywhere:** Every KDF call uses a distinct, versioned `info` label and optional context salt so keys derived for one purpose (e.g., root ratchet, send chain, media frame, signature binding) cannot collide with another.

---

## 2. Core Models & High-Level Interfaces

### Key & Primitive Abstractions

* **`KeyMaterial` / `SecretBytes`:** Wraps sensitive key bytes (`32` bytes for X25519/Ed25519/AEAD/chain keys) with controlled access and explicit zeroization helpers.
* **`PublicKeyBytes`:** Fixed-length public key wrapper (`32` bytes for X25519 or Ed25519) with strict length and canonical validation.
* **`NonceBytes`:** Fixed-length AEAD nonce wrapper (`12` bytes for standard 96-bit GCM/ChaCha20-Poly1305 nonces) paired strictly with its corresponding message key.
* **`DomainContext`:** Immutable domain-separation descriptor (`protocolVersion`, `purposeLabel`, `contextSalt`) passed to KDF operations.
* **`AeadCipher`:** Authenticated encryption with associated data (`seal`, `open`) returning/verifying ciphertext plus authentication tag.
* **`KeyAgreement`:** Elliptic-curve Diffie-Hellman (`generateKeyPair`, `computeSharedSecret`).
* **`Signer` & `SignatureVerifier`:** Asymmetric signing and verification (`sign`, `verify`) for identity/prekey authenticity and signed protocol envelopes.
* **`KeyDerivationFunction`:** Extract-and-expand KDF (`derive`) producing fixed-length key material for a given `DomainContext`.
* **`SecureRandomSource`:** Cryptographically secure random byte generator (`fillRandom`, `nextBytes`).

### Protocol & Store Abstractions

* **`IdentityKeyStore`:** Manages local identity key pair, registration ID, and trust policy (`isTrustedIdentity`, `saveIdentity`) for remote peers.
* **`PreKeyStore`:** Provides lookup and atomic consumption/marking of `SignedPreKeyRecord` and `OneTimePreKeyRecord` entries.
* **`SessionStore`:** Atomically loads, saves, and deletes `SessionState` snapshots keyed by `SessionId`.
* **`SkippedKeyCache`:** Bounded cache (max capacity + TTL/eviction policy) storing out-of-order `(ratchetKeyId, messageNumber) -> MessageKey` entries and purging consumed keys immediately upon use.
* **`ProtocolEngine`:** Orchestrates handshake initialization, inbound prekey processing, outbound encryption, inbound decryption, and session/key rotation.

---

## 3. Class Diagram: Inner Crypto Module & Protocol Core

```mermaid
classDiagram
    direction TB

    class DomainContext {
        +protocolVersion: Int
        +purpose: String
        +contextInfo: ByteArray
        +salt: ByteArray?
    }

    class KeyAgreement {
        <<interface>>
        +generateKeyPair(): KeyPairBytes
        +agree(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray
    }

    class Signer {
        <<interface>>
        +sign(privateKey: ByteArray, message: ByteArray, domain: DomainContext): ByteArray
    }

    class SignatureVerifier {
        <<interface>>
        +verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray, domain: DomainContext): Boolean
    }

    class KeyDerivationFunction {
        <<interface>>
        +derive(ikm: ByteArray, domain: DomainContext, outputLength: Int): ByteArray
    }

    class AeadCipher {
        <<interface>>
        +encrypt(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray
        +decrypt(key: ByteArray, nonce: ByteArray, ciphertextWithTag: ByteArray, aad: ByteArray): ByteArray
    }

    class SecureRandomSource {
        <<interface>>
        +nextBytes(length: Int): ByteArray
        +fillBytes(target: ByteArray, offset: Int, length: Int)
    }

    class CryptoSuite {
        +keyAgreement: KeyAgreement
        +signer: Signer
        +verifier: SignatureVerifier
        +kdf: KeyDerivationFunction
        +aead: AeadCipher
        +random: SecureRandomSource
    }

    class IdentityKeyStore {
        <<interface>>
        +getLocalIdentity(): IdentityKeyPair
        +getRegistrationId(): Int
        +evaluateTrust(peer: PeerId, identityKey: ByteArray): TrustDecision
        +recordIdentity(peer: PeerId, identityKey: ByteArray)
    }

    class PreKeyStore {
        <<interface>>
        +loadSignedPreKey(keyId: Int): SignedPreKeyRecord?
        +loadOneTimePreKey(keyId: Int): OneTimePreKeyRecord?
        +consumeOneTimePreKey(keyId: Int): Boolean
    }

    class SessionStore {
        <<interface>>
        +load(sessionId: SessionId): SessionState?
        +saveAtomic(sessionId: SessionId, state: SessionState)
        +remove(sessionId: SessionId)
    }

    class SkippedKeyCache {
        <<interface>>
        +getAndRemove(sessionId: SessionId, dhPubHash: ByteArray, counter: Int): ByteArray?
        +putBounded(sessionId: SessionId, dhPubHash: ByteArray, counter: Int, messageKey: ByteArray)
    }

    class SessionState {
        +sessionId: SessionId
        +phase: SessionPhase
        +dhSelf: KeyPairBytes
        +dhRemote: ByteArray?
        +rootKey: ByteArray
        +sendChain: RatchetChain?
        +recvChain: RatchetChain?
        +previousChainLength: Int
    }

    class RatchetChain {
        +chainKey: ByteArray
        +counter: Int
    }

    class ProtocolEngine {
        -crypto: CryptoSuite
        -identities: IdentityKeyStore
        -preKeys: PreKeyStore
        -sessions: SessionStore
        -skippedKeys: SkippedKeyCache
        +startSession(peer: PeerId, bundle: SignedPreKeyBundle): SessionId
        +encrypt(sessionId: SessionId, plaintext: ByteArray, contextAad: ByteArray): WirePacket
        +decrypt(sessionId: SessionId, packet: WirePacket, contextAad: ByteArray): ByteArray
        +rotateKeys(sessionId: SessionId)
    }

    CryptoSuite --> KeyAgreement
    CryptoSuite --> Signer
    CryptoSuite --> SignatureVerifier
    CryptoSuite --> KeyDerivationFunction
    CryptoSuite --> AeadCipher
    CryptoSuite --> SecureRandomSource

    ProtocolEngine --> CryptoSuite : uses primitives
    ProtocolEngine --> IdentityKeyStore : verifies peer trust
    ProtocolEngine --> PreKeyStore : fetches/consumes prekeys
    ProtocolEngine --> SessionStore : persists state atomically
    ProtocolEngine --> SkippedKeyCache : handles out-of-order keys
    SessionState --> RatchetChain : owns send and receive chains