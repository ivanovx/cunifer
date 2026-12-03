# Signal-Style E2EE Protocol Core Architecture (Kotlin + Native-Ready)

This document details the core concepts, cryptographic primitives, state machines, class model, and sequence flows for building a custom Signal-style end-to-end encryption (E2EE) protocol engine in **Kotlin** with a clean path toward **Native** execution and integration with existing Java/Kotlin codebases and WebRTC/media layers.

---

## 1. Core Concept and Separation of Responsibilities

A Signal-style E2EE core consists of three tightly coupled layers:

* **Cryptographic Primitives & KDF Hierarchy:** Elliptic-curve key agreement and signatures, **HKDF** for domain-separated key derivation, and **AEAD** encryption for authenticated payloads binded to **Associated Data (AD)**.
* **Session Establishment (X3DH-like Handshake):** Enables two parties to derive a shared initial secret asynchronously—even when the recipient is offline—using a long-term **Identity Key**, a **Signed PreKey**, and optional **One-Time PreKeys**.
* **Continuous Key Ratcheting (Double Ratchet):** After initialization, every message (and every new Diffie-Hellman step) advances ratchet chains to produce per-message keys, providing **Forward Secrecy** (past messages stay protected if current keys leak) and **Post-Compromise Security** / **Future Secrecy** (subsequent DH steps heal compromised state).

### Essential Elements to Include From Day One

* **Protocol Versioning & Associated Data (AD):** Bind protocol version, sender/recipient identifiers, session/key IDs, and message/epoch counters into AEAD `associated_data` so packets cannot be replayed across sessions, directions, or contexts.
* **Storage Abstractions:** Keep the protocol core independent of SQLite, SQLDelight, RocksDB, or native memory stores by interacting strictly through explicit repository/store interfaces.
* **Skipped Message Key Cache (`skipped_message_keys`):** Real-world networks reorder or drop packets. Maintain a bounded cache with strict capacity limits and TTL/eviction rules to prevent memory exhaustion or DoS.
* **Explicit Key Buffer Discipline:** Minimize unnecessary buffer copies, zero sensitive key material after use where possible, and favor flat binary layouts (`ByteArray` / fixed-layout buffers) over complex object graphs so components can move to Native without re-architecting the protocol.

---

## 2. Core Algorithms in the Protocol Engine

| Component | Role in Protocol | Recommended Primitives | Critical Requirement |
| :--- | :--- | :--- | :--- |
| **Key Agreement (DH)** | Shared secret derivation during handshake and DH ratchets | **X25519** (Curve25519) | Never reuse ephemeral keys; validate public key inputs |
| **Signing & Identity** | Authenticating prekeys and long-term identity keys | **Ed25519** (or dedicated signing key) | Verify `SignedPreKey` signature before trusting or deriving keys |
| **Key Derivation (KDF)** | Deriving root keys, chain keys, and message keys | **HKDF-SHA256** or **HKDF-SHA512** | Use distinct, domain-separated `info` labels per derivation purpose |
| **Message Encryption** | Confidentiality, integrity, and authenticity of payloads | **AES-256-GCM** or **ChaCha20-Poly1305** (AEAD) | **Unique nonce per `(message_key)`** — never reuse a nonce under the same key |
| **Ratchet State Machine** | Continuous key rotation per session and per message | **Double Ratchet** (`RK`, `CKs`, `CKr`, `DHs`, `DHr`, `PN`, `Ns`, `Nr`) | Persist updated session state atomically around key advancement |

### How the Three Double Ratchet Chains Work

1. **Root Chain (`RK`):** Updated whenever a new remote Diffie-Hellman public key (`DHr`) is observed, using `HKDF` to derive a new root key (`RK'`) and a new chain key (`CK`). This restores security after state compromise.
2. **Sending Chain (`CKs`):** For each outbound message, derives a single-use `MessageKey` (`MK`) and the next `CKs'`, incrementing the outbound counter `Ns` by `1`.
3. **Receiving Chain (`CKr`):** For an inbound message with counter `N`, derives keys for any skipped messages (`Nr .. N-1`), stores them in a bounded skipped-key cache, advances to `N`, and decrypts the payload.

---

## 3. Core Class Diagram (Kotlin + Native-Ready Design)

```mermaid
classDiagram
    direction TB

    class ProtocolEngine {
        -identityStore: IdentityKeyStore
        -sessionStore: SessionStore
        -preKeyStore: PreKeyStore
        -crypto: CryptoProvider
        +initializeSession(remoteBundle: PreKeyBundle): SessionId
        +encryptMessage(sessionId: SessionId, plaintext: ByteArray, ad: ByteArray): EncryptedPacket
        +decryptMessage(sessionId: SessionId, packet: EncryptedPacket, ad: ByteArray): ByteArray
    }

    class SessionState {
        +sessionId: SessionId
        +state: SessionLifecycleState
        +dhSelf: KeyPair
        +dhRemote: PublicKey?
        +rootKey: ByteArray
        +sendChain: ChainState?
        +recvChain: ChainState?
        +previousSendChainLength: Int
        +skippedKeys: SkippedKeyCache
        +advanceSendRatchet(): MessageKey
        +advanceRecvRatchet(msgNum: Int, dhPub: PublicKey): MessageKey
    }

    class ChainState {
        +chainKey: ByteArray
        +counter: Int
        +step(): MessageKey
    }

    class EncryptedPacket {
        +version: Byte
        +packetType: PacketType
        +sessionId: SessionId
        +dhPublicKey: ByteArray
        +prevCounter: Int
        +counter: Int
        +nonce: ByteArray
        +ciphertext: ByteArray
    }

    class CryptoProvider {
        <<interface>>
        +generateX25519KeyPair(): KeyPair
        +dh(privateKey: ByteArray, publicKey: ByteArray): ByteArray
        +hkdf(ikm: ByteArray, salt: ByteArray?, info: ByteArray, length: Int): ByteArray
        +aeadEncrypt(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, ad: ByteArray): ByteArray
        +aeadDecrypt(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, ad: ByteArray): ByteArray
        +verifySignature(publicKey: ByteArray, data: ByteArray, signature: ByteArray): Boolean
        +randomBytes(length: Int): ByteArray
    }

    class IdentityKeyStore {
        <<interface>>
        +getIdentityKeyPair(): IdentityKeyPair
        +getLocalRegistrationId(): Int
        +saveIdentity(address: PeerAddress, key: PublicKey): Boolean
        +isTrustedIdentity(address: PeerAddress, key: PublicKey): Boolean
    }

    class SessionStore {
        <<interface>>
        +loadSession(sessionId: SessionId): SessionState?
        +storeSession(sessionId: SessionId, state: SessionState)
        +deleteSession(sessionId: SessionId)
    }

    class PreKeyStore {
        <<interface>>
        +getSignedPreKey(id: Int): SignedPreKeyRecord
        +getOneTimePreKey(id: Int): PreKeyRecord?
        +markPreKeyUsed(id: Int)
    }

    ProtocolEngine --> SessionState : manages
    ProtocolEngine --> CryptoProvider : delegates crypto
    ProtocolEngine --> IdentityKeyStore : checks trust
    ProtocolEngine --> SessionStore : persists state
    ProtocolEngine --> PreKeyStore : loads prekeys
    SessionState --> ChainState : owns send/recv chains
    ProtocolEngine ..> EncryptedPacket : produces and parses