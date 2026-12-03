# Complete E2EE Protocol Core Architecture & Implementation Guide (Kotlin + Native-Ready)

This document consolidates the full architectural specification for building a custom end-to-end encryption (E2EE) protocol engine in **Kotlin** with a clean path toward **Native** execution, integration with existing Java/Kotlin codebases, and support for real-time media/WebRTC streams.

---

## 1. Strategic & Architectural Starting Point

### Why Kotlin First with a Native Path
* **Leverage Existing Java/Kotlin Code:** Reuse existing JVM/Kotlin identity, serialization, storage, and service abstractions while keeping the protocol core decoupled from transport and UI.
* **Separate Core Logic from Native Hot Paths:** Keep session state machines, ratchet logic, policy checks, and storage interfaces clean and portable while isolating heavy cryptographic or buffer/media operations behind explicit interfaces (`CryptoProvider` / `AeadCipher` / buffer adapters) that can transition to Native (JNI / C FFI / Rust) without rewriting the protocol.
* **Never Invent Cryptographic Primitives:** Build on proven primitives (`X25519`, `Ed25519`, `HKDF-SHA256` / `HKDF-SHA512`, `AES-256-GCM` / `ChaCha20-Poly1305`, and a cryptographically secure RNG) and established protocol patterns rather than custom ciphers, hashes, or RNGs.

### WebRTC & Media Boundary Considerations
* **Transport vs. End-to-End Content Encryption:** Transport encryption (such as TLS or DTLS-SRTP) secures the hop to a server or SFU, whereas true E2EE ensures intermediate nodes cannot access plaintext or media keys.
* **Choosing Where Encryption Happens:** Decide early whether E2EE applies to signaling/messages, group chat, or media frames/DataChannels, and avoid unnecessary buffer copies or JVM garbage-collection pauses on high-throughput media paths.

---

## 2. Complete Core Map & Subsystems

A production-ready E2EE core (`:crypto-core` + `:protocol-core`) spans six coordinated subsystems:

1. **Identity & Device Layer:** Models users, devices (`PeerAddress(userId, deviceId)`), identity keys, safety numbers/fingerprints, and identity-change trust policies.
2. **Pairwise Session & Double Ratchet Layer:** Handles asynchronous X3DH-like initial key agreement, Double Ratchet state (`RK`, `CKs`, `CKr`, `DHs`, `DHr`, `PN`, `Ns`, `Nr`), and bounded skipped message key caching.
3. **Group Session / Sender Key & Epoch Layer:** Manages sender keys, epochs/generations, and key/epoch rotation on membership changes.
4. **Media & Large Payload Layer:** Uses separate per-file/chunk keys for attachments and dedicated domain contexts/key epochs for real-time streams or frames.
5. **Concurrency, Persistence & Guardrails:** Enforces per-session/group serialization (`SessionLock`), atomic state updates, replay protection, and DoS/memory limits.
6. **Error Model & Safe Telemetry:** Returns deterministic typed protocol errors and safe operational metrics without logging plaintext, keys, nonces, or raw payloads.

---

## 3. Core Algorithms & Double Ratchet Mechanics

| Component | Role in Protocol | Recommended Primitives | Critical Requirement |
| :--- | :--- | :--- | :--- |
| **Key Agreement (DH)** | Shared secret derivation in handshake and DH ratchets | **X25519** (Curve25519) | Never reuse ephemeral keys; validate public key inputs |
| **Signing & Identity** | Authenticating prekeys, bundles, and signed envelopes | **Ed25519** (or dedicated signing key) | Verify signatures before trusting or deriving keys |
| **Key Derivation (KDF)** | Deriving root keys, chain keys, and message keys | **HKDF-SHA256** or **HKDF-SHA512** | Enforce distinct, domain-separated `info` labels and salts |
| **Message Encryption** | Confidentiality, integrity, and authenticity | **AES-256-GCM** or **ChaCha20-Poly1305** (AEAD) | **Unique nonce per `(message_key)`** — never reuse a nonce under the same key |
| **Ratchet State Machine** | Continuous key rotation per session and per message | **Double Ratchet** (`RK`, `CKs`, `CKr`, `DHs`, `DHr`, `PN`, `Ns`, `Nr`) | Persist updated state atomically around key advancement |

### Double Ratchet Chains
* **Root Chain (`RK`):** Updated when a new remote DH public key (`DHr`) arrives, deriving a new `RK'` and a new chain key (`CK`) via `HKDF` to provide **Post-Compromise Security** (future secrecy after compromise).
* **Sending Chain (`CKs`):** Derives a single-use `MessageKey` (`MK`) and the next `CKs'` for each outbound message, advancing `Ns`.
* **Receiving Chain (`CKr`):** For an inbound message with counter `N`, derives and caches keys for any skipped messages (`Nr .. N-1`) within configured limits, advances to `N`, and decrypts the payload.

---

## 4. Inner Cryptographic Module (`:crypto-core`) & Performance Guidelines

Organize the innermost cryptographic module into four clean layers:

* **`primitives`:** Pure operations on byte spans (`aeadEncrypt`, `aeadDecrypt`, `dh`, `sign`, `verify`, `hkdf`, `randomBytes`) with zero knowledge of `SessionId`, `PeerAddress`, `GroupId`, or `PreKeyBundle`.
* **`types`:** Dedicated key, public-key, and nonce wrappers so keys, nonces, ciphertexts, and plaintexts are not swapped by mistake.
* **`kdf`:** Centralized, versioned `DomainContext` descriptors (`protocolVersion`, `purpose`, `contextInfo`, `salt`) for strict domain separation across handshakes, ratchets, groups, and media.
* **`provider`:** Swappable runtime implementations (JVM/Kotlin initially, Native via JNI / C FFI / Rust later) behind uniform interfaces.

### Performance & Memory Hygiene Rules
* **Reduce Allocations on Hot Paths:** Reuse buffers and pass offset/length slices where possible to reduce heap allocations and GC pressure.
* **Minimize Cross-Boundary FFI Calls:** Avoid crossing JNI/FFI boundaries per tiny sub-operation when batching or passing flat binary buffers / direct buffers is cleaner and faster.
* **Zeroize Sensitive Key Material:** Keep long-lived state compact, derive per-message keys only when needed, and zeroize temporary key buffers after use.
* **Avoid Reflection & Heavy Serialization Formats:** Use deterministic binary layouts with explicit endianness and lengths instead of reflection or text formats for wire packets and persisted state.
* **Benchmark Realistic Payload Sizes:** Measure throughput and latency across realistic message/frame sizes, including serialization, buffer copying, and lock contention.

---

## 5. Multi-Device, Group Sessions, Concurrency, Limits & Errors

### Multi-Device & Identity Trust
* **Device-Scoped Addressing:** Key pairwise sessions by `(localDeviceId, remoteUserId, remoteDeviceId)` so multiple devices per user do not collide or desynchronize counters (`Ns`, `Nr`).
* **Identity Key Changes & Safety Numbers:** Compute deterministic safety numbers/fingerprints from canonical public keys. When a remote `IdentityKey` changes, surface an explicit trust decision (`FirstUse`, `Trusted`, `UntrustedChangedKey`) rather than silently overwriting active keys against policy.

### Group Sessions (Sender Keys & Epochs)
* **Sender Keys + Epochs:** Each sender maintains an outbound group chain (`GroupId`, `senderAddress`, `epoch`, `chainKey`, `counter`) encrypted once per group message and distributed over secure channels (such as established pairwise sessions).
* **Membership & Epoch Rotation:** Rotate `epoch` / sender keys when members leave or are removed (or on policy schedules) so former members cannot read subsequent group messages, and handle out-of-order group packets or delayed `SenderKeyDistribution` messages cleanly (`MissingSenderKey`).

### Concurrency (`SessionLock`), Limits & Typed Errors
* **Per-Key Locking:** Serialize concurrent `encrypt`/`decrypt` calls per `sessionId` or `(groupId, senderId)` using a lock with a timeout (`SessionLockManager`), never holding locks across network I/O.
* **DoS & Memory Guardrails:** Enforce `maxSkippedMessagesPerChain`, `maxCachedSkippedKeys` with eviction/TTL, `maxPacketBytes`, and handshake/prekey limits so a single high counter cannot trigger expensive KDF loops or unbounded memory growth.
* **Sealed Error Hierarchy:** Return explicit protocol error types (`UntrustedIdentity`, `InvalidSignature`, `InvalidPublicKey`, `SessionNotFound`, `HandshakeFailed`, `MissingSenderKey`, `KeyExpiredOrRotated`, `UnsupportedVersion`, `MalformedPacket`, `ReplayDetected`, `SkippedWindowExceeded`, `AeadAuthenticationFailed`, `StorageError`, `OperationTimeout`) and fail closed on cryptographic or validation errors.

---

## 6. Signing and Validation Procedures

### 6.1 Signing Procedure (PreKeys, Bundles & Control Envelopes)
1. **Canonical Binary Encoding:** Serialize fields in a fixed, unambiguous binary order with explicit lengths and endianness.
2. **Domain-Separated Preamble:** Prefix the canonical bytes with protocol version, structure/purpose tag, and `DomainContext` so signatures cannot be replayed across contexts.
3. **Sign & Zeroize:** Sign the prefixed byte sequence using the signing key and clear temporary signing buffers.
4. **Attach Metadata:** Package the signature alongside key identifiers and protocol version information.

### 6.2 Signature & Identity Trust Validation
1. **Validate Lengths & Structure:** Check byte lengths and encoding of keys, signatures, and fields before cryptographic verification.
2. **Check Identity Trust:** Consult `IdentityKeyStore` for `PeerAddress`; reject or flag unexpected `IdentityKey` changes according to the configured trust policy.
3. **Verify Domain-Bound Signature:** Reconstruct the exact domain-prefixed bytes and verify with `SignatureVerifier.verify(...)`. Fail closed on any failure without storing partial state or consuming one-time prekeys.

### 6.3 Associated Data (AD) Binding
* Include protocol version, sender/recipient or group/session identifiers, ratchet/epoch/counter values, and application context in `AAD` for every AEAD `encrypt` and `decrypt` call.
* Any alteration to headers, counters, session context, or `AAD` causes AEAD tag verification to fail before plaintext is returned.

### 6.4 Inbound Packet, Replay, Decryption & Commit Order
1. **Load & Check State:** Load `SessionState` (or `SenderKeyState`) under `SessionLock` and verify lifecycle validity.
2. **Check Headers, Bounds & Replay:** Validate version, lengths, counter bounds (`maxSkippedMessagesPerChain`), and reject duplicates or already-consumed keys (`ReplayDetected` / `SkippedWindowExceeded`).
3. **Advance Ratchet & Derive Key:** Perform DH ratchet if a new remote DH key is present, cache skipped keys within bounds, and derive the `MessageKey` and nonce.
4. **Authenticate & Decrypt First:** Run AEAD decryption with `AAD`. If authentication fails (`AeadAuthenticationFailed`), abort without mutating counters or cache state and zeroize the key.
5. **Commit Atomically:** Only after successful AEAD decryption, update counters/cache, persist state atomically, and zeroize transient key buffers.

---

## 7. Class & Behavioral Diagrams

### 7.1 Class Diagram: Crypto Primitives, Sessions, Groups & Guardrails

```mermaid
classDiagram
    direction TB

    class DomainContext {
        +protocolVersion: Int
        +purpose: String
        +contextInfo: ByteArray
        +salt: ByteArray?
    }

    class PeerAddress {
        +userId: String
        +deviceId: Int
    }

    class GroupId {
        +value: String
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
        +evaluateTrust(peer: PeerAddress, identityKey: ByteArray): TrustDecision
        +recordIdentity(peer: PeerAddress, identityKey: ByteArray)
    }

    class PreKeyStore {
        <<interface>>
        +loadSignedPreKey(keyId: Int): SignedPreKeyRecord?
        +loadOneTimePreKey(keyId: Int): OneTimePreKeyRecord?
        +consumeOneTimePreKey(keyId: Int): Boolean
    }

    class SessionStore {
        <<interface>>
        +load(sessionId: String): SessionState?
        +saveAtomic(sessionId: String, state: SessionState)
        +remove(sessionId: String)
    }

    class SenderKeyStore {
        <<interface>>
        +loadSenderKey(groupId: GroupId, sender: PeerAddress, epoch: Long): SenderKeyState?
        +saveSenderKeyAtomic(state: SenderKeyState)
    }

    class SkippedKeyCache {
        <<interface>>
        +getAndRemove(scopeId: String, keyId: ByteArray, counter: Long): ByteArray?
        +putBounded(scopeId: String, keyId: ByteArray, counter: Long, messageKey: ByteArray)
    }

    class SessionLockManager {
        <<interface>>
        +withSessionLock(lockKey: String, timeoutMs: Long, block: suspend () -> T): T
    }

    class ProtocolLimits {
        +maxSkippedMessagesPerChain: Int
        +maxCachedSkippedKeys: Int
        +maxPacketBytes: Int
        +lockTimeoutMs: Long
    }

    class SessionState {
        +sessionId: String
        +peer: PeerAddress
        +dhSelf: KeyPairBytes
        +dhRemote: ByteArray?
        +rootKey: ByteArray
        +sendChain: RatchetChain?
        +recvChain: RatchetChain?
        +previousChainLength: Int
    }

    class SenderKeyState {
        +groupId: GroupId
        +sender: PeerAddress
        +epoch: Long
        +chainKey: ByteArray
        +counter: Long
    }

    class RatchetChain {
        +chainKey: ByteArray
        +counter: Long
    }

    class ProtocolEngine {
        -crypto: CryptoSuite
        -identities: IdentityKeyStore
        -preKeys: PreKeyStore
        -sessions: SessionStore
        -senderKeys: SenderKeyStore
        -skippedKeys: SkippedKeyCache
        -locks: SessionLockManager
        -limits: ProtocolLimits
        +startPairwiseSession(peer: PeerAddress, bundle: SignedPreKeyBundle): String
        +encryptPairwise(peer: PeerAddress, plaintext: ByteArray, contextAad: ByteArray): WirePacket
        +decryptPairwise(sender: PeerAddress, packet: WirePacket, contextAad: ByteArray): ByteArray
        +encryptGroup(groupId: GroupId, plaintext: ByteArray, contextAad: ByteArray): GroupPacket
        +decryptGroup(groupId: GroupId, sender: PeerAddress, packet: GroupPacket, contextAad: ByteArray): ByteArray
        +rotateGroupEpoch(groupId: GroupId, activeMembers: List~PeerAddress~): Long
    }

    CryptoSuite --> KeyAgreement
    CryptoSuite --> Signer
    CryptoSuite --> SignatureVerifier
    CryptoSuite --> KeyDerivationFunction
    CryptoSuite --> AeadCipher
    CryptoSuite --> SecureRandomSource

    ProtocolEngine --> CryptoSuite
    ProtocolEngine --> IdentityKeyStore
    ProtocolEngine --> PreKeyStore
    ProtocolEngine --> SessionStore
    ProtocolEngine --> SenderKeyStore
    ProtocolEngine --> SkippedKeyCache
    ProtocolEngine --> SessionLockManager
    ProtocolEngine --> ProtocolLimits
    ProtocolEngine --> PeerAddress
    ProtocolEngine --> GroupId

    SessionState --> PeerAddress
    SessionState --> RatchetChain
    SenderKeyState --> GroupId
    SenderKeyState --> PeerAddress