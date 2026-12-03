# Java Backend Helpers

`:backend-java` provides JVM-callable validation and inspection helpers for applications that host bundles or relay opaque packets. It is not a server framework and does not provide HTTP endpoints, account authentication, persistence, or message decryption.

## Component model

<!-- mermaid-checked: all class identifiers are unique and relationships use valid Mermaid classDiagram syntax -->
```mermaid
classDiagram
    class BundleVerifier
    class BundleAssembler
    class PacketInspector
    class LinkingValidator
    class VerifiedBundle
    class PacketInfo
    class PreKeyBundle
    class PreKeyBundleVerifier
    class InboundPacket
    class LinkingRequest
    class ProvisioningEnvelope
    class ProtocolError

    BundleVerifier --> PreKeyBundle : decodes upload
    BundleVerifier --> PreKeyBundleVerifier : verifies structure and signature
    BundleVerifier --> VerifiedBundle : returns public data
    BundleAssembler --> PreKeyBundle : adds one-time public key
    PacketInspector --> InboundPacket : decodes packet type
    PacketInspector --> PacketInfo : returns safe metadata
    LinkingValidator --> LinkingRequest : validates encoding
    LinkingValidator --> ProvisioningEnvelope : validates encoding
    BundleVerifier ..> ProtocolError : reports protocol errors
    PacketInspector ..> ProtocolError : reports protocol errors
    LinkingValidator ..> ProtocolError : reports protocol errors
```

## API inventory

| API | Input and output | Behavior |
|---|---|---|
| `BundleVerifier.verifyUpload` | Encoded bundle, authenticated user/device, current time, optional pinned identity keys; returns `VerifiedBundle` | Decodes and validates suite, address, signed-prekey age, public keys, signature, and optional identity pin |
| `BundleAssembler.withOneTimePreKey` | Stored bundle and one-time public key; returns encoded bundle | Adds one one-time prekey to a bundle that does not already contain one |
| `PacketInspector.inspect` | Encoded packet and optional maximum size; returns `PacketInfo` | Strictly parses the inbound packet and returns only packet kind, version, suite, size, and prekey sender address when present |
| `LinkingValidator.checkLinkingRequest` | Encoded link request | Checks that request bytes decode under the protocol's validation rules |
| `LinkingValidator.checkProvisioningEnvelope` | Encoded provisioning envelope | Checks envelope structure; does not decrypt the envelope |

`BundleVerifier` accepts suite IDs 1 and 2 by default, allows a maximum signed-prekey age of 30 days, and permits five minutes of clock skew. The caller must pass the authenticated account/device identity; the helper does not authenticate that principal itself. Optional pinned signing and DH keys are compared against the uploaded identity keys.

`VerifiedBundle` contains only public values: user/device IDs, registration ID, identity public keys, signed-prekey metadata, and optional one-time-prekey ID. `PacketInfo` intentionally excludes ciphertext and plaintext.

## Upload validation flow

The host application authenticates the uploader and supplies those verified identity claims to the helper. It remains responsible for storing the validated bundle, enforcing account/device authorization, and publishing a fetchable bundle.

<!-- mermaid-checked: every participant uses `participant Id as "Label"`, no \n in aliases/messages/notes, every alt/opt/loop closed by end, no `:` inside any alias -->
```mermaid
sequenceDiagram
    participant Client as "Client"
    participant Host as "Host application"
    participant Auth as "Authentication layer"
    participant Verifier as "BundleVerifier"
    participant Store as "Application bundle storage"

    Client->>Host: Submit encoded bundle
    Host->>Auth: Authenticate account and device
    Auth-->>Host: Verified user and device identity
    Host->>Verifier: Verify bundle against authenticated address
    alt Bundle invalid or pinned identity changed
        Verifier-->>Host: Return ProtocolError
        Host-->>Client: Reject upload
    else Bundle accepted
        Verifier-->>Host: Return public VerifiedBundle
        Host->>Store: Persist encoded bundle and public metadata
        Store-->>Host: Confirm storage
        Host-->>Client: Acknowledge upload
    end
```

## Relay-side packet inspection

The host can call `PacketInspector.inspect` before storage or forwarding to reject malformed and oversized packets and to route a first-message packet using its sender address. This is structural parsing only. It does not authenticate the transport sender, validate session state, verify a prekey-message signature, or decrypt a message.

`BundleAssembler` is a helper for attaching a one-time public key to the stored signed bundle when serving a fetch. The host must allocate and atomically consume one-time prekeys according to its own account protocol. The helper does not implement that database transaction or the upload/download endpoints.
