package dev.starken.e2ee.protocol

/**
 * Типизирани протоколни грешки (fail closed). Съобщенията и полетата НИКОГА не съдържат
 * ключове, nonce-ове, plaintext или сурови payload-и — безопасни са за логване.
 */
public sealed class ProtocolError(message: String, cause: Throwable? = null) : Exception(message, cause) {
    public class UntrustedIdentity(cause: Throwable? = null) : ProtocolError("Remote identity key is not trusted", cause)
    public class InvalidSignature(cause: Throwable? = null) : ProtocolError("Signature verification failed", cause)
    public class InvalidPublicKey(cause: Throwable? = null) : ProtocolError("Invalid public key", cause)
    public class SessionNotFound(cause: Throwable? = null) : ProtocolError("Session not found", cause)
    public class HandshakeFailed(cause: Throwable? = null) : ProtocolError("Handshake failed", cause)
    public class PostQuantumUnavailable(cause: Throwable? = null) :
        ProtocolError("Post-quantum handshake capability is unavailable", cause)
    public class MissingSenderKey(cause: Throwable? = null) : ProtocolError("Sender key not available", cause)
    public class KeyExpiredOrRotated(cause: Throwable? = null) : ProtocolError("Key expired or rotated", cause)
    public class UnsupportedVersion(public val version: Int, cause: Throwable? = null) :
        ProtocolError("Unsupported protocol version", cause)
    public class MalformedPacket(cause: Throwable? = null) : ProtocolError("Malformed packet", cause)
    public class ReplayDetected(cause: Throwable? = null) : ProtocolError("Replay detected", cause)
    public class SkippedWindowExceeded(public val requested: Long, public val limit: Int, cause: Throwable? = null) :
        ProtocolError("Skipped message window exceeded", cause)
    public class AeadAuthenticationFailed(cause: Throwable? = null) : ProtocolError("Message authentication failed", cause)
    public class StorageError(cause: Throwable? = null) : ProtocolError("Storage failure", cause)
    public class AtomicStorageRequired(cause: Throwable? = null) :
        ProtocolError("This operation requires an atomic protocol-state store", cause)
    public class DeliveryIdConflict(cause: Throwable? = null) :
        ProtocolError("Delivery ID was reused for a different request", cause)
    public class DeliveryAlreadyAcknowledged(cause: Throwable? = null) :
        ProtocolError("Delivery was already acknowledged", cause)
    public class DeliveryNotFound(cause: Throwable? = null) :
        ProtocolError("Delivery record was not found", cause)
    public class DeliveryPending(cause: Throwable? = null) :
        ProtocolError("Delivery record is still pending acknowledgement", cause)
    public class OperationTimeout(cause: Throwable? = null) : ProtocolError("Operation timed out", cause)
    public class ProvisioningFailed(cause: Throwable? = null) : ProtocolError("Device linking failed", cause)
    public class DeviceListUnavailable(cause: Throwable? = null) : ProtocolError("Device list is not available", cause)
    public class InvalidDeviceList(cause: Throwable? = null) : ProtocolError("Invalid device list", cause)
}
