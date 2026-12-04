package dev.starken.e2ee.protocol

/** Whether a persisted message payload is still waiting for the application to acknowledge delivery. */
public enum class ProtocolDeliveryStatus {
    PENDING,
    ACKNOWLEDGED,
}

/**
 * An idempotency record for an application-owned message ID. The payload is cleared after acknowledgement,
 * while its request digest is retained to reject ID reuse and prevent duplicate ratchet advancement.
 */
public class StoredProtocolDelivery(
    public val status: ProtocolDeliveryStatus,
    requestDigest: ByteArray,
    payload: ByteArray?,
) {
    private val digestBytes = requestDigest.also {
        require(it.size == REQUEST_DIGEST_SIZE) { "request digest must be $REQUEST_DIGEST_SIZE bytes" }
    }.copyOf()
    private val payloadBytes = payload?.copyOf()

    init {
        require((status == ProtocolDeliveryStatus.PENDING) == (payloadBytes != null)) {
            "pending deliveries require a payload and acknowledged deliveries must not have one"
        }
    }

    public val requestDigest: ByteArray get() = digestBytes.copyOf()

    public val payload: ByteArray? get() = payloadBytes?.copyOf()

    internal fun wipe() {
        digestBytes.fill(0)
        payloadBytes?.fill(0)
    }

    public companion object {
        public const val REQUEST_DIGEST_SIZE: Int = 64
    }
}
