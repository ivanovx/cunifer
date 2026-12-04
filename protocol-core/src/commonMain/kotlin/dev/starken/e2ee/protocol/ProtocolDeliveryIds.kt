package dev.starken.e2ee.protocol

internal object ProtocolDeliveryIds {
    fun validate(messageId: String) {
        require(messageId.encodeToByteArray().size in 1..256) {
            "message ID must contain between 1 and 256 UTF-8 bytes"
        }
    }
}
