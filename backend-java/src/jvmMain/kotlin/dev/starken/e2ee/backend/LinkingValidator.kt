package dev.starken.e2ee.backend

import dev.starken.e2ee.protocol.LinkingRequest
import dev.starken.e2ee.protocol.ProtocolError
import dev.starken.e2ee.protocol.ProvisioningEnvelope

/** Структурна проверка на съобщенията за свързване на устройство, които сървърът само препраща. */
public object LinkingValidator {
    @JvmStatic
    @Throws(ProtocolError::class)
    public fun checkLinkingRequest(bytes: ByteArray) {
        LinkingRequest.decode(bytes)
    }

    @JvmStatic
    @Throws(ProtocolError::class)
    public fun checkProvisioningEnvelope(bytes: ByteArray) {
        ProvisioningEnvelope.decode(bytes)
    }
}
