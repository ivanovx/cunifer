package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.ProtocolVersion

/** Страна на НОВОТО устройство. */
public class DeviceLinkInitiator(private val suite: CryptoSuite) {
    public fun start(nowMillis: Long): LinkingSession {
        val ephemeral = suite.keyAgreement.generateKeyPair()
        val request = LinkingRequest(
            ProtocolVersion.V1, suite.suiteId, ephemeral.publicKey,
            suite.random.nextBytes(LinkingRequest.LINK_ID_SIZE), nowMillis,
        )
        return LinkingSession(suite, ephemeral, request)
    }
}
