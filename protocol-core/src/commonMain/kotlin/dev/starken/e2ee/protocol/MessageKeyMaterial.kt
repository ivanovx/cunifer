package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.SecretBytes

/** Ключ + nonce за ЕДНО съобщение. Nonce е детерминиран от еднократния message key, затова е уникален. */
public class MessageKeyMaterial(public val aeadKey: SecretBytes, public val nonce: ByteArray) : AutoCloseable {
    override fun close() {
        aeadKey.wipe()
        nonce.fill(0)
    }
}
