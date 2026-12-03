package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.KeyPairBytes

public class SignedPreKeyRecord(
    public val id: Int,
    public val keyPair: KeyPairBytes,
    public val timestampMillis: Long,
    signature: ByteArray,
) : AutoCloseable {
    private val signatureBytes: ByteArray = signature.copyOf()

    public val signature: ByteArray get() = signatureBytes.copyOf()

    override fun close(): Unit = keyPair.close()
}
