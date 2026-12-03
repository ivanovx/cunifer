package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.KeyPairBytes

public class OneTimePreKeyRecord(
    public val id: Int,
    public val keyPair: KeyPairBytes,
) : AutoCloseable {
    override fun close(): Unit = keyPair.close()
}
