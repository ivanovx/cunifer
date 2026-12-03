package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.MlKem768KeyPair

public class OneTimeMlKemPreKeyRecord(
    public val id: Int,
    public val keyPair: MlKem768KeyPair,
) : AutoCloseable {
    init {
        require(id >= 0) { "id must be non-negative" }
    }

    override fun close(): Unit = keyPair.close()
}
