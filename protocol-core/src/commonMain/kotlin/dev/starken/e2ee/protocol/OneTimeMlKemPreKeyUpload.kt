package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.MlKem768PublicKey

public class OneTimeMlKemPreKeyUpload(
    public val id: Int,
    public val publicKey: MlKem768PublicKey,
    signature: ByteArray,
) {
    private val signatureBytes: ByteArray = signature.also {
        require(it.size == PreKeyBundle.SIGNATURE_SIZE) { "signature must be ${PreKeyBundle.SIGNATURE_SIZE} bytes" }
    }.copyOf()

    init {
        require(id >= 0) { "id must be non-negative" }
    }

    public val signature: ByteArray get() = signatureBytes.copyOf()
}
