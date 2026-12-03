package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.MlKem768Encapsulation
import dev.starken.e2ee.crypto.PublicKeyBytes

/** X3DH данни на инициатора, докато не е получен първи отговор — до тогава всяко съобщение е [PreKeyMessage]. */
public class PendingPreKey(
    public val ephemeralKey: PublicKeyBytes,
    public val signedPreKeyId: Int,
    public val oneTimePreKeyId: Int?,
    signature: ByteArray,
    public val registrationId: Int,
    public val oneTimeMlKemPreKeyId: Int? = null,
    oneTimeMlKemCiphertext: ByteArray? = null,
) {
    private val signatureBytes: ByteArray = signature.copyOf()
    private val mlKemCiphertextBytes: ByteArray? = oneTimeMlKemCiphertext?.copyOf()

    public val signature: ByteArray get() = signatureBytes.copyOf()
    public val oneTimeMlKemCiphertext: ByteArray? get() = mlKemCiphertextBytes?.copyOf()

    init {
        require((oneTimeMlKemPreKeyId == null) == (mlKemCiphertextBytes == null)) {
            "one-time ML-KEM prekey id and ciphertext go together"
        }
        require(oneTimeMlKemPreKeyId == null || oneTimeMlKemPreKeyId >= 0) {
            "oneTimeMlKemPreKeyId must be non-negative"
        }
        require(
            mlKemCiphertextBytes == null ||
                mlKemCiphertextBytes.size == MlKem768Encapsulation.CIPHERTEXT_SIZE,
        ) { "invalid ML-KEM-768 ciphertext size" }
    }
}
