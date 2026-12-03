package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.PublicKeyBytes

/** X3DH данни на инициатора, докато не е получен първи отговор — до тогава всяко съобщение е [PreKeyMessage]. */
public class PendingPreKey(
    public val ephemeralKey: PublicKeyBytes,
    public val signedPreKeyId: Int,
    public val oneTimePreKeyId: Int?,
    signature: ByteArray,
    public val registrationId: Int,
) {
    private val signatureBytes: ByteArray = signature.copyOf()

    public val signature: ByteArray get() = signatureBytes.copyOf()
}
