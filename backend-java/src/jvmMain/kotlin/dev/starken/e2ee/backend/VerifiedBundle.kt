package dev.starken.e2ee.backend

/** Резултат от успешна проверка на bundle — само публични данни. */
public class VerifiedBundle internal constructor(
    public val userId: String,
    public val deviceId: Int,
    public val registrationId: Int,
    private val signingKey: ByteArray,
    private val dhKey: ByteArray,
    public val signedPreKeyId: Int,
    public val signedPreKeyTimestampMillis: Long,
    public val oneTimePreKeyId: Int?,
    public val oneTimeMlKemPreKeyId: Int?,
) {
    public val identitySigningKey: ByteArray get() = signingKey.copyOf()

    public val identityDhKey: ByteArray get() = dhKey.copyOf()
}
