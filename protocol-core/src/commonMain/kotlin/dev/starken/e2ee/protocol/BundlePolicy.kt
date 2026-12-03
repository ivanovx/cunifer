package dev.starken.e2ee.protocol

public class BundlePolicy(
    public val maxSignedPreKeyAgeMillis: Long = 30L * 24 * 60 * 60 * 1000,
    public val maxClockSkewMillis: Long = 5L * 60 * 1000,
    public val identityChangePolicy: IdentityChangePolicy = IdentityChangePolicy.REJECT,
) {
    init {
        require(maxSignedPreKeyAgeMillis >= 1 && maxClockSkewMillis >= 0)
    }
}
