package dev.starken.e2ee.protocol

/** DoS/памет guardrails. Единичен висок counter не може да предизвика неограничен KDF цикъл. */
public data class ProtocolLimits(
    public val maxSkippedMessagesPerChain: Int = 1_000,
    public val maxCachedSkippedKeys: Int = 2_000,
    public val maxPacketBytes: Int = 1 shl 20,
    public val lockTimeoutMillis: Long = 5_000,
    public val skippedKeyTtlMillis: Long = 7L * 24 * 60 * 60 * 1000,
    /** Колко стари сесии към един peer се пазят за закъснели съобщения и едновременно инициирани сесии. */
    public val maxArchivedSessions: Int = 5,
) {
    init {
        require(maxSkippedMessagesPerChain >= 0)
        require(maxCachedSkippedKeys >= 1)
        require(maxPacketBytes >= 1)
        require(lockTimeoutMillis >= 1)
        require(skippedKeyTtlMillis >= 1)
        require(maxArchivedSessions >= 0)
    }

    public companion object {
        public val DEFAULT: ProtocolLimits = ProtocolLimits()
    }
}
