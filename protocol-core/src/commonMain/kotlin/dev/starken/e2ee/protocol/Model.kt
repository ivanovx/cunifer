package dev.starken.e2ee.protocol

/**
 * Адресира конкретно УСТРОЙСТВО на потребител. Сесиите и prekeys са по устройство; идентичността и доверието
 * са по потребител ([userId]) — един потребител може да ползва много устройства.
 */
public data class PeerAddress(public val userId: String, public val deviceId: Int) {
    init {
        require(userId.isNotEmpty() && userId.length <= MAX_USER_ID_LENGTH) { "invalid userId" }
        require(deviceId >= 0) { "deviceId must be non-negative" }
    }

    override fun toString(): String = "$userId.$deviceId"

    public companion object {
        public const val MAX_USER_ID_LENGTH: Int = 256
    }
}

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

/** Идентификатор на група. */
public data class GroupId(public val value: String) {
    init {
        require(value.isNotEmpty() && value.length <= MAX_LENGTH) { "invalid group id" }
    }

    override fun toString(): String = value

    public companion object {
        public const val MAX_LENGTH: Int = 256
    }
}
