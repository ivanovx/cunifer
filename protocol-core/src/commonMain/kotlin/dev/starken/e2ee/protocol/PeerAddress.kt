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
