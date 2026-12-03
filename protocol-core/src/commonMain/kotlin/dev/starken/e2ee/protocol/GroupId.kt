package dev.starken.e2ee.protocol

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
