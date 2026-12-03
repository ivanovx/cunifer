package dev.starken.e2ee.protocol

/** 60 цифри (12 групи по 5), еднакви и при двете страни. */
public class SafetyNumber internal constructor(public val digits: String) {
    public fun formatted(): String = digits.chunked(GROUP).joinToString(" ")

    override fun equals(other: Any?): Boolean = other is SafetyNumber && digits == other.digits

    override fun hashCode(): Int = digits.hashCode()

    override fun toString(): String = formatted()

    public companion object {
        public const val GROUP: Int = 5
        public const val LENGTH: Int = 60
    }
}
