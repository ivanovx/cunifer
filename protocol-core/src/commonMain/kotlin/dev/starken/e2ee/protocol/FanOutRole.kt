package dev.starken.e2ee.protocol

public enum class FanOutRole {
    /** Устройство на получателя. */
    RECIPIENT,

    /** Друго устройство на ПОДАТЕЛЯ — получава копие, за да е синхронизиран разговорът. */
    SELF_SYNC,
}
