package dev.starken.e2ee.protocol

public enum class TargetSessionStatus {
    /** Има сесия и тя съответства на текущата регистрация на устройството. */
    READY,

    /** Няма сесия — нужни са prekey bundle и handshake. */
    NEEDS_SESSION,

    /** Има сесия, но устройството е пререгистрирано (друг registrationId) — сесията е невалидна. */
    STALE_SESSION,
}
