package dev.starken.e2ee.protocol

public class EstablishedSession(
    public val sessionId: String,
    /** Решението за доверие към идентичността на peer-а (за показване на предупреждение при промяна). */
    public val trust: TrustDecision,
)
