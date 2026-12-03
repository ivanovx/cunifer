package dev.starken.e2ee.protocol

public class SkippedKeyRef(
    public val scopeId: String,
    public val keyId: ByteArray,
    public val counter: Long,
)
