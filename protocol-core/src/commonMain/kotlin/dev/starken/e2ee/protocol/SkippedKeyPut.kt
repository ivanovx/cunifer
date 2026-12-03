package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.SecretBytes

/** Запис в кеша за пропуснати ключове. Сторът копира/шифрова [messageKey]. */
public class SkippedKeyPut(
    public val scopeId: String,
    public val keyId: ByteArray,
    public val counter: Long,
    public val messageKey: SecretBytes,
)
