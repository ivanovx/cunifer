package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.SecretBytes
/**
 * Ограничен кеш за ключове на пропуснати/пренаредени съобщения.
 *
 * Отклонение от spec: вместо `getAndRemove` има [get] + [remove]. Ключът се изтрива едва след
 * УСПЕШЕН AEAD decrypt; иначе фалшифициран пакет с известен counter би "изгорил" истинския ключ
 * (загуба на съобщение / DoS).
 */
public interface SkippedKeyCache {
    /** Връща КОПИЕ на ключа (или null); не го премахва. */
    public suspend fun get(scopeId: String, keyId: ByteArray, counter: Long): SecretBytes?

    public suspend fun remove(scopeId: String, keyId: ByteArray, counter: Long): Boolean

    /** Записва КОПИЕ на [messageKey]; при препълване изважда най-старите, просрочените се чистят. */
    public suspend fun putBounded(scopeId: String, keyId: ByteArray, counter: Long, messageKey: SecretBytes)

    public suspend fun clearScope(scopeId: String)
}
