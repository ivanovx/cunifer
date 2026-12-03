package dev.starken.e2ee.protocol

/** Сериализира encrypt/decrypt по ключ (sessionId или groupId+sender). Не дръж ключ през мрежов I/O. */
public interface SessionLockManager {
    /** @throws ProtocolError.OperationTimeout ако ключалката не е получена в [timeoutMillis]. */
    public suspend fun <T> withSessionLock(lockKey: String, timeoutMillis: Long, block: suspend () -> T): T
}
