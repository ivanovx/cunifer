package dev.starken.e2ee.protocol

import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** Сериализира encrypt/decrypt по ключ (sessionId или groupId+sender). Не дръж ключ през мрежов I/O. */
public interface SessionLockManager {
    /** @throws ProtocolError.OperationTimeout ако ключалката не е получена в [timeoutMillis]. */
    public suspend fun <T> withSessionLock(lockKey: String, timeoutMillis: Long, block: suspend () -> T): T
}

public class MutexSessionLockManager : SessionLockManager {
    private class Entry {
        val mutex = Mutex()
        var users = 0
    }

    private val guard = Mutex()
    private val locks = HashMap<String, Entry>()

    override suspend fun <T> withSessionLock(lockKey: String, timeoutMillis: Long, block: suspend () -> T): T {
        val entry = guard.withLock { locks.getOrPut(lockKey) { Entry() }.also { it.users++ } }
        try {
            withTimeoutOrNull(timeoutMillis) {
                entry.mutex.lock()
                true
            } ?: throw ProtocolError.OperationTimeout()
            try {
                return block()
            } finally {
                entry.mutex.unlock()
            }
        } finally {
            withContext(NonCancellable) {
                guard.withLock {
                    entry.users--
                    if (entry.users == 0) locks.remove(lockKey)
                }
            }
        }
    }
}
