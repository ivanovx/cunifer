package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.PublicKeyBytes

/**
 * Всички сесии към един peer: [current] и ограничен архив [previous] за закъснели съобщения
 * и едновременно инициирани сесии.
 */
public class SessionRecord(
    public val current: SessionState,
    previous: List<SessionState> = emptyList(),
) : AutoCloseable {
    private val previousList: List<SessionState> = previous.toList()

    public val previous: List<SessionState> get() = previousList

    public fun copy(): SessionRecord = SessionRecord(current.copy(), previousList.map { it.copy() })

    public fun hasBaseKey(key: PublicKeyBytes): Boolean =
        current.baseKey == key || previousList.any { it.baseKey == key }

    /** Нова текуща сесия; старата влиза в архива като копие. [newCurrent] се поема. */
    public fun withNewCurrent(newCurrent: SessionState, maxArchived: Int): SessionRecord {
        val archived = ArrayList<SessionState>()
        archived += current.copy()
        previousList.forEach { archived += it.copy() }
        while (archived.size > maxArchived) archived.removeAt(archived.size - 1).close()
        return SessionRecord(newCurrent, archived)
    }

    override fun close() {
        current.close()
        previousList.forEach { it.close() }
    }
}
