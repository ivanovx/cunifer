package dev.starken.e2ee.protocol

/**
 * Хранилище сесии, по устройство на peer. [load] връща независимо копие; [saveAtomic] заменя целия запис атомарно.
 */
public interface SessionStore : SessionIndex {
    public suspend fun load(peer: PeerAddress): SessionRecord?

    public suspend fun saveAtomic(peer: PeerAddress, record: SessionRecord)

    public suspend fun remove(peer: PeerAddress)
}
