package dev.starken.e2ee.protocol

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Хранилище за сесии, по устройство на peer. Договор:
 *  - [load] връща НЕЗАВИСИМО копие, което извикващият може да мутира и да занули;
 *  - [saveAtomic] е атомарна замяна на целия запис (всички сесии на peer) и не поема собствеността върху [record];
 *  - имплементацията на [SessionIndex] е изглед върху същите данни (registrationId на текущата сесия).
 */
public interface SessionStore : SessionIndex {
    public suspend fun load(peer: PeerAddress): SessionRecord?

    public suspend fun saveAtomic(peer: PeerAddress, record: SessionRecord)

    public suspend fun remove(peer: PeerAddress)
}

public class InMemorySessionStore : SessionStore {
    private val mutex = Mutex()
    private val records = HashMap<PeerAddress, SessionRecord>()

    override suspend fun load(peer: PeerAddress): SessionRecord? = mutex.withLock { records[peer]?.copy() }

    override suspend fun saveAtomic(peer: PeerAddress, record: SessionRecord) {
        mutex.withLock { records.put(peer, record.copy())?.close() }
    }

    override suspend fun remove(peer: PeerAddress) {
        mutex.withLock { records.remove(peer)?.close() }
    }

    override suspend fun sessionRegistrationId(peer: PeerAddress): Int? =
        mutex.withLock { records[peer]?.current?.remoteRegistrationId }

    override suspend fun deleteSession(peer: PeerAddress) {
        remove(peer)
    }
}
