package dev.starken.e2ee.protocol

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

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
