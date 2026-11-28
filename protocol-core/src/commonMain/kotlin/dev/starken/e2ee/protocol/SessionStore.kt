package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.SecretBytes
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

/** Запис в кеша за пропуснати ключове. Сторът копира/шифрова [messageKey] — собствеността остава у извикващия. */
public class SkippedKeyPut(
    public val scopeId: String,
    public val keyId: ByteArray,
    public val counter: Long,
    public val messageKey: SecretBytes,
)

public class SkippedKeyRef(
    public val scopeId: String,
    public val keyId: ByteArray,
    public val counter: Long,
)

/**
 * Сесиен стор, който умее да записва сесията и промените в кеша на пропуснатите ключове В ЕДНА ТРАНЗАКЦИЯ.
 * Ако [ProtocolEngine] получи такъв стор, го ползва за всеки commit (иначе пише поетапно в безопасен ред).
 * Кешът за четене и изтриване на изтекли ключове се подава отделно (обикновено е същият обект/база).
 */
public interface TransactionalSessionStore : SessionStore {
    /** Атомарно: [remove], после [put] (с ограничение на размера/TTL), после — ако не е null — [record]. */
    public suspend fun commit(
        peer: PeerAddress,
        record: SessionRecord?,
        put: List<SkippedKeyPut>,
        remove: List<SkippedKeyRef>,
    )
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
