package dev.starken.e2ee.protocol

/**
 * Сесиен стор, който записва сесията и пропуснатите ключове в една транзакция.
 */
public interface TransactionalSessionStore : SessionStore {
    /** Атомарно: [remove], после [put], после — ако не е null — [record]. */
    public suspend fun commit(
        peer: PeerAddress,
        record: SessionRecord?,
        put: List<SkippedKeyPut>,
        remove: List<SkippedKeyRef>,
    )
}
