package dev.starken.e2ee.protocol.storage

/**
 * Минималният транзакционен key-value слой, върху който стоят всички постоянни стореве. Имплементации:
 * [InMemoryBlobStore] (тестове/разработка) и SQLite през SQLDelight (модул `:storage-sqldelight`).
 */
public interface BlobStore {
    /**
     * Изпълнява [block] атомарно и изолирано: ако завърши — всичките му записи се прилагат; ако хвърли изключение —
     * нито един (rollback), изключението се разпространява. Транзакциите се сериализират.
     */
    public suspend fun <T> transaction(block: (BlobTransaction) -> T): T
}
