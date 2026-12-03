package dev.starken.e2ee.protocol.storage

/**
 * Асинхронен траен слой под [CachingBlobStore]. [commit] трябва да е атомарен.
 */
public interface BlobBackend {
    public suspend fun loadAll(): List<BlobRow>

    public suspend fun commit(changes: List<BlobChange>)
}
