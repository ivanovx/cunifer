package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.protocol.ProtocolLimits
import dev.starken.e2ee.protocol.TransactionalSessionStore

/**
 * Всичко постоянно на едно място: подай `state.sessions` и `state.skippedKeys` на [dev.starken.e2ee.protocol.ProtocolEngine]
 * — тъй като `sessions` е [TransactionalSessionStore], сесията и пропуснатите ключове се записват атомарно.
 * [nowMillis] е СТЕНЕН часовник (TTL трябва да оцелява при рестарт).
 */
public class PersistentState(
    blobs: BlobStore,
    protector: AtRestProtector,
    limits: ProtocolLimits = ProtocolLimits.DEFAULT,
    nowMillis: () -> Long,
) {
    private val table = SkippedKeyTable(protector, limits.maxCachedSkippedKeys, limits.skippedKeyTtlMillis, nowMillis)

    public val sessions: PersistentSessionStore = PersistentSessionStore(blobs, protector, table)
    public val skippedKeys: PersistentSkippedKeyCache = PersistentSkippedKeyCache(blobs, table)
    public val preKeys: PersistentPreKeyStore = PersistentPreKeyStore(blobs, protector)
    public val devices: PersistentDeviceDirectory = PersistentDeviceDirectory(blobs, protector)
}
