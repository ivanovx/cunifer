package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.protocol.ProtocolLimits
import dev.starken.e2ee.protocol.TransactionalSessionStore

/**
 * Всичко постоянно на едно място. Използвай същия [BlobStore] и за
 * [PersistentIdentityKeyStore.open]; първоначалното приемане транзакционно записва сесия, skipped keys, prekey
 * консумиране и remote identity само когато всички persistent адаптери споделят този store.
 * [nowMillis] е СТЕНЕН часовник (TTL трябва да оцелява при рестарт).
 */
public class PersistentState(
    blobs: BlobStore,
    protector: AtRestProtector,
    limits: ProtocolLimits = ProtocolLimits.DEFAULT,
    nowMillis: () -> Long,
) {
    private val table = SkippedKeyTable(protector, limits.maxCachedSkippedKeys, limits.skippedKeyTtlMillis, nowMillis)

    public val sessions: PersistentSessionStore =
        PersistentSessionStore(blobs, protector, table, deliveryPayloadLimit(limits.maxPacketBytes))
    public val skippedKeys: PersistentSkippedKeyCache = PersistentSkippedKeyCache(blobs, table)
    public val preKeys: PersistentPreKeyStore = PersistentPreKeyStore(blobs, protector)
    public val devices: PersistentDeviceDirectory = PersistentDeviceDirectory(blobs, protector)

    private companion object {
        fun deliveryPayloadLimit(maxPacketBytes: Int): Int =
            (maxPacketBytes.toLong() + 4_096).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }
}
