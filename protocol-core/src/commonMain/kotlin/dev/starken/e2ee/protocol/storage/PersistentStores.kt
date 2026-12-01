package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.crypto.Bytes
import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.protocol.BinaryReader
import dev.starken.e2ee.protocol.BinaryWriter
import dev.starken.e2ee.protocol.DeviceDirectory
import dev.starken.e2ee.protocol.DeviceInfo
import dev.starken.e2ee.protocol.IdentityKeyPair
import dev.starken.e2ee.protocol.IdentityKeyStore
import dev.starken.e2ee.protocol.IdentityPublicKeys
import dev.starken.e2ee.protocol.OneTimePreKeyRecord
import dev.starken.e2ee.protocol.PeerAddress
import dev.starken.e2ee.protocol.PreKeyFactory
import dev.starken.e2ee.protocol.PreKeyKind
import dev.starken.e2ee.protocol.PreKeyStore
import dev.starken.e2ee.protocol.ProtocolError
import dev.starken.e2ee.protocol.ProtocolLimits
import dev.starken.e2ee.protocol.SessionRecord
import dev.starken.e2ee.protocol.SignedPreKeyInfo
import dev.starken.e2ee.protocol.SignedPreKeyRecord
import dev.starken.e2ee.protocol.SkippedKeyCache
import dev.starken.e2ee.protocol.SkippedKeyPut
import dev.starken.e2ee.protocol.SkippedKeyRef
import dev.starken.e2ee.protocol.TransactionalSessionStore
import dev.starken.e2ee.protocol.TrustDecision

/*
 * Постоянни стореве върху [BlobStore] + [AtRestProtector]. Всяка стойност е шифрована (контекст "таблица|ключ"),
 * ключовете са hex/цифри. Единственото, което не е шифровано, са метаданни без тайни (индекс на registrationId,
 * срок и пореден номер на пропуснат ключ — нужни за изселване без дешифриране).
 */

private object Tables {
    const val SESSIONS = "sessions"
    const val SESSION_INDEX = "session_index"
    const val SKIPPED = "skipped"
    const val SIGNED_PREKEYS = "signed_prekeys"
    const val ONE_TIME_PREKEYS = "onetime_prekeys"
    const val IDENTITY = "identity"
    const val REMOTE_IDENTITIES = "remote_identities"
    const val DEVICES = "devices"
    const val META = "meta"
}

private object StoreKeys {
    fun user(userId: String): String = userId.encodeToByteArray().toHexString()

    fun peer(peer: PeerAddress): String = "${user(peer.userId)}.${peer.deviceId}"

    fun skipped(scope: String, keyId: ByteArray, counter: Long): String = "${skippedScopePrefix(scope)}${keyId.toHexString()}|$counter"

    fun skippedScopePrefix(scope: String): String = "${scope.encodeToByteArray().toHexString()}|"

    fun context(table: String, key: String): String = "$table|$key"
}

private fun AtRestProtector.sealTo(table: String, key: String, plaintext: ByteArray): ByteArray =
    try {
        seal(plaintext, StoreKeys.context(table, key))
    } finally {
        plaintext.fill(0)
    }

private fun AtRestProtector.openFrom(table: String, key: String, sealed: ByteArray): ByteArray =
    open(sealed, StoreKeys.context(table, key))

/** Таблица на пропуснатите ключове; общa за [PersistentSkippedKeyCache] и атомарния commit на сесиите. */
internal class SkippedKeyTable(
    private val protector: AtRestProtector,
    private val maxEntries: Int,
    private val ttlMillis: Long,
    private val nowMillis: () -> Long,
) {
    private class Meta(val expiresAt: Long, val seq: Long)

    fun get(tx: BlobTransaction, scope: String, keyId: ByteArray, counter: Long): SecretBytes? {
        val key = StoreKeys.skipped(scope, keyId, counter)
        val raw = tx.get(Tables.SKIPPED, key) ?: return null
        val meta = meta(raw)
        if (meta.expiresAt <= nowMillis()) {
            tx.delete(Tables.SKIPPED, key)
            return null
        }
        return SecretBytes.adopt(protector.openFrom(Tables.SKIPPED, key, raw.copyOfRange(HEADER, raw.size)))
    }

    fun remove(tx: BlobTransaction, scope: String, keyId: ByteArray, counter: Long): Boolean {
        val key = StoreKeys.skipped(scope, keyId, counter)
        val existed = tx.get(Tables.SKIPPED, key) != null
        tx.delete(Tables.SKIPPED, key)
        return existed
    }

    fun clearScope(tx: BlobTransaction, scope: String) {
        tx.scan(Tables.SKIPPED, StoreKeys.skippedScopePrefix(scope)).forEach { tx.delete(Tables.SKIPPED, it.key) }
    }

    /** Първо премахва, после добавя; изселването (изтекли, после най-стари) става ЕДИН път на транзакция. */
    fun apply(tx: BlobTransaction, puts: List<SkippedKeyPut>, removes: List<SkippedKeyRef>) {
        for (r in removes) tx.delete(Tables.SKIPPED, StoreKeys.skipped(r.scopeId, r.keyId, r.counter))
        if (puts.isEmpty()) return

        val now = nowMillis()
        val live = LinkedHashMap<String, Long>()
        for (entry in tx.scan(Tables.SKIPPED, "")) {
            val meta = meta(entry.value)
            if (meta.expiresAt <= now) tx.delete(Tables.SKIPPED, entry.key) else live[entry.key] = meta.seq
        }

        var seq = readSeq(tx)
        for (p in puts) {
            val key = StoreKeys.skipped(p.scopeId, p.keyId, p.counter)
            val sealed = p.messageKey.withBytes { protector.seal(it, StoreKeys.context(Tables.SKIPPED, key)) }
            val w = BinaryWriter(HEADER + sealed.size)
            w.u64(now + ttlMillis)
            w.u64(seq)
            w.bytes(sealed)
            tx.put(Tables.SKIPPED, key, w.toByteArray())
            live.remove(key)
            live[key] = seq
            seq++
        }
        writeSeq(tx, seq)

        var excess = live.size - maxEntries
        if (excess > 0) {
            for ((key, _) in live.entries.sortedBy { it.value }) {
                if (excess <= 0) break
                tx.delete(Tables.SKIPPED, key)
                excess--
            }
        }
    }

    private fun meta(raw: ByteArray): Meta =
        decoding {
            val r = BinaryReader(raw)
            Meta(r.u64(), r.u64())
        }

    private fun readSeq(tx: BlobTransaction): Long =
        tx.get(Tables.META, SEQ_KEY)?.let { decoding { BinaryReader(it).u64() } } ?: 0L

    private fun writeSeq(tx: BlobTransaction, seq: Long) {
        val w = BinaryWriter(8)
        w.u64(seq)
        tx.put(Tables.META, SEQ_KEY, w.toByteArray())
    }

    private companion object {
        const val HEADER = 16
        const val SEQ_KEY = "skipped-seq"
    }
}

/** Постоянен кеш за пропуснати ключове (ограничен размер + TTL по стенен часовник). */
public class PersistentSkippedKeyCache internal constructor(
    private val blobs: BlobStore,
    private val table: SkippedKeyTable,
) : SkippedKeyCache {
    override suspend fun get(scopeId: String, keyId: ByteArray, counter: Long): SecretBytes? =
        blobs.transaction { tx -> table.get(tx, scopeId, keyId, counter) }

    override suspend fun remove(scopeId: String, keyId: ByteArray, counter: Long): Boolean =
        blobs.transaction { tx -> table.remove(tx, scopeId, keyId, counter) }

    override suspend fun putBounded(scopeId: String, keyId: ByteArray, counter: Long, messageKey: SecretBytes) {
        blobs.transaction { tx -> table.apply(tx, listOf(SkippedKeyPut(scopeId, keyId, counter, messageKey)), emptyList()) }
    }

    override suspend fun clearScope(scopeId: String) {
        blobs.transaction { tx -> table.clearScope(tx, scopeId) }
    }
}

/** Постоянен сесиен стор; [commit] записва сесията и пропуснатите ключове в ЕДНА транзакция. */
public class PersistentSessionStore internal constructor(
    private val blobs: BlobStore,
    private val protector: AtRestProtector,
    private val skipped: SkippedKeyTable,
) : TransactionalSessionStore {
    override suspend fun load(peer: PeerAddress): SessionRecord? =
        blobs.transaction { tx -> readRecord(tx, peer) }

    override suspend fun saveAtomic(peer: PeerAddress, record: SessionRecord) {
        blobs.transaction { tx -> writeRecord(tx, peer, record) }
    }

    override suspend fun commit(
        peer: PeerAddress,
        record: SessionRecord?,
        put: List<SkippedKeyPut>,
        remove: List<SkippedKeyRef>,
    ) {
        blobs.transaction { tx ->
            skipped.apply(tx, put, remove)
            if (record != null) writeRecord(tx, peer, record)
        }
    }

    /** Изтрива сесиите към peer и пропуснатите им ключове; работи и при повреден запис (не блокира почистването). */
    override suspend fun remove(peer: PeerAddress) {
        blobs.transaction { tx ->
            val record = try {
                readRecord(tx, peer)
            } catch (e: ProtocolError.StorageError) {
                null
            }
            if (record != null) {
                try {
                    (listOf(record.current) + record.previous).forEach { skipped.clearScope(tx, it.sessionId) }
                } finally {
                    record.close()
                }
            }
            val key = StoreKeys.peer(peer)
            tx.delete(Tables.SESSIONS, key)
            tx.delete(Tables.SESSION_INDEX, key)
        }
    }

    override suspend fun sessionRegistrationId(peer: PeerAddress): Int? =
        blobs.transaction { tx ->
            tx.get(Tables.SESSION_INDEX, StoreKeys.peer(peer))?.let { raw ->
                decoding { BinaryReader(raw).u32().toInt() }
            }
        }

    override suspend fun deleteSession(peer: PeerAddress) {
        remove(peer)
    }

    private fun readRecord(tx: BlobTransaction, peer: PeerAddress): SessionRecord? {
        val key = StoreKeys.peer(peer)
        val sealed = tx.get(Tables.SESSIONS, key) ?: return null
        val plaintext = protector.openFrom(Tables.SESSIONS, key, sealed)
        try {
            return StateCodec.decodeSessionRecord(plaintext)
        } finally {
            plaintext.fill(0)
        }
    }

    private fun writeRecord(tx: BlobTransaction, peer: PeerAddress, record: SessionRecord) {
        val key = StoreKeys.peer(peer)
        tx.put(Tables.SESSIONS, key, protector.sealTo(Tables.SESSIONS, key, StateCodec.encodeSessionRecord(record)))
        tx.put(Tables.SESSION_INDEX, key, Bytes.u32be(record.current.remoteRegistrationId))
    }
}

public class PersistentPreKeyStore internal constructor(
    private val blobs: BlobStore,
    private val protector: AtRestProtector,
) : PreKeyStore {
    override suspend fun storeSignedPreKey(record: SignedPreKeyRecord) {
        blobs.transaction { tx ->
            val key = record.id.toString()
            tx.put(Tables.SIGNED_PREKEYS, key, protector.sealTo(Tables.SIGNED_PREKEYS, key, StateCodec.encodeSignedPreKey(record)))
        }
    }

    override suspend fun loadSignedPreKey(keyId: Int): SignedPreKeyRecord? =
        blobs.transaction { tx ->
            val key = keyId.toString()
            tx.get(Tables.SIGNED_PREKEYS, key)?.let { sealed -> decrypt(Tables.SIGNED_PREKEYS, key, sealed, StateCodec::decodeSignedPreKey) }
        }

    override suspend fun storeOneTimePreKeys(records: List<OneTimePreKeyRecord>) {
        blobs.transaction { tx ->
            for (record in records) {
                val key = record.id.toString()
                tx.put(Tables.ONE_TIME_PREKEYS, key, protector.sealTo(Tables.ONE_TIME_PREKEYS, key, StateCodec.encodeOneTimePreKey(record)))
            }
        }
    }

    override suspend fun loadOneTimePreKey(keyId: Int): OneTimePreKeyRecord? =
        blobs.transaction { tx ->
            val key = keyId.toString()
            tx.get(Tables.ONE_TIME_PREKEYS, key)?.let { sealed -> decrypt(Tables.ONE_TIME_PREKEYS, key, sealed, StateCodec::decodeOneTimePreKey) }
        }

    override suspend fun consumeOneTimePreKey(keyId: Int): Boolean =
        blobs.transaction { tx ->
            val key = keyId.toString()
            val existed = tx.get(Tables.ONE_TIME_PREKEYS, key) != null
            tx.delete(Tables.ONE_TIME_PREKEYS, key)
            existed
        }

    override suspend fun oneTimePreKeyCount(): Int = blobs.transaction { tx -> tx.scan(Tables.ONE_TIME_PREKEYS, "").size }

    override suspend fun allocateIds(kind: PreKeyKind, count: Int): Int {
        require(count in 1..PreKeyFactory.MAX_BATCH) { "invalid count" }
        return blobs.transaction { tx ->
            val key = if (kind == PreKeyKind.SIGNED) "prekey-id-signed" else "prekey-id-onetime"
            val first = tx.get(Tables.META, key)?.let { decoding { BinaryReader(it).u32() } } ?: 1L
            if (first + count - 1 > Int.MAX_VALUE) throw ProtocolError.StorageError(IllegalStateException("prekey id space exhausted"))
            val w = BinaryWriter(4)
            w.u32(first + count)
            tx.put(Tables.META, key, w.toByteArray())
            first.toInt()
        }
    }

    override suspend fun listSignedPreKeys(): List<SignedPreKeyInfo> =
        blobs.transaction { tx ->
            tx.scan(Tables.SIGNED_PREKEYS, "").map { entry ->
                val record = decrypt(Tables.SIGNED_PREKEYS, entry.key, entry.value, StateCodec::decodeSignedPreKey)
                try {
                    SignedPreKeyInfo(record.id, record.timestampMillis)
                } finally {
                    record.close()
                }
            }.sortedBy { it.id }
        }

    override suspend fun deleteSignedPreKey(keyId: Int): Boolean =
        blobs.transaction { tx ->
            val key = keyId.toString()
            val existed = tx.get(Tables.SIGNED_PREKEYS, key) != null
            tx.delete(Tables.SIGNED_PREKEYS, key)
            existed
        }

    private fun <T> decrypt(table: String, key: String, sealed: ByteArray, decode: (ByteArray) -> T): T {
        val plaintext = protector.openFrom(table, key, sealed)
        try {
            return decode(plaintext)
        } finally {
            plaintext.fill(0)
        }
    }
}

/**
 * Постоянен стор за идентичности. Локалната идентичност (адрес, registrationId, ключове) се създава при първото
 * [open] и после се чете; доверените отдалечени идентичности са по потребител.
 */
public class PersistentIdentityKeyStore private constructor(
    private val blobs: BlobStore,
    private val protector: AtRestProtector,
    private val localAddress: PeerAddress,
    private val identity: IdentityKeyPair,
    private val registrationId: Int,
) : IdentityKeyStore, AutoCloseable {
    override suspend fun getLocalAddress(): PeerAddress = localAddress

    override suspend fun getLocalIdentity(): IdentityKeyPair = identity

    override suspend fun getRegistrationId(): Int = registrationId

    override suspend fun evaluateTrust(userId: String, identity: IdentityPublicKeys): TrustDecision {
        val known = getRemoteIdentity(userId)
        return when {
            known == null -> TrustDecision.FIRST_USE
            known == identity -> TrustDecision.TRUSTED
            else -> TrustDecision.UNTRUSTED_CHANGED_KEY
        }
    }

    override suspend fun recordIdentity(userId: String, identity: IdentityPublicKeys) {
        require(userId != localAddress.userId) { "own account identity cannot be overwritten" }
        blobs.transaction { tx ->
            val key = StoreKeys.user(userId)
            tx.put(Tables.REMOTE_IDENTITIES, key, protector.sealTo(Tables.REMOTE_IDENTITIES, key, StateCodec.encodeRemoteIdentity(identity)))
        }
    }

    override suspend fun getRemoteIdentity(userId: String): IdentityPublicKeys? {
        if (userId == localAddress.userId) return identity.publicKeys
        return blobs.transaction { tx ->
            val key = StoreKeys.user(userId)
            tx.get(Tables.REMOTE_IDENTITIES, key)?.let { sealed ->
                StateCodec.decodeRemoteIdentity(protector.openFrom(Tables.REMOTE_IDENTITIES, key, sealed))
            }
        }
    }

    override fun close(): Unit = identity.close()

    public companion object {
        private const val LOCAL_KEY = "local"

        /**
         * Отваря стора или го създава: при първо извикване записва [newIdentity] и [newRegistrationId]; после
         * връща записаните (аргументите се игнорират). Адресът трябва да съвпада със записания.
         * За ново свързано устройство подай `newIdentity = { provisioned.identity }`.
         */
        public suspend fun open(
            blobs: BlobStore,
            protector: AtRestProtector,
            localAddress: PeerAddress,
            newRegistrationId: Int,
            newIdentity: () -> IdentityKeyPair,
        ): PersistentIdentityKeyStore {
            require(newRegistrationId >= 0) { "registrationId must be non-negative" }
            val local = blobs.transaction { tx ->
                val sealed = tx.get(Tables.IDENTITY, LOCAL_KEY)
                if (sealed != null) {
                    val plaintext = protector.openFrom(Tables.IDENTITY, LOCAL_KEY, sealed)
                    try {
                        StateCodec.decodeLocalIdentity(plaintext)
                    } finally {
                        plaintext.fill(0)
                    }
                } else {
                    val created = StateCodec.LocalIdentity(localAddress, newRegistrationId, newIdentity())
                    val plaintext = StateCodec.encodeLocalIdentity(created.address, created.registrationId, created.identity)
                    tx.put(Tables.IDENTITY, LOCAL_KEY, protector.sealTo(Tables.IDENTITY, LOCAL_KEY, plaintext))
                    created
                }
            }
            if (local.address != localAddress) {
                local.identity.close()
                throw ProtocolError.StorageError()
            }
            return PersistentIdentityKeyStore(blobs, protector, localAddress, local.identity, local.registrationId)
        }
    }
}

public class PersistentDeviceDirectory internal constructor(
    private val blobs: BlobStore,
    private val protector: AtRestProtector,
) : DeviceDirectory {
    override suspend fun getDevices(userId: String): List<DeviceInfo>? =
        blobs.transaction { tx ->
            val key = StoreKeys.user(userId)
            tx.get(Tables.DEVICES, key)?.let { StateCodec.decodeDevices(protector.openFrom(Tables.DEVICES, key, it)) }
        }

    override suspend fun setDevices(userId: String, devices: List<DeviceInfo>) {
        blobs.transaction { tx ->
            val key = StoreKeys.user(userId)
            tx.put(Tables.DEVICES, key, protector.sealTo(Tables.DEVICES, key, StateCodec.encodeDevices(devices)))
        }
    }
}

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
