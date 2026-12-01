package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.ProtocolVersion
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

public class SignedPreKeyRecord(
    public val id: Int,
    public val keyPair: KeyPairBytes,
    public val timestampMillis: Long,
    signature: ByteArray,
) : AutoCloseable {
    private val signatureBytes: ByteArray = signature.copyOf()

    public val signature: ByteArray get() = signatureBytes.copyOf()

    override fun close(): Unit = keyPair.close()
}

public class OneTimePreKeyRecord(
    public val id: Int,
    public val keyPair: KeyPairBytes,
) : AutoCloseable {
    override fun close(): Unit = keyPair.close()
}

/**
 * Хранилище за prekeys. Едноктратните ключове се консумират САМО след успешен handshake
 * (spec §6.2: при грешка не се консумира нищо).
 */
public class SignedPreKeyInfo(public val id: Int, public val timestampMillis: Long)

public enum class PreKeyKind { SIGNED, ONE_TIME }

public interface PreKeyStore {
    /** Сторът пази СОБСТВЕНО копие; извикващият запазва собствеността върху [record]. */
    public suspend fun storeSignedPreKey(record: SignedPreKeyRecord)

    /** Връща НЕЗАВИСИМО копие — извикващият го затваря ([AutoCloseable]) след употреба. */
    public suspend fun loadSignedPreKey(keyId: Int): SignedPreKeyRecord?

    public suspend fun storeOneTimePreKeys(records: List<OneTimePreKeyRecord>)

    /** Връща НЕЗАВИСИМО копие — извикващият го затваря след употреба. */
    public suspend fun loadOneTimePreKey(keyId: Int): OneTimePreKeyRecord?

    /** Атомарно: `true` точно веднъж за даден id; ключът се зануллява. */
    public suspend fun consumeOneTimePreKey(keyId: Int): Boolean

    public suspend fun oneTimePreKeyCount(): Int

    /**
     * Резервира [count] поредни ID-та, които НИКОГА не се използват повторно (монотонен брояч, постоянен при рестарт).
     * Връща първото. Повторно ID би накарало инициатор, който е взел стария ключ, да се провали при handshake.
     */
    public suspend fun allocateIds(kind: PreKeyKind, count: Int): Int

    /** Само метаданни — без тайни. */
    public suspend fun listSignedPreKeys(): List<SignedPreKeyInfo>

    public suspend fun deleteSignedPreKey(keyId: Int): Boolean
}

public class InMemoryPreKeyStore : PreKeyStore {
    private val mutex = Mutex()
    private val signed = HashMap<Int, SignedPreKeyRecord>()
    private val oneTime = HashMap<Int, OneTimePreKeyRecord>()

    override suspend fun storeSignedPreKey(record: SignedPreKeyRecord) {
        mutex.withLock { signed.put(record.id, copyOf(record))?.close() }
    }

    override suspend fun loadSignedPreKey(keyId: Int): SignedPreKeyRecord? =
        mutex.withLock { signed[keyId]?.let { copyOf(it) } }

    override suspend fun storeOneTimePreKeys(records: List<OneTimePreKeyRecord>) {
        mutex.withLock { records.forEach { oneTime.put(it.id, copyOf(it))?.close() } }
    }

    override suspend fun loadOneTimePreKey(keyId: Int): OneTimePreKeyRecord? =
        mutex.withLock { oneTime[keyId]?.let { copyOf(it) } }

    override suspend fun consumeOneTimePreKey(keyId: Int): Boolean =
        mutex.withLock {
            val record = oneTime.remove(keyId)
            record?.close()
            record != null
        }

    override suspend fun oneTimePreKeyCount(): Int = mutex.withLock { oneTime.size }

    private val nextIds = HashMap<PreKeyKind, Int>()

    override suspend fun allocateIds(kind: PreKeyKind, count: Int): Int =
        mutex.withLock {
            require(count in 1..PreKeyFactory.MAX_BATCH) { "invalid count" }
            val first = nextIds[kind] ?: 1
            check(first.toLong() + count - 1 <= Int.MAX_VALUE) { "prekey id space exhausted" }
            nextIds[kind] = first + count
            first
        }

    override suspend fun listSignedPreKeys(): List<SignedPreKeyInfo> =
        mutex.withLock { signed.values.map { SignedPreKeyInfo(it.id, it.timestampMillis) }.sortedBy { it.id } }

    override suspend fun deleteSignedPreKey(keyId: Int): Boolean =
        mutex.withLock {
            val record = signed.remove(keyId)
            record?.close()
            record != null
        }

    private fun copyOf(r: SignedPreKeyRecord) =
        SignedPreKeyRecord(r.id, KeyPairBytes(r.keyPair.privateKey.copy(), r.keyPair.publicKey), r.timestampMillis, r.signature)

    private fun copyOf(r: OneTimePreKeyRecord) =
        OneTimePreKeyRecord(r.id, KeyPairBytes(r.keyPair.privateKey.copy(), r.keyPair.publicKey))
}

/** Генерира и подписва prekeys и сглобява публичния [PreKeyBundle] (spec §6.1). */
public class PreKeyFactory(private val suite: CryptoSuite) {
    public fun generateSignedPreKey(
        identity: IdentityKeyPair,
        address: PeerAddress,
        registrationId: Int,
        id: Int,
        timestampMillis: Long,
    ): SignedPreKeyRecord {
        val keyPair = suite.keyAgreement.generateKeyPair()
        val payload = PreKeyBundle.signedPayload(
            address, registrationId, identity.signing.publicKey, identity.dh.publicKey,
            id, keyPair.publicKey, timestampMillis,
        )
        val signature = suite.signer.sign(
            identity.signing.privateKey,
            payload,
            PreKeyBundle.signingDomain(ProtocolVersion.V1, suite.suiteId),
        )
        return SignedPreKeyRecord(id, keyPair, timestampMillis, signature)
    }

    public fun generateOneTimePreKeys(startId: Int, count: Int): List<OneTimePreKeyRecord> {
        require(startId >= 0 && count in 1..MAX_BATCH && startId.toLong() + count <= Int.MAX_VALUE) { "invalid batch" }
        return List(count) { OneTimePreKeyRecord(startId + it, suite.keyAgreement.generateKeyPair()) }
    }

    public fun buildBundle(
        address: PeerAddress,
        registrationId: Int,
        identity: IdentityKeyPair,
        signedPreKey: SignedPreKeyRecord,
        oneTimePreKey: OneTimePreKeyRecord? = null,
    ): PreKeyBundle =
        PreKeyBundle(
            version = ProtocolVersion.V1,
            suiteId = suite.suiteId,
            address = address,
            registrationId = registrationId,
            identitySigningKey = identity.signing.publicKey,
            identityDhKey = identity.dh.publicKey,
            signedPreKeyId = signedPreKey.id,
            signedPreKey = signedPreKey.keyPair.publicKey,
            signedPreKeyTimestampMillis = signedPreKey.timestampMillis,
            signedPreKeySignature = signedPreKey.signature,
            oneTimePreKeyId = oneTimePreKey?.id,
            oneTimePreKey = oneTimePreKey?.keyPair?.publicKey,
        )

    public companion object {
        public const val MAX_BATCH: Int = 1_000
    }
}
