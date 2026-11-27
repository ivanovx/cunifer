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
public interface PreKeyStore {
    public suspend fun storeSignedPreKey(record: SignedPreKeyRecord)

    public suspend fun loadSignedPreKey(keyId: Int): SignedPreKeyRecord?

    public suspend fun storeOneTimePreKeys(records: List<OneTimePreKeyRecord>)

    public suspend fun loadOneTimePreKey(keyId: Int): OneTimePreKeyRecord?

    /** Атомарно: `true` точно веднъж за даден id; ключът се зануллява. */
    public suspend fun consumeOneTimePreKey(keyId: Int): Boolean

    public suspend fun oneTimePreKeyCount(): Int
}

public class InMemoryPreKeyStore : PreKeyStore {
    private val mutex = Mutex()
    private val signed = HashMap<Int, SignedPreKeyRecord>()
    private val oneTime = HashMap<Int, OneTimePreKeyRecord>()

    override suspend fun storeSignedPreKey(record: SignedPreKeyRecord) {
        mutex.withLock { signed[record.id] = record }
    }

    override suspend fun loadSignedPreKey(keyId: Int): SignedPreKeyRecord? = mutex.withLock { signed[keyId] }

    override suspend fun storeOneTimePreKeys(records: List<OneTimePreKeyRecord>) {
        mutex.withLock { records.forEach { oneTime[it.id] = it } }
    }

    override suspend fun loadOneTimePreKey(keyId: Int): OneTimePreKeyRecord? = mutex.withLock { oneTime[keyId] }

    override suspend fun consumeOneTimePreKey(keyId: Int): Boolean =
        mutex.withLock {
            val record = oneTime.remove(keyId)
            record?.close()
            record != null
        }

    override suspend fun oneTimePreKeyCount(): Int = mutex.withLock { oneTime.size }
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
