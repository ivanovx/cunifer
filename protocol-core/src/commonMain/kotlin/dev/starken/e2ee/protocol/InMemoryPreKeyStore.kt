package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.MlKem768KeyPair
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

public class InMemoryPreKeyStore : PreKeyStore {
    private val mutex = Mutex()
    private val signed = HashMap<Int, SignedPreKeyRecord>()
    private val oneTime = HashMap<Int, OneTimePreKeyRecord>()
    private val oneTimeMlKem = HashMap<Int, OneTimeMlKemPreKeyRecord>()
    private val pendingOneTimeUploads = HashMap<Int, OneTimePreKeyUpload>()
    private val pendingMlKemUploads = HashMap<Int, OneTimeMlKemPreKeyUpload>()
    private val nextIds = HashMap<PreKeyKind, Int>()

    override suspend fun storeSignedPreKey(record: SignedPreKeyRecord) {
        mutex.withLock { signed.put(record.id, copyOf(record))?.close() }
    }

    override suspend fun loadSignedPreKey(keyId: Int): SignedPreKeyRecord? =
        mutex.withLock { signed[keyId]?.let { copyOf(it) } }

    override suspend fun storeOneTimePreKeys(records: List<OneTimePreKeyRecord>) {
        mutex.withLock { records.forEach { oneTime.put(it.id, copyOf(it))?.close() } }
    }

    override suspend fun storeOneTimePreKeysForUpload(records: List<OneTimePreKeyRecord>) {
        require(records.size == records.map { it.id }.toSet().size && records.all { it.id >= 0 }) {
            "prekey upload IDs must be unique and non-negative"
        }
        mutex.withLock {
            records.forEach {
                oneTime.put(it.id, copyOf(it))?.close()
                pendingOneTimeUploads[it.id] = OneTimePreKeyUpload(it.id, it.keyPair.publicKey.copyBytes())
            }
        }
    }

    override suspend fun listPendingOneTimePreKeyUploads(): List<OneTimePreKeyUpload> =
        mutex.withLock { pendingOneTimeUploads.values.sortedBy { it.id } }

    override suspend fun listPendingOneTimeMlKemPreKeyUploads(): List<OneTimeMlKemPreKeyUpload> =
        mutex.withLock { pendingMlKemUploads.values.sortedBy { it.id } }

    override suspend fun acknowledgeOneTimePreKeyUploads(classicalIds: Set<Int>, mlKemIds: Set<Int>) {
        mutex.withLock {
            classicalIds.forEach { pendingOneTimeUploads.remove(it) }
            mlKemIds.forEach { pendingMlKemUploads.remove(it) }
        }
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

    override suspend fun storeOneTimeMlKemPreKeys(records: List<OneTimeMlKemPreKeyRecord>) {
        mutex.withLock { records.forEach { oneTimeMlKem.put(it.id, copyOf(it))?.close() } }
    }

    override suspend fun storeOneTimeMlKemPreKeysForUpload(
        records: List<OneTimeMlKemPreKeyRecord>,
        uploads: List<OneTimeMlKemPreKeyUpload>,
    ) {
        require(records.size == records.map { it.id }.toSet().size && records.all { it.id >= 0 })
        require(uploads.all { it.id >= 0 })
        require(uploads.size == uploads.map { it.id }.toSet().size)
        require(records.map { it.id }.toSet() == uploads.map { it.id }.toSet()) {
            "each ML-KEM key must have exactly one upload record"
        }
        mutex.withLock {
            records.forEach { oneTimeMlKem.put(it.id, copyOf(it))?.close() }
            uploads.forEach { pendingMlKemUploads[it.id] = it }
        }
    }

    override suspend fun loadOneTimeMlKemPreKey(keyId: Int): OneTimeMlKemPreKeyRecord? =
        mutex.withLock { oneTimeMlKem[keyId]?.let { copyOf(it) } }

    override suspend fun consumeOneTimeMlKemPreKey(keyId: Int): Boolean =
        mutex.withLock {
            val record = oneTimeMlKem.remove(keyId)
            record?.close()
            record != null
        }

    override suspend fun oneTimeMlKemPreKeyCount(): Int = mutex.withLock { oneTimeMlKem.size }

    override suspend fun consumeOneTimePreKeys(classicalKeyId: Int?, mlKemKeyId: Int?): Boolean =
        mutex.withLock {
            if (classicalKeyId != null && classicalKeyId !in oneTime) return@withLock false
            if (mlKemKeyId != null && mlKemKeyId !in oneTimeMlKem) return@withLock false
            classicalKeyId?.let { oneTime.remove(it)?.close() }
            mlKemKeyId?.let { oneTimeMlKem.remove(it)?.close() }
            true
        }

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

    private fun copyOf(record: SignedPreKeyRecord) =
        SignedPreKeyRecord(
            record.id,
            KeyPairBytes(record.keyPair.privateKey.copy(), record.keyPair.publicKey),
            record.timestampMillis,
            record.signature,
        )

    private fun copyOf(record: OneTimePreKeyRecord) =
        OneTimePreKeyRecord(record.id, KeyPairBytes(record.keyPair.privateKey.copy(), record.keyPair.publicKey))

    private fun copyOf(record: OneTimeMlKemPreKeyRecord) =
        OneTimeMlKemPreKeyRecord(
            record.id,
            MlKem768KeyPair(record.keyPair.publicKey, record.keyPair.privateKey.copy()),
        )
}
